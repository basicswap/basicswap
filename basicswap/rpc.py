# -*- coding: utf-8 -*-

# Copyright (c) 2020-2024 tecnovert
# Copyright (c) 2025-2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import base64
import http.client
import json
import threading
import time
import traceback
import urllib
import weakref
from xmlrpc.client import (
    Fault,
    Transport,
    SafeTransport,
)
from .util import jsonDecimal
from .util.network import rpc_deadline


class RPCError(ValueError):
    def __init__(self, error):
        super().__init__("RPC error " + str(error))
        self.message: str = (
            error.get("message", str(error)) if isinstance(error, dict) else str(error)
        )


def redact_url(url: str) -> str:
    # The userinfo isn't escaped, so it can hold "/", "?" or "#".
    scheme, sep, rest = url.partition("://")
    if "@" not in rest:
        return url
    return scheme + sep + rest.rpartition("@")[2]


class TimeoutTransport(Transport):
    def __init__(self, timeout=10, *args, **kwargs):
        self.timeout = timeout
        super().__init__(*args, **kwargs)

    def make_connection(self, host):
        if self._connection[1] is None or self._connection[0] != host:
            self._connection = host, http.client.HTTPConnection(
                host, timeout=self.timeout
            )
        return self._connection[1]


class TimeoutSafeTransport(SafeTransport):
    def __init__(self, timeout=10, *args, **kwargs):
        self.timeout = timeout
        super().__init__(*args, **kwargs)

    def make_connection(self, host):
        if self._connection[1] is None or self._connection[0] != host:
            self._connection = host, http.client.HTTPSConnection(
                host, timeout=self.timeout
            )
        return self._connection[1]


class Jsonrpc:

    @staticmethod
    def constructUrl(auth: str, host: str, rpc_port: int, wallet: str = None):
        scheme: str = "http"
        if "://" in host:
            scheme, host = host.split("://", 1)
        url = f"{scheme}://{auth}@{host}:{rpc_port}/"
        if wallet is not None:
            url += "wallet/" + urllib.parse.quote(wallet)
        return url

    # __getattr__ complicates extending ServerProxy
    def __init__(
        self,
        uri,
        transport=None,
        encoding=None,
        verbose=False,
        allow_none=False,
        use_datetime=False,
        use_builtin_types=False,
        *,
        context=None,
        timeout=10,
    ):
        # establish a "logical" server connection

        parsed = urllib.parse.urlparse(uri)
        if parsed.scheme not in ("http", "https"):
            raise OSError("unsupported XML-RPC protocol")

        self.__auth = None
        if "@" in parsed.netloc:
            auth_part, host_port = parsed.netloc.rsplit("@", 1)
            self.__host = host_port
            if ":" in auth_part:
                auth_bytes = auth_part.encode("utf-8")
                auth_b64 = base64.b64encode(auth_bytes).decode("ascii")
                self.__auth = f"Basic {auth_b64}"
        else:
            self.__host = parsed.netloc

        if not self.__host:
            raise ValueError(f"Invalid or empty hostname in URI: {redact_url(uri)}")
        self.__handler = parsed.path
        if not self.__handler:
            self.__handler = "/RPC2"

        if transport is None:
            handler = (
                TimeoutSafeTransport if parsed.scheme == "https" else TimeoutTransport
            )
            extra_kwargs = {}
            transport = handler(
                timeout=timeout,
                use_datetime=use_datetime,
                use_builtin_types=use_builtin_types,
                **extra_kwargs,
            )
        self.__transport = transport

        self.__encoding = encoding or "utf-8"
        self.__verbose = verbose
        self.__allow_none = allow_none

        self.__request_id = 1

    def close(self):
        if self.__transport is not None:
            self.__transport.close()

    def json_request(self, method, params, timeout=None):
        request_body = {"method": method, "params": params, "id": self.__request_id}
        self.__request_id += 1
        return self._post(request_body, timeout)

    def json_request_batch(self, method, params_list):
        request_body = [
            {"method": method, "params": params, "id": self.__request_id + i}
            for i, params in enumerate(params_list)
        ]
        self.__request_id += len(request_body)
        return self._post(request_body)

    def _post(self, request_body, timeout=None):
        try:
            connection = self.__transport.make_connection(self.__host)
            if timeout is not None:
                connection.timeout = timeout
                if connection.sock is not None:
                    connection.sock.settimeout(timeout)
            headers = self.__transport._extra_headers[:]

            with rpc_deadline(connection.timeout) as deadline:
                connection.putrequest("POST", self.__handler)
                headers.append(("Content-Type", "application/json"))
                headers.append(("User-Agent", "jsonrpc"))

                if self.__auth:
                    headers.append(("Authorization", self.__auth))

                self.__transport.send_headers(connection, headers)
                self.__transport.send_content(
                    connection,
                    json.dumps(request_body, default=jsonDecimal).encode("utf-8"),
                )
                deadline.track(connection.sock)

                return connection.getresponse().read()

        except Fault:
            raise
        except Exception:
            self.__transport.close()
            raise


# Below bitcoind's rpcservertimeout (30s), so a kept connection is never one
# the node has already closed.
RPC_KEEPALIVE_SECONDS = 15
_thread_rpc_conns = threading.local()
_kept_rpc_conns = weakref.WeakSet()
_kept_rpc_conns_lock = threading.Lock()


class _ThreadRpcConns(dict):
    # Freed when its thread exits
    def __del__(self):
        for conn, _ in self.values():
            conn.close()


def _thread_rpc_connection(url: str) -> Jsonrpc:
    conns = getattr(_thread_rpc_conns, "conns", None)
    if conns is None:
        conns = _thread_rpc_conns.conns = _ThreadRpcConns()
    entry = conns.get(url)
    if entry is not None:
        conn, last_used = entry
        if time.monotonic() - last_used < RPC_KEEPALIVE_SECONDS:
            return conn
        conn.close()
    conn = Jsonrpc(url)
    conns[url] = (conn, 0.0)
    with _kept_rpc_conns_lock:
        _kept_rpc_conns.add(conn)
    return conn


def close_rpc_connections() -> None:
    # Litecoin Core waits out rpcservertimeout on every idle connection before it can stop
    with _kept_rpc_conns_lock:
        conns = list(_kept_rpc_conns)
    for conn in conns:
        conn.close()


def callrpc(
    rpc_port, auth, method, params=[], wallet=None, host="127.0.0.1", timeout=None
):
    try:
        url = Jsonrpc.constructUrl(auth, host, rpc_port, wallet)
        x = _thread_rpc_connection(url)
        v = x.json_request(method, params, timeout=timeout if timeout else 10)
        _thread_rpc_conns.conns[url] = (x, time.monotonic())
        r = json.loads(v.decode("utf-8"))
    except Exception as ex:
        raise ValueError(f"RPC server error: {ex}, method: {method}")

    if "error" in r and r["error"] is not None:
        raise RPCError(r["error"])

    return r["result"]


def callrpc_batch(
    rpc_port, auth, method, params_list, wallet=None, host="127.0.0.1", timeout=None
):
    try:
        url = Jsonrpc.constructUrl(auth, host, rpc_port, wallet)
        x = Jsonrpc(url, timeout=timeout if timeout else 60)

        v = x.json_request_batch(method, params_list)
        x.close()
        responses = json.loads(v.decode("utf-8"))
    except Exception as ex:
        raise ValueError(f"RPC server error: {ex}, method: {method}")

    by_id = {}
    for r in responses:
        if "error" in r and r["error"] is not None:
            raise ValueError("RPC error " + str(r["error"]))
        by_id[r["id"]] = r["result"]
    if len(by_id) != len(params_list):
        raise ValueError(
            f"RPC batch returned {len(by_id)} of {len(params_list)} results"
        )
    return [by_id[i] for i in sorted(by_id)]


def openrpc(rpc_port, auth, wallet=None, host="127.0.0.1", timeout=10):
    try:
        url = Jsonrpc.constructUrl(auth, host, rpc_port, wallet)
        return Jsonrpc(url, timeout=timeout)
    except Exception as ex:
        traceback.print_exc()
        raise ValueError(f"RPC error: {ex}")


def make_rpc_func(port, auth, wallet=None, host="127.0.0.1"):
    port = port
    auth = auth
    wallet = wallet
    host = host

    def rpc_func(method, params=None, wallet_override=None, timeout=None):
        return callrpc(
            port,
            auth,
            method,
            params,
            wallet if wallet_override is None else wallet_override,
            host,
            timeout=timeout,
        )

    return rpc_func


def escape_rpcauth(auth_str: str) -> str:
    username, password = auth_str.split(":", 1)
    username = urllib.parse.quote(username, safe="")
    password = urllib.parse.quote(password, safe="")
    return f"{username}:{password}"
