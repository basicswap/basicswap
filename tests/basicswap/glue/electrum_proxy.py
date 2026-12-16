#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import hashlib
import json
import logging
import socket
import threading

logger = logging.getLogger()

HONEST = "honest"
LIE_ANCHOR = "lie_anchor"
LIE_MODIFIER = "lie_modifier"
WITHHOLD = "withhold"

# Enough to stay live: a withholding server still answers these
ALWAYS_ANSWERED = {"server.version", "server.ping", "blockchain.headers.subscribe"}


def flipLastHexDigit(value: str) -> str:
    return value[:-1] + ("0" if value[-1] != "0" else "1")


def reworkedHeader(header: bytes) -> bytes:
    """Another bitcoin header at the same height, meeting its own target."""
    bits = int.from_bytes(header[72:76], "little")
    target = (bits & 0xFFFFFF) << (8 * ((bits >> 24) - 3))
    changed = bytearray(header)
    changed[36] ^= 1
    for nonce in range(2**32):
        changed[76:80] = nonce.to_bytes(4, "little")
        digest = hashlib.sha256(hashlib.sha256(bytes(changed)).digest()).digest()
        if int.from_bytes(digest, "little") <= target:
            return bytes(changed)
    raise ValueError("No nonce meets the target")


class ElectrumProxy:
    """A second electrum server for the rig, relaying to a real one."""

    def __init__(
        self,
        listen_port: int,
        upstream_port: int,
        mode: str = HONEST,
        work: bool = False,
    ):
        self.listen_port = listen_port
        self.upstream_port = upstream_port
        self.mode = mode
        # Bitcoin headers carry checked work, so a lie there must be mined
        self.work = work
        self._stopping = threading.Event()
        self._sockets = []
        self._lock = threading.Lock()
        self._listener = None
        self._thread = None

    @property
    def url(self) -> str:
        return f"tcp://127.0.0.1:{self.listen_port}"

    def start(self) -> None:
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            self._listener.bind(("0.0.0.0", self.listen_port))
        except OSError:
            self._listener.close()
            raise
        self._listener.listen()
        self._listener.settimeout(0.5)
        self._thread = threading.Thread(target=self._accept, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stopping.set()
        with self._lock:
            for sock in self._sockets:
                try:
                    sock.close()
                except OSError:
                    pass
        if self._thread:
            self._thread.join()
        self._listener.close()

    def _accept(self) -> None:
        while not self._stopping.is_set():
            try:
                client, _ = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                upstream = socket.create_connection(("127.0.0.1", self.upstream_port))
            except OSError as e:
                logger.warning(
                    f"electrum proxy {self.listen_port}: upstream refused, {e}"
                )
                client.close()
                continue
            with self._lock:
                self._sockets += [client, upstream]
            methods = {}
            threading.Thread(
                target=self._requests, args=(client, upstream, methods), daemon=True
            ).start()
            threading.Thread(
                target=self._replies, args=(upstream, client, methods), daemon=True
            ).start()

    def _lines(self, sock):
        buf = b""
        while not self._stopping.is_set():
            try:
                data = sock.recv(65536)
            except OSError:
                return
            if not data:
                return
            buf += data
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                yield line

    def _requests(self, client, upstream, methods) -> None:
        for line in self._lines(client):
            try:
                request = json.loads(line)
                method = request.get("method")
                methods[request.get("id")] = method
            except (ValueError, AttributeError):
                method = None
            if self.mode == WITHHOLD and method not in ALWAYS_ANSWERED:
                continue
            try:
                upstream.sendall(line + b"\n")
            except OSError:
                return

    def _replies(self, upstream, client, methods) -> None:
        for line in self._lines(upstream):
            try:
                reply = json.loads(line)
                method = methods.pop(reply.get("id"), None)
            except (ValueError, AttributeError):
                reply, method = None, None
            if reply is not None and self.mode in (LIE_ANCHOR, LIE_MODIFIER):
                line = self._lie(reply, method, line)
            try:
                client.sendall(line + b"\n")
            except OSError:
                return

    def _lie(self, reply: dict, method: str, line: bytes) -> bytes:
        result = reply.get("result")
        if (
            self.mode == LIE_ANCHOR
            and method == "blockchain.block.header"
            and isinstance(result, str)
        ):
            reply["result"] = (
                reworkedHeader(bytes.fromhex(result)).hex()
                if self.work
                else flipLastHexDigit(result)
            )
            return json.dumps(reply).encode()
        if self.mode == LIE_MODIFIER and method == "blockchain.block.stake_proofs":
            proofs = result.get("proofs") if isinstance(result, dict) else None
            if proofs and "stake_modifier" in proofs[0]:
                proofs[0]["stake_modifier"] = flipLastHexDigit(
                    proofs[0]["stake_modifier"]
                )
                return json.dumps(reply).encode()
        return line
