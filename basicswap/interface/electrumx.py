# -*- coding: utf-8 -*-

# Copyright (c) 2024-2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import hashlib
import json
import os
import queue
import re
import select
import socket
import ssl
import threading
import time
from urllib.parse import urlsplit

from basicswap.util import TemporaryError

CERT_PINS_FILENAME = "electrum_cert_pins.json"
MAX_RESPONSE_LEN: int = 10 * 1024 * 1024
# Electrum keeps up to 100 requests in flight per server
MAX_PIPELINED_SUBSCRIBES: int = 100
# Core keeps block heights as signed 32-bit integers
MAX_BLOCK_HEIGHT: int = 2**31 - 1
TXID_LIST_METHODS = (
    "blockchain.scripthash.get_history",
    "blockchain.scripthash.listunspent",
)


def _is_private_address(host: str) -> bool:
    try:
        import ipaddress

        addr = ipaddress.ip_address(host)
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except ValueError:
        return host == "localhost"


def _has_valid_txids(method: str, result) -> bool:
    if method not in TXID_LIST_METHODS or not isinstance(result, list):
        return True
    for entry in result:
        txid = entry.get("tx_hash") if isinstance(entry, dict) else None
        if not isinstance(txid, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", txid):
            return False
    return True


def _valid_height(height) -> bool:
    return (
        isinstance(height, int)
        and not isinstance(height, bool)
        and 0 <= height <= MAX_BLOCK_HEIGHT
    )


def _valid_status(status) -> bool:
    # A scripthash status is the hex sha256 of its history, or null for none
    return status is None or (
        isinstance(status, str) and re.fullmatch(r"[0-9a-fA-F]{64}", status) is not None
    )


def _check_statuses(conn, responses: list) -> list:
    for resp in responses:
        if "result" in resp and not _valid_status(resp["result"]):
            conn._drop_misbehaving("scripthash.subscribe returned an invalid status")
    return responses


def _is_public_host(host: str) -> bool:
    import ipaddress

    if not host:
        return False
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return host != "localhost" and not host.endswith((".localhost", ".local"))
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global and not addr.is_multicast


def _is_authenticated_transport(host: str) -> bool:
    # A .onion address authenticates the endpoint by itself, and a LAN server
    # is inside the operator's own trust boundary.
    return host.endswith(".onion") or _is_private_address(host)


def _shutdown_socket_safe(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except Exception:
        pass


def _close_socket_safe(sock):
    if sock:
        _shutdown_socket_safe(sock)
        try:
            sock.close()
        except Exception:
            pass


class ElectrumError(Exception):
    """An error reply, or a line that is not JSON, from an Electrum server."""


class CertPinStore:
    # Fingerprints of servers no CA vouches for, trusted on first use.
    # A corrupt store raises rather than falling back to trusting anything.

    def __init__(self, path=None):
        self._path = path
        self._lock = threading.Lock()
        self._pins = {}
        self._loaded = False

    def _load(self):
        if self._loaded:
            return
        if self._path and os.path.exists(self._path):
            with open(self._path) as fp:
                loaded = json.load(fp)
            if not isinstance(loaded, dict) or not all(
                isinstance(pins, dict) for pins in loaded.values()
            ):
                raise ValueError(f"Malformed cert pin store: {self._path}")
            self._pins = loaded
        self._loaded = True

    def _save(self):
        if not self._path:
            return
        tmp_path = self._path + ".tmp"
        with open(tmp_path, "w") as fp:
            json.dump(self._pins, fp, indent=1, sort_keys=True)
        os.replace(tmp_path, self._path)

    def get(self, coin_name: str, key: str):
        with self._lock:
            self._load()
            return self._pins.get(coin_name, {}).get(key)

    def set(self, coin_name: str, key: str, fingerprint: str):
        with self._lock:
            self._load()
            coin_pins = self._pins.setdefault(coin_name, {})
            if coin_pins.get(key) == fingerprint:
                return
            coin_pins[key] = fingerprint
            self._save()


DEFAULT_ELECTRUM_SERVERS = {
    "bitcoin": [
        {"host": "bitcoin.stackwallet.com", "port": 50002, "ssl": True},
        {"host": "electrum.blockstream.info", "port": 50002, "ssl": True},
        {"host": "electrum.emzy.de", "port": 50002, "ssl": True},
        {"host": "electrum.bitaroo.net", "port": 50002, "ssl": True},
        {"host": "electrum.acinq.co", "port": 50002, "ssl": True},
        {"host": "btc.lastingcoin.net", "port": 50002, "ssl": True},
    ],
    "litecoin": [
        {"host": "litecoin.stackwallet.com", "port": 20063, "ssl": True},
        {"host": "electrum-ltc.bysh.me", "port": 50002, "ssl": True},
        {"host": "electrum.ltc.xurious.com", "port": 50002, "ssl": True},
        {"host": "backup.electrum-ltc.org", "port": 443, "ssl": True},
        {"host": "ltc.rentonisk.com", "port": 50002, "ssl": True},
        {"host": "electrum-ltc.petrkr.net", "port": 60002, "ssl": True},
        {"host": "electrum.jochen-hoenicke.de", "port": 50004, "ssl": True},
    ],
    "bdlxs": [
        {"host": "bdl-pool.com", "port": 443, "ssl": True, "path": "/electrum"},
    ],
}

DEFAULT_ONION_SERVERS = {
    "bitcoin": [],
    "litecoin": [],
    "bdlxs": [],
}

DEFAULT_MAX_ELECTRUM_SERVERS = 2


class WebSocketStream:
    """Electrum messages in WebSocket frames, read and written like a socket.

    Each message ends with a newline, as on a plain Electrum connection.
    """

    def __init__(self, sock, url: str, timeout):
        import websocket
        from basicswap.network.nostr.client import (
            MAX_HANDSHAKE_BYTES,
            HandshakeLimitedSocket,
        )

        self._sock = sock
        self._timeout = timeout
        limited = HandshakeLimitedSocket(sock, MAX_HANDSHAKE_BYTES)
        # The socket timeout alone restarts with each byte received
        deadline = threading.Timer(timeout, _shutdown_socket_safe, (sock,))
        deadline.daemon = True
        deadline.start()
        try:
            # A redirect would be opened without the proxy and address checks
            self._ws = websocket.create_connection(
                url, socket=limited, timeout=timeout, redirect_limit=0
            )
        finally:
            deadline.cancel()
        limited.endHandshake()
        self._head = b""
        self._left = 0
        self._last = True
        self._control = None  # Kind and data of the control frame being read
        self._in_message = False

    def fileno(self) -> int:
        return self._sock.fileno()

    def pending(self) -> int:
        pending = getattr(self._sock, "pending", None)
        return pending() if pending else 0

    def settimeout(self, timeout) -> None:
        self._sock.settimeout(timeout)

    def shutdown(self, how) -> None:
        self._sock.shutdown(how)

    def close(self) -> None:
        self._sock.close()

    def sendall(self, data: bytes) -> None:
        self._ws.send(data.decode().rstrip("\n"))

    def recv(self, size: int) -> bytes:
        deadline = time.monotonic() + self._timeout
        while True:
            data = self._sock.recv(size)
            if not data:
                return b""
            text, closed = self._read_frames(data)
            if closed:
                return b""
            # A space between messages is ignored, inside one it would not be
            if text or not self._in_message:
                return text or b" "
            if time.monotonic() > deadline:
                raise ConnectionError("WebSocket message without data")

    def _read_frames(self, data: bytes) -> tuple[bytes, bool]:
        text = b""
        while data or (self._left == 0 and self._control):
            if self._left > 0:
                part, data = data[: self._left], data[self._left :]
                self._left -= len(part)
                if self._control:
                    self._control = (self._control[0], self._control[1] + part)
                else:
                    text += part
                if self._left > 0:
                    break
            elif not self._control:
                self._head, data = self._head + data[:1], data[1:]
                if not self._read_head():
                    continue
            if self._left > 0:
                continue
            if self._control:
                (kind, payload), self._control = self._control, None
                if kind == 8:
                    return text, True
                if kind == 9:
                    self._ws.pong(payload)
            elif self._last:
                text += b"\n"
                self._in_message = False
        return text, False

    def _read_head(self) -> bool:
        """True once the frame header is complete."""
        head = self._head
        if len(head) < 2:
            return False
        size = head[1] & 127
        extra = {126: 2, 127: 8}.get(size, 0)
        if len(head) < 2 + extra:
            return False
        if extra:
            size = int.from_bytes(head[2:], "big")
        kind = head[0] & 15
        if head[0] & 0x70 or head[1] & 0x80 or kind not in (0, 1, 2, 8, 9, 10):
            raise ConnectionError("Invalid WebSocket frame")
        self._head = b""
        self._left = size
        if kind >= 8:
            if size > 125:
                raise ConnectionError("Invalid WebSocket control frame")
            self._control = (kind, b"")
        else:
            self._last = bool(head[0] & 0x80)
            self._in_message = True
        return True


class ElectrumConnection:
    def __init__(
        self,
        host,
        port,
        use_ssl=True,
        timeout=10,
        log=None,
        proxy_host=None,
        proxy_port=None,
        cert_pins=None,
        coin_name="",
        public_only=False,
        path=None,
    ):
        self._path = path  # Set for a WebSocket server
        self._host = host
        self._port = port
        self._use_ssl = use_ssl
        self._timeout = timeout
        self._coin_name = coin_name
        self._cert_pins = cert_pins if cert_pins is not None else CertPinStore()
        self._public_only = public_only
        self._misbehaving_callback = None
        self._socket = None
        self._request_id = 0
        self._lock = threading.Lock()
        self._io_lock = threading.Lock()
        self._connected = False
        self._response_queues = {}
        self._notification_callbacks = {}
        self._header_callback = None
        self._listener_thread = None
        self._listener_running = False
        self._log = log
        self._proxy_host = proxy_host
        self._proxy_port = proxy_port

    def _open_socket(self):
        if self._public_only and not _is_public_host(self._host):
            raise ValueError(f"{self._host} is not a public address")
        use_proxy = (
            self._proxy_host
            and self._proxy_port
            and not _is_private_address(self._host)
        )
        if use_proxy:
            import socks

            sock = socks.socksocket()
            sock.set_proxy(socks.SOCKS5, self._proxy_host, self._proxy_port, rdns=True)
            sock.settimeout(self._timeout)
            sock.connect((self._host, self._port))
            if self._log:
                self._log.debug(
                    f"Electrum connecting via proxy {self._proxy_host}:{self._proxy_port} to {self._host}:{self._port}"
                )
            return sock
        if self._public_only:
            sock = self._connect_public()
        else:
            sock = socket.create_connection(
                (self._host, self._port), timeout=self._timeout
            )
        if self._log and self._proxy_host and self._proxy_port:
            self._log.debug(
                f"Electrum connecting directly to LAN server {self._host}:{self._port} (bypassing proxy)"
            )
        return sock

    def _connect_public(self):
        addrs = [
            sockaddr[:2]
            for *_, sockaddr in socket.getaddrinfo(
                self._host, self._port, type=socket.SOCK_STREAM
            )
            if _is_public_host(sockaddr[0])
        ]
        if len(addrs) < 1:
            raise ValueError(f"{self._host} has no public address")
        last_error = None
        for addr in addrs:
            try:
                return socket.create_connection(addr, timeout=self._timeout)
            except OSError as e:
                last_error = e
        raise last_error

    def server_key(self) -> str:
        return f"{self._host}:{self._port}"

    @staticmethod
    def _fingerprint(ssock) -> str:
        return hashlib.sha256(ssock.getpeercert(True)).hexdigest()

    def _wrap_pinned(self, sock):
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        ssock = context.wrap_socket(sock, server_hostname=self._host)
        fingerprint = self._fingerprint(ssock)
        key = self.server_key()
        try:
            pinned = self._cert_pins.get(self._coin_name, key)
        except Exception as store_error:
            _close_socket_safe(ssock)
            raise ValueError(
                f"no CA vouches for {key} and its pin cannot be read: {store_error}. "
                f"Fix or delete {CERT_PINS_FILENAME}"
            )
        if pinned is None:
            self._cert_pins.set(self._coin_name, key, fingerprint)
            if self._log:
                self._log.warning(
                    f"Electrum server {key} presented a certificate no CA vouches for, "
                    f"pinned sha256:{fingerprint}"
                )
        elif pinned != fingerprint:
            _close_socket_safe(ssock)
            if self._log:
                self._log.error(
                    f"Electrum server {key} certificate changed, refusing to connect"
                )
            raise ValueError(
                f"certificate mismatch, pinned sha256:{pinned} got sha256:{fingerprint}. "
                f"Remove {self._coin_name} / {key} from {CERT_PINS_FILENAME} to trust "
                "the new certificate"
            )
        return ssock

    def _open_websocket(self):
        scheme = "wss" if self._use_ssl else "ws"
        host = f"[{self._host}]" if ":" in self._host else self._host
        url = f"{scheme}://{host}:{self._port}{self._path}"
        try:
            self._socket = WebSocketStream(self._socket, url, self._timeout)
        except Exception:
            _close_socket_safe(self._socket)
            self._socket = None
            raise

    def connect(self):
        try:
            sock = self._open_socket()
            if not self._use_ssl:
                if self._log and not _is_authenticated_transport(self._host):
                    self._log.warning(
                        f"Electrum connection to {self._host}:{self._port} is unencrypted"
                    )
                self._socket = sock
                if self._path:
                    self._open_websocket()
                self._connected = True
                return
            try:
                context = ssl.create_default_context()
                ssock = context.wrap_socket(sock, server_hostname=self._host)
                # Recorded so a CA-backed server cannot later be downgraded to
                # an unvouched-for certificate by trust-on-first-use.
                try:
                    self._cert_pins.set(
                        self._coin_name, self.server_key(), self._fingerprint(ssock)
                    )
                except Exception as store_error:
                    if self._log:
                        self._log.warning(
                            f"Cannot record certificate pin for {self.server_key()}: "
                            f"{store_error}"
                        )
                self._socket = ssock
            except ssl.SSLCertVerificationError:
                _close_socket_safe(sock)
                self._socket = self._wrap_pinned(self._open_socket())
            if self._path:
                self._open_websocket()
            self._connected = True
        except Exception as e:
            self._connected = False
            raise TemporaryError(f"Failed to connect to {self._host}:{self._port}: {e}")

    def disconnect(self):
        self._stop_listener()
        sock = self._socket
        self._socket = None
        self._connected = False
        _close_socket_safe(sock)
        queues = list(self._response_queues.values())
        for q in queues:
            try:
                q.put({"error": "Connection closed"})
            except Exception:
                pass
        self._response_queues.clear()

    def is_connected(self):
        return self._connected and self._socket is not None

    def _start_listener(self):
        if self._listener_thread is not None and self._listener_thread.is_alive():
            return
        self._listener_running = True
        self._listener_thread = threading.Thread(
            target=self._listener_loop, daemon=True
        )
        self._listener_thread.start()

    def _stop_listener(self):
        self._listener_running = False
        if self._listener_thread is not None:
            self._listener_thread.join(timeout=2)
            self._listener_thread = None

    def _readable(self, sock, timeout: float) -> bool:
        if getattr(sock, "pending", None) and sock.pending() > 0:
            return True
        try:
            return bool(select.select([sock], [], [], timeout)[0])
        except (OSError, ValueError):
            return False

    def _listener_loop(self):
        buffer = b""
        while self._listener_running and self._connected and self._socket:
            try:
                sock = self._socket
                if not self._readable(sock, 1.0):
                    continue
                with self._io_lock:
                    try:
                        data = sock.recv(4096)
                    except (socket.timeout, BlockingIOError, ssl.SSLWantReadError):
                        continue
                if not data:
                    self._connected = False
                    break
                buffer += data
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    try:
                        message = json.loads(line.decode())
                        self._handle_message(message)
                    except json.JSONDecodeError:
                        if self._log:
                            self._log.debug(f"Invalid JSON from electrum: {line[:100]}")
                self._check_buffer_len(buffer)
            except Exception as e:
                if self._listener_running and self._log:
                    self._log.debug(f"Electrum listener error: {e}")
                self._connected = False
                break

    def _handle_message(self, message):
        if "id" in message and message["id"] is not None:
            request_id = message["id"]
            if request_id in self._response_queues:
                self._response_queues[request_id].put(message)
        elif "method" in message:
            self._handle_notification(message)

    def _handle_notification(self, message):
        method = message.get("method", "")
        params = message.get("params", [])

        if method == "blockchain.scripthash.subscribe" and len(params) >= 2:
            scripthash = params[0]
            new_status = params[1]
            if not _valid_status(new_status):
                self._drop_misbehaving("scripthash notification with an invalid status")
            if scripthash in self._notification_callbacks:
                try:
                    callback = self._notification_callbacks[scripthash]
                    callback(scripthash, new_status)
                except Exception as e:
                    if self._log:
                        self._log.debug(f"Notification callback error: {e}")
        elif method == "blockchain.headers.subscribe" and len(params) >= 1:
            header = params[0]
            height = header.get("height") if isinstance(header, dict) else None
            if not _valid_height(height):
                self._drop_misbehaving("header notification with an invalid height")
            if self._header_callback and height > 0:
                try:
                    self._header_callback(height)
                except Exception as e:
                    if self._log:
                        self._log.debug(f"Header callback error: {e}")

    def register_notification_callback(self, scripthash, callback):
        self._notification_callbacks[scripthash] = callback

    def register_header_callback(self, callback):
        """Register callback for header height updates. Callback receives height as argument."""
        self._header_callback = callback

    def register_misbehaving_callback(self, callback):
        self._misbehaving_callback = callback

    def _drop_misbehaving(self, reason: str) -> None:
        _close_socket_safe(self._socket)
        self._connected = False
        if self._misbehaving_callback:
            self._misbehaving_callback(reason)
        raise ConnectionError(reason)

    def _check_buffer_len(self, buffer: bytes) -> None:
        if len(buffer) > MAX_RESPONSE_LEN:
            self._drop_misbehaving(f"response exceeds {MAX_RESPONSE_LEN} bytes")

    def _send_request(self, method, params=None):
        if params is None:
            params = []
        with self._lock:
            self._request_id += 1
            request_id = self._request_id

        request = {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
            "params": params,
        }
        request_data = json.dumps(request) + "\n"
        with self._io_lock:
            self._socket.sendall(request_data.encode())
        return request_id

    def _receive_response_sync(self, expected_id, timeout=30):
        buffer = b""
        deadline = time.time() + timeout
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise TemporaryError("Request timed out")
            self._socket.settimeout(remaining)
            try:
                with self._io_lock:
                    data = self._socket.recv(4096)
                if not data:
                    raise TemporaryError("Connection closed")
                buffer += data
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    try:
                        response = json.loads(line.decode())
                    except ValueError:
                        raise ElectrumError(f"Unreadable reply: {line[:100]}")
                    if response.get("id") == expected_id:
                        if "error" in response and response["error"]:
                            raise ElectrumError(f"Electrum error: {response['error']}")
                        return response.get("result")
                    elif "method" in response:
                        self._handle_notification(response)
                self._check_buffer_len(buffer)
            except socket.timeout:
                raise TemporaryError("Request timed out")

    def _receive_response_async(self, expected_id, timeout=30):
        try:
            response = self._response_queues[expected_id].get(timeout=timeout)
            if "error" in response and response["error"]:
                raise ElectrumError(f"Electrum error: {response['error']}")
            return response.get("result")
        except queue.Empty:
            raise TemporaryError("Request timed out")
        finally:
            self._response_queues.pop(expected_id, None)

    def _receive_response(self, expected_id, timeout=30):
        if self._listener_running:
            return self._receive_response_async(expected_id, timeout)
        return self._receive_response_sync(expected_id, timeout)

    def _receive_batch_responses(self, expected_ids, timeout=30):
        if self._listener_running:
            return self._receive_batch_responses_async(expected_ids, timeout)
        return self._receive_batch_responses_sync(expected_ids, timeout)

    def _receive_batch_responses_sync(self, expected_ids, timeout=30):
        buffer = b""
        deadline = time.time() + timeout
        results = {}
        pending_ids = set(expected_ids)

        while pending_ids:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise TemporaryError(
                    f"Batch request timed out, {len(pending_ids)} responses pending"
                )
            self._socket.settimeout(remaining)
            try:
                with self._io_lock:
                    data = self._socket.recv(4096)
                if not data:
                    raise TemporaryError("Connection closed")
                buffer += data
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    response = json.loads(line.decode())
                    resp_id = response.get("id")
                    if resp_id in pending_ids:
                        if "error" in response and response["error"]:
                            results[resp_id] = {"error": response["error"]}
                        else:
                            results[resp_id] = {"result": response.get("result")}
                        pending_ids.discard(resp_id)
                    elif "method" in response:
                        self._handle_notification(response)
                self._check_buffer_len(buffer)
            except socket.timeout:
                raise TemporaryError(
                    f"Batch request timed out, {len(pending_ids)} responses pending"
                )
        return results

    def _receive_batch_responses_async(self, expected_ids, timeout=30):
        results = {}
        deadline = time.time() + timeout
        for req_id in expected_ids:
            response = None
            while response is None:
                remaining = deadline - time.time()
                if remaining <= 0:
                    raise TemporaryError("Batch request timed out")
                if not self._connected:
                    raise TemporaryError("Connection closed during batch request")
                poll_time = min(remaining, 2.0)
                try:
                    response = self._response_queues[req_id].get(timeout=poll_time)
                except queue.Empty:
                    continue
            try:
                if "error" in response and response["error"]:
                    error_msg = str(response["error"])
                    if "Connection closed" in error_msg:
                        raise TemporaryError("Connection closed during batch request")
                    results[req_id] = {"error": response["error"]}
                else:
                    results[req_id] = {"result": response.get("result")}
            finally:
                self._response_queues.pop(req_id, None)
        return results

    def call(self, method, params=None, timeout=10):
        if not self.is_connected():
            self.connect()
        try:
            if self._listener_running:
                with self._lock:
                    self._request_id += 1
                    request_id = self._request_id
                    self._response_queues[request_id] = queue.Queue()
                    request = {
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "method": method,
                        "params": params if params else [],
                    }
                    with self._io_lock:
                        self._socket.sendall((json.dumps(request) + "\n").encode())
                result = self._receive_response_async(request_id, timeout=timeout)
            else:
                request_id = self._send_request(method, params)
                result = self._receive_response_sync(request_id, timeout=timeout)
            if not _has_valid_txids(method, result):
                self._drop_misbehaving(f"{method} returned an invalid txid")
        except (ssl.SSLError, OSError, ConnectionError) as e:
            _close_socket_safe(self._socket)
            self._connected = False
            self._socket = None
            raise TemporaryError(f"Connection error: {e}")
        return result

    def call_batch(self, requests):
        return [
            None if "error" in resp else resp.get("result")
            for resp in self.call_batch_responses(requests)
        ]

    def call_batch_responses(self, requests) -> list[dict]:
        """The reply to each request, {} for one that got none."""
        if not self.is_connected():
            self.connect()
        try:
            request_ids = []
            if self._listener_running:
                with self._lock:
                    for method, params in requests:
                        self._request_id += 1
                        request_id = self._request_id
                        self._response_queues[request_id] = queue.Queue()
                        request_ids.append(request_id)
                        req = {
                            "jsonrpc": "2.0",
                            "id": request_id,
                            "method": method,
                            "params": params if params else [],
                        }
                        with self._io_lock:
                            self._socket.sendall((json.dumps(req) + "\n").encode())
            else:
                for method, params in requests:
                    request_id = self._send_request(method, params if params else [])
                    request_ids.append(request_id)

            responses = self._receive_batch_responses(request_ids)

            results = []
            for (method, _), req_id in zip(requests, request_ids):
                resp = responses.get(req_id, {})
                if not _has_valid_txids(method, resp.get("result")):
                    self._drop_misbehaving(f"{method} returned an invalid txid")
                results.append(resp)
            return results
        except (ssl.SSLError, OSError, ConnectionError) as e:
            _close_socket_safe(self._socket)
            self._connected = False
            self._socket = None
            raise TemporaryError(f"Connection error: {e}")

    def ping(self):
        try:
            start = time.time()
            self.call("server.ping")
            return (time.time() - start) * 1000
        except Exception:
            return None

    def get_server_version(self):
        return self.call("server.version", ["BasicSwap", "1.4"])


def scripthash_from_script(script_bytes):
    sha = hashlib.sha256(script_bytes).digest()
    return sha[::-1].hex()


def scripthash_from_address(address, network_params):
    from basicswap.util.address import decodeAddress
    from basicswap.contrib.test_framework.script import (
        CScript,
        CScriptOp,
        OP_DUP,
        OP_HASH160,
        OP_EQUALVERIFY,
        OP_CHECKSIG,
        OP_0,
        OP_EQUAL,
    )

    try:
        addr_data = decodeAddress(address)
        addr_type = addr_data[0]
        addr_hash = addr_data[1:]

        if addr_type == network_params.get("pubkey_address"):
            script = CScript(
                [OP_DUP, OP_HASH160, addr_hash, OP_EQUALVERIFY, OP_CHECKSIG]
            )
        elif addr_type == network_params.get("script_address"):
            script = CScript([OP_HASH160, addr_hash, OP_EQUAL])
        else:
            script = CScript([OP_0, addr_hash])

        return scripthash_from_script(bytes(script))
    except Exception:
        from basicswap.contrib.test_framework.segwit_addr import (
            decode_segwit_address as bech32_decode,
        )

        hrp = network_params.get("hrp", "bc")
        witver, witprog = bech32_decode(hrp, address)
        if witver is not None:
            script = CScript([CScriptOp.encode_op_n(witver), bytes(witprog)])
            return scripthash_from_script(bytes(script))
    raise ValueError(f"Unable to decode address: {address}")


SSL_MARKERS = ("s", "ssl", "true", "1", "yes")
PLAINTEXT_MARKERS = ("t", "tcp", "false", "0", "no")


def _parse_server_string(server_str):
    # host:port[:s|t]. The port never implies the transport: an entry without a
    # marker is TLS unless the transport is authenticated some other way.
    # A WebSocket server is given as wss://host[:port][/path]
    remainder = server_str.strip()
    if remainder.lower().startswith(("wss://", "ws://")):
        url = urlsplit(remainder)
        if not url.hostname:
            raise ValueError(f"No host in Electrum server entry: {server_str}")
        use_ssl = url.scheme == "wss"
        return {
            "host": url.hostname,
            "port": url.port or (443 if use_ssl else 80),
            "ssl": use_ssl,
            "path": url.path or "/",
        }
    host = ""
    if remainder.startswith("[") and "]" in remainder:
        host_end = remainder.index("]")
        host = remainder[1:host_end]
        remainder = remainder[host_end + 1 :]
    parts = remainder.rsplit(":", 2)
    host = host or parts[0]
    if not host:
        raise ValueError(f"No host in Electrum server entry: {server_str}")

    marker = parts[2].lower() if len(parts) > 2 else None
    if marker is None:
        use_ssl = not _is_authenticated_transport(host)
    elif marker in SSL_MARKERS:
        use_ssl = True
    elif marker in PLAINTEXT_MARKERS:
        use_ssl = False
    else:
        raise ValueError(f"Unknown Electrum transport marker: {server_str}")

    port = (
        int(parts[1]) if len(parts) > 1 and parts[1] else (50002 if use_ssl else 50001)
    )
    return {"host": host, "port": port, "ssl": use_ssl}


def _format_server_string(server: dict, default_ssl: bool = True) -> str:
    use_ssl = server.get("ssl", default_ssl)
    if server.get("path"):
        scheme = "wss" if use_ssl else "ws"
        host = f"[{server['host']}]" if ":" in server["host"] else server["host"]
        return f"{scheme}://{host}:{server['port']}{server['path']}"
    return f"{server['host']}:{server['port']}:{str(use_ssl).lower()}"


PEER_HOST_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:"
)


def is_valid_peer_host(host) -> bool:
    return (
        isinstance(host, str)
        and 0 < len(host) <= 253
        and all(c in PEER_HOST_CHARS for c in host)
    )


class ElectrumServer:
    def __init__(
        self,
        coin_name,
        clearnet_servers=None,
        onion_servers=None,
        log=None,
        proxy_host=None,
        proxy_port=None,
        cert_pins=None,
        max_servers: int = 1,
    ):
        self._coin_name = coin_name
        self._log = log
        self._max_servers = max(1, int(max_servers))
        self._extra_connections = {}
        self._server_tips = {}
        self._extras_lock = threading.Lock()
        self._cert_pins = cert_pins if cert_pins is not None else CertPinStore()
        self._connection = None
        self._current_server_idx = 0
        self._lock = threading.Lock()
        self._stopping = False

        self._server_version = None
        self._current_server_host = None
        self._current_server_port = None

        self._proxy_host = proxy_host
        self._proxy_port = proxy_port

        self._notification_callbacks = {}
        self._subscribed_scripthashes = set()
        self._realtime_enabled = False

        self._connection_failures = 0
        self._last_connection_error = None
        self._using_default_servers = False
        self._all_servers_failed = False

        self._server_scores = {}

        self._server_blacklist = {}
        self._rate_limit_backoff = 300

        self._consecutive_timeouts = 0
        self._max_consecutive_timeouts = 5
        self._last_timeout_time = 0
        self._timeout_decay_seconds = 90

        self._keepalive_thread = None
        self._keepalive_running = False
        self._keepalive_interval = 15
        self._reconnect_event = threading.Event()
        self._extras_thread = None
        self._connect_attempted = False
        self._last_activity = 0
        self._last_reconnect_time = 0

        self._min_request_interval = 0.02
        self._last_request_time = 0

        self._subscribed_height = 0
        self._subscribed_height_time = 0
        self._height_callback = None

        self._initial_connection_logged = False

        use_tor = proxy_host is not None and proxy_port is not None

        user_clearnet = self._parse_servers(clearnet_servers)
        user_onion = self._parse_servers(onion_servers)

        final_onion = (
            user_onion if user_onion else DEFAULT_ONION_SERVERS.get(coin_name, [])
        )

        self._using_default_servers = not user_clearnet and not user_onion

        if use_tor:
            if user_onion:
                final_clearnet = []
            else:
                final_clearnet = (
                    user_clearnet
                    if user_clearnet
                    else DEFAULT_ELECTRUM_SERVERS.get(coin_name, [])
                )
            self._servers = list(final_onion) + list(final_clearnet)
            if self._log:
                self._log.info(
                    f"ElectrumServer {coin_name}: TOR enabled - "
                    f"{len(final_onion)} .onion + {len(final_clearnet)} clearnet servers"
                )
        else:
            final_clearnet = (
                user_clearnet
                if user_clearnet
                else DEFAULT_ELECTRUM_SERVERS.get(coin_name, [])
            )
            self._servers = list(final_clearnet)
            if self._log:
                self._log.info(
                    f"ElectrumServer {coin_name}: {len(final_clearnet)} clearnet servers"
                )

    def _parse_servers(self, servers) -> list:
        parsed = []
        errors = []
        for srv in servers if servers else []:
            if isinstance(srv, dict):
                parsed.append(srv)
                continue
            if not isinstance(srv, str):
                errors.append(f"{srv!r} is not a server string")
                continue
            try:
                parsed.append(_parse_server_string(srv))
            except ValueError as e:
                errors.append(str(e))
        if errors:
            raise ValueError("Invalid Electrum server config: " + "; ".join(errors))
        return parsed

    def _get_server(self, index):
        if not self._servers:
            raise ValueError(f"No Electrum servers configured for {self._coin_name}")
        return self._servers[index % len(self._servers)]

    def _try_connect_server(self, server) -> bool:
        try:
            start_time = time.time()
            conn = ElectrumConnection(
                server["host"],
                server["port"],
                server.get("ssl", True),
                log=self._log,
                proxy_host=self._proxy_host,
                proxy_port=self._proxy_port,
                cert_pins=self._cert_pins,
                coin_name=self._coin_name,
                path=server.get("path"),
            )
            conn.register_misbehaving_callback(
                lambda reason: self._blacklist_server(server, reason)
            )
            conn.connect()
            connect_time = (time.time() - start_time) * 1000
            version_info = conn.get_server_version()
            if version_info and len(version_info) > 0:
                self._server_version = version_info[0]
            prev_host = self._current_server_host
            prev_port = self._current_server_port
            self._current_server_host = server["host"]
            self._current_server_port = server["port"]
            self._connection = conn
            self._current_server_idx = self._servers.index(server)
            self._connection_failures = 0
            self._last_connection_error = None
            self._all_servers_failed = False
            self._update_server_score(server, success=True, latency_ms=connect_time)
            self._last_activity = time.time()
            self._last_reconnect_time = time.time()
            if self._log:
                if not self._initial_connection_logged:
                    self._log.info(
                        f"Connected to Electrum server: {server['host']}:{server['port']} "
                        f"({self._server_version}, {connect_time:.0f}ms)"
                    )
                    self._initial_connection_logged = True
                elif server["host"] != prev_host or server["port"] != prev_port:
                    self._log.info(
                        f"Switched to Electrum server: {server['host']}:{server['port']} "
                        f"({connect_time:.0f}ms)"
                    )
                else:
                    self._log.info(
                        f"{self._coin_name} reconnected to Electrum server: "
                        f"{server['host']}:{server['port']} ({connect_time:.0f}ms)"
                    )
            if self._stopping:
                conn.disconnect()
                self._connection = None
                return False
            if self._realtime_enabled:
                self._start_realtime_listener()
            self._start_keepalive()
            self._connection.register_header_callback(self._on_header_update)
            self._subscribe_headers()
            return True
        except Exception as e:
            if self._log:
                self._log.debug(
                    f"{self._coin_name} Electrum server {server['host']}:{server['port']} "
                    f"connect failed: {e}"
                )
            self._connection_failures += 1
            self._last_connection_error = str(e)
            self._update_server_score(server, success=False)
            if self._is_rate_limit_error(str(e)):
                self._blacklist_server(server, str(e))
            return False

    def connect(self):
        if self._stopping:
            return
        for server in self.get_sorted_servers():
            if self._try_connect_server(server):
                return True
        self._all_servers_failed = True
        raise TemporaryError(
            f"Failed to connect to any Electrum server for {self._coin_name}"
        )

    def _reconnect(self) -> bool:
        if self._stopping:
            return False
        old = self._connection
        if old:
            try:
                old.disconnect()
            except Exception:
                pass
        with self._lock:
            if self._connection is not old:
                return True
            self._connection = None
        time.sleep(0.3)
        servers = self.get_sorted_servers()
        if self._current_server_host:
            servers.sort(
                key=lambda s: (
                    s["host"] != self._current_server_host
                    or s["port"] != self._current_server_port
                )
            )
        for i, server in enumerate(servers):
            if self._try_connect_server(server):
                return True
            if i == 0:
                with self._lock:
                    if self._switch_to_extra_locked():
                        return True
        self._all_servers_failed = True
        return False

    def getConnectionStatus(self):
        return {
            "connected": self._connection is not None
            and self._connection.is_connected(),
            "failures": self._connection_failures,
            "last_error": self._last_connection_error,
            "all_failed": self._all_servers_failed,
            "using_defaults": self._using_default_servers,
            "server_count": len(self._servers) if self._servers else 0,
        }

    def get_server_version(self):
        return self._server_version

    def get_current_server(self):
        return self._current_server_host, self._current_server_port

    def _get_server_key(self, server):
        return f"{server['host']}:{server['port']}"

    def _update_server_score(self, server, success: bool, latency_ms: float = None):
        key = self._get_server_key(server)
        if key not in self._server_scores:
            self._server_scores[key] = {"latency": 0, "failures": 0, "successes": 0}

        score = self._server_scores[key]
        if success:
            score["successes"] += 1
            if latency_ms is not None:
                if score["latency"] == 0:
                    score["latency"] = latency_ms
                else:
                    score["latency"] = score["latency"] * 0.7 + latency_ms * 0.3
        else:
            score["failures"] += 1

    def _get_server_score(self, server) -> float:
        key = self._get_server_key(server)
        if key not in self._server_scores:
            return 1000

        score = self._server_scores[key]
        total = score["successes"] + score["failures"]
        if total == 0:
            return 1000

        failure_rate = score["failures"] / total
        return score["latency"] + (failure_rate * 5000)

    def get_sorted_servers(self) -> list:
        now = time.time()
        available_servers = []
        for s in self._servers:
            key = self._get_server_key(s)
            if key in self._server_blacklist:
                if now < self._server_blacklist[key]:
                    continue
                else:
                    del self._server_blacklist[key]
            available_servers.append(s)

        if not available_servers and self._servers:
            if self._log:
                self._log.warning("All servers blacklisted, clearing blacklist")
            self._server_blacklist.clear()
            available_servers = list(self._servers)

        return sorted(available_servers, key=lambda s: self._get_server_score(s))

    def _blacklist_server(self, server, reason: str = ""):
        key = self._get_server_key(server)
        self._server_blacklist[key] = time.time() + self._rate_limit_backoff
        if self._log:
            self._log.warning(
                f"Blacklisted server {key} for {self._rate_limit_backoff}s: {reason}"
            )

    def _primary_key(self) -> str | None:
        if not self._current_server_host:
            return None
        return f"{self._current_server_host}:{self._current_server_port}"

    def _on_extra_header(self, key: str, height: int) -> None:
        self._server_tips[key] = height

    def _open_extra(self, server):
        key = self._get_server_key(server)
        conn = ElectrumConnection(
            server["host"],
            server["port"],
            server.get("ssl", True),
            log=self._log,
            proxy_host=self._proxy_host,
            proxy_port=self._proxy_port,
            cert_pins=self._cert_pins,
            coin_name=self._coin_name,
            path=server.get("path"),
        )
        conn.connect()
        try:
            conn._start_listener()
            conn.register_header_callback(
                lambda h, key=key: self._on_extra_header(key, h)
            )
            result = conn.call("blockchain.headers.subscribe", [], timeout=20)
            height = result.get("height") if isinstance(result, dict) else None
            if not _valid_height(height):
                raise ValueError(f"Bad header height from {key}")
        except Exception:
            conn.disconnect()
            raise
        if height > 0:
            self._server_tips[key] = height
        return conn

    def _maintain_extras(self) -> None:
        if self._max_servers <= 1 or self._stopping or self._connection is None:
            return
        primary_key = self._primary_key()
        with self._extras_lock:
            dropped = [
                (key, conn)
                for key, conn in self._extra_connections.items()
                if key == primary_key or not conn.is_connected()
            ]
            for key, _ in dropped:
                self._extra_connections.pop(key, None)
                if key != primary_key:
                    self._server_tips.pop(key, None)
            have = set(self._extra_connections)
        for _, conn in dropped:
            try:
                conn.disconnect()
            except Exception:
                pass
        # Connect outside the lock, callers on the update loop read the extras
        for server in self.get_sorted_servers():
            if len(have) >= self._max_servers - 1:
                break
            if (
                self._stopping
                or not self._keepalive_running
                or self._reconnect_event.is_set()
            ):
                break
            key = self._get_server_key(server)
            if key == primary_key or key in have:
                continue
            try:
                conn = self._open_extra(server)
            except Exception as e:
                self._update_server_score(server, success=False)
                if self._log:
                    self._log.debug(f"Extra Electrum server {key} unavailable: {e}")
                continue
            with self._extras_lock:
                keep = (
                    self._keepalive_running
                    and not self._stopping
                    and key != self._primary_key()
                    and key not in self._extra_connections
                )
                if keep:
                    self._extra_connections[key] = conn
            if not keep:
                if key != self._primary_key():
                    self._server_tips.pop(key, None)
                try:
                    conn.disconnect()
                except Exception:
                    pass
                continue
            have.add(key)

    def get_server_tips(self) -> dict:
        primary_key = self._primary_key()
        with self._extras_lock:
            live = set(self._extra_connections)
        if primary_key and self._connection is not None:
            live.add(primary_key)
        return {k: v for k, v in self._server_tips.items() if k in live}

    def primary_key(self) -> str | None:
        return self._primary_key()

    def call_on(self, key: str, method, params=None, timeout=10):
        if key == self._primary_key():
            return self.call(method, params, timeout=timeout)
        with self._extras_lock:
            conn = self._extra_connections.get(key)
        if conn is None or not conn.is_connected():
            raise TemporaryError(f"Electrum server {key} not connected")
        return conn.call(method, params, timeout=timeout)

    def server_caller(self, key: str):
        server = self

        class _Caller:
            def call(self, method, params=None):
                return server.call_on(key, method, params)

        return _Caller()

    def drop_server(self, key: str, reason: str) -> None:
        if key == self._primary_key():
            self.failover(reason)
            return
        with self._extras_lock:
            conn = self._extra_connections.pop(key, None)
            self._server_tips.pop(key, None)
        for server in self._servers:
            if self._get_server_key(server) == key:
                self._blacklist_server(server, reason)
        if conn:
            try:
                conn.disconnect()
            except Exception:
                pass

    def switch_primary(self, key: str) -> bool:
        with self._lock:
            return self._connection is not None and self._switch_primary_locked(
                key, keep_old=True
            )

    def _switch_to_extra_locked(self) -> bool:
        with self._extras_lock:
            extra_keys = list(self._extra_connections)
        return any(
            self._switch_primary_locked(key, keep_old=False) for key in extra_keys
        )

    def _switch_primary_locked(self, key: str, keep_old: bool) -> bool:
        with self._extras_lock:
            conn = self._extra_connections.pop(key, None)
        if conn is None:
            return False
        if not conn.is_connected():
            try:
                conn.disconnect()
            except Exception:
                pass
            return False
        server = next(s for s in self._servers if self._get_server_key(s) == key)
        old_key = self._primary_key()
        old_conn = self._connection
        self._connection = conn
        self._current_server_idx = self._servers.index(server)
        self._current_server_host = server["host"]
        self._current_server_port = server["port"]
        self._last_activity = time.time()
        conn.register_header_callback(self._on_header_update)
        self._subscribed_height = self._server_tips.get(key, 0)
        if self._realtime_enabled:
            self._start_realtime_listener()
        if old_conn is not None:
            if keep_old and old_key and old_conn.is_connected():
                old_conn.register_header_callback(
                    lambda h, k=old_key: self._on_extra_header(k, h)
                )
                with self._extras_lock:
                    self._extra_connections[old_key] = old_conn
            else:
                self._server_tips.pop(old_key, None)
                try:
                    old_conn.disconnect()
                except Exception:
                    pass
        if self._log:
            self._log.info(
                f"Switched to Electrum server: {server['host']}:{server['port']}"
            )
        return True

    def failover(self, reason: str) -> bool:
        with self._lock:
            if self._current_server_host:
                self._blacklist_server(
                    self._get_server(self._current_server_idx), reason
                )
            self._subscribed_height = 0
            if self._connection is not None and self._switch_to_extra_locked():
                return True
            self._server_tips.pop(self._primary_key(), None)
            old = self._connection
            self._connection = None
            self._request_reconnect()
        if old is not None:
            try:
                old.disconnect()
            except Exception:
                pass
        return False

    def _is_rate_limit_error(self, error_msg: str) -> bool:
        rate_limit_patterns = [
            "excessive resource usage",
            "rate limit",
            "too many requests",
            "throttled",
            "banned",
        ]
        error_lower = error_msg.lower()
        return any(pattern in error_lower for pattern in rate_limit_patterns)

    def _on_header_update(self, height: int):
        primary_key = self._primary_key()
        if primary_key:
            self._server_tips[primary_key] = height
        if height > self._subscribed_height:
            self._subscribed_height = height
            self._subscribed_height_time = time.time()
            if self._height_callback:
                try:
                    self._height_callback(height)
                except Exception as e:
                    if self._log:
                        self._log.debug(f"Height callback error: {e}")

    def _subscribe_headers(self):
        conn = self._connection
        if not conn:
            return
        try:
            conn._start_listener()
            result = conn.call("blockchain.headers.subscribe", [], timeout=20)
        except Exception:
            return
        height = result.get("height") if isinstance(result, dict) else None
        if not _valid_height(height):
            conn._drop_misbehaving("headers.subscribe returned an invalid height")
        if height > 0:
            self._on_header_update(height)

    def register_height_callback(self, callback):
        self._height_callback = callback

    def get_subscribed_height(self) -> int:
        return self._subscribed_height

    def recently_reconnected(self, grace_seconds: int = 30) -> bool:
        if self._last_reconnect_time == 0:
            return False
        return (time.time() - self._last_reconnect_time) < grace_seconds

    def get_server_scores(self) -> dict:
        return {
            self._get_server_key(s): {
                **self._server_scores.get(self._get_server_key(s), {}),
                "score": self._get_server_score(s),
            }
            for s in self._servers
        }

    def _start_keepalive(self):
        if self._keepalive_running:
            return
        self._keepalive_running = True
        self._keepalive_thread = threading.Thread(
            target=self._keepalive_loop, daemon=True
        )
        self._keepalive_thread.start()
        if self._log:
            self._log.debug(
                f"Electrum keepalive started for {self._coin_name} "
                f"(interval={self._keepalive_interval}s)"
            )

    def _stop_keepalive(self):
        self._keepalive_running = False
        self._reconnect_event.set()
        if self._keepalive_thread:
            self._keepalive_thread.join(timeout=2)
            self._keepalive_thread = None
        self._reconnect_event.clear()

    def _keepalive_owner(self) -> bool:
        return (
            self._keepalive_running
            and self._keepalive_thread is threading.current_thread()
        )

    def _keepalive_loop(self):
        while self._keepalive_owner():
            try:
                if self._reconnect_event.is_set():
                    if not self._reconnect():
                        self._sleep_keepalive_interval()
                        continue
                    self._reconnect_event.clear()
                self._start_extras_pass()
                if self._reconnect_event.wait(self._keepalive_interval):
                    continue

                now = time.time()
                if now - self._last_activity >= self._keepalive_interval:
                    if self._connection and self._connection.is_connected():
                        if self._lock.acquire(blocking=False):
                            try:
                                self._connection.call("server.ping")
                                self._last_activity = time.time()
                            except Exception:
                                self._reconnect_event.set()
                            finally:
                                self._lock.release()
            except Exception:
                pass

    def _start_extras_pass(self):
        if self._extras_thread is not None and self._extras_thread.is_alive():
            return
        self._extras_thread = threading.Thread(
            target=self._maintain_extras, daemon=True
        )
        self._extras_thread.start()

    def _sleep_keepalive_interval(self):
        for _ in range(self._keepalive_interval):
            if not self._keepalive_owner():
                return
            time.sleep(1)

    def _request_reconnect(self):
        self._reconnect_event.set()
        self._start_keepalive()

    def _throttle_request(self):
        now = time.time()
        elapsed = now - self._last_request_time
        if elapsed < self._min_request_interval:
            time.sleep(self._min_request_interval - elapsed)
        self._last_request_time = time.time()

    def _should_reconnect_after(self, e) -> bool:
        if isinstance(e, TemporaryError):
            return True
        if self._is_rate_limit_error(str(e)):
            return True
        return self._connection is None or not self._connection.is_connected()

    def _call_connected(self, label: str, send, timeout: int, throttle: bool = True):
        # Only the first connect runs here, the keepalive thread owns reconnects
        if self._stopping:
            raise TemporaryError("Electrum server is shutting down")
        if throttle:
            self._throttle_request()
        if not self._lock.acquire(timeout=timeout + 5):
            raise TemporaryError(f"Electrum call timed out waiting for lock: {label}")
        try:
            if self._connection is None and not self._connect_attempted:
                self._connect_attempted = True
                try:
                    self.connect()
                except TemporaryError:
                    self._request_reconnect()
                    raise
            conn = self._connection
            if conn is None or not conn.is_connected():
                self._request_reconnect()
                raise TemporaryError(f"Electrum not connected: {label}")
            try:
                result = send(conn)
            except Exception as e:
                if self._stopping:
                    raise TemporaryError("Electrum server is shutting down")
                if self._is_rate_limit_error(str(e)):
                    server = self._get_server(self._current_server_idx)
                    self._blacklist_server(server, str(e))
                elif self._is_timeout_error(e):
                    self._record_timeout()
                if self._should_reconnect_after(e):
                    self._request_reconnect()
                raise
            self._last_activity = time.time()
            return result
        finally:
            self._lock.release()

    def call(self, method, params=None, timeout=10):
        return self._call_connected(
            method, lambda conn: conn.call(method, params, timeout=timeout), timeout
        )

    def call_batch(self, requests, timeout=15):
        return self._call_connected(
            "batch", lambda conn: conn.call_batch(requests), timeout
        )

    @staticmethod
    def _is_timeout_error(e) -> bool:
        return isinstance(e, TemporaryError) and "timed out" in str(e).lower()

    def _record_timeout(self):
        if self._stopping:
            return
        now = time.time()
        if (
            now - self._last_timeout_time
        ) > self._timeout_decay_seconds and self._last_timeout_time > 0:
            self._consecutive_timeouts = 0
        self._consecutive_timeouts += 1
        self._last_timeout_time = now
        if self._consecutive_timeouts >= self._max_consecutive_timeouts:
            server = self._get_server(self._current_server_idx)
            reason = f"{self._consecutive_timeouts} consecutive timeouts"
            self._blacklist_server(server, reason)
            self._consecutive_timeouts = 0
            self._last_timeout_time = 0

    def call_background(self, method, params=None, timeout=20):
        return self._call_connected(
            method,
            lambda conn: conn.call(method, params, timeout=timeout),
            timeout,
            throttle=False,
        )

    def call_batch_background(self, requests, timeout=30):
        return self._call_connected(
            "batch", lambda conn: conn.call_batch(requests), timeout, throttle=False
        )

    def disconnect(self):
        self._stop_keepalive()
        with self._extras_lock:
            extras = list(self._extra_connections.values())
            self._extra_connections.clear()
        for conn in extras:
            try:
                conn.disconnect()
            except Exception:
                pass
        lock_acquired = self._lock.acquire(timeout=5)
        if lock_acquired:
            try:
                if self._connection:
                    self._connection.disconnect()
                    self._connection = None
            finally:
                self._lock.release()
        else:
            conn = self._connection
            if conn:
                try:
                    conn.disconnect()
                except Exception:
                    pass

    def shutdown(self):
        self._stopping = True
        self.disconnect()

    def get_balance(self, scripthash):
        result = self.call("blockchain.scripthash.get_balance", [scripthash])
        return result

    def get_balance_batch(self, scripthashes):
        requests = [("blockchain.scripthash.get_balance", [sh]) for sh in scripthashes]
        return self.call_batch(requests)

    def get_history(self, scripthash):
        return self.call("blockchain.scripthash.get_history", [scripthash])

    def get_transaction(self, txid, verbose=False):
        return self.call("blockchain.transaction.get", [txid, verbose])

    def get_merkle(self, txid, height):
        return self.call("blockchain.transaction.get_merkle", [txid, height])

    def enable_realtime_notifications(self):
        self._realtime_enabled = True
        if self._connection and self._connection.is_connected():
            self._start_realtime_listener()
        if self._log:
            self._log.info(
                f"Electrum real-time notifications enabled for {self._coin_name}"
            )

    def _start_realtime_listener(self):
        if self._connection:
            for sh, callback in self._notification_callbacks.items():
                self._connection.register_notification_callback(sh, callback)
            self._connection._start_listener()
            self._resubscribe_all()

    @staticmethod
    def _subscribe_chunks(scripthashes: list) -> list[list]:
        return [
            scripthashes[i : i + MAX_PIPELINED_SUBSCRIBES]
            for i in range(0, len(scripthashes), MAX_PIPELINED_SUBSCRIBES)
        ]

    @staticmethod
    def _subscribe_requests(chunk: list) -> list:
        return [("blockchain.scripthash.subscribe", [sh]) for sh in chunk]

    def _resubscribe_all(self):
        conn = self._connection
        if not conn:
            return
        for chunk in self._subscribe_chunks(list(self._subscribed_scripthashes)):
            try:
                responses = _check_statuses(
                    conn, conn.call_batch_responses(self._subscribe_requests(chunk))
                )
            except Exception as e:
                if self._log:
                    self._log.debug(f"Failed to resubscribe: {e}")
                return
            failed = 0
            for scripthash, resp in zip(chunk, responses):
                if "result" not in resp:
                    failed += 1
                    continue
                # Delivers any change missed while disconnected
                callback = self._notification_callbacks.get(scripthash)
                if callback:
                    callback(scripthash, resp["result"])
            if failed and self._log:
                self._log.debug(f"Failed to resubscribe {failed} scripthashes")

    def subscribe_many(self, callbacks: dict) -> dict:
        """Subscribe each scripthash in callbacks, returning the status of each
        one the server answered."""
        for scripthash, callback in callbacks.items():
            self._notification_callbacks[scripthash] = callback
            self._subscribed_scripthashes.add(scripthash)
            if self._connection:
                self._connection.register_notification_callback(scripthash, callback)

        statuses = {}
        for chunk in self._subscribe_chunks(list(callbacks)):
            responses = self._call_connected(
                "subscribe",
                lambda conn: _check_statuses(
                    conn, conn.call_batch_responses(self._subscribe_requests(chunk))
                ),
                timeout=30,
            )
            for scripthash, resp in zip(chunk, responses):
                if "result" in resp:
                    statuses[scripthash] = resp["result"]
        return statuses

    def discover_peers(self):
        try:
            peers = self.call("server.peers.subscribe")
            if not peers:
                return []

            discovered = []
            for peer in peers:
                if not isinstance(peer, list) or len(peer) < 3:
                    continue

                ip_addr = peer[0]
                hostname = peer[1]
                features = peer[2] if len(peer) > 2 else []

                host = hostname if hostname else ip_addr
                if not _is_public_host(host):
                    continue
                is_onion = host.endswith(".onion")

                ssl_port = None
                tcp_port = None

                for feature in features:
                    if isinstance(feature, str):
                        if feature.startswith("s"):
                            port_str = feature[1:]
                            ssl_port = int(port_str) if port_str else 50002
                        elif feature.startswith("t"):
                            port_str = feature[1:]
                            tcp_port = int(port_str) if port_str else 50001

                if is_onion:
                    if tcp_port:
                        discovered.append(
                            {
                                "host": host,
                                "port": tcp_port,
                                "ssl": False,
                                "is_onion": True,
                            }
                        )
                    elif ssl_port:
                        discovered.append(
                            {
                                "host": host,
                                "port": ssl_port,
                                "ssl": True,
                                "is_onion": True,
                            }
                        )
                else:
                    if ssl_port:
                        discovered.append(
                            {
                                "host": host,
                                "port": ssl_port,
                                "ssl": True,
                                "is_onion": False,
                            }
                        )
                    elif tcp_port:
                        discovered.append(
                            {
                                "host": host,
                                "port": tcp_port,
                                "ssl": False,
                                "is_onion": False,
                            }
                        )

            return discovered

        except Exception as e:
            if self._log:
                self._log.debug(f"discover_peers failed: {e}")
            return []

    def ping_server(self, host, port, ssl=True, timeout=5):
        try:
            test_conn = ElectrumConnection(
                host,
                port,
                ssl,
                log=self._log,
                proxy_host=self._proxy_host,
                proxy_port=self._proxy_port,
                # Pins only come from servers the operator connects to
                cert_pins=CertPinStore(),
                coin_name=self._coin_name,
                public_only=True,
            )
            test_conn.connect()
            latency = test_conn.ping()
            test_conn.disconnect()
            return latency
        except Exception:
            return None

    def get_current_server_info(self):
        return {
            "host": self._current_server_host,
            "port": self._current_server_port,
            "version": self._server_version,
        }
