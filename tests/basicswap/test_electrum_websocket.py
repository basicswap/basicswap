# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import base64
import hashlib
import json
import socket
import threading
import unittest

from basicswap.interface.electrumx import (
    MAX_RESPONSE_LEN,
    ElectrumConnection,
    _format_server_string,
    _parse_server_string,
)
from basicswap.util import TemporaryError

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
TEXT, CONT, CLOSE, PING, PONG = 1, 0, 8, 9, 10


def frame(kind: int, data: bytes, last: bool = True) -> bytes:
    size = len(data)
    head = bytes([(0x80 if last else 0) | kind])
    if size < 126:
        return head + bytes([size]) + data
    if size < 65536:
        return head + b"\x7e" + size.to_bytes(2, "big") + data
    return head + b"\x7f" + size.to_bytes(8, "big") + data


class WebSocketServer:
    """Answers each request with the frames made by `reply(request)`."""

    def __init__(self, reply):
        self.reply = reply
        self.path = None
        self.received = []
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        sock, _ = self.listener.accept()
        with sock, sock.makefile("rb") as f:
            self.path = f.readline().split()[1].decode()
            headers = {}
            while line := f.readline().strip():
                name, value = line.decode().split(":", 1)
                headers[name.lower()] = value.strip()
            key = (headers["sec-websocket-key"] + WS_GUID).encode()
            accept = base64.b64encode(hashlib.sha1(key).digest()).decode()
            sock.sendall(
                (
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                    f"Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode()
            )
            while head := f.read(2):
                size = head[1] & 127
                if size == 126:
                    size = int.from_bytes(f.read(2), "big")
                mask = f.read(4)
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(f.read(size)))
                self.received.append((head[0] & 15, data))
                if head[0] & 15 == TEXT:
                    for piece in self.reply(json.loads(data)):
                        sock.sendall(piece)

    def close(self):
        self.listener.close()


class TestElectrumWebSocket(unittest.TestCase):
    def connect(self, reply):
        server = WebSocketServer(reply)
        self.addCleanup(server.close)
        conn = ElectrumConnection(
            "127.0.0.1", server.port, use_ssl=False, timeout=5, path="/electrum"
        )
        self.addCleanup(conn.disconnect)
        conn.connect()
        return server, conn

    @staticmethod
    def split_reply(request):
        text = json.dumps({"id": request["id"], "result": "x" * 70000}).encode()
        whole = (
            frame(PING, b"a")
            + frame(TEXT, text[:10], last=False)
            + frame(PING, b"b")
            + frame(CONT, text[10:])
        )
        # Cut inside the frame headers too
        return [whole[:1], whole[1:5], whole[5:4000], whole[4000:]]

    def test_split_messages(self):
        server, conn = self.connect(self.split_reply)
        self.assertEqual(conn.call("server.version"), "x" * 70000)
        conn._start_listener()
        self.assertEqual(conn.call("server.version"), "x" * 70000)
        batch = conn.call_batch([("server.version", []), ("server.banner", [])])
        self.assertEqual(batch, ["x" * 70000] * 2)
        self.assertEqual(server.path, "/electrum")
        self.assertIn((PONG, b"a"), server.received)
        self.assertIn((PONG, b"b"), server.received)
        requests = [data for kind, data in server.received if kind == TEXT]
        self.assertEqual(len(requests), 4)

    def test_closed_by_server(self):
        _, conn = self.connect(lambda request: [frame(CLOSE, b"")])
        with self.assertRaises(TemporaryError):
            conn.call("server.version", timeout=3)

    def test_endless_message_refused(self):
        def reply(request):
            for _ in range(MAX_RESPONSE_LEN // 1_000_000 + 2):
                yield frame(TEXT, b"x" * 1_000_000, last=False)

        _, conn = self.connect(reply)
        with self.assertRaises(TemporaryError):
            conn.call("server.version", timeout=10)

    def test_not_a_websocket(self):
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)

        def refuse():
            sock, _ = listener.accept()
            with sock:
                sock.recv(4096)
                sock.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")

        threading.Thread(target=refuse, daemon=True).start()
        conn = ElectrumConnection(
            "127.0.0.1",
            listener.getsockname()[1],
            use_ssl=False,
            timeout=5,
            path="/electrum",
        )
        with self.assertRaises(TemporaryError):
            conn.connect()
        self.assertFalse(conn.is_connected())

    def test_server_string(self):
        for text, expected in (
            ("wss://example.com/electrum", ("example.com", 443, True, "/electrum")),
            ("wss://example.com:8443", ("example.com", 8443, True, "/")),
            ("ws://127.0.0.1:50003/a", ("127.0.0.1", 50003, False, "/a")),
        ):
            server = _parse_server_string(text)
            self.assertEqual(
                (server["host"], server["port"], server["ssl"], server["path"]),
                expected,
            )
            self.assertEqual(
                _parse_server_string(_format_server_string(server)), server
            )
        plain = {"host": "example.com", "port": 50002, "ssl": True}
        self.assertEqual(_format_server_string(plain), "example.com:50002:true")
        self.assertEqual(_parse_server_string("example.com:50002:s"), plain)
        with self.assertRaises(ValueError):
            _parse_server_string("wss:///electrum")


if __name__ == "__main__":
    unittest.main()
