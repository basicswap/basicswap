# Author: Johan Hanssen Seferidis
# License: MIT

import sys
import struct
import ssl
from base64 import b64encode
from hashlib import sha1
import logging
from socket import SHUT_RDWR, error as SocketError
import errno
import socket
import threading
from collections import deque
from socketserver import ThreadingMixIn, TCPServer, StreamRequestHandler

from .thread import WebsocketServerThread

logger = logging.getLogger(__name__)
logging.basicConfig()

'''
+-+-+-+-+-------+-+-------------+-------------------------------+
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-------+-+-------------+-------------------------------+
|F|R|R|R| opcode|M| Payload len |    Extended payload length    |
|I|S|S|S|  (4)  |A|     (7)     |             (16/64)           |
|N|V|V|V|       |S|             |   (if payload len==126/127)   |
| |1|2|3|       |K|             |                               |
+-+-+-+-+-------+-+-------------+ - - - - - - - - - - - - - - - +
|     Extended payload length continued, if payload len == 127  |
+ - - - - - - - - - - - - - - - +-------------------------------+
|                     Payload Data continued ...                |
+---------------------------------------------------------------+
'''

FIN    = 0x80
OPCODE = 0x0f
MASKED = 0x80
PAYLOAD_LEN = 0x7f
PAYLOAD_LEN_EXT16 = 0x7e
PAYLOAD_LEN_EXT64 = 0x7f
MAX_PAYLOAD_LEN = 4 * 1024 * 1024
MAX_HANDSHAKE_LINES = 100
MAX_HANDSHAKE_BYTES = 64 * 1024
HANDSHAKE_TIMEOUT = 30
MAX_PENDING_HANDSHAKES = 64

OPCODE_CONTINUATION = 0x0
OPCODE_TEXT         = 0x1
OPCODE_BINARY       = 0x2
OPCODE_CLOSE_CONN   = 0x8
OPCODE_PING         = 0x9
OPCODE_PONG         = 0xA

CLOSE_STATUS_NORMAL = 1000
CLOSE_STATUS_TRY_AGAIN_LATER = 1013
DEFAULT_CLOSE_REASON = bytes('', encoding='utf-8')


class API():

    def run_forever(self, threaded=False):
        return self._run_forever(threaded)

    def new_client(self, client, server):
        pass

    def client_left(self, client, server):
        pass

    def message_received(self, client, server, message):
        pass

    def set_fn_new_client(self, fn):
        self.new_client = fn

    def set_fn_client_left(self, fn):
        self.client_left = fn

    def set_fn_message_received(self, fn):
        self.message_received = fn

    def send_message(self, client, msg):
        self._unicast(client, msg)

    def send_message_to_all(self, msg):
        self._multicast(msg)

    def deny_new_connections(self, status=CLOSE_STATUS_NORMAL, reason=DEFAULT_CLOSE_REASON):
        self._deny_new_connections(status, reason)

    def allow_new_connections(self):
        self._allow_new_connections()

    def shutdown_gracefully(self, status=CLOSE_STATUS_NORMAL, reason=DEFAULT_CLOSE_REASON):
        self._shutdown_gracefully(status, reason)

    def shutdown_abruptly(self):
        self._shutdown_abruptly()

    def disconnect_clients_gracefully(self, status=CLOSE_STATUS_NORMAL, reason=DEFAULT_CLOSE_REASON):
        self._disconnect_clients_gracefully(status, reason)

    def disconnect_clients_abruptly(self):
        self._disconnect_clients_abruptly()


class WebsocketServer(ThreadingMixIn, TCPServer, API):
    """
    A websocket server waiting for clients to connect.

    Args:
        port(int): Port to bind to
        host(str): Hostname or IP to listen for connections. By default 127.0.0.1
            is being used. To accept connections from any client, you should use
            0.0.0.0.
        loglevel: Logging level from logging module to use for logging. By default
            warnings and errors are being logged.

    Properties:
        clients(list): A list of connected clients. A client is a dictionary
            like below.
                {
                 'id'      : id,
                 'handler' : handler,
                 'address' : (addr, port)
                }
    """

    allow_reuse_address = True
    daemon_threads = True  # comment to keep threads alive until finished
    max_pending_handshakes = MAX_PENDING_HANDSHAKES
    send_queue_bytes = 0
    max_clients = 0  # 0 for no limit

    def __init__(self, origin_check, host='127.0.0.1', port=0, loglevel=logging.WARNING, key=None, cert=None):
        logger.setLevel(loglevel)
        TCPServer.__init__(self, (host, port), WebSocketHandler)
        self.host = host
        self.port = self.socket.getsockname()[1]
        self.url = f'ws://{self.host}:{self.port}/'

        self.key = key
        self.cert = cert

        self.clients = []
        self.id_counter = 0
        self.thread = None

        self._deny_clients = False
        self._handshake_lock = threading.Lock()
        self._pending_handshakes = 0

        # Handshake origin/host guard: a callable taking the request
        # headers dict (lowercased keys) and returning a bool. The handshake is
        # rejected when it returns False. This blocks cross-site
        # WebSocket hijacking, since a ws:// connection is not subject to the
        # same-origin policy and any web page can open one to loopback.
        if not callable(origin_check):
            raise ValueError("origin_check must be a callable")
        self.origin_check = origin_check

    def _run_forever(self, threaded):
        cls_name = self.__class__.__name__
        try:
            logger.info("Listening on port %d for clients.." % self.port)
            if threaded:
                self.daemon = True
                self.thread = WebsocketServerThread(target=super().serve_forever, daemon=True, logger=logger)
                if sys.version_info[0] > 3 or (sys.version_info[0] == 3 and sys.version_info[1] >= 10):
                    logger.info(f"Starting {cls_name} on thread {self.thread.name}.")
                else:
                    logger.info(f"Starting {cls_name} on thread {self.thread.getName()}.")
                self.thread.start()
            else:
                self.thread = threading.current_thread()
                logger.info(f"Starting {cls_name} on main thread.")
                super().serve_forever()
        except KeyboardInterrupt:
            self.server_close()
            logger.info("Server terminated.")
        except Exception as e:
            logger.error(str(e), exc_info=True)
            sys.exit(1)

    def _message_received_(self, handler, msg):
        self.message_received(self.handler_to_client(handler), self, msg)

    def _binary_message_received_(self, handler, msg):
        self.binaryMessageReceived(self.handler_to_client(handler), self, msg)

    def _ping_received_(self, handler, msg):
        handler.send_pong(msg)

    def _pong_received_(self, handler, msg):
        pass

    def _new_client_(self, handler):
        if self._deny_clients:
            status = self._deny_clients["status"]
            reason = self._deny_clients["reason"]
            handler.send_close(status, reason)
            self._terminate_client_handler(handler)
            return
        if self.max_clients and len(self.clients) >= self.max_clients:
            logger.warning(f"Too many clients, refusing {handler.client_address}")
            handler.send_close(CLOSE_STATUS_TRY_AGAIN_LATER, bytes('Too many clients', encoding='utf-8'))
            self._terminate_client_handler(handler)
            return

        self.id_counter += 1
        client = {
            'id': self.id_counter,
            'handler': handler,
            'address': handler.client_address
        }
        self.clients.append(client)
        self.new_client(client, self)

    def _client_left_(self, handler):
        client = self.handler_to_client(handler)
        self.client_left(client, self)
        if client in self.clients:
            self.clients.remove(client)

    def _unicast(self, receiver_client, msg):
        receiver_client['handler'].send_message(msg)

    def _multicast(self, msg):
        for client in self.clients:
            self._unicast(client, msg)

    def handler_to_client(self, handler):
        for client in self.clients:
            if client['handler'] == handler:
                return client

    def _terminate_client_handler(self, handler):
        handler.keep_alive = False
        handler.finish()
        handler.connection.close()

    def _terminate_client_handlers(self):
        """
        Ensures request handler for each client is terminated correctly
        """
        for client in self.clients:
            self._terminate_client_handler(client["handler"])

    def _shutdown_gracefully(self, status=CLOSE_STATUS_NORMAL, reason=DEFAULT_CLOSE_REASON):
        """
        Send a CLOSE handshake to all connected clients before terminating server
        """
        self.keep_alive = False
        self._disconnect_clients_gracefully(status, reason)
        self.server_close()
        self.shutdown()

    def _shutdown_abruptly(self):
        """
        Terminate server without sending a CLOSE handshake
        """
        self.keep_alive = False
        self._disconnect_clients_abruptly()
        self.server_close()
        self.shutdown()

    def _disconnect_clients_gracefully(self, status=CLOSE_STATUS_NORMAL, reason=DEFAULT_CLOSE_REASON):
        """
        Terminate clients gracefully without shutting down the server
        """
        for client in self.clients:
            client["handler"].send_close(status, reason)
        self._terminate_client_handlers()

    def _disconnect_clients_abruptly(self):
        """
        Terminate clients abruptly (no CLOSE handshake) without shutting down the server
        """
        self._terminate_client_handlers()

    def _deny_new_connections(self, status, reason):
        self._deny_clients = {
            "status": status,
            "reason": reason,
        }

    def _allow_new_connections(self):
        self._deny_clients = False


class WebSocketHandler(StreamRequestHandler):
    # A client that lets a ping pass unanswered is closed at the next read timeout
    _ping_unanswered = False

    def __init__(self, socket, addr, server):
        self.server = server
        self.timeout = 240  # Must set a timeout or rfile.read timesout in the tests
        assert not hasattr(self, "_send_lock"), "_send_lock already exists"
        self._send_lock = threading.Lock()
        if server.key and server.cert:
            # The TLS handshake applies the timeout to the whole handshake
            socket.settimeout(HANDSHAKE_TIMEOUT)
            try:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(server.cert, server.key)
            except Exception:
                logger.warning(f"SSL failed (are the paths {server.key} and {server.cert} correct for the key and cert?)")
                raise
            try:
                socket = context.wrap_socket(socket, server_side=True)
            except Exception as e:
                # Continuing unwrapped would speak plaintext on a TLS port.
                logger.debug(f"TLS handshake failed from {addr}: {e}")
                return
        self._start_handshake_timer(socket)
        StreamRequestHandler.__init__(self, socket, addr, server)

    def _start_handshake_timer(self, sock):
        # Socket timeouts restart on every byte, so a trickled HTTP handshake
        # is bounded by shutting the socket down instead.
        self._handshake_timer = threading.Timer(
            HANDSHAKE_TIMEOUT, self._drop_slow_handshake, args=(sock,)
        )
        self._handshake_timer.daemon = True
        self._handshake_timer.start()

    @staticmethod
    def _drop_slow_handshake(sock):
        try:
            sock.shutdown(SHUT_RDWR)
        except OSError:
            pass

    def setup(self):
        StreamRequestHandler.setup(self)
        self.keep_alive = True
        self.handshake_done = False
        self.valid_client = False
        self._send_queue = None
        if self.server.send_queue_bytes > 0:
            self._send_queue = deque()
            self._send_queued = 0
            self._send_closed = False
            self._send_cond = threading.Condition()
            self._writer = threading.Thread(target=self._drain_send_queue, daemon=True)
            self._writer.start()

    def _write(self, data):
        if self._send_queue is None:
            with self._send_lock:
                self.request.sendall(data)
            return
        with self._send_cond:
            if self._send_closed:
                raise ConnectionError("Connection closed")
            if self._send_queued + len(data) <= self.server.send_queue_bytes:
                self._send_queue.append(data)
                self._send_queued += len(data)
                self._send_cond.notify()
                return
            self._send_closed = True
            self._send_queue.clear()
            self._send_cond.notify()
        logger.warning(f"Send queue full for {self.client_address}, disconnecting")
        self.keep_alive = False
        try:
            self.request.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        raise ConnectionError("Send queue full")

    def _drain_send_queue(self):
        while True:
            with self._send_cond:
                while not self._send_queue and not self._send_closed:
                    self._send_cond.wait()
                if not self._send_queue:
                    return
                data = self._send_queue.popleft()
                self._send_queued -= len(data)
            try:
                with self._send_lock:
                    self.request.sendall(data)
            except OSError:
                with self._send_cond:
                    self._send_closed = True
                    self._send_queue.clear()
                self.keep_alive = False
                return

    def _stop_send_queue(self, flush_seconds=2):
        if self._send_queue is None:
            return
        with self._send_cond:
            self._send_closed = True
            self._send_cond.notify()
        if self._writer is not threading.current_thread():
            self._writer.join(flush_seconds)

    def handle(self):
        while self.keep_alive:
            if not self.handshake_done:
                self.handshake()
            elif self.valid_client:
                self.read_next_message()

    def read_bytes(self, num):
        # A TLS socket in blocking mode can still report EAGAIN; the bytes come on the next read
        data = b""
        while len(data) < num:
            chunk = self.rfile.read(num - len(data))
            if chunk is None:
                continue
            if not chunk:
                break
            data += chunk
        return data

    def read_next_message(self):
        try:
            b1, b2 = self.read_bytes(2)
        except TimeoutError:
            # A makefile() reader that timed out refuses every later read
            self.rfile = self.connection.makefile("rb", self.rbufsize)
            if self._ping_unanswered:
                logger.info("Client didn't answer a ping.")
                self.keep_alive = 0
                return
            self._ping_unanswered = True
            self.send_text("", OPCODE_PING)
            return
        except SocketError as e:  # to be replaced with ConnectionResetError for py3
            if e.errno == errno.ECONNRESET:
                logger.info("Client closed connection.")
                self.keep_alive = 0
                return
            b1, b2 = 0, 0
        except ValueError as e:
            # EOF, the client died without a close frame
            logger.info("Client closed connection.")
            self.keep_alive = 0
            return

        self._ping_unanswered = False
        fin    = b1 & FIN
        opcode = b1 & OPCODE
        masked = b2 & MASKED
        payload_length = b2 & PAYLOAD_LEN
        is_binary: bool = False

        if opcode == OPCODE_CLOSE_CONN:
            logger.info("Client asked to close connection.")
            self.keep_alive = 0
            return
        if not masked:
            logger.warning("Client must always be masked.")
            self.keep_alive = 0
            return
        if opcode == OPCODE_CONTINUATION:
            logger.warning("Continuation frames are not supported.")
            return
        elif opcode == OPCODE_BINARY:
            is_binary = True
            opcode_handler = self.server._binary_message_received_
        elif opcode == OPCODE_TEXT:
            opcode_handler = self.server._message_received_
        elif opcode == OPCODE_PING:
            opcode_handler = self.server._ping_received_
        elif opcode == OPCODE_PONG:
            opcode_handler = self.server._pong_received_
        else:
            logger.warning("Unknown opcode %#x." % opcode)
            self.keep_alive = 0
            return

        if payload_length == 126:
            payload_length = struct.unpack(">H", self.read_bytes(2))[0]
        elif payload_length == 127:
            payload_length = struct.unpack(">Q", self.read_bytes(8))[0]

        if payload_length > MAX_PAYLOAD_LEN:
            logger.warning("Frame too large: %d." % payload_length)
            self.keep_alive = 0
            return

        masks = self.read_bytes(4)
        message_bytes = bytearray()
        for message_byte in self.read_bytes(payload_length):
            message_byte ^= masks[len(message_bytes) % 4]
            message_bytes.append(message_byte)

        opcode_handler(self, message_bytes if is_binary else message_bytes.decode('utf8'))

    def send_message(self, message):
        self.send_text(message)

    def send_pong(self, message):
        self.send_text(message, OPCODE_PONG)

    def send_close(self, status=CLOSE_STATUS_NORMAL, reason=DEFAULT_CLOSE_REASON):
        """
        Send CLOSE to client

        Args:
            status: Status as defined in https://datatracker.ietf.org/doc/html/rfc6455#section-7.4.1
            reason: Text with reason of closing the connection
        """
        if status < CLOSE_STATUS_NORMAL or status > 1015:
            raise Exception(f"CLOSE status must be between 1000 and 1015, got {status}")

        header = bytearray()
        payload = struct.pack('!H', status) + reason
        payload_length = len(payload)
        assert payload_length <= 125, "We only support short closing reasons at the moment"

        # Send CLOSE with status & reason
        header.append(FIN | OPCODE_CLOSE_CONN)
        header.append(payload_length)
        self._write(header + payload)

    def send_bytes(self, message, opcode=OPCODE_BINARY):
        header  = bytearray()
        payload = message
        payload_length = len(payload)

        # Normal payload
        if payload_length <= 125:
            header.append(FIN | opcode)
            header.append(payload_length)

        # Extended payload
        elif payload_length >= 126 and payload_length <= 65535:
            header.append(FIN | opcode)
            header.append(PAYLOAD_LEN_EXT16)
            header.extend(struct.pack(">H", payload_length))

        # Huge extended payload
        elif payload_length < 18446744073709551616:
            header.append(FIN | opcode)
            header.append(PAYLOAD_LEN_EXT64)
            header.extend(struct.pack(">Q", payload_length))

        else:
            raise Exception("Message is too big. Consider breaking it into chunks.")
            return

        self._write(header + payload)

    def send_text(self, message, opcode=OPCODE_TEXT):
        """
        Important: Fragmented(=continuation) messages are not supported since
        their usage cases are limited - when we don't know the payload length.
        """

        # Validate message
        if isinstance(message, bytes):
            message = try_decode_UTF8(message)  # this is slower but ensures we have UTF-8
            if not message:
                logger.warning("Can\'t send message, message is not valid UTF-8")
                return False
        elif not isinstance(message, str):
            logger.warning('Can\'t send message, message has to be a string or bytes. Got %s' % type(message))
            return False

        header  = bytearray()
        payload = encode_to_UTF8(message)
        payload_length = len(payload)

        # Normal payload
        if payload_length <= 125:
            header.append(FIN | opcode)
            header.append(payload_length)

        # Extended payload
        elif payload_length >= 126 and payload_length <= 65535:
            header.append(FIN | opcode)
            header.append(PAYLOAD_LEN_EXT16)
            header.extend(struct.pack(">H", payload_length))

        # Huge extended payload
        elif payload_length < 18446744073709551616:
            header.append(FIN | opcode)
            header.append(PAYLOAD_LEN_EXT64)
            header.extend(struct.pack(">Q", payload_length))

        else:
            raise Exception("Message is too big. Consider breaking it into chunks.")
            return

        self._write(header + payload)

    def _read_handshake_line(self):
        self._handshake_lines += 1
        if self._handshake_lines > MAX_HANDSHAKE_LINES:
            return None
        try:
            line = self.rfile.readline(4096)
        except OSError:
            return None
        # End of stream, or a line too long to finish
        if not line.endswith(b"\n"):
            return None
        self._handshake_bytes += len(line)
        if self._handshake_bytes > MAX_HANDSHAKE_BYTES:
            return None
        return line.decode(errors="replace").strip()

    def read_http_headers(self):
        headers = {}
        self._handshake_lines = 0
        self._handshake_bytes = 0
        # first line should be HTTP GET
        http_get = self._read_handshake_line()
        if http_get is None or not http_get.upper().startswith('GET'):
            return None
        # remaining should be headers
        while True:
            header = self._read_handshake_line()
            if header is None:
                return None
            if not header:
                break
            if len(headers) >= 64:
                return None
            head, sep, value = header.partition(':')
            if not sep:
                continue
            headers[head.lower().strip()] = value.strip()
        return headers

    def handshake(self):
        with self.server._handshake_lock:
            limit = self.server.max_pending_handshakes
            if limit is not None and self.server._pending_handshakes >= limit:
                self._handshake_timer.cancel()
                self.keep_alive = False
                return
            self.server._pending_handshakes += 1
        try:
            headers = self.read_http_headers()
        finally:
            self._handshake_timer.cancel()
            with self.server._handshake_lock:
                self.server._pending_handshakes -= 1
        if headers is None:
            self.keep_alive = False
            return
        self.headers = headers

        if headers.get('upgrade', '').lower() != 'websocket':
            self.keep_alive = False
            return

        if not self.server.origin_check(headers):
            logger.warning(
                "Rejected websocket handshake from disallowed origin: {}".format(headers.get("origin", None))
            )
            self.keep_alive = False
            return

        try:
            key = headers['sec-websocket-key']
        except KeyError:
            logger.warning("Client tried to connect but was missing a key")
            self.keep_alive = False
            return

        response = self.make_handshake_response(key)
        with self._send_lock:
            self.handshake_done = self.request.send(response.encode())
        self.valid_client = True
        self.server._new_client_(self)

    @classmethod
    def make_handshake_response(cls, key):
        return \
          'HTTP/1.1 101 Switching Protocols\r\n'\
          'Upgrade: websocket\r\n'              \
          'Connection: Upgrade\r\n'             \
          'Sec-WebSocket-Accept: %s\r\n'        \
          '\r\n' % cls.calculate_response_key(key)

    @classmethod
    def calculate_response_key(cls, key):
        GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
        hash = sha1(key.encode() + GUID.encode())
        response_key = b64encode(hash.digest()).strip()
        return response_key.decode('ASCII')

    def finish(self):
        self._stop_send_queue()
        self.server._client_left_(self)


def encode_to_UTF8(data):
    try:
        return data.encode('UTF-8')
    except UnicodeEncodeError as e:
        logger.error("Could not encode data to UTF-8 -- %s" % e)
        return False
    except Exception as e:
        raise(e)
        return False


def try_decode_UTF8(data):
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError:
        return False
    except Exception as e:
        raise(e)
