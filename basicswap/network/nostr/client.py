#!/usr/bin/env python
# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import hashlib
import json
import logging
import socket
import socks
import ssl
import threading
import time

from collections import OrderedDict
from queue import Queue, Empty, Full
from urllib.parse import urlsplit

from coincurve.keys import PrivateKey, PublicKeyXOnly

import websocket
from websocket import WebSocketPayloadException
from websocket._abnf import continuous_frame, frame_buffer

from basicswap.util import TemporaryError
from basicswap.util.network import shutdown_socket

logging.getLogger("websocket").setLevel(logging.CRITICAL)

BSX_NOSTR_KIND: int = 4859  # Regular (stored) custom kind
DEFAULT_BROADCAST_TAG: str = "bsx"
MAX_SEEN_EVENT_IDS: int = 10000
MAX_EVENT_CONTENT_LEN: int = 65536
MAX_RELAY_MESSAGE_LEN: int = MAX_EVENT_CONTENT_LEN + 8192
MAX_WS_FRAME_LEN: int = MAX_RELAY_MESSAGE_LEN
MAX_POW_TARGET_BITS: int = 12
MAX_RECV_QUEUE_SIZE: int = 5000
# Per-relay token bucket, checked before signature verification
RELAY_EVENT_BURST: int = 2000
RELAY_EVENTS_PER_SECOND: float = 20.0
MAX_AUTHOR_BUDGETS: int = 4096
MAX_PENDING_PUBLISHES: int = 256
PUBLISH_LOOP_SECONDS: float = 1.0
PUBLISH_RETRY_SECONDS: float = 10.0
PUBLISH_RETRY_MAX_SECONDS: float = 300.0
MAX_OK_MESSAGE_LEN: int = 240
CONNECT_TIMEOUT: int = 30
# Same as the UI websocket server's handshake limit
MAX_HANDSHAKE_BYTES: int = 64 * 1024
PING_INTERVAL_SECONDS: int = 30
PING_TIMEOUT_SECONDS: int = 10
RESUBSCRIBE_BASE_SECONDS: float = 5.0
RESUBSCRIBE_MAX_SECONDS: float = 300.0
PERMANENT_CLOSED_PREFIXES = ("auth-required", "restricted", "invalid")


class BoundedFrameBuffer(frame_buffer):

    def __init__(
        self, recv_fn, skip_utf8_validation: bool, max_frame_len: int, on_oversize
    ):
        super().__init__(recv_fn, skip_utf8_validation)
        self.max_frame_len: int = max_frame_len
        self.on_oversize = on_oversize

    def recv_length(self) -> None:
        super().recv_length()
        if self.length is not None and self.length > self.max_frame_len:
            # The close handshake would otherwise read the oversized payload
            self.on_oversize()
            raise WebSocketPayloadException(
                f"Frame too large: {self.length} > {self.max_frame_len}"
            )


class BoundedContinuousFrame(continuous_frame):

    def __init__(
        self, fire_cont_frame: bool, skip_utf8_validation: bool, max_message_len: int
    ):
        super().__init__(fire_cont_frame, skip_utf8_validation)
        self.max_message_len: int = max_message_len

    def add(self, frame) -> None:
        have: int = len(self.cont_data[1]) if self.cont_data else 0
        if have + len(frame.data) > self.max_message_len:
            self.cont_data = None
            self.recving_frames = None
            raise WebSocketPayloadException(
                f"Message too large: {have + len(frame.data)} > {self.max_message_len}"
            )
        super().add(frame)


class HandshakeLimitedSocket:
    # websocket-client reads the upgrade response headers with no size limit
    def __init__(self, sock, max_bytes: int):
        self._sock = sock
        self._left = max_bytes

    def recv(self, bufsize: int, *args) -> bytes:
        data = self._sock.recv(bufsize, *args)
        if self._left is not None:
            self._left -= len(data)
            if self._left < 0:
                raise WebSocketPayloadException(
                    f"Handshake over {MAX_HANDSHAKE_BYTES} bytes"
                )
        return data

    def inHandshake(self) -> bool:
        return self._left is not None

    def endHandshake(self) -> None:
        self._left = None

    def __getattr__(self, name):
        return getattr(self._sock, name)


def dropSocket(ws_sock) -> None:
    if ws_sock is not None and ws_sock.sock is not None:
        shutdown_socket(ws_sock.sock)


def installFrameLimits(ws_sock, max_len: int = MAX_WS_FRAME_LEN) -> None:
    ws_sock.frame_buffer = BoundedFrameBuffer(
        ws_sock._recv,
        ws_sock.frame_buffer.skip_utf8_validation,
        max_len,
        lambda: dropSocket(ws_sock),
    )
    ws_sock.cont_frame = BoundedContinuousFrame(
        ws_sock.cont_frame.fire_cont_frame,
        ws_sock.cont_frame.skip_utf8_validation,
        max_len,
    )


class PendingPublish:
    __slots__ = ("event_json", "expire_at", "attempts", "retry_at", "rejected")

    def __init__(self, event: dict):
        self.event_json: str = json.dumps(["EVENT", event], separators=(",", ":"))
        expiration = getTagValue(event, "expiration")
        self.expire_at = None if expiration is None else int(expiration)
        self.attempts: int = 0
        self.retry_at: float = 0.0
        self.rejected = {}


def eventSerialize(
    pubkey_hex: str, created_at: int, kind: int, tags, content: str
) -> bytes:
    return json.dumps(
        [0, pubkey_hex, created_at, kind, tags, content],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def eventID(pubkey_hex: str, created_at: int, kind: int, tags, content: str) -> bytes:
    return hashlib.sha256(
        eventSerialize(pubkey_hex, created_at, kind, tags, content)
    ).digest()


def countLeadingZeroBits(data: bytes) -> int:
    bits: int = 0
    for byte in data:
        if byte == 0:
            bits += 8
            continue
        for i in range(7, -1, -1):
            if byte & (1 << i):
                return bits
            bits += 1
    return bits


def signEvent(privkey: bytes, event: dict) -> dict:
    k = PrivateKey(privkey)
    pubkey_hex: str = k.public_key_xonly.format().hex()
    event["pubkey"] = pubkey_hex
    event_id: bytes = eventID(
        pubkey_hex, event["created_at"], event["kind"], event["tags"], event["content"]
    )
    event["id"] = event_id.hex()
    event["sig"] = k.sign_schnorr(event_id).hex()
    return event


def verifyEvent(event: dict) -> bool:
    try:
        event_id: bytes = eventID(
            event["pubkey"],
            event["created_at"],
            event["kind"],
            event["tags"],
            event["content"],
        )
        if event_id.hex() != event["id"]:
            return False
        pubkey: bytes = bytes.fromhex(event["pubkey"])
        if len(pubkey) != 32:
            return False
        pk = PublicKeyXOnly(pubkey)
        return pk.verify(bytes.fromhex(event["sig"]), event_id)
    except Exception:
        return False


def mineEventPow(
    privkey: bytes, event: dict, target_bits: int, abort_event=None
) -> dict:
    k = PrivateKey(privkey)
    pubkey_hex: str = k.public_key_xonly.format().hex()
    base_tags = [t for t in event["tags"] if len(t) < 1 or t[0] != "nonce"]
    nonce: int = 0
    while True:
        if abort_event is not None and nonce % 4096 == 0 and abort_event.is_set():
            raise TemporaryError("Nostr PoW mining aborted.")
        tags = base_tags + [["nonce", str(nonce), str(target_bits)]]
        event_id: bytes = eventID(
            pubkey_hex, event["created_at"], event["kind"], tags, event["content"]
        )
        if countLeadingZeroBits(event_id) >= target_bits:
            event["tags"] = tags
            return event
        nonce += 1


def getEventPow(event: dict) -> int:
    for tag in event.get("tags", []):
        if len(tag) >= 3 and tag[0] == "nonce":
            try:
                target = int(tag[2])
            except ValueError:
                return 0
            actual = countLeadingZeroBits(bytes.fromhex(event["id"]))
            return min(target, actual)
    return 0


def eventPowOrZero(event) -> int:
    try:
        return getEventPow(event)
    except (KeyError, TypeError, ValueError, AttributeError):
        return 0


def getTagValue(event: dict, tag_name: str):
    for tag in event.get("tags", []):
        if len(tag) >= 2 and tag[0] == tag_name:
            return tag[1]
    return None


def sanitizeRelayError(error) -> str:
    text = str(error).strip()
    if not text:
        return "Unknown relay error"

    lower = text.lower()
    handshake_prefix = "Handshake status "
    if text.startswith(handshake_prefix):
        status_part = text[len(handshake_prefix) :].split(" -+-+- ", 1)[0].strip()
        if (
            "cf-mitigated" in lower
            or "just a moment" in lower
            or "challenges.cloudflare.com" in lower
        ):
            return f"{status_part} (Cloudflare challenge)"
        if "cloudflare" in lower and status_part.startswith("403"):
            return f"{status_part} (Cloudflare)"
        return status_part

    if "<!doctype" in lower or "<html" in lower:
        head = text.split("<!DOCTYPE", 1)[0].split("<!doctype", 1)[0]
        head = head.split("<html", 1)[0].split("<HTML", 1)[0].strip()
        if " -+-+- " in head:
            head = head.rsplit(" -+-+- ", 1)[0].strip()
        if head:
            return head[:240] + ("..." if len(head) > 240 else "")
        return "Relay connection error"

    if len(text) > 240:
        return text[:240] + "..."
    return text


class RelayThread(threading.Thread):
    def __init__(self, client, url: str):
        super().__init__(daemon=True)
        self.client = client
        self.url: str = url
        self.ws = None
        self.connected: bool = False
        self.delay_event = threading.Event()
        self.sub_id: str = "bsxsub"
        self.num_events_received: int = 0
        self.num_events_sent: int = 0
        self.num_oversized_messages: int = 0
        self.num_events_rate_limited: int = 0
        self.num_events_below_pow: int = 0
        self.num_subscriptions_closed: int = 0
        self.last_error: str = ""
        self._tokens: float = float(RELAY_EVENT_BURST)
        self._tokens_updated: float = time.monotonic()
        self._author_tokens: dict = {}
        self.subscribed = set()
        self._sub_lock = threading.Lock()
        self._resub_lock = threading.Lock()
        self._resub_timer = None
        self._resub_attempts: int = 0
        self._send_queue: Queue = Queue(maxsize=MAX_PENDING_PUBLISHES)
        self._writer = threading.Thread(target=self.runWriter, daemon=True)

    def subscriptionIds(self) -> list:
        return [
            f"{self.sub_id}{i}"
            for i in range(len(self.client.getSubscriptionFilters()))
        ]

    def isReceiving(self) -> bool:
        with self._sub_lock:
            return self.connected and self.subscribed >= set(self.subscriptionIds())

    def subscribe(self, ws) -> None:
        for i, sub_filter in enumerate(self.client.getSubscriptionFilters()):
            sub_id: str = f"{self.sub_id}{i}"
            # Register before send, the reader may process CLOSED before send returns
            with self._sub_lock:
                if sub_id in self.subscribed:
                    continue
                self.subscribed.add(sub_id)
            try:
                ws.send(json.dumps(["REQ", sub_id, sub_filter]))
            except Exception:
                with self._sub_lock:
                    self.subscribed.discard(sub_id)
                raise

    def onSubscriptionClosed(self, sub_id: str, reason: str) -> None:
        if sub_id not in self.subscriptionIds():
            return
        with self._sub_lock:
            self.subscribed.discard(sub_id)
        self.num_subscriptions_closed += 1
        reason = str(reason)[:MAX_OK_MESSAGE_LEN]
        self.last_error = f"Subscription closed by relay: {reason or 'no reason'}"
        prefix: str = reason.split(":", 1)[0].strip() if ":" in reason else ""
        if prefix in PERMANENT_CLOSED_PREFIXES:
            self.client.log.warning(
                f"Nostr relay {self.url} refused subscription {sub_id}: {reason}"
            )
            return
        self.client.log.info(
            f"Nostr relay {self.url} closed subscription {sub_id}: {reason or 'no reason'}"
        )
        self.scheduleResubscribe()

    def scheduleResubscribe(self) -> None:
        with self._resub_lock:
            if self._resub_timer is not None or self.delay_event.is_set():
                return
            wait: float = min(
                RESUBSCRIBE_BASE_SECONDS * (2**self._resub_attempts),
                RESUBSCRIBE_MAX_SECONDS,
            )
            self._resub_attempts += 1
            self._resub_timer = threading.Timer(wait, self.resubscribe)
            self._resub_timer.daemon = True
            self._resub_timer.start()

    def cancelResubscribe(self) -> None:
        with self._resub_lock:
            if self._resub_timer is not None:
                self._resub_timer.cancel()
                self._resub_timer = None

    def resubscribe(self) -> None:
        with self._resub_lock:
            self._resub_timer = None
        if not self.connected or self.ws is None or self.delay_event.is_set():
            return
        try:
            self.subscribe(self.ws)
        except Exception as e:
            self.client.log.debug(f"Nostr relay {self.url} resubscribe error: {e}")
            self.scheduleResubscribe()

    def allowEvent(self, author=None, event_pow: int = 0) -> bool:
        now: float = time.monotonic()
        priority: bool = self.client.priorityAuthor(author)
        burst: int = self.client.author_event_burst
        if burst > 0:
            tokens, updated = self._author_tokens.pop(author, (float(burst), now))
            tokens = min(
                float(burst),
                tokens + (now - updated) * self.client.author_events_per_second,
            )
            if tokens < 1.0:
                self._author_tokens[author] = (tokens, now)
                self.num_events_rate_limited += 1
                return False
            self._author_tokens[author] = (tokens - 1.0, now)
            while len(self._author_tokens) > MAX_AUTHOR_BUDGETS:
                del self._author_tokens[next(iter(self._author_tokens))]
            if priority:
                return True
        # Before the shared budget, so events without the work can't use it up
        if not priority and event_pow < self.client.min_incoming_pow:
            self.num_events_below_pow += 1
            return False
        self._tokens = min(
            float(RELAY_EVENT_BURST),
            self._tokens + (now - self._tokens_updated) * RELAY_EVENTS_PER_SECOND,
        )
        self._tokens_updated = now
        if self._tokens < 1.0:
            self.num_events_rate_limited += 1
            return False
        self._tokens -= 1.0
        return True

    def on_open(self, ws) -> None:
        self.connected = True
        self.last_error = ""
        with self._sub_lock:
            self.subscribed.clear()
        self._resub_attempts = 0
        self.client.log.info(f"Nostr relay connected: {self.url}")
        try:
            if getattr(ws, "sock", None) is not None:
                if isinstance(ws.sock.sock, HandshakeLimitedSocket):
                    ws.sock.sock.endHandshake()
                    ws.sock.sock.settimeout(None)
                installFrameLimits(ws.sock)
        except Exception as e:
            self.client.log.warning(
                f"Nostr relay {self.url} could not install frame limits: {e}"
            )
        try:
            self.subscribe(ws)
        except Exception as e:
            self.client.log.warning(f"Nostr relay {self.url} subscribe error: {e}")
            self.scheduleResubscribe()

    def on_message(self, ws, message) -> None:
        try:
            if len(message) > MAX_RELAY_MESSAGE_LEN:
                self.num_oversized_messages += 1
                self.client.log.debug(
                    f"Nostr relay {self.url} dropped oversized message: {len(message)} bytes"
                )
                return
            data = json.loads(message)
            if not isinstance(data, list) or len(data) < 2:
                return
            msg_type = data[0]
            if msg_type == "EVENT" and len(data) >= 3:
                self.num_events_received += 1
                author = data[2].get("pubkey") if isinstance(data[2], dict) else None
                if not self.allowEvent(author, eventPowOrZero(data[2])):
                    if self.num_events_rate_limited == 1:
                        self.client.log.warning(
                            f"Nostr relay {self.url} exceeded event rate limit, dropping events"
                        )
                    return
                self.client.receiveEvent(self.url, data[2])
            elif msg_type == "OK" and len(data) >= 3:
                self.client.receiveOK(
                    self.url, data[1], data[2], data[3] if len(data) > 3 else ""
                )
            elif msg_type == "EOSE":
                if data[1] in self.subscribed:
                    self._resub_attempts = 0
            elif msg_type == "CLOSED":
                self.onSubscriptionClosed(data[1], data[2] if len(data) > 2 else "")
            elif msg_type == "NOTICE":
                pass
        except Exception as e:
            self.client.log.debug(f"Nostr relay {self.url} message error: {e}")

    def on_error(self, ws, error) -> None:
        self.last_error = sanitizeRelayError(error)
        self.client.log.debug(f"Nostr relay {self.url} error: {self.last_error}")

    def on_close(self, ws, close_status_code, close_msg) -> None:
        log = self.client.log.info if self.connected else self.client.log.debug
        self.connected = False
        with self._sub_lock:
            self.subscribed.clear()
        self.cancelResubscribe()
        log(f"Nostr relay closed: {self.url} {close_status_code}")

    def send(self, data: str) -> bool:
        if not self.connected or self.ws is None:
            return False
        try:
            self._send_queue.put_nowait(data)
            return True
        except Full:
            self.client.log.warning(
                f"Nostr relay {self.url} is not reading, reconnecting."
            )
            dropSocket(getattr(self.ws, "sock", None))
            return False

    def runWriter(self) -> None:
        while not self.delay_event.is_set():
            try:
                data = self._send_queue.get(timeout=1.0)
            except Empty:
                continue
            ws = self.ws
            if not self.connected or ws is None:
                continue
            try:
                ws.send(data)
            except Exception as e:
                self.client.log.debug(f"Nostr relay {self.url} send error: {e}")

    def openSocket(self) -> HandshakeLimitedSocket:
        url = urlsplit(self.url)
        is_secure: bool = url.scheme == "wss"
        port: int = url.port or (443 if is_secure else 80)
        if self.client.socks_proxy_host:
            sock = socks.socksocket()
            sock.set_proxy(
                socks.SOCKS5,
                self.client.socks_proxy_host,
                self.client.socks_proxy_port,
                rdns=True,
            )
            sock.settimeout(CONNECT_TIMEOUT)
            sock.connect((url.hostname, port))
        else:
            sock = socket.create_connection((url.hostname, port), CONNECT_TIMEOUT)
        if is_secure:
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=url.hostname)
        return HandshakeLimitedSocket(sock, MAX_HANDSHAKE_BYTES)

    def run(self) -> None:
        self._writer.start()
        while not self.delay_event.is_set():
            try:
                sock = self.openSocket()
                self.ws = websocket.WebSocketApp(
                    self.url,
                    on_open=self.on_open,
                    on_message=self.on_message,
                    on_error=self.on_error,
                    on_close=self.on_close,
                    socket=sock,
                )
                if self.delay_event.is_set():
                    sock.close()
                    break
                handshake_deadline = threading.Timer(
                    CONNECT_TIMEOUT,
                    lambda s=sock: s.inHandshake() and shutdown_socket(s),
                )
                handshake_deadline.daemon = True
                handshake_deadline.start()
                try:
                    self.ws.run_forever(
                        ping_interval=PING_INTERVAL_SECONDS,
                        ping_timeout=PING_TIMEOUT_SECONDS,
                    )
                finally:
                    handshake_deadline.cancel()
            except Exception as e:
                self.last_error = sanitizeRelayError(e)
                self.client.log.debug(
                    f"Nostr relay {self.url} error: {self.last_error}"
                )
            self.connected = False
            self.delay_event.wait(5.0)

    def stop(self) -> None:
        self.delay_event.set()
        self.cancelResubscribe()
        if self.ws:
            try:
                self.ws.close()
            except Exception:
                pass


class NostrClient:
    def __init__(
        self,
        relays,
        privkey: bytes,
        logger,
        broadcast_tag: str = DEFAULT_BROADCAST_TAG,
        pow_target: int = 0,
        socks_proxy: str = None,
        subscribe_since_seconds: int = 48 * 3600,
        abort_event=None,
        min_incoming_pow: int = 0,
        author_event_burst: int = 0,
        author_events_per_second: float = 0.0,
    ):
        self.log = logger
        # 0: no budget per author, only the relay's
        self.author_event_burst: int = author_event_burst
        self.author_events_per_second: float = author_events_per_second
        self.privkey: bytes = privkey
        self.pubkey: str = PrivateKey(privkey).public_key_xonly.format().hex()
        self.broadcast_tag: str = broadcast_tag
        self.pow_target: int = max(0, min(int(pow_target), MAX_POW_TARGET_BITS))
        self.min_incoming_pow: int = max(
            0, min(int(min_incoming_pow), MAX_POW_TARGET_BITS)
        )
        self.subscribe_since_seconds: int = subscribe_since_seconds
        self.abort_event = abort_event if abort_event is not None else threading.Event()

        self.socks_proxy_host = None
        self.socks_proxy_port = None
        if socks_proxy:
            self.socks_proxy_host, port_str = socks_proxy.rsplit(":", 1)
            self.socks_proxy_port = int(port_str)

        self.mutex = threading.Lock()
        self.recv_queue = Queue(maxsize=MAX_RECV_QUEUE_SIZE)
        self._pending_publishes = {}
        self._seen_event_ids = OrderedDict()
        self._seen_smsg_ids = OrderedDict()

        self.num_messages_received: int = 0
        self.num_messages_sent: int = 0
        self.num_messages_dropped: int = 0
        self.num_unsolicited_oks: int = 0

        self.relays = []
        for url in relays:
            self.relays.append(RelayThread(self, url.strip()))

        self._stop_event = threading.Event()
        self._publish_wake = threading.Event()
        self._publisher = threading.Thread(target=self.runPublisher, daemon=True)

    def start(self) -> None:
        for relay in self.relays:
            relay.start()
        self._publisher.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._publish_wake.set()
        for relay in self.relays:
            relay.stop()

    def join(self, timeout=None) -> None:
        for relay in self.relays:
            relay.join(timeout=timeout)
        if self._publisher.is_alive():
            self._publisher.join(timeout=timeout)

    def waitForConnected(self, delay_event, num_tries: int = 100) -> bool:
        for i in range(num_tries):
            if self.numConnected() > 0:
                return True
            if delay_event.is_set():
                break
            delay_event.wait(0.5)
        raise ValueError("Nostr waitForConnected timed-out.")

    def numConnected(self) -> int:
        return sum(1 for relay in self.relays if relay.connected)

    def numReceiving(self) -> int:
        return sum(1 for relay in self.relays if relay.isReceiving())

    def getPlaintextRelays(self) -> list:
        return [
            relay.url for relay in self.relays if urlsplit(relay.url).scheme == "ws"
        ]

    def getSubscriptionFilters(self) -> list:
        since: int = int(time.time()) - self.subscribe_since_seconds
        return [
            {
                "kinds": [BSX_NOSTR_KIND],
                "#t": [self.broadcast_tag],
                "since": since,
            },
        ]

    def haveSeenSmsgId(self, smsg_id: bytes, mark: bool = True) -> bool:
        with self.mutex:
            if smsg_id in self._seen_smsg_ids:
                return True
            if not mark:
                return False
            self._seen_smsg_ids[smsg_id] = True
            while len(self._seen_smsg_ids) > MAX_SEEN_EVENT_IDS:
                self._seen_smsg_ids.popitem(last=False)
            return False

    def receiveEvent(self, relay_url: str, event: dict) -> None:
        try:
            event_id: str = event["id"]
            if not isinstance(event_id, str) or len(event_id) != 64:
                return
            if not isinstance(event.get("content"), str):
                return
            if len(event["content"]) > MAX_EVENT_CONTENT_LEN:
                return
            # Relays are not obliged to honour REQ filters
            if event.get("kind") != BSX_NOSTR_KIND:
                return
            with self.mutex:
                if event_id in self._seen_event_ids:
                    return
            # Cheap PoW check first, a faked id is dropped by verifyEvent below
            if (
                self.min_incoming_pow > 0
                and not self.priorityAuthor(event.get("pubkey"))
                and getEventPow(event) < self.min_incoming_pow
            ):
                self.log.debug(f"Nostr event below incoming PoW minimum: {event_id}")
                return
            # Only verified ids are cached, a corrupted copy must not suppress the event
            if not verifyEvent(event):
                self.log.debug(f"Nostr event failed verification: {event_id}")
                return
            expiration = getTagValue(event, "expiration")
            if expiration is not None:
                try:
                    if int(expiration) < time.time():
                        return
                except ValueError:
                    return
            with self.mutex:
                if event_id in self._seen_event_ids:
                    return
                self._seen_event_ids[event_id] = True
                while len(self._seen_event_ids) > MAX_SEEN_EVENT_IDS:
                    self._seen_event_ids.popitem(last=False)
            try:
                self.recv_queue.put(event, block=False)
            except Full:
                # Forget the id so a later redelivery can still be accepted.
                with self.mutex:
                    self._seen_event_ids.pop(event_id, None)
                self.num_messages_dropped += 1
                if self.num_messages_dropped == 1:
                    self.log.warning("Nostr receive queue full, dropping events")
                return
            self.num_messages_received += 1
        except Exception as e:
            self.log.debug(f"Nostr receiveEvent error: {e}")

    def receiveOK(
        self, relay_url: str, event_id: str, accepted: bool, message: str
    ) -> None:
        with self.mutex:
            pending = self._pending_publishes.get(event_id)
            if pending is None:
                self.num_unsolicited_oks += 1
                return
            if accepted is True:
                del self._pending_publishes[event_id]
                self.num_messages_sent += 1
                return
            pending.rejected[relay_url] = str(message)[:MAX_OK_MESSAGE_LEN]
        self.log.debug(
            f"Nostr relay {relay_url} rejected {event_id}: {pending.rejected[relay_url]}"
        )

    def queue_get(self):
        try:
            return self.recv_queue.get(block=False)
        except Empty:
            return None

    def buildEvent(
        self,
        content: str,
        expiration: int = None,
        sign_privkey: bytes = None,
    ) -> dict:
        privkey: bytes = self.privkey if sign_privkey is None else sign_privkey
        tags = [["t", self.broadcast_tag]]
        if expiration is not None:
            tags.append(["expiration", str(int(expiration))])
        event = {
            "created_at": int(time.time()),
            "kind": BSX_NOSTR_KIND,
            "tags": tags,
            "content": content,
        }
        if self.pow_target > 0:
            event = mineEventPow(
                privkey, event, self.pow_target, abort_event=self.abort_event
            )
        return signEvent(privkey, event)

    def publishEvent(self, event: dict) -> None:
        with self.mutex:
            if len(self._pending_publishes) >= MAX_PENDING_PUBLISHES:
                raise TemporaryError("Too many Nostr publications queued.")
            self._pending_publishes[event["id"]] = PendingPublish(event)
            self._seen_event_ids[event["id"]] = True
            while len(self._seen_event_ids) > MAX_SEEN_EVENT_IDS:
                self._seen_event_ids.popitem(last=False)
        self._publish_wake.set()

    def runPublisher(self) -> None:
        while not self._stop_event.is_set():
            self._publish_wake.wait(PUBLISH_LOOP_SECONDS)
            self._publish_wake.clear()
            try:
                self.publishPending()
            except Exception as e:
                self.log.error(f"Nostr publisher error: {e}")

    def publishPending(self) -> None:
        now: float = time.time()
        with self.mutex:
            for event_id, pending in list(self._pending_publishes.items()):
                if pending.expire_at is not None and pending.expire_at <= now:
                    del self._pending_publishes[event_id]
                    self.log.warning(
                        f"Nostr event {event_id} expired before a relay accepted it."
                    )
            due = [p for p in self._pending_publishes.values() if p.retry_at <= now]
        for pending in due:
            num_sent: int = 0
            for relay in self.relays:
                if relay.send(pending.event_json):
                    relay.num_events_sent += 1
                    num_sent += 1
            if num_sent > 0:
                pending.attempts += 1
                pending.retry_at = now + min(
                    PUBLISH_RETRY_SECONDS * 2 ** (pending.attempts - 1),
                    PUBLISH_RETRY_MAX_SECONDS,
                )

    def priorityAuthor(self, author) -> bool:
        """An author whose events skip the relay's shared budget, keeping its own."""
        return False

    def get_info(self) -> dict:
        return {
            "pubkey": self.pubkey,
            "broadcast_tag": self.broadcast_tag,
            "pow_target": self.pow_target,
            "min_incoming_pow": self.min_incoming_pow,
            "messages_received": self.num_messages_received,
            "messages_sent": self.num_messages_sent,
            "messages_dropped": self.num_messages_dropped,
            "unsolicited_oks": self.num_unsolicited_oks,
            "relays": [
                {
                    "url": relay.url,
                    "connected": relay.connected,
                    "receiving": relay.isReceiving(),
                    "events_received": relay.num_events_received,
                    "events_sent": relay.num_events_sent,
                    "events_rate_limited": relay.num_events_rate_limited,
                    "events_below_pow": relay.num_events_below_pow,
                    "subscriptions_closed": relay.num_subscriptions_closed,
                    "last_error": relay.last_error,
                }
                for relay in self.relays
            ],
        }
