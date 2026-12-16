# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import base64
import hashlib
import itertools
import threading
import time

from coincurve.keys import PrivateKey, PublicKey

from basicswap.network.nostr.client import (
    BSX_NOSTR_KIND,
    NostrClient,
    getTagValue,
    mineEventPow,
    signEvent,
)

GLUE_TAG: str = "mbsx-glue"
NOSTR_TWEAK_TAG: bytes = b"mbsx/nostr"
PART_VERSION: int = 1
PART_HEADER_SIZE: int = 19  # version, index, count, 16-byte message id
PART_SIZE: int = 32000
MAX_MESSAGE_SIZE: int = 200000
PART_TIMEOUT_SECONDS: int = 120
MAX_PENDING_PER_CLIENT: int = 8
MAX_DONE_IDS: int = 1024
# Above every websocket id the server hands out, so the two never collide
FIRST_CLIENT_ID: int = 1_000_000_000
# A parameterised replaceable event (NIP-33): relays keep the newest per author and d tag
POW_INFO_KIND: int = 34859
POW_INFO_TAG: str = "mbsx-glue-pow"
POW_INFO_REPUBLISH_SECONDS: int = 3600
# The app's cap: it doesn't handshake with a glue that asks for more
MAX_REQUIRED_POW_BITS: int = 24


def taggedHash(tag: bytes, msg: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def derivedSeckey(seckey: bytes) -> bytes:
    pubkey: bytes = PublicKey.from_secret(seckey).format()
    return PrivateKey(seckey).add(taggedHash(NOSTR_TWEAK_TAG, pubkey)).secret


def derivedXonlyPubkey(pubkey: bytes) -> str:
    tweaked = PublicKey(pubkey).add(taggedHash(NOSTR_TWEAK_TAG, pubkey))
    return tweaked.format()[1:].hex()


def messageId(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()[:16]


def splitMessage(data: bytes, part_size: int = PART_SIZE) -> list:
    if len(data) < 1 or len(data) > MAX_MESSAGE_SIZE:
        raise ValueError(f"Message size {len(data)} out of range")
    count: int = (len(data) + part_size - 1) // part_size
    if count > 255:
        raise ValueError("Too many parts")
    msg_id: bytes = messageId(data)
    return [
        bytes((PART_VERSION, i, count))
        + msg_id
        + data[i * part_size : (i + 1) * part_size]
        for i in range(count)
    ]


class PartAssembler:
    def __init__(self):
        self.pending = {}
        self.done = {}

    def add(self, part: bytes, now: int) -> bytes | None:
        """The whole message once its last part arrives, else None. Raises on a bad part."""
        if len(part) <= PART_HEADER_SIZE or part[0] != PART_VERSION:
            raise ValueError("Bad part header")
        index, count = part[1], part[2]
        if count == 0 or index >= count:
            raise ValueError("Bad part index")
        msg_id: bytes = part[3:PART_HEADER_SIZE]
        if msg_id in self.done:
            return None
        entry = self.pending.get(msg_id)
        if entry is None:
            self.expire(now)
            if len(self.pending) >= MAX_PENDING_PER_CLIENT:
                del self.pending[min(self.pending, key=lambda k: self.pending[k][0])]
            entry = (now, [None] * count)
            self.pending[msg_id] = entry
        chunks = entry[1]
        if len(chunks) != count:
            del self.pending[msg_id]
            raise ValueError("Part count changed")
        if chunks[index] is not None:
            return None
        chunk: bytes = part[PART_HEADER_SIZE:]
        if sum(len(c) for c in chunks if c) + len(chunk) > MAX_MESSAGE_SIZE:
            del self.pending[msg_id]
            raise ValueError("Message too large")
        chunks[index] = chunk
        if any(c is None for c in chunks):
            return None
        del self.pending[msg_id]
        message: bytes = b"".join(chunks)
        if messageId(message) != msg_id:
            raise ValueError("Message id mismatch")
        self.done[msg_id] = True
        while len(self.done) > MAX_DONE_IDS:
            del self.done[next(iter(self.done))]
        return message

    def expire(self, now: int) -> None:
        for msg_id in [
            k for k, v in self.pending.items() if now - v[0] > PART_TIMEOUT_SECONDS
        ]:
            del self.pending[msg_id]


def requiredPowBits(bits) -> int:
    if type(bits) is not int or not 0 <= bits <= MAX_REQUIRED_POW_BITS:
        raise ValueError(f"The work required must be 0 to {MAX_REQUIRED_POW_BITS} bits")
    return bits


class GlueNostrClient(NostrClient):
    def __init__(self, *args, has_session=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.has_session = has_session

    def priorityAuthor(self, author) -> bool:
        return self.has_session is not None and self.has_session(author)

    def getSubscriptionFilters(self) -> list:
        since: int = int(time.time()) - self.subscribe_since_seconds
        return [{"kinds": [BSX_NOSTR_KIND], "#p": [self.pubkey], "since": since}]

    def buildEventTo(self, content: str, recipient: str, expiration: int) -> dict:
        event = {
            "created_at": int(time.time()),
            "kind": BSX_NOSTR_KIND,
            "tags": [
                ["p", recipient],
                ["t", GLUE_TAG],
                ["expiration", str(int(expiration))],
            ],
            "content": content,
        }
        if self.pow_target > 0:
            event = mineEventPow(
                self.privkey, event, self.pow_target, abort_event=self.abort_event
            )
        return signEvent(self.privkey, event)


class NostrHandler:
    def __init__(self, link, pubkey: str):
        self.link = link
        self.pubkey: str = pubkey
        self.keep_alive: bool = True

    def send_bytes(self, data: bytes) -> None:
        if self.keep_alive:
            self.link.sendTo(self.pubkey, data)

    def send_close(self, status=1000, reason=b"") -> None:
        self.keep_alive = False


class NostrLink:
    def __init__(self, server, settings: dict):
        self.server = server
        self.log = server.log
        self.relays: list = list(settings["relays"])
        if len(self.relays) < 1:
            raise ValueError("Nostr link: no relays")
        self.ttl_seconds: int = int(settings.get("ttl_seconds", 3600))
        self.idle_seconds: int = int(settings.get("idle_seconds", 1800))
        self.handshake_wait_seconds: int = int(
            settings.get("handshake_wait_seconds", 60)
        )
        self.max_clients: int = int(settings.get("max_clients", 1000))
        self.client = GlueNostrClient(
            self.relays,
            derivedSeckey(server.server_key),
            self.log,
            broadcast_tag=GLUE_TAG,
            pow_target=int(settings.get("pow_target", 0)),
            socks_proxy=settings.get("socks_proxy"),
            subscribe_since_seconds=self.ttl_seconds,
            author_event_burst=int(settings.get("author_event_burst", 100)),
            author_events_per_second=float(
                settings.get("author_events_per_second", 2.0)
            ),
            has_session=self.hasSession,
        )
        self.pubkey: str = self.client.pubkey
        self.client.min_incoming_pow = requiredPowBits(
            settings.get("min_incoming_pow", 0)
        )
        self._pow_info_created_at: int = 0
        self._pow_info_lock = threading.Lock()
        self._clients: dict = {}
        self._assemblers: dict = {}
        self._ids = itertools.count(FIRST_CLIENT_ID)
        self._stop = threading.Event()
        self._thread = None
        self._last_swept: int = 0

    def start(self) -> None:
        self.log.info(f"Nostr link: pubkey {self.pubkey}, relays {self.relays}")
        self.client.start()
        self.publishPowInfo(int(time.time()))
        self._thread = threading.Thread(
            target=self._run, name="glue_nostr", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        if self._stop.is_set():
            return
        self._stop.set()
        if self._thread is None:
            return
        self._thread.join(timeout=5)
        self.client.stop()
        self.client.join(timeout=5)
        for client in list(self._clients.values()):
            self.leave(client)

    def _run(self) -> None:
        while not self._stop.is_set():
            event = self.client.queue_get()
            if event is None:
                try:
                    self.sweep(int(time.time()))
                except Exception as e:
                    self.log.warning(f"Nostr link: sweep failed: {e}")
                self._stop.wait(0.05)
                continue
            try:
                self.receiveEvent(event, int(time.time()))
            except Exception as e:
                self.log.debug(f"Nostr link: dropped event {event.get('id')}: {e}")

    def receiveEvent(self, event: dict, now: int) -> None:
        # The client verified the signature and expiry; the tags are the glue's to check
        if (
            getTagValue(event, "p") != self.pubkey
            or getTagValue(event, "t") != GLUE_TAG
        ):
            return
        author: str = event["pubkey"]
        # A restart's backlog would replay handshakes and requests from long ago, but a live
        # session's messages held up by a relay outage are still its own
        if (
            not self.hasSession(author)
            and now - int(event["created_at"]) > self.server.handshake_max_age_seconds
        ):
            return
        part: bytes = base64.b64decode(event["content"], validate=True)
        assembler = self._assemblers.get(author)
        if assembler is None:
            if len(self._assemblers) >= self.max_clients and not self.evictStranger(
                now
            ):
                return
            new_assembler = PartAssembler()
            message = new_assembler.add(part, now)
            self._assemblers[author] = new_assembler
        else:
            message = assembler.add(part, now)
        if message is None:
            return
        client = self.clientFor(author, now)
        if client is None:
            return
        client["nostr_last_seen"] = now
        self.server.binaryMessageReceived(client, self.server, message)

    def clientFor(self, author: str, now: int):
        client = self._clients.get(author)
        if client is not None:
            if client["handler"].keep_alive:
                return client
            self.leave(client)
        if len(self._clients) >= self.max_clients and not self.evictStranger(now):
            self.log.warning("Nostr link: client limit reached")
            return None
        handler = NostrHandler(self, author)
        client = {
            "id": next(self._ids),
            "handler": handler,
            # Bans and connection counts key on the address, so per Nostr key here
            "address": (f"nostr:{author}", 0),
            "nostr_since": now,
            "nostr_last_seen": now,
            "nostr": True,
        }
        self.server.clients.append(client)
        self.server.newClient(client, self.server)
        if not handler.keep_alive:
            self.server.clients.remove(client)
            return None
        self._clients[author] = client
        return client

    def hasSession(self, author: str) -> bool:
        client = self._clients.get(author)
        return (
            client is not None
            and client["handler"].keep_alive
            and "liteclient" in client
        )

    def evictStranger(self, now: int) -> bool:
        """Free a slot held by the longest-waiting author with no handshake.  An honest
        handshake gets its session in the call that delivers it, so it is never chosen.
        """

        def since(author: str) -> int:
            client = self._clients.get(author)
            if client is not None:
                return client["nostr_since"]
            pending = self._assemblers[author].pending
            return min((v[0] for v in pending.values()), default=now)

        strangers = [
            a
            for a in set(self._clients) | set(self._assemblers)
            if not self.hasSession(a)
        ]
        if not strangers:
            return False
        author = min(strangers, key=since)
        client = self._clients.get(author)
        if client is not None:
            self.leave(client)
        self._assemblers.pop(author, None)
        return True

    def leave(self, client) -> None:
        author: str = client["handler"].pubkey
        client["handler"].keep_alive = False
        if self._clients.get(author) is client:
            del self._clients[author]
            self._assemblers.pop(author, None)
        try:
            self.server.clientLeft(client, self.server)
        finally:
            if client in self.server.clients:
                self.server.clients.remove(client)

    def requiredPow(self) -> int:
        return self.client.min_incoming_pow

    def setRequiredPow(self, bits: int) -> None:
        """The work a new app's events need, published for the apps to read."""
        self.client.min_incoming_pow = requiredPowBits(bits)
        self.log.info(f"Nostr link: new apps' events need {bits} bits of work")
        self.publishPowInfo(int(time.time()))

    def publishPowInfo(self, now: int) -> None:
        with self._pow_info_lock:
            # A relay keeps the lower id of two at the same second, which may be the older bits
            created_at: int = max(now, self._pow_info_created_at + 1)
            event = signEvent(
                self.client.privkey,
                {
                    "created_at": created_at,
                    "kind": POW_INFO_KIND,
                    "tags": [["d", POW_INFO_TAG], ["pow", str(self.requiredPow())]],
                    "content": "",
                },
            )
            self.client.publishEvent(event)
            self._pow_info_created_at = created_at

    def sweep(self, now: int) -> None:
        if now - self._last_swept < 1:
            return
        self._last_swept = now
        if now - self._pow_info_created_at >= POW_INFO_REPUBLISH_SECONDS:
            try:
                self.publishPowInfo(now)
            except Exception as e:
                self.log.warning(
                    f"Nostr link: publishing the work required failed: {e}"
                )
        for client in list(self._clients.values()):
            if (
                not client["handler"].keep_alive
                or now - client["nostr_last_seen"] > self.idle_seconds
                or (
                    "liteclient" not in client
                    and now - client["nostr_since"] > self.handshake_wait_seconds
                )
            ):
                self.leave(client)
        for author, assembler in list(self._assemblers.items()):
            assembler.expire(now)
            if not assembler.pending and author not in self._clients:
                del self._assemblers[author]

    def sendTo(self, recipient: str, data: bytes) -> None:
        expiration: int = int(time.time()) + self.ttl_seconds
        try:
            for part in splitMessage(data):
                self.client.publishEvent(
                    self.client.buildEventTo(
                        base64.b64encode(part).decode(), recipient, expiration
                    )
                )
        except Exception as e:
            self.log.warning(f"Nostr link: send to {recipient[:16]} failed: {e}")

    def numClients(self) -> int:
        return len(self._clients)
