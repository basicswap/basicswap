#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import base64
import logging
import os
import threading
import time
import unittest

from coincurve.keys import PrivateKey, PublicKey

from basicswap.glue.nostr_link import (
    GLUE_TAG,
    MAX_REQUIRED_POW_BITS,
    GlueNostrClient,
    NostrLink,
    PART_HEADER_SIZE,
    PART_TIMEOUT_SECONDS,
    POW_INFO_KIND,
    POW_INFO_REPUBLISH_SECONDS,
    POW_INFO_TAG,
    PartAssembler,
    derivedSeckey,
    derivedXonlyPubkey,
    splitMessage,
)
from basicswap.network.nostr.client import (
    BSX_NOSTR_KIND,
    getTagValue,
    signEvent,
    verifyEvent,
)
from tests.basicswap.util.nostr_relay import MiniNostrRelay

logger = logging.getLogger("test_nostr_link")


def waitFor(done, seconds: float = 10.0) -> bool:
    end = time.time() + seconds
    while time.time() < end:
        if done():
            return True
        time.sleep(0.05)
    return done()


class FakeServer:
    """The GlueServer calls the link makes, with the glue's own processing stubbed."""

    def __init__(self):
        self.log = logger
        self.server_key: bytes = PrivateKey().secret
        self.clients = []
        self.banned = set()
        self.received = []
        self.left = []
        self.handshake_max_age_seconds: int = 300

    def newClient(self, client, server) -> None:
        if client["address"][0] in self.banned:
            client["handler"].send_close(reason=b"ban")
            client["handler"].keep_alive = False

    def clientLeft(self, client, server) -> None:
        self.left.append(client)

    def binaryMessageReceived(self, client, server, data) -> None:
        self.received.append((client, bytes(data)))


class Test(unittest.TestCase):
    def setUp(self):
        self.relay = MiniNostrRelay()
        self.relay.start()
        self.server = FakeServer()
        self.link = NostrLink(self.server, {"relays": [self.relay.url()]})
        self.link.start()
        self.app = GlueNostrClient(
            [self.relay.url()], PrivateKey().secret, logger, broadcast_tag=GLUE_TAG
        )
        self.app.start()
        delay_event = threading.Event()
        self.assertTrue(self.link.client.waitForConnected(delay_event))
        self.assertTrue(self.app.waitForConnected(delay_event))

    def tearDown(self):
        self.app.stop()
        self.app.join(timeout=5)
        self.link.stop()
        self.relay.stop()

    def appSend(self, data: bytes) -> None:
        expiration: int = int(time.time()) + 600
        for part in splitMessage(data):
            self.app.publishEvent(
                self.app.buildEventTo(
                    base64.b64encode(part).decode(), self.link.pubkey, expiration
                )
            )

    def appReceive(self, seconds: float = 10.0) -> bytes | None:
        assembler = PartAssembler()
        end = time.time() + seconds
        while time.time() < end:
            event = self.app.queue_get()
            if event is None:
                time.sleep(0.05)
                continue
            if event["pubkey"] != self.link.pubkey:
                continue
            message = assembler.add(
                base64.b64decode(event["content"]), int(time.time())
            )
            if message is not None:
                return message
        return None

    def test_derived_key(self):
        server_pubkey: bytes = PublicKey.from_secret(self.server.server_key).format()
        self.assertEqual(self.link.pubkey, derivedXonlyPubkey(server_pubkey))
        self.assertEqual(
            PrivateKey(derivedSeckey(self.server.server_key))
            .public_key_xonly.format()
            .hex(),
            self.link.pubkey,
        )

    def test_parts(self):
        data: bytes = os.urandom(70000)
        parts = splitMessage(data)
        self.assertEqual(len(parts), 3)
        self.assertEqual(len(parts[2]), PART_HEADER_SIZE + 70000 - 64000)
        with self.assertRaises(ValueError):
            splitMessage(os.urandom(200001))

        assembler = PartAssembler()
        self.assertIsNone(assembler.add(parts[2], 100))
        self.assertIsNone(assembler.add(parts[0], 100))
        self.assertIsNone(assembler.add(parts[0], 100))
        self.assertEqual(assembler.add(parts[1], 100), data)
        # A late copy of a delivered message is not delivered again
        self.assertIsNone(assembler.add(parts[1], 100))

        corrupt = splitMessage(os.urandom(40000))
        corrupt[1] = corrupt[1][:-1] + bytes((corrupt[1][-1] ^ 1,))
        self.assertIsNone(assembler.add(corrupt[0], 100))
        with self.assertRaises(ValueError):
            assembler.add(corrupt[1], 100)
        with self.assertRaises(ValueError):
            assembler.add(bytes((2,)) + corrupt[0][1:], 100)
        with self.assertRaises(ValueError):
            assembler.add(corrupt[0][:1] + bytes((2, 2)) + corrupt[0][3:], 100)

        pending = splitMessage(os.urandom(40000))
        self.assertIsNone(assembler.add(pending[0], 100))
        self.assertEqual(len(assembler.pending), 1)
        assembler.expire(100 + PART_TIMEOUT_SECONDS + 1)
        self.assertEqual(len(assembler.pending), 0)

    def test_round_trip(self):
        request: bytes = os.urandom(100000)
        self.appSend(request)
        self.assertTrue(waitFor(lambda: len(self.server.received) > 0))
        client, data = self.server.received[0]
        self.assertEqual(data, request)
        self.assertEqual(client["address"][0], f"nostr:{self.app.pubkey}")
        self.assertIn(client, self.server.clients)

        reply: bytes = os.urandom(50000)
        client["handler"].send_bytes(reply)
        self.assertEqual(self.appReceive(), reply)

        self.appSend(b"\x01second")
        self.assertTrue(waitFor(lambda: len(self.server.received) > 1))
        self.assertIs(self.server.received[1][0], client)
        self.assertEqual(len(self.server.received), 2)

    def test_foreign_events_ignored(self):
        event = {
            "created_at": int(time.time()),
            "kind": BSX_NOSTR_KIND,
            "tags": [["p", self.link.pubkey], ["t", "bsx"]],
            "content": base64.b64encode(splitMessage(b"\x01x")[0]).decode(),
        }
        self.link.receiveEvent(signEvent(PrivateKey().secret, event), int(time.time()))
        event["tags"] = [["p", PrivateKey().public_key_xonly.format().hex()]]
        event["tags"].append(["t", GLUE_TAG])
        self.link.receiveEvent(signEvent(PrivateKey().secret, event), int(time.time()))
        self.assertEqual(self.server.received, [])
        self.assertEqual(self.server.clients, [])

    def appEvent(self, part: bytes, created_at: int, key: bytes | None = None) -> dict:
        event = {
            "created_at": created_at,
            "kind": BSX_NOSTR_KIND,
            "tags": [["p", self.link.pubkey], ["t", GLUE_TAG]],
            "content": base64.b64encode(part).decode(),
        }
        return signEvent(key if key else PrivateKey().secret, event)

    def test_events_older_than_a_handshake_are_dropped(self):
        now = int(time.time())
        part = splitMessage(b"\x01old")[0]
        self.link.receiveEvent(self.appEvent(part, now - 301), now)
        self.assertEqual(self.server.received, [])
        self.assertEqual(self.link._assemblers, {})
        self.link.receiveEvent(self.appEvent(part, now - 299), now)
        self.assertEqual(len(self.server.received), 1)

    def test_a_sessions_events_outlive_the_age_limit(self):
        now = int(time.time())
        key = PrivateKey().secret
        self.link.receiveEvent(
            self.appEvent(splitMessage(b"\x01hello")[0], now, key), now
        )
        session = self.server.received[0][0]
        session["liteclient"] = object()
        late = splitMessage(b"\x01held back by the relay")[0]
        self.link.receiveEvent(self.appEvent(late, now - 1800, key), now)
        self.assertEqual(len(self.server.received), 2)
        self.assertIs(self.server.received[1][0], session)

        stranger_late = splitMessage(b"\x01old")[0]
        self.link.receiveEvent(self.appEvent(stranger_late, now - 301), now)
        self.assertEqual(len(self.server.received), 2)

    def test_only_a_session_is_a_priority_author(self):
        now = int(time.time())
        key = PrivateKey().secret
        event = self.appEvent(splitMessage(b"\x01hello")[0], now, key)
        self.link.receiveEvent(event, now)
        author: str = event["pubkey"]
        self.assertFalse(self.link.client.priorityAuthor(author))
        self.server.received[0][0]["liteclient"] = object()
        self.assertTrue(self.link.client.priorityAuthor(author))
        self.assertFalse(self.link.client.priorityAuthor(PrivateKey().secret.hex()))
        self.assertFalse(self.app.priorityAuthor(author))

    def powInfo(self, count: int) -> list:
        give_up_at = time.time() + 10
        while time.time() < give_up_at:
            with self.relay.mutex:
                found = [e for e in self.relay.events if e["kind"] == POW_INFO_KIND]
            if len(found) >= count:
                return found
            time.sleep(0.05)
        self.fail(f"{count} work required events not published")

    def test_the_work_required_is_published_and_republished(self):
        first = self.powInfo(1)[0]
        self.assertTrue(verifyEvent(first))
        self.assertEqual(first["pubkey"], self.link.pubkey)
        self.assertEqual(getTagValue(first, "d"), POW_INFO_TAG)
        self.assertEqual(getTagValue(first, "pow"), "0")

        self.link.setRequiredPow(MAX_REQUIRED_POW_BITS)
        self.assertEqual(self.link.client.min_incoming_pow, MAX_REQUIRED_POW_BITS)
        second = self.powInfo(2)[1]
        self.assertEqual(getTagValue(second, "pow"), str(MAX_REQUIRED_POW_BITS))
        self.assertGreater(second["created_at"], first["created_at"])
        for bits in (MAX_REQUIRED_POW_BITS + 1, -1, True, "8"):
            with self.assertRaises(ValueError):
                self.link.setRequiredPow(bits)
        with self.assertRaises(ValueError):
            NostrLink(
                self.server, {"relays": [self.relay.url()], "min_incoming_pow": 25}
            )
        self.assertEqual(self.link.requiredPow(), MAX_REQUIRED_POW_BITS)

        now = second["created_at"] + POW_INFO_REPUBLISH_SECONDS
        self.link.sweep(now)
        third = self.powInfo(3)[2]
        self.assertEqual(third["created_at"], now)
        self.assertEqual(getTagValue(third, "pow"), str(MAX_REQUIRED_POW_BITS))

    def test_a_full_table_evicts_the_longest_waiting_stranger(self):
        self.link.max_clients = 2
        now = int(time.time())
        hello = splitMessage(b"\x01hello")[0]
        for n in range(2):
            self.link.receiveEvent(self.appEvent(hello, now + n), now + n)
        first, second = (c for c, _ in self.server.received)

        self.link.receiveEvent(self.appEvent(hello, now + 2), now + 2)
        self.assertEqual(len(self.server.received), 3)
        self.assertIn(first, self.server.left)
        self.assertNotIn(second, self.server.left)
        self.assertEqual(self.link.numClients(), 2)

        for client, _ in self.server.received[1:]:
            client["liteclient"] = object()
        self.link.receiveEvent(self.appEvent(hello, now + 3), now + 3)
        self.assertEqual(len(self.server.received), 3)
        self.assertEqual(self.link.numClients(), 2)

    def test_strangers_hold_no_slots(self):
        now = int(time.time())
        key = PrivateKey().secret
        with self.assertRaises(ValueError):
            self.link.receiveEvent(self.appEvent(b"\x02" * 30, now, key), now)
        self.assertEqual(self.link._assemblers, {})

        first = splitMessage(os.urandom(40000))[0]
        self.link.receiveEvent(self.appEvent(first, now, key), now)
        self.assertEqual(len(self.link._assemblers), 1)
        self.link.sweep(now + PART_TIMEOUT_SECONDS + 2)
        self.assertEqual(self.link._assemblers, {})
        self.link._last_swept = 0

        self.link.handshake_wait_seconds = 1
        self.appSend(b"\x01hello")
        self.assertTrue(waitFor(lambda: len(self.server.received) > 0))
        stranger = self.server.received[0][0]
        self.assertTrue(waitFor(lambda: stranger in self.server.left, 5))

        self.appSend(b"\x01again")
        self.assertTrue(waitFor(lambda: len(self.server.received) > 1))
        session = self.server.received[1][0]
        session["liteclient"] = object()
        time.sleep(2.5)
        self.assertNotIn(session, self.server.left)

    def test_banned_key(self):
        self.server.banned.add(f"nostr:{self.app.pubkey}")
        self.appSend(b"\x01hello")
        self.assertFalse(waitFor(lambda: len(self.server.received) > 0, 1.5))
        self.assertEqual(self.server.clients, [])

    def test_closed_and_idle_clients_leave(self):
        self.appSend(b"\x01hello")
        self.assertTrue(waitFor(lambda: len(self.server.received) > 0))
        client = self.server.received[0][0]
        client["handler"].send_close(reason=b"misb")
        client["handler"].keep_alive = False
        self.assertTrue(waitFor(lambda: client in self.server.left, 3))
        self.assertNotIn(client, self.server.clients)
        self.assertEqual(self.link.numClients(), 0)

        self.link.idle_seconds = 1
        self.appSend(b"\x01again")
        self.assertTrue(waitFor(lambda: len(self.server.received) > 1))
        again = self.server.received[1][0]
        self.assertIsNot(again, client)
        self.assertTrue(waitFor(lambda: again in self.server.left, 5))
        self.assertEqual(self.server.clients, [])

    def test_tags_of_sent_events(self):
        self.appSend(b"\x01hello")
        self.assertTrue(waitFor(lambda: len(self.server.received) > 0))
        self.server.received[0][0]["handler"].send_bytes(b"\x01reply")
        self.assertTrue(
            waitFor(
                lambda: any(
                    e["pubkey"] == self.link.pubkey and e["kind"] == BSX_NOSTR_KIND
                    for e in list(self.relay.events)
                )
            )
        )
        sent = [
            e
            for e in self.relay.events
            if e["pubkey"] == self.link.pubkey and e["kind"] == BSX_NOSTR_KIND
        ][0]
        self.assertEqual(getTagValue(sent, "p"), self.app.pubkey)
        self.assertEqual(getTagValue(sent, "t"), GLUE_TAG)
        self.assertGreater(int(getTagValue(sent, "expiration")), time.time())


if __name__ == "__main__":
    unittest.main()
