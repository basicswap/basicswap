# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import json
import shutil
import tempfile
import unittest
from types import SimpleNamespace

from basicswap.basicswap_util import BidStates
from basicswap.chainparams import Coins
from basicswap.glue.db import GlueClient, GlueSwapOffer, GlueSwapRequest
from basicswap.glue.js_endpoints import js_glue
from basicswap.glue.server import GlueServer, LiteClient, SwapRequestStates
from basicswap.http_server import json_requires_post
from basicswap.util.crypto import hash160
from tests.basicswap.glue.test_handlers import FakeSwapClient

NOW = 1_700_000_000


def rid(i: int) -> bytes:
    return bytes([i]) * 32


def pubkey(i: int) -> bytes:
    return bytes([2]) + bytes([i]) * 32


def pkh(i: int) -> bytes:
    return hash160(pubkey(i))


class TestJsGlue(unittest.TestCase):
    def setUp(self):
        self.datadir = tempfile.mkdtemp(prefix="glue_js_")
        self.sc = FakeSwapClient(self.datadir)
        self.server = GlueServer("127.0.0.1", 0, self.sc)
        self.sc.glue_server = self.server
        self.sc.checkSystemStatus = lambda: None
        self.handler = SimpleNamespace(server=SimpleNamespace(swap_client=self.sc))

        cursor = self.sc.openDB()
        try:
            for i, (state, created) in enumerate(
                (
                    (SwapRequestStates.RECEIVED, NOW - 30),
                    (SwapRequestStates.EXPIRED, NOW - 20),
                    (SwapRequestStates.RECEIVED, NOW - 10),
                ),
                start=1,
            ):
                self.sc.add(
                    GlueSwapRequest(
                        request_id=rid(i),
                        created_at=created,
                        expire_at=created + 600,
                        client_pkh=pkh(i),
                        client="coreswaps-qt" if i == 3 else None,
                        coin_from=int(Coins.BTC),
                        coin_to=int(Coins.LTC),
                        amount_from=100_000 * i,
                        min_amount_to=200_000 * i,
                        request_msg=b"",
                        state=int(state),
                        state_time=created,
                    ),
                    cursor,
                )
            for i, (request_id, in_progress) in enumerate(
                ((rid(1), 1), (rid(1), 0), (rid(3), 1)), start=1
            ):
                self.sc.add(
                    GlueSwapOffer(
                        bid_id=bytes([0x10 + i]) * 32,
                        request_id=request_id,
                        created_at=NOW - i,
                        expire_at=NOW + 600,
                        coin_from=int(Coins.BTC),
                        coin_to=int(Coins.LTC),
                        amount_from=100_000,
                        amount_to=200_000,
                        in_progress=in_progress,
                        was_sent=False,
                        was_received=True,
                        protocol_version=1,
                        state=int(BidStates.BID_RECEIVED),
                        state_time=NOW,
                    ),
                    cursor,
                )
            for i in (1, 2):
                self.sc.add(
                    GlueClient(
                        client_pkh=pkh(i),
                        client_pubkey=pubkey(i),
                        created_at=NOW - 100,
                        last_seen_at=NOW,
                        client_protocol_version=1,
                        misbehaving=0,
                        banned_until=0,
                    ),
                    cursor,
                )
        finally:
            self.sc.closeDB(cursor)

        self.server.clients.append({"liteclient": LiteClient(1, pubkey(1), 1)})

    def tearDown(self):
        self.server.server_close()
        shutil.rmtree(self.datadir, ignore_errors=True)

    def call(self, path: str, post: dict = None) -> dict:
        url_split = ("/json/glue/" + path).split("/")
        post_string = "" if post is None else json.dumps(post)
        return json.loads(js_glue(self.handler, url_split, post_string, True))

    def test_getinfo_counts(self):
        rv = self.call("getinfo")
        self.assertEqual(rv["clients"], {"connected": 1, "known": 2})
        self.assertEqual(rv["swaps"], {"total": 3, "in_progress": 2, "failed": 0})
        self.assertEqual(
            rv["requests"], {"total": 3, "received": 2, "expired": 1, "revoked": 0}
        )

    def test_requests_newest_first_with_filters(self):
        requests = self.call("requests")["requests"]
        self.assertEqual(
            [r["request_id"] for r in requests],
            [rid(3).hex(), rid(2).hex(), rid(1).hex()],
        )
        first = requests[0]
        self.assertEqual(first["state"], "RECEIVED")
        self.assertEqual(first["created_at"], NOW - 10)
        self.assertEqual(first["expire_at"], NOW + 590)
        self.assertEqual(first["client_pkh"], pkh(3).hex())
        self.assertEqual(first["coin_from"], "Bitcoin")
        self.assertEqual(first["coin_to"], "Litecoin")
        self.assertEqual(first["amount_from"], "0.00300000")
        self.assertEqual(first["min_amount_to"], "0.00600000")

        received = self.call("requests", {"state": int(SwapRequestStates.RECEIVED)})[
            "requests"
        ]
        self.assertEqual(
            [r["request_id"] for r in received], [rid(3).hex(), rid(1).hex()]
        )

        page = self.call("requests", {"limit": 1, "offset": 1, "sort_dir": "asc"})[
            "requests"
        ]
        self.assertEqual([r["request_id"] for r in page], [rid(2).hex()])

    def test_request_by_id(self):
        rv = self.call("request/" + rid(1).hex())
        self.assertEqual(rv["request_id"], rid(1).hex())
        self.assertEqual(rv["state"], "RECEIVED")
        self.assertEqual(rv["client_pkh"], pkh(1).hex())
        self.assertEqual(
            rv["swaps"], [(bytes([0x11]) * 32).hex(), (bytes([0x12]) * 32).hex()]
        )

        by_post = self.call("request", {"request_id": rid(3).hex()})
        self.assertEqual(by_post["swaps"], [(bytes([0x13]) * 32).hex()])

        self.assertEqual(
            self.call("request/" + rid(9).hex()), {"error": "Request not found"}
        )
        self.assertEqual(self.call("request/zz"), {"error": "Invalid request_id"})
        self.assertEqual(self.call("request"), {"error": "Invalid request_id"})

    def test_swaps_and_requests_name_their_client_app(self):
        self.assertEqual(
            {s["swap_id"]: s["client"] for s in self.call("swaps")["swaps"]},
            {
                (bytes([0x11]) * 32).hex(): None,
                (bytes([0x12]) * 32).hex(): None,
                (bytes([0x13]) * 32).hex(): "coreswaps-qt",
            },
        )
        self.assertEqual(
            {r["request_id"]: r["client"] for r in self.call("requests")["requests"]},
            {rid(1).hex(): None, rid(2).hex(): None, rid(3).hex(): "coreswaps-qt"},
        )

    def test_new_commands_are_get(self):
        for cmd in ("getinfo", "requests", "request"):
            self.assertFalse(json_requires_post(["", "json", "glue", cmd]), cmd)


if __name__ == "__main__":
    unittest.main()
