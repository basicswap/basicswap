# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import hashlib
import shutil
import tempfile
import threading
import unittest
from unittest import mock

from basicswap.chainparams import Coins
from basicswap.glue.db import GlueHeaderMerkle
import basicswap.glue.server as glue_server_module
from basicswap.glue.header_merkle import (
    HeaderMerkleCache,
    MerkleFrontier,
    RecentLeaves,
    merkle_root,
)
from basicswap.glue.messages_npb import HeaderRoot, HeaderRootRequest, MessageTypes
from basicswap.glue.server import (
    GlueServer,
    GlueServerModes,
    LiteClient,
    LiteClientStates,
)
from tests.basicswap.glue.test_handlers import FakeSwapClient, Leader, StubHandler


def reference_root(hashes: list[bytes]) -> bytes:
    def dsha(data: bytes) -> bytes:
        return hashlib.sha256(hashlib.sha256(data).digest()).digest()

    layer = list(hashes)
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        layer = [dsha(layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
    return layer[0]


def leaf(i: int) -> bytes:
    return hashlib.sha256(i.to_bytes(4, "little")).digest()


LEAVES = [leaf(i) for i in range(300)]


def block_time(height: int) -> int:
    return 1789774000 + 5 * height


def source(start: int, count: int) -> list[bytes]:
    return LEAVES[start : start + count]


class StubPart:
    def coin_type(self):
        return Coins.PART

    def getBlockHashes(self, start: int, count: int) -> list[bytes]:
        return source(start, count)

    def getBestBlockHash(self) -> str:
        return "00" * 32

    def getBlockHeader(self, block_hash: str) -> dict:
        return {"height": 299}

    def getBlockHeaderFromHeight(self, height: int) -> dict:
        return {"height": height, "time": block_time(height)}

    def getStakeModifier(self, height: int) -> bytes:
        return leaf(1000 + height)


class TestHeaderMerkle(unittest.TestCase):
    def test_root_matches_reference(self):
        for n in range(1, 70):
            self.assertEqual(merkle_root(LEAVES[:n]), reference_root(LEAVES[:n]), n)

    def test_frontier_root_matches_reference_at_every_length(self):
        frontier = MerkleFrontier()
        for n in range(1, 301):
            frontier.append(LEAVES[n - 1])
            self.assertEqual(frontier.length, n)
            self.assertEqual(frontier.root(), reference_root(LEAVES[:n]), n)
            self.assertEqual(len(frontier.nodes()), bin(n).count("1"), n)

    def test_frontier_wire_round_trip(self):
        frontier = MerkleFrontier()
        for node in LEAVES[:77]:
            frontier.append(node)
        restored = MerkleFrontier(frontier.length, frontier.nodes())
        self.assertEqual(restored.pending, frontier.pending)
        self.assertEqual(restored.root(), reference_root(LEAVES[:77]))
        restored.append(LEAVES[77])
        self.assertEqual(restored.root(), reference_root(LEAVES[:78]))
        with self.assertRaises(ValueError):
            MerkleFrontier(4, frontier.nodes())

    def test_cache_frontier_matches_reference(self):
        cache = HeaderMerkleCache(source, depth_higher=3)
        for n in (1, 7, 8, 9, 15, 16, 17, 64, 65, 100, 255, 256, 257, 300):
            frontier = cache.frontier(n)
            self.assertEqual(frontier.length, n)
            self.assertEqual(frontier.root(), reference_root(LEAVES[:n]), n)
            self.assertEqual(cache.root(n), reference_root(LEAVES[:n]), n)
        self.assertEqual(cache.length, 300)
        self.assertEqual(len(cache.level), 38)
        for n in (5, 8, 9, 200):
            self.assertEqual(cache.root(n), reference_root(LEAVES[:n]), n)

    def test_cache_at_default_depth(self):
        cache = HeaderMerkleCache(source)
        for n in (1, 2, 41, 300):
            self.assertEqual(cache.root(n), reference_root(LEAVES[:n]), n)

    def test_recent_leaves_give_the_same_frontiers(self):
        cache = HeaderMerkleCache(source, depth_higher=3)
        cache.extend_to(300)
        calls = []

        def counted(start: int, count: int) -> list[bytes]:
            calls.append(count)
            return source(start, count)

        recent = RecentLeaves(counted, 3)
        fetched = {}
        for n in (1, 5, 7, 8, 9, 15, 13, 16, 17, 23, 30, 50, 46, 41, 299, 300, 297, 20):
            calls.clear()
            self.assertEqual(
                cache.frontier(n, recent.get).root(), reference_root(LEAVES[:n]), n
            )
            fetched[n] = sum(calls)
        self.assertLessEqual(fetched[299], 3 * 8 + 1)
        self.assertLessEqual(len(recent.leaves), 3 * 8)
        for n in (298, 290, 284):
            calls.clear()
            self.assertEqual(
                cache.frontier(n, recent.get).root(), reference_root(LEAVES[:n]), n
            )
            self.assertEqual(calls, [1], n)

        growing = RecentLeaves(source, 3)
        for n in (2, 10, 18, 26, 34):
            self.assertEqual(
                cache.frontier(n, growing.get).root(), reference_root(LEAVES[:n]), n
            )
        self.assertEqual((growing.start, len(growing.leaves)), (16, 18))

    def test_recent_leaves_follow_a_reorg(self):
        chain = list(LEAVES)
        cache = HeaderMerkleCache(lambda s, c: chain[s : s + c], depth_higher=3)
        cache.extend_to(296)
        recent = RecentLeaves(lambda s, c: chain[s : s + c], 3)
        self.assertEqual(
            cache.frontier(299, recent.get).root(), reference_root(chain[:299])
        )
        chain[297:] = [leaf(5000 + i) for i in range(3)]
        self.assertEqual(
            cache.frontier(300, recent.get).root(), reference_root(chain[:300])
        )
        self.assertEqual(
            cache.frontier(299, recent.get).root(), reference_root(chain[:299])
        )

    def test_truncate_then_extend(self):
        cache = HeaderMerkleCache(source, depth_higher=3)
        cache.extend_to(300)
        cache.truncate(100)
        self.assertEqual(cache.length, 96)
        self.assertEqual(cache.root(120), reference_root(LEAVES[:120]))


class TestHeaderMerkleStore(unittest.TestCase):
    def setUp(self):
        self.datadir = tempfile.mkdtemp(prefix="glue_header_merkle_")
        self.sc = FakeSwapClient(self.datadir)
        self.server = GlueServer("127.0.0.1", 0, self.sc)
        self.server._mode = GlueServerModes.TEST

    def tearDown(self):
        self.server.server_close()
        shutil.rmtree(self.datadir, ignore_errors=True)

    def stored(self):
        cursor = self.sc.openDB()
        try:
            return self.sc.queryOne(
                GlueHeaderMerkle, cursor, {"coin_type": int(Coins.PART)}
            )
        finally:
            self.sc.closeDB(cursor)

    def reorgingPart(self):
        chain = list(LEAVES)

        class ReorgingPart(StubPart):
            def coin_name(self) -> str:
                return "Particl"

            def getBlockHashes(self, start: int, count: int) -> list[bytes]:
                return chain[start : start + count]

        return chain, ReorgingPart()

    def test_a_deep_reorg_rebuilds_the_stale_segments(self):
        chain, stub = self.reorgingPart()
        self.server.header_merkle[Coins.PART] = HeaderMerkleCache(
            stub.getBlockHashes, depth_higher=3
        )
        self.server.extendHeaderMerkleCache(stub, 290)
        chain[100:] = [leaf(5000 + i) for i in range(200)]
        cache = self.server.checkHeaderMerkleCache(stub)
        self.assertEqual(cache.length, 290)
        self.assertEqual(cache.root(290), reference_root(chain[:290]))
        self.assertIs(self.server.header_merkle[Coins.PART], cache)
        self.assertEqual(self.stored().level, b"".join(cache.level))

    def test_a_shallow_reorg_keeps_the_full_segments(self):
        chain, stub = self.reorgingPart()
        self.server.header_merkle[Coins.PART] = HeaderMerkleCache(
            stub.getBlockHashes, depth_higher=3
        )
        before = self.server.extendHeaderMerkleCache(stub, 290)
        self.assertIs(self.server.checkHeaderMerkleCache(stub), before)
        chain[289:] = [leaf(5000 + i) for i in range(11)]
        cache = self.server.checkHeaderMerkleCache(stub)
        self.assertEqual(cache.level[:36], before.level[:36])
        self.assertEqual(cache.root(290), reference_root(chain[:290]))

    def test_a_cache_loaded_from_the_db_is_checked(self):
        chain, stub = self.reorgingPart()
        self.server.header_merkle[Coins.PART] = HeaderMerkleCache(
            stub.getBlockHashes, depth_higher=3
        )
        self.server.extendHeaderMerkleCache(stub, 290)
        self.server.server_close()
        chain[50:] = [leaf(6000 + i) for i in range(250)]
        self.server = GlueServer("127.0.0.1", 0, self.sc)
        self.server._mode = GlueServerModes.TEST
        cache = self.server.checkHeaderMerkleCache(stub)
        self.assertEqual(cache.root(290), reference_root(chain[:290]))

    def test_cache_persists_across_servers(self):
        stub = StubPart()
        self.server.header_merkle[Coins.PART] = HeaderMerkleCache(
            stub.getBlockHashes, depth_higher=3
        )
        frontier = self.server.headerMerkleFrontier(stub, 40)
        self.assertEqual(frontier.root(), reference_root(LEAVES[:41]))
        row = self.stored()
        self.assertEqual(row.depth_higher, 3)
        self.assertEqual(row.length, 41)
        self.assertEqual(
            len(row.level), 32 * len(self.server.header_merkle[Coins.PART].level)
        )

        again = GlueServer("127.0.0.1", 0, self.sc)
        try:
            self.assertEqual(again.headerMerkleCache(stub).length, 41)
            self.assertEqual(
                again.headerMerkleFrontier(stub, 59).root(), reference_root(LEAVES[:60])
            )
            self.assertEqual(self.stored().length, 60)
        finally:
            again.server_close()

    def test_build_reaches_anchor_in_chunks(self):
        stub = StubPart()
        self.sc.coin_interfaces[Coins.PART] = stub
        self.sc.delay_event = threading.Event()
        with mock.patch("basicswap.glue.server.HEADER_MERKLE_BUILD_CHUNK", 64):
            self.server.buildHeaderMerkleCaches()
        self.assertTrue(self.server.header_merkle_ready.is_set())
        self.assertEqual(self.stored().length, 289)
        self.assertEqual(
            self.server.headerMerkleFrontier(stub, 288).root(),
            reference_root(LEAVES[:289]),
        )

    def test_a_second_frontier_in_the_segment_fetches_one_hash(self):
        calls = []

        class CountingPart(StubPart):
            def getBlockHashes(self, start: int, count: int) -> list[bytes]:
                calls.append(count)
                return source(start, count)

        stub = CountingPart()
        self.server.header_merkle[Coins.PART] = HeaderMerkleCache(
            stub.getBlockHashes, depth_higher=3
        )
        self.server.headerMerkleFrontier(stub, 286)
        calls.clear()
        frontier = self.server.headerMerkleFrontier(stub, 285)
        self.assertEqual(frontier.root(), reference_root(LEAVES[:286]))
        self.assertEqual(calls, [1])

    def test_lock_not_held_during_rpc_or_store(self):
        lock = self.server.header_merkle_lock
        held_during = []

        class LockCheckingPart(StubPart):
            def getBlockHashes(self, start: int, count: int) -> list[bytes]:
                held_during.append(("rpc", lock.locked()))
                return source(start, count)

        store = self.server.storeHeaderMerkleCache

        def checked_store(ci, cache):
            held_during.append(("store", lock.locked()))
            store(ci, cache)

        stub = LockCheckingPart()
        self.sc.coin_interfaces[Coins.PART] = stub
        self.sc.delay_event = threading.Event()
        with (
            mock.patch("basicswap.glue.server.HEADER_MERKLE_BUILD_CHUNK", 64),
            mock.patch.object(self.server, "storeHeaderMerkleCache", checked_store),
        ):
            self.server.buildHeaderMerkleCaches()
            frontier = self.server.headerMerkleFrontier(stub, 295)

        self.assertEqual(frontier.root(), reference_root(LEAVES[:296]))
        self.assertEqual(self.stored().length, 296)
        self.assertIn(("rpc", False), held_during)
        self.assertIn(("store", False), held_during)
        self.assertNotIn(("rpc", True), held_during)
        self.assertNotIn(("store", True), held_during)

    def test_concurrent_extensions_publish_the_longest(self):
        stub = StubPart()
        self.server.header_merkle[Coins.PART] = HeaderMerkleCache(
            stub.getBlockHashes, depth_higher=3
        )
        self.server.headerMerkleFrontier(stub, 200)
        self.server.headerMerkleFrontier(stub, 100)
        self.assertEqual(self.server.headerMerkleCache(stub).length, 201)
        self.assertEqual(self.stored().length, 201)
        self.assertEqual(
            self.server.headerMerkleFrontier(stub, 100).root(),
            reference_root(LEAVES[:101]),
        )


class TestHeaderRootRequest(unittest.TestCase):
    def setUp(self):
        self.datadir = tempfile.mkdtemp(prefix="glue_header_root_")
        self.sc = FakeSwapClient(self.datadir)
        self.sc.coin_interfaces[Coins.PART] = StubPart()
        self.server = GlueServer("127.0.0.1", 0, self.sc)
        self.server._mode = GlueServerModes.TEST
        self.server.header_merkle[Coins.PART] = HeaderMerkleCache(
            source, depth_higher=3
        )
        self.server.header_merkle_ready.set()
        self.leader = Leader(self.sc, b"header root")
        liteclient = LiteClient(1, self.leader.client_pubkey, 1)
        liteclient.state = LiteClientStates.INITIALISED
        liteclient.coins = [Coins.PART, Coins.LTC]
        self.client = {
            "id": 1,
            "handler": StubHandler(),
            "address": ("127.0.0.1", 1),
            "remote_addr": "127.0.0.1",
            "liteclient": liteclient,
        }

    def tearDown(self):
        self.server.server_close()
        shutil.rmtree(self.datadir, ignore_errors=True)

    def request(self, coin_id: int, height: int) -> None:
        msg = HeaderRootRequest(init_all=False)
        msg.coin_id = coin_id
        msg.height = height
        self.server.processHeaderRootRequest(
            self.client,
            {
                "msgid": "11" * 28,
                "hex": bytes((MessageTypes.GLUE_HEADER_ROOT_REQUEST,)).hex()
                + msg.to_bytes().hex(),
            },
        )
        self.server.drainClientQueue(self.client)

    def address_score(self) -> int:
        return self.server._address_misbehaviour_scores.get("127.0.0.1", (0, 0))[0]

    def test_messages_round_trip(self):
        request = HeaderRootRequest(init_all=False)
        request.coin_id = int(Coins.PART)
        request.height = 40
        decoded = HeaderRootRequest(init_all=False)
        decoded.from_bytes(request.to_bytes())
        self.assertEqual((decoded.coin_id, decoded.height), (int(Coins.PART), 40))

        root = HeaderRoot(init_all=False)
        root.coin_id = int(Coins.PART)
        root.height = 40
        root.stake_modifier = leaf(1)
        root.frontier = leaf(2) + leaf(3)
        root.parent_time = block_time(39)
        decoded = HeaderRoot(init_all=False)
        decoded.from_bytes(root.to_bytes())
        self.assertEqual(decoded.height, 40)
        self.assertEqual(decoded.stake_modifier, leaf(1))
        self.assertEqual(decoded.frontier, leaf(2) + leaf(3))
        self.assertEqual(decoded.parent_time, block_time(39))

    def test_reply_carries_modifier_and_frontier(self):
        self.request(int(Coins.PART), 40)

        self.assertEqual(len(self.client["handler"].sent), 1)
        msg_type, payload = self.leader.decrypt(self.client["handler"].sent[0])
        self.assertEqual(msg_type, MessageTypes.GLUE_HEADER_ROOT)
        reply = HeaderRoot(init_all=False)
        reply.from_bytes(payload)
        self.assertEqual(reply.coin_id, int(Coins.PART))
        self.assertEqual(reply.height, 40)
        self.assertEqual(reply.stake_modifier, leaf(1040))
        self.assertEqual(reply.parent_time, block_time(39))
        nodes = [reply.frontier[i : i + 32] for i in range(0, len(reply.frontier), 32)]
        self.assertEqual(len(nodes), bin(41).count("1"))
        self.assertEqual(MerkleFrontier(41, nodes).root(), reference_root(LEAVES[:41]))
        self.assertEqual(self.address_score(), 0)

    def test_height_above_anchor_is_refused(self):
        self.request(int(Coins.PART), 289)
        self.assertEqual(self.client["handler"].sent, [])
        self.assertEqual(self.address_score(), 10)

    def test_other_coin_is_refused(self):
        self.request(int(Coins.LTC), 40)
        self.assertEqual(self.client["handler"].sent, [])
        self.assertEqual(self.address_score(), 10)

    def test_cache_failure_drops_request(self):
        with mock.patch.object(
            self.server, "headerMerkleFrontier", side_effect=RuntimeError("rpc down")
        ):
            self.request(int(Coins.PART), 40)
        self.assertEqual(self.client["handler"].sent, [])
        self.assertEqual(self.address_score(), 0)
        self.request(int(Coins.PART), 40)
        self.assertEqual(len(self.client["handler"].sent), 1)

    def test_an_old_height_is_dropped_unscored(self):
        with mock.patch.object(glue_server_module, "HEADER_ROOT_MAX_AGE", 100):
            self.request(int(Coins.PART), 100)
            self.assertEqual(self.client["handler"].sent, [])
            self.request(int(Coins.PART), 200)
        self.assertEqual(len(self.client["handler"].sent), 1)
        self.assertEqual(self.address_score(), 0)

    def test_request_before_build_is_dropped(self):
        self.server.header_merkle_ready.clear()
        self.request(int(Coins.PART), 40)
        self.assertEqual(self.client["handler"].sent, [])
        self.assertEqual(self.address_score(), 0)


if __name__ == "__main__":
    unittest.main()
