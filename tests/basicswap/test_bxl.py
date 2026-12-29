#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import gzip
import logging
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import basicswap.bin.prepare as prepare
from basicswap.chainparams import (
    Coins,
    chainparams,
    electrum_coins,
    electrum_only_coins,
    scriptless_coins,
)
from basicswap.interface.bxl.bxl import BXLInterface
from basicswap.interface.bxl.core import prepare_module as bxl_prepare
from basicswap.interface.bxl.difficulty import RANDOMX_VERSION, HeaderRules
from basicswap.interface.electrum_blockchain import (
    CHUNK_SIZE,
    Blockchain,
    BlockchainManager,
    HeaderNet,
    InvalidHeader,
    MissingHeader,
    hash_header,
    serialize_header,
)
from basicswap.interface.prepare_util import PrepareContext

# Timestamp, bits and version of 11500 headers: 8317 from BXL mainnet and 3183 synthetic.
# BXL v1.5.3's required_bits_of verifies the first 10300 records from height 1 and generates
# the last 1200. There are 269 RandomX headers, starting at height 10100 or later.
DATA = Path(__file__).parent / "data" / "bxl_difficulty.bin.gz"

SHA_VERSION = 0x20000000


def load_headers() -> list:
    raw = gzip.decompress(DATA.read_bytes())
    return [
        {
            "timestamp": t,
            "bits": b,
            "block_height": i,
            "version": v,
            "prev_block_hash": "00" * 32,
            "merkle_root": "00" * 32,
            "nonce": 0,
        }
        for i, (t, b, v) in enumerate(struct.iter_unpack("<III", raw))
    ]


class TestBXLDifficulty(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.headers = load_headers()
        cls.rules = HeaderRules()

    def before(self, height: int):
        """The chain as known when the header at height arrives."""
        return lambda h: self.headers[h] if 0 <= h < height else None

    def check(self, header: dict, now: int):
        height = header["block_height"]
        self.rules.check_context(header, self.before(height), now)

    def with_bits(self, h: int, **changes) -> dict:
        header = dict(self.headers[h], **changes)
        header["bits"] = self.rules.next_bits(
            self.before(h), h, header["timestamp"], self.rules.is_randomx(header)
        )
        return header

    def test_bits_match_node(self):
        self.assertEqual(len(self.headers), 11500)
        num_randomx = 0
        for h in range(1, len(self.headers)):
            header = self.headers[h]
            randomx = self.rules.is_randomx(header)
            num_randomx += randomx
            got = self.rules.next_bits(self.before(h), h, header["timestamp"], randomx)
            self.assertEqual(got, header["bits"], f"height {h}")
        self.assertEqual(num_randomx, 269)

    def test_wrong_bits_refused(self):
        for h in (50, 2099, 2100, 9999, 10000, 10001, 10101, 11499):
            now = self.headers[h]["timestamp"]
            self.check(self.headers[h], now)
            bad = dict(self.headers[h], bits=self.headers[h]["bits"] + 1)
            with self.assertRaises(InvalidHeader):
                self.check(bad, now)

    def test_eased_sha_limit(self):
        old_limit = 0x1A01AD7D
        new_limit = 0x1B00A7C5
        for height, limit in ((10299, old_limit), (10300, new_limit)):
            late = self.headers[height - 1]["timestamp"] + 100000
            header = self.with_bits(height, timestamp=late, version=SHA_VERSION)
            self.assertEqual(self.rules.sha_limit_bits(height), limit)
            self.assertEqual(header["bits"], limit)
            self.check(header, late)
        with self.assertRaisesRegex(InvalidHeader, "bits mismatch"):
            self.check(dict(header, bits=old_limit), late)

    def test_future_time_refused(self):
        # A late header gets an easier target, a server must not be able to pick its date.
        late = self.headers[8999]["timestamp"] + 100000
        easy = self.with_bits(9000, timestamp=late)
        self.check(easy, late - 120)
        with self.assertRaises(InvalidHeader):
            self.check(easy, late - 121)

    def test_time_before_parent_refused(self):
        t = self.headers[8999]["timestamp"]
        with self.assertRaises(InvalidHeader):
            self.check(self.with_bits(9000, timestamp=t), t)
        self.check(self.with_bits(9000, timestamp=t + 1), t)

    def test_unknown_version_refused(self):
        now = self.headers[11499]["timestamp"]
        for h, version in (
            (9000, 0x40000000),
            (10200, 0x20000100),
            (10200, 0x20000300),
        ):
            with self.assertRaises(InvalidHeader):
                self.check(dict(self.headers[h], version=version), now)
        # Version rolling bits don't select an algorithm
        self.assertFalse(
            self.rules.is_randomx({"version": 0x3FFFE000, "block_height": 10200})
        )
        self.assertFalse(
            self.rules.is_randomx({"version": 0x20000200, "block_height": 10099})
        )
        self.assertTrue(
            self.rules.is_randomx({"version": 0x3FFFE200, "block_height": 10100})
        )

    def test_two_randomx_in_a_row_refused(self):
        h = next(
            i for i in range(10100, 11499) if self.rules.is_randomx(self.headers[i])
        )
        now = self.headers[h + 1]["timestamp"]
        with self.assertRaises(InvalidHeader):
            self.check(dict(self.headers[h + 1], version=RANDOMX_VERSION), now)

    def test_randomx_has_no_work(self):
        self.assertEqual(self.rules.header_work(self.headers[10101]), 0)
        self.assertGreater(self.rules.header_work(self.headers[10102]), 2**55)

    def test_missing_history(self):
        with self.assertRaises(MissingHeader):
            self.rules.next_bits(lambda height: None, 3000, 1, False)


class TestBXLChain(unittest.TestCase):
    """Real proof of work, on a chain easy enough for this test to mine."""

    LIMIT = 0x207FFFFF

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.now = 1800000000
        self.rules = HeaderRules(
            pow_limit_bits=self.LIMIT,
            start_bits=self.LIMIT,
            asert_height=70,
            hard_height=80,
            hard_limit_bits=0x1F7FFFFF,
            eased_height=None,
            randomx_height=90,
            randomx_limit_bits=self.LIMIT,
            known_hashes={},
            clock=lambda: self.now,
        )
        self.genesis = self.mine([], 0)
        self.main = [self.genesis]

    def mine(self, chain: list, tag: int, randomx: bool = False) -> dict:
        height = len(chain)
        header = {
            "version": RANDOMX_VERSION if randomx else SHA_VERSION,
            "prev_block_hash": hash_header(chain[-1]) if chain else "00" * 32,
            "merkle_root": f"{tag:064x}",
            "timestamp": chain[-1]["timestamp"] + 60 if chain else self.now - 10**6,
            "bits": self.LIMIT,
            "nonce": 0,
            "block_height": height,
        }
        if chain:
            header["bits"] = self.rules.next_bits(
                lambda h: chain[h], height, header["timestamp"], randomx
            )
        target = Blockchain.bits_to_target(header["bits"])
        # The RandomX proof isn't checked: leave one the SHA256d check would refuse
        while (int(hash_header(header), 16) <= target) == randomx:
            header["nonce"] += 1
        return header

    def extend(self, chain: list, kinds: str, tag: int = 1) -> list:
        chain = list(chain)
        for k in kinds:
            chain.append(self.mine(chain, tag, k == "R"))
        return chain

    def manager(self) -> BlockchainManager:
        net = HeaderNet(
            genesis=hash_header(self.genesis),
            checkpoints=[],
            testnet=False,
            max_target=0,
            first_target=0,
            target_timespan=0,
            rules=self.rules,
        )
        return BlockchainManager(
            headers_dir=Path(self.tmp.name), net=net, log=logging.getLogger("test_bxl")
        )

    def connect(self, mgr, chain: list) -> bool:
        data = b"".join(serialize_header(h) for h in chain)
        return mgr.get_best_chain().connect_chunk(0, data)

    def tip(self, mgr) -> str:
        return hash_header(mgr.get_best_chain().header_at_tip())

    def follow(self, mgr, chain: list, start: int):
        for h in chain[start:]:
            found = mgr.check_header(h)
            if found:
                continue
            b = mgr.can_connect(h)
            if b:
                b.save_header(h)
                continue
            parents = [
                b
                for b in mgr.blockchains.values()
                if b.can_connect(h, check_height=False)
            ]
            self.assertTrue(parents, "header refused")
            parents[0].fork(h)

    def test_chunk_and_single_headers(self):
        chain = self.extend(self.main, "S" * 92 + "RSRSSR")
        mgr = self.manager()
        self.assertTrue(self.connect(mgr, chain))
        self.assertEqual(self.tip(mgr), hash_header(chain[-1]))
        more = self.extend(chain, "SRS")
        self.follow(mgr, more, len(chain))
        self.assertEqual(self.tip(mgr), hash_header(more[-1]))
        # Read back from disk
        self.assertEqual(self.tip(self.manager()), hash_header(more[-1]))

    def test_bad_work_refused(self):
        chain = self.extend(self.main, "S" * 85)
        bad = dict(chain[-1])
        target = Blockchain.bits_to_target(bad["bits"])
        while int(hash_header(bad), 16) <= target:
            bad["nonce"] += 1
        mgr = self.manager()
        self.assertFalse(self.connect(mgr, chain[:-1] + [bad]))
        self.assertTrue(self.connect(mgr, chain[:-1]))
        self.assertFalse(mgr.can_connect(bad))
        self.assertTrue(mgr.can_connect(chain[-1]))

    def test_randomx_blocks_never_win_a_fork(self):
        base = self.extend(self.main, "S" * 92)
        ours = self.extend(base, "SS", 1)
        theirs = self.extend(base, "SRSR", 2)  # Longer, same work
        mgr = self.manager()
        self.assertTrue(self.connect(mgr, ours))
        self.follow(mgr, theirs, len(base))
        self.assertEqual(self.tip(mgr), hash_header(ours[-1]))
        theirs = self.extend(theirs, "S", 2)
        self.follow(mgr, theirs, len(theirs) - 1)
        self.assertEqual(self.tip(mgr), hash_header(theirs[-1]))
        # And back, by a chain with fewer blocks and more work
        ours = self.extend(ours, "SS", 1)
        self.assertLess(len(ours), len(theirs))
        self.follow(mgr, ours, len(base))
        self.assertEqual(self.tip(mgr), hash_header(ours[-1]))

    def test_known_hash(self):
        chain = self.extend(self.main, "S" * 20)
        self.rules.known_hashes = {10: hash_header(chain[10])}
        other = self.extend(self.main, "S" * 20, 2)
        mgr = self.manager()
        self.assertFalse(self.connect(mgr, other))
        self.assertTrue(self.connect(mgr, chain))


class TestBXLInterface(unittest.TestCase):
    def interface(self, network: str) -> BXLInterface:
        settings = {
            "rpcport": 0,
            "rpcauth": "none",
            "blocks_confirmed": 30,
            "conf_target": 1,
            "use_segwit": True,
            "connection_type": "electrum",
        }
        swap_client = SimpleNamespace(
            settings={},
            log=logging.getLogger("test_bxl"),
            getChainClientSettings=lambda coin: settings,
            getBaseAltruistic=lambda: True,
        )
        return BXLInterface(settings, network, swap_client)

    def test_registration(self):
        params = chainparams[Coins.BXL]
        self.assertEqual(params["ticker"], "BXL")
        self.assertIn(Coins.BXL, electrum_coins)
        # The time locked script is on the other coin: BXL doesn't relay time based CSV
        self.assertIn(Coins.BXL, scriptless_coins)
        self.assertEqual(params["mainnet"]["hrp"], "bxl")

    def test_addresses(self):
        ci = self.interface("mainnet")
        pkh = bytes.fromhex("5b71d45f4a0ca8a5a5bdc85cfa7e6ee1e4a5d5cc")
        addr = ci.encodeSegwitAddress(pkh)
        self.assertTrue(addr.startswith("bxl1q"))
        self.assertEqual(ci.decodeAddress(addr), pkh)
        self.assertTrue(ci.pkh_to_address(pkh).startswith("N"))

    def test_mainnet_genesis(self):
        header = {
            "version": 0x20000000,
            "prev_block_hash": "00" * 32,
            "merkle_root": "0fd032f1886ecde96b8445b13c091f4dc1a1dab9a24440c285abd165aba6f858",
            "timestamp": 1797938362,
            "bits": 0x1D00FFFF,
            "nonce": 2161818382,
        }
        self.assertEqual(
            hash_header(header), chainparams[Coins.BXL]["mainnet"]["genesis_hash"]
        )

    def test_header_net(self):
        net = self.interface("mainnet")._electrumHeaderNet()
        self.assertIsNotNone(net.rules)
        self.assertFalse(net.TESTNET)
        self.assertEqual(net.CHECKPOINTS, [])
        self.assertLess(max(net.rules.known_hashes), CHUNK_SIZE * 5)
        self.assertEqual(net.rules.sha_limit_bits(10300), 0x1B00A7C5)
        regtest = self.interface("regtest")._electrumHeaderNet()
        self.assertEqual(regtest.rules.sha_limit_bits(10300), 0x1A01AD7D)


class TestCoinId(unittest.TestCase):
    def test_not_a_low_number(self):
        """Another coin is already offered as 22 on the live network."""
        self.assertEqual(int(Coins.BXL), chainparams[Coins.BXL]["mainnet"]["bip44"])


class TestBXLPrepare(unittest.TestCase):
    def test_electrum_only(self):
        self.assertIn(Coins.BXL, electrum_only_coins)
        with tempfile.TemporaryDirectory() as d:
            ctx = PrepareContext(
                data_dir=d,
                bin_dir=d,
                port_offset=0,
                should_manage_daemon=lambda ticker: True,
            )
            config = bxl_prepare.getConfigSegment(ctx)
            self.assertEqual(config["connection_type"], "electrum")
            self.assertFalse(config["manage_daemon"])
            self.assertEqual(config["blocks_confirmed"], 30)
            settings = {"chainclients": {"bdlxs": config}}
            # Nothing to download, no core config file
            prepare.prepareCore("bdlxs", settings, {})
            prepare.prepareDataDir(
                "bdlxs", settings, "mainnet", None, {"prepare_ctx": ctx}
            )
            self.assertEqual(os.listdir(d), [])

    def test_full_node_mode_refused(self):
        args = ["basicswap-prepare", "--bxl-mode=rpc"]
        with patch.object(sys, "argv", args), self.assertRaises(SystemExit) as e:
            prepare.main()
        self.assertEqual(e.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
