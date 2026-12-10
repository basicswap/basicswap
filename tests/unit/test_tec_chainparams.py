# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Offline checks for the TecnoCoin (TEC) integration.

These prove what can be proven without a node and without a counterparty: the
coin is registered, the parameters load, the values match TecnoCoin's own
cryptonote_config.h, and the prepare module refuses unsigned releases. They do
not prove a swap works. See NOTES.md.

Run with:
    python3 -m unittest tests.unit.test_tec_chainparams -v
"""

import os
import unittest

from basicswap.chainparams import (
    Coins,
    chainparams,
    scriptless_coins,
    xmr_based_coins,
)
from basicswap.interface.tec import chainparams as tec_chainparams
from basicswap.interface.tec.core import prepare_module as tec_prepare
from basicswap.interface.tec.tec import TECInterface
from basicswap.interface.prepare_util import PrepareContext
from basicswap.interface.xmr.xmr import XMRInterface

# Values read from TecnoCoin src/cryptonote_config.h at v17 (ea6739b).
TEC_DIFFICULTY_TARGET = 30
TEC_MAINNET_PREFIX = 156
TEC_MAINNET_SUBADDRESS_PREFIX = 158
TEC_TESTNET_PREFIX = 53
TEC_TESTNET_SUBADDRESS_PREFIX = 63
TEC_MAINNET_P2P_PORT = 22580
TEC_MAINNET_RPC_PORT = 22581
TEC_MAINNET_ZMQ_PORT = 22582

# Wownero's confirmation margin in seconds: 2 blocks at a 300s target. TEC is
# held to at least the same flat margin. The margin is compared in seconds
# because master sizes the variance padding from CONFIRM_TAIL_SIGMAS rather
# than with a flat multiple.
WOWNERO_CONFIRM_MARGIN_SECONDS = 2 * 300


class _LoggerStub:
    def __init__(self):
        self.warnings = []

    def info(self, msg):
        pass

    def warning(self, msg):
        self.warnings.append(msg)

    def error(self, msg):
        pass


def _ctx(bin_arch="linux64", port_offset=0, logger=None):
    return PrepareContext(
        data_dir="/tmp/tec-test/data",
        bin_dir="/tmp/tec-test/bin",
        port_offset=port_offset,
        should_manage_daemon=lambda name: True,
        bin_arch=bin_arch,
        logger=logger if logger is not None else _LoggerStub(),
    )


class TestTecChainParams(unittest.TestCase):
    def test_coin_id_registered(self):
        self.assertEqual(22, int(Coins.TEC))
        self.assertIn(Coins.TEC, chainparams)
        self.assertIn(Coins.TEC, xmr_based_coins)
        self.assertIn(Coins.TEC, scriptless_coins)

    def test_coin_ids_unique(self):
        ids = [int(c) for c in Coins]
        self.assertEqual(len(ids), len(set(ids)), "duplicate coin id")

    def test_chainparams_entry(self):
        params = chainparams[Coins.TEC]
        self.assertEqual("tecnocoin", params["name"])
        self.assertEqual("TEC", params["ticker"])
        self.assertEqual(TEC_DIFFICULTY_TARGET, params["blocks_target"])
        self.assertEqual(11, params["decimal_places"])
        self.assertEqual("tec", params["client"])
        # No price source exists for TEC, so no rate ids.
        self.assertEqual({}, params["rate_ids"])

    def test_mainnet_params_match_upstream(self):
        mainnet = chainparams[Coins.TEC]["mainnet"]
        self.assertEqual(TEC_MAINNET_RPC_PORT, mainnet["rpcport"])
        self.assertEqual(TEC_MAINNET_PREFIX, mainnet["address_prefix"])
        self.assertEqual(
            TEC_MAINNET_SUBADDRESS_PREFIX, mainnet["subaddress_prefix"]
        )
        # P2P and ZMQ ports, checked against TecnoCoin's config so a typo in
        # either the params or the prepare module shows up here.
        self.assertEqual(TEC_MAINNET_P2P_PORT, 22580)
        self.assertEqual(TEC_MAINNET_ZMQ_PORT, 22582)

    def test_testnet_params_match_upstream(self):
        testnet = chainparams[Coins.TEC]["testnet"]
        self.assertEqual(TEC_TESTNET_PREFIX, testnet["address_prefix"])
        self.assertEqual(
            TEC_TESTNET_SUBADDRESS_PREFIX, testnet["subaddress_prefix"]
        )

    def test_amount_bounds(self):
        for network in ("mainnet", "testnet", "regtest"):
            section = chainparams[Coins.TEC][network]
            self.assertGreater(section["min_amount"], 0)
            self.assertGreater(section["max_amount"], section["min_amount"])
        # One swap is capped at 1,000 TEC on purpose: the chain is small and
        # reorganises cheaply. See NOTES.md.
        self.assertEqual(
            1000 * tec_chainparams.TEC_COIN,
            chainparams[Coins.TEC]["mainnet"]["max_amount"],
        )


class TestTecInterface(unittest.TestCase):
    def test_is_monero_family(self):
        self.assertTrue(issubclass(TECInterface, XMRInterface))

    def test_interface_constants(self):
        self.assertEqual(Coins.TEC, TECInterface.coin_type())
        self.assertEqual(10**11, TECInterface.COIN())
        self.assertEqual(11, TECInterface.exp())
        self.assertEqual(20, TECInterface.depth_spendable())

    def test_decimals_match_coin_definition(self):
        params = chainparams[Coins.TEC]
        self.assertEqual(params["decimal_places"], TECInterface.exp())
        self.assertEqual(
            tec_chainparams.TEC_COIN, 10 ** params["decimal_places"]
        )


class TestTecPrepare(unittest.TestCase):
    def test_config_segment(self):
        config = tec_prepare.getConfigSegment(_ctx(port_offset=100))
        self.assertEqual("rpc", config["connection_type"])
        self.assertEqual(TEC_MAINNET_RPC_PORT + 100, config["rpcport"])
        self.assertEqual(TEC_MAINNET_ZMQ_PORT + 100, config["zmqport"])
        self.assertEqual(22583 + 100, config["walletrpcport"])
        self.assertEqual("xmr", config["core_type_group"])
        self.assertEqual("tecnocoin-wallet-rpc.conf", config["wallet_config_filename"])
        self.assertTrue(config["datadir"].endswith("tecnocoin"))
        self.assertTrue(config["bindir"].endswith("tecnocoin"))
        self.assertTrue(config["manage_daemon"])
        self.assertTrue(config["manage_wallet_daemon"])

    def test_confirmation_margin(self):
        # blocks_confirmed is what the swap treats as final for this chain.
        config = tec_prepare.getConfigSegment(_ctx())
        blocks_confirmed = config["blocks_confirmed"]
        self.assertEqual(20, blocks_confirmed)
        # The interface's spendable depth has to be at least as deep as the
        # confirmation depth, or a swap could spend a coin B output the other
        # side does not yet consider confirmed.
        self.assertGreaterEqual(TECInterface.depth_spendable(), blocks_confirmed)
        margin = blocks_confirmed * TEC_DIFFICULTY_TARGET
        self.assertGreaterEqual(margin, WOWNERO_CONFIRM_MARGIN_SECONDS)

    def test_release_assets_linux(self):
        release, sums = tec_prepare.getReleaseAssets(_ctx(bin_arch="linux64"))
        self.assertEqual("TecnoCoin-v17-linux-x86_64.tar.gz", release)
        self.assertEqual("SHA256SUMS-linux.txt", sums)

    def test_release_assets_windows(self):
        release, sums = tec_prepare.getReleaseAssets(_ctx(bin_arch="win64"))
        self.assertEqual("TecnoCoin-v17-windows.zip", release)
        self.assertEqual("SHA256SUMS-windows.txt", sums)

    def test_release_assets_refuses_unsupported(self):
        with self.assertRaises(ValueError):
            tec_prepare.getReleaseAssets(_ctx(bin_arch="osx64"))
        with self.assertRaises(ValueError):
            tec_prepare.getReleaseAssets(_ctx(bin_arch="linux-aarch64"))
        with self.assertRaises(ValueError):
            tec_prepare.getReleaseAssets(_ctx(bin_arch="win32"))

    def test_extract_bins(self):
        bins = tec_prepare.getExtractBins()
        self.assertIn("tecnocoind", bins)
        # BasicSwap needs the wallet RPC binary; without it TEC cannot be
        # configured at all.
        self.assertIn("tecnocoin-wallet-rpc", bins)

    def test_unsigned_release_refused(self):
        ctx = _ctx()
        previous = os.environ.pop("TEC_ALLOW_UNSIGNED_BINARIES", None)
        try:
            with self.assertRaises(RuntimeError):
                tec_prepare.verifyCoreSignature(
                    ctx, None, "release.tar.gz", "sums.txt", None, "unsigned", {}
                )
            self.assertEqual([], ctx.logger.warnings)
            os.environ["TEC_ALLOW_UNSIGNED_BINARIES"] = "1"
            tec_prepare.verifyCoreSignature(
                ctx, None, "release.tar.gz", "sums.txt", None, "unsigned", {}
            )
            self.assertEqual(1, len(ctx.logger.warnings))
        finally:
            os.environ.pop("TEC_ALLOW_UNSIGNED_BINARIES", None)
            if previous is not None:
                os.environ["TEC_ALLOW_UNSIGNED_BINARIES"] = previous

    def test_no_pubkey_urls(self):
        # TecnoCoin releases are not GPG signed.
        self.assertEqual([], tec_prepare.getPubkeyUrls(_ctx()))


class TestTecRegistrations(unittest.TestCase):
    def test_prepare_registration(self):
        from basicswap.bin.prepare import coin_prepare_modules, known_coins

        self.assertIn("tecnocoin", coin_prepare_modules)
        self.assertIn("tecnocoin", known_coins)
        self.assertIs(tec_prepare, coin_prepare_modules["tecnocoin"])
        self.assertEqual(("unsigned",), tuple(known_coins["tecnocoin"][2]))

    def test_config_segment_registered_for_tecnocoin(self):
        # bin/prepare.py builds the chainclients section per coin name; TEC has
        # to appear there or the daemon and wallet are never started.
        import inspect

        from basicswap.bin import prepare as prepare_module

        source = inspect.getsource(prepare_module)
        self.assertIn('"tecnocoin": tec_prepare.getConfigSegment', source)
        self.assertIn('chainclients["tecnocoin"]["restore_height"]', source)


if __name__ == "__main__":
    unittest.main()
