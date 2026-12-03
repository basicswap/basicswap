# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import os
import threading
import unittest
from tempfile import TemporaryDirectory
from uuid import uuid4

import basicswap.config as cfg
from basicswap.bin.run import startDaemon
from basicswap.contrib.test_framework.script import CScript, OP_CHECKSIG
from basicswap.interface.btc.btc import BTCInterface
from basicswap.interface.xbt.xbt import XBTInterface
from basicswap.rpc import make_rpc_func
from tests.basicswap.util.common import (
    PORT_OFS,
    REQUIRED_SETTINGS,
    stopDaemons,
    waitForRPC,
)


class Test(unittest.TestCase):
    def test_xbt_sighash(self):
        # Digests computed with Bitcoin Knots 29.5.1 UnifiedSignatureHash.
        ci = XBTInterface(
            {"rpcport": 0, "rpcauth": "none", **REQUIRED_SETTINGS}, "regtest"
        )
        tx = ci.loadTx(
            bytes.fromhex(
                "0200000001d204000000000000000000000000000000000000000000000000000000000000"
                "01000000000c00000001b88201000000000016001456565656565656565656565656565656565656562a000000"
            )
        )
        for script, expected in (
            ("51", "13ebe941de101110328ca9ae9c5e17641dd21924eb718c2c8bf41155e2abceb1"),
            (
                "76a914" + "34" * 20 + "88ac",
                "a8f27cd7e11759afddace2c7f68162da7d0d572e29b10cd6234d600d6b1d27cf",
            ),
        ):
            with self.subTest(script=script):
                self.assertEqual(
                    ci.swapSignatureHash(bytes.fromhex(script), tx, 0, 100000).hex(),
                    expected,
                )

    def start_node(self, coin, port, *opts):
        directory = self.enterContext(TemporaryDirectory())
        password = uuid4().hex
        daemon = startDaemon(
            directory,
            os.path.join(cfg.DEFAULT_TEST_BINDIR, coin),
            cfg.BITCOIND,
            [
                "-regtest",
                "-listen=0",
                "-dnsseed=0",
                "-connect=0",
                f"-rpcport={port}",
                "-rpcuser=test",
                f"-rpcpassword={password}",
                *opts,
            ],
        )
        self.addCleanup(stopDaemons, [daemon])
        rpc = make_rpc_func(port, f"test:{password}")
        waitForRPC(rpc, threading.Event(), "getblockchaininfo")
        return rpc

    def test_shared_output_signatures(self):
        # Both nodes accept the first block, then Knots forks at height two.
        btc = self.start_node("bitcoin", 30333 + PORT_OFS)
        xbt = self.start_node(
            "bitcoinblake2b", 30332 + PORT_OFS, "-testactivationheight=blake2b@2"
        )
        settings = dict(REQUIRED_SETTINGS, rpcport=0, rpcauth="none")
        btc_ci = BTCInterface(settings, "regtest")
        xbt_ci = XBTInterface(settings, "regtest")
        key = xbt_ci.getNewRandomKey()
        pubkey = xbt_ci.getPubkey(key)
        script = CScript([pubkey, OP_CHECKSIG])
        descriptor = btc("getdescriptorinfo", [f"wsh(pk({pubkey.hex()}))"])[
            "descriptor"
        ]
        address = btc("deriveaddresses", [descriptor])[0]
        first = btc("generatetoaddress", [1, address])[0]
        self.assertIsNone(xbt("submitblock", [btc("getblock", [first, 0])]))
        coinbase = btc("getblock", [first, 2])["tx"][0]
        for rpc in (btc, xbt):
            rpc("generatetoaddress", [101, address], timeout=120)
        self.assertNotEqual(btc("getblockhash", [2]), xbt("getblockhash", [2]))
        value = coinbase["vout"][0]["value"]
        tx = bytes.fromhex(
            btc(
                "createrawtransaction",
                [[{"txid": coinbase["txid"], "vout": 0}], {address: value - 0.001}],
            )
        )

        def sign(ci):
            signature = ci.signTx(key, tx, 0, script, ci.make_int(str(value)))
            return ci.setTxSignature(tx, [signature, script]).hex()

        # Ordinary BTC signatures remain valid on both sides of the fork.
        control = sign(btc_ci)
        for node in (btc, xbt):
            self.assertTrue(node("testmempoolaccept", [[control]])[0]["allowed"])
        spend = sign(xbt_ci)
        self.assertTrue(xbt("testmempoolaccept", [[spend]])[0]["allowed"])
        rejected = btc("testmempoolaccept", [[spend]])[0]
        self.assertFalse(rejected["allowed"])
        self.assertIn("script", rejected["reject-reason"])
