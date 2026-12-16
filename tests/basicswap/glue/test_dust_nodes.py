# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import os
import shutil
import tempfile
import threading
import unittest

import basicswap.config as cfg
from basicswap.bin.run import startDaemon
from basicswap.contrib.test_framework.messages import COutPoint, CTransaction
from basicswap.contrib.test_framework.script import CScript, OP_RETURN, OP_TRUE
from basicswap.rpc import callrpc
from tests.basicswap.glue.test_fees import (
    BTC,
    FIRO,
    LTC,
    PART,
    loadVectors,
    regtestInterfaces,
)
from tests.basicswap.util.common import waitForRPC

FIRO_BINDIR = os.path.expanduser(
    os.getenv("FIRO_BINDIR", os.path.join(cfg.DEFAULT_TEST_BINDIR, "firo"))
)
FIROD = os.getenv("FIROD", "firod" + cfg.bin_suffix)
DAEMONS = {
    PART: (cfg.PARTICL_BINDIR, cfg.PARTICLD),
    BTC: (cfg.BITCOIN_BINDIR, cfg.BITCOIND),
    LTC: (cfg.LITECOIN_BINDIR, cfg.LITECOIND),
    FIRO: (FIRO_BINDIR, FIROD),
}
BASE_RPC_PORT = 47790
RPC_AUTH = "test:test_pass"
MISSING_INPUTS = "(?i)missing"


def dustTx(ci, script: bytes, value: int) -> str:
    tx = CTransaction()
    tx.nVersion = ci.txVersion()
    # Push-only padding: a bare input and one OP_RETURN fall under the minimum standard tx size
    tx.vin = [ci.txiType()(COutPoint(0xD057, 0), scriptSig=CScript([bytes(32)]))]
    # Core 29 lets a zero-fee tx carry one dust output, refused only once its inputs are found
    count = 1 if script[0] == OP_RETURN else 2
    tx.vout = [ci.txoType()(value, script) for _ in range(count)]
    return tx.serialize().hex()


def rejectReason(rpc, tx_hex: str) -> str:
    try:
        (result,) = rpc("testmempoolaccept", [[tx_hex]])
        return result.get("reject-reason", "")
    except ValueError as e:
        if "Method not found" not in str(e):
            raise
    try:
        rpc("sendrawtransaction", [tx_hex])
    except ValueError as e:
        return str(e)
    raise ValueError("A tx spending a missing input was accepted")


class Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.datadir = tempfile.mkdtemp(prefix="dust_nodes_")
        cls.cis = regtestInterfaces()
        cls.daemons = {}
        cls.rpcs = {}
        cls.start_errors = {}
        coins = sorted({vector["coin"] for vector in loadVectors()["dust"]})
        for i, coin in enumerate(coins):
            try:
                cls.startNode(coin, BASE_RPC_PORT + i)
            except Exception as e:
                cls.start_errors[coin] = e

    @classmethod
    def startNode(cls, coin: int, port: int) -> None:
        bin_dir, daemon_bin = DAEMONS[coin]
        node_dir = os.path.join(cls.datadir, str(coin))
        os.makedirs(node_dir)
        cls.rpcs[coin] = lambda method, params=None: callrpc(
            port, RPC_AUTH, method, params
        )
        cls.daemons[coin] = startDaemon(
            node_dir,
            bin_dir,
            daemon_bin,
            opts=[
                "-regtest",
                # Regtest skips the standardness rules, dust among them, without this
                "-acceptnonstdtxn=0",
                "-server",
                "-listen=0",
                "-discover=0",
                "-printtoconsole=0",
                "-disablewallet",
                f"-rpcport={port}",
                "-rpcuser=test",
                "-rpcpassword=test_pass",
            ],
            extra_config={"stdout_to_file": True},
        )
        waitForRPC(
            cls.rpcs[coin],
            threading.Event(),
            rpc_command="getblockchaininfo",
            max_tries=10,
        )

    @classmethod
    def tearDownClass(cls):
        for coin, daemon in cls.daemons.items():
            try:
                cls.rpcs[coin]("stop")
            except Exception:
                daemon.handle.terminate()
            daemon.handle.wait(timeout=60)
            for fp in daemon.files:
                fp.close()
        shutil.rmtree(cls.datadir, ignore_errors=True)

    def test_dust_thresholds_match_the_nodes(self):
        for vector in loadVectors()["dust"]:
            with self.subTest(vector["name"]):
                if vector["coin"] in self.start_errors:
                    self.fail(f"No node: {self.start_errors[vector['coin']]}")
                ci, rpc = self.cis[vector["coin"]], self.rpcs[vector["coin"]]
                script = bytes.fromhex(vector["script"])
                self.assertRegex(
                    rejectReason(rpc, dustTx(ci, script, vector["dust"])),
                    MISSING_INPUTS,
                )
                if vector["dust"] > 0:
                    self.assertIn(
                        "dust",
                        rejectReason(rpc, dustTx(ci, script, vector["dust"] - 1)),
                    )
                else:
                    self.assertIn(
                        "scriptpubkey",
                        rejectReason(rpc, dustTx(ci, bytes((OP_TRUE,)), 10**8)),
                    )


if __name__ == "__main__":
    unittest.main()
