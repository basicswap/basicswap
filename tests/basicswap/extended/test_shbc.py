#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""
basicswap]$ python tests/basicswap/extended/test_shbc.py

"""

import logging
import os
import sys
import unittest

import basicswap.config as cfg
from basicswap.basicswap import (
    Coins,
)
from basicswap.util import (
    toBool,
)
from basicswap.bin.run import startDaemon
from basicswap.contrib.rpcauth import generate_salt, password_to_hmac
from tests.basicswap.util.common import (
    stopDaemons,
    waitForRPC,
    make_rpc_func,
)

from tests.basicswap.test_btc_xmr import BasicSwapTest, test_delay_event
from tests.basicswap.test_xmr import NUM_NODES
from tests.basicswap.extended.test_dcr import (
    run_test_success_path,
    run_test_bad_ptx,
    run_test_itx_refund,
)

logger = logging.getLogger("BSX Tests")

if not len(logger.handlers):
    logger.addHandler(logging.StreamHandler(sys.stdout))


SHBEEB_BINDIR = os.path.expanduser(
    os.getenv("SHBEEB_BINDIR", os.path.join(cfg.DEFAULT_TEST_BINDIR, "shbeeb"))
)
SHBEEBD = os.getenv("SHBEEBD", "shbeebd" + cfg.bin_suffix)
SHBEEB_CLI = os.getenv("SHBEEB_CLI", "shbeeb-cli" + cfg.bin_suffix)

SHBC_USE_DESCRIPTORS = toBool(os.getenv("SHBC_USE_DESCRIPTORS", True))

SHBC_BASE_PORT = 8236
SHBC_BASE_RPC_PORT = 8246
SHBC_BASE_TOR_PORT = 8256


def prepareNMCDataDir(datadir, nodeId, conf_file="shbeeb.conf"):
    node_dir = os.path.join(datadir, "shbc_" + str(nodeId))
    if not os.path.exists(node_dir):
        os.makedirs(node_dir)
    filePath = os.path.join(node_dir, conf_file)

    with open(filePath, "w+") as fp:
        fp.write("regtest=1\n")
        fp.write("[regtest]\n")

        fp.write("port=" + str(SHBC_BASE_PORT + nodeId) + "\n")
        fp.write("rpcport=" + str(SHBC_BASE_RPC_PORT + nodeId) + "\n")
        salt = generate_salt(16)
        fp.write(
            "rpcauth={}:{}${}\n".format(
                "test" + str(nodeId),
                salt,
                password_to_hmac(salt, "test_pass" + str(nodeId)),
            )
        )

        fp.write("daemon=0\n")
        fp.write("printtoconsole=0\n")
        fp.write("server=1\n")
        fp.write("discover=0\n")
        fp.write("listenonion=0\n")
        fp.write("bind=127.0.0.1\n")
        fp.write("debug=1\n")
        fp.write("debugexclude=libevent\n")

        fp.write("fallbackfee=0.01\n")
        fp.write("acceptnonstdtxn=0\n")
        fp.write("addresstype=bech32\n")
        fp.write("changetype=bech32\n")

        for i in range(0, NUM_NODES):
            if nodeId == i:
                continue
            fp.write("addnode=127.0.0.1:{}\n".format(SHBC_BASE_PORT + i))


class TestSHBC(BasicSwapTest):
    __test__ = True
    test_coin = Coins.SHBC
    test_coin_from = Coins.SHBC
    shbc_daemons = []
    start_ltc_nodes = False
    start_xmr_nodes = True
    base_rpc_port = SHBC_BASE_RPC_PORT
    shbc_addr = None
    max_fee: int = 200000
    test_fee_rate: int = 100000  # sats/kvB

    def mineBlock(self, num_blocks: int = 1) -> None:
        self.callnoderpc("generatetoaddress", [num_blocks, self.shbc_addr])

    @classmethod
    def tearDownClass(cls):
        logging.info("Finalising Shbeeb Coin Test")
        stopDaemons(cls.shbc_daemons)
        cls.shbc_daemons.clear()

        super(TestSHBC, cls).tearDownClass()

    @classmethod
    def coins_loop(cls):
        super(TestSHBC, cls).coins_loop()
        ci0 = cls.swap_clients[0].ci(cls.test_coin)
        try:
            if cls.shbc_addr is not None:
                ci0.rpc_wallet("generatetoaddress", [1, cls.shbc_addr])
        except Exception as e:
            logging.warning(f"coins_loop generate {e}")

    @classmethod
    def prepareExtraDataDir(cls, i: int) -> None:
        if not cls.restore_instance:
            prepareNMCDataDir(cfg.TEST_DATADIRS, i)

        cls.shbc_daemons.append(
            startDaemon(
                os.path.join(cfg.TEST_DATADIRS, "shbc_" + str(i)),
                SHBEEB_BINDIR,
                SHBEEBD,
            )
        )
        logging.info("Started {} {}".format(SHBEEBD, cls.shbc_daemons[-1].handle.pid))

        shbc_rpc = make_rpc_func(i, base_rpc_port=SHBC_BASE_RPC_PORT)
        waitForRPC(
            shbc_rpc,
            test_delay_event,
            rpc_command="getnetworkinfo",
            max_tries=12,
        )
        waitForRPC(shbc_rpc, test_delay_event, rpc_command="getblockchaininfo")
        if len(shbc_rpc("listwallets")) < 1:
            shbc_rpc(
                "createwallet",
                ["bsx_wallet", False, True, "", False, SHBC_USE_DESCRIPTORS],
            )
            if SHBC_USE_DESCRIPTORS:
                shbc_rpc(
                    "createwallet",
                    ["bsx_watch", True, True, "", False, True],
                )

    @classmethod
    def addPIDInfo(cls, sc, i):
        sc.setDaemon(Coins.SHBC, cls.shbc_daemons[i])

    @classmethod
    def addCoinSettings(cls, settings, datadir, node_id):
        settings["chainclients"]["shbeeb"] = {
            "connection_type": "rpc",
            "manage_daemon": False,
            "rpcport": SHBC_BASE_RPC_PORT + node_id,
            "rpcuser": "test" + str(node_id),
            "rpcpassword": "test_pass" + str(node_id),
            "datadir": os.path.join(datadir, "shbc_" + str(node_id)),
            "bindir": SHBEEB_BINDIR,
            "use_csv": True,
            "use_segwit": True,
            "blocks_confirmed": 1,
            "use_descriptors": SHBC_USE_DESCRIPTORS,
            "wallet_name": "bsx_wallet",
        }
        if SHBC_USE_DESCRIPTORS:
            settings["chainclients"]["shbeeb"]["watch_wallet_name"] = "bsx_watch"

    @classmethod
    def prepareExtraCoins(cls):
        ci0 = cls.swap_clients[0].ci(cls.test_coin)
        if not cls.restore_instance:
            for sc in cls.swap_clients:
                ci = sc.ci(cls.test_coin)
                ci.initialiseWallet(ci.getNewRandomKey())
            cls.shbc_addr = ci0.rpc_wallet("getnewaddress", ["mining_addr", "bech32"])
        else:
            addrs = ci0.rpc_wallet(
                "getaddressesbylabel",
                [
                    "mining_addr",
                ],
            )
            cls.shbc_addr = addrs.keys()[0]

        num_blocks: int = 500
        if ci0.rpc("getblockcount") < num_blocks:
            logging.info(f"Mining {num_blocks} Shbeeb Coin blocks to {cls.shbc_addr}")
            ci0.rpc("generatetoaddress", [num_blocks, cls.shbc_addr])
        logging.info("NMC blocks: {}".format(ci0.rpc("getblockcount")))

    def test_012_p2sh_p2wsh(self):
        # Fee rate
        pass

    def test_02_sh_part_coin(self):
        self.prepare_balance(self.test_coin, 200.0, 1801, 1800)
        run_test_success_path(self, Coins.PART, self.test_coin)

    def test_03_sh_coin_part(self):
        run_test_success_path(self, self.test_coin, Coins.PART)

    def test_04_sh_part_coin_bad_ptx(self):
        self.prepare_balance(self.test_coin, 200.0, 1801, 1800)
        run_test_bad_ptx(self, Coins.PART, self.test_coin)

    def test_05_sh_coin_part_bad_ptx(self):
        self.prepare_balance(self.test_coin, 200.0, 1801, 1800)
        run_test_bad_ptx(self, self.test_coin, Coins.PART)

    def test_06_sh_part_coin_itx_refund(self):
        run_test_itx_refund(self, Coins.PART, self.test_coin)

    def test_07_sh_coin_part_itx_refund(self):
        self.prepare_balance(self.test_coin, 200.0, 1801, 1800)
        run_test_itx_refund(self, self.test_coin, Coins.PART)

    def test_01_b_full_swap_reverse(self):
        self.prepare_balance(self.test_coin, 100.0, 1801, 1800)
        self.do_test_01_full_swap(Coins.XMR, self.test_coin_from)


if __name__ == "__main__":
    unittest.main()
