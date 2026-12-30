#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""
Veylorah (VEY) adaptor signature swaps on regtest.

Release builds of veylorahd refuse --regtest. Set VEYD to a regtest capable
daemon built from the same source (the veylorah_regtest_daemon test target,
built with -DBUILD_TESTS=ON), for example:

    export VEY_BINDIR=~/.basicswap/bin/veylorah
    export VEYD=/path/to/veylorah_regtest_daemon
    pytest tests/basicswap/extended/test_vey.py
"""

import logging
import os
import time

from basicswap.basicswap import (
    Coins,
)
import basicswap.config as cfg
from basicswap.rpc_xmr import (
    callrpc_xmr,
)
from tests.basicswap.util.common import (
    stopDaemons,
)
from tests.basicswap.test_xmr import BaseTest
from basicswap.bin.run import (
    startXmrDaemon,
    startXmrWalletDaemon,
    xmrDaemonConfFilename,
)

from tests.basicswap.extended.test_dcr import (
    run_test_ads_success_path,
    run_test_ads_both_refund,
    run_test_ads_swipe_refund,
)

NUM_NODES = 3

VEY_BINDIR = os.path.expanduser(
    os.getenv("VEY_BINDIR", os.path.join(cfg.DEFAULT_TEST_BINDIR, "veylorah"))
)
VEYD = os.getenv("VEYD", os.path.join("bin", "veylorahd" + cfg.bin_suffix))
VEY_WALLET_RPC = os.getenv(
    "VEY_WALLET", os.path.join("bin", "veylorah-wallet-rpc" + cfg.bin_suffix)
)

# Veylorah wallet-rpc v0.20.0.0 can leave the authenticated request of a
# digest login unanswered while it refreshes, set to run without the login.
VEY_DISABLE_RPC_LOGIN = os.getenv("VEY_DISABLE_RPC_LOGIN", "false").lower() == "true"

# Opening, closing and restoring a Veylorah wallet takes 2 to 9 seconds, which
# the follower does several times before it sends the coin b lock.  With 20
# blocks of the coin a lock it can be refunded before coin b is locked.
BOTH_REFUND_LOCK = 80

VEY_BASE_PORT = 56932
VEY_BASE_RPC_PORT = 57932
VEY_BASE_WALLET_RPC_PORT = 57952
VEY_BASE_ZMQ_PORT = 57972


def prepareVEYDataDir(datadir, node_id, conf_file):
    node_dir = os.path.join(datadir, "vey_" + str(node_id))
    if not os.path.exists(node_dir):
        os.makedirs(node_dir)
    cfg_file_path = os.path.join(node_dir, conf_file)
    if os.path.exists(cfg_file_path):
        return
    with open(cfg_file_path, "w+") as fp:
        fp.write("regtest=1\n")
        fp.write("log-level=1\n")
        fp.write("keep-fakechain=1\n")
        fp.write("data-dir={}\n".format(node_dir))
        fp.write("fixed-difficulty=1\n")
        fp.write("p2p-bind-port={}\n".format(VEY_BASE_PORT + node_id))
        fp.write("rpc-bind-port={}\n".format(VEY_BASE_RPC_PORT + node_id))
        fp.write("p2p-bind-ip=127.0.0.1\n")
        fp.write("rpc-bind-ip=127.0.0.1\n")
        fp.write("prune-blockchain=1\n")
        fp.write("zmq-rpc-bind-port={}\n".format(VEY_BASE_ZMQ_PORT + node_id))
        fp.write("zmq-rpc-bind-ip=127.0.0.1\n")

        for i in range(0, NUM_NODES):
            if node_id == i:
                continue
            fp.write("add-exclusive-node=127.0.0.1:{}\n".format(VEY_BASE_PORT + i))


def waitForVEYNode(rpc_offset, max_tries=7, auth=None):
    for i in range(max_tries + 1):
        try:
            if auth is None:
                callrpc_xmr(VEY_BASE_RPC_PORT + rpc_offset, "get_block_count")
            else:
                callrpc_xmr(
                    VEY_BASE_WALLET_RPC_PORT + rpc_offset, "get_languages", auth=auth
                )
            return
        except Exception as ex:
            if i < max_tries:
                logging.warning(
                    "Can't connect to VEY%s RPC: %s. Retrying in %d second/s.",
                    "" if auth is None else " wallet",
                    str(ex),
                    (i + 1),
                )
                time.sleep(i + 1)
    raise ValueError("waitForVEYNode failed")


class Test(BaseTest):
    __test__ = True
    test_coin = Coins.VEY
    vey_daemons = []
    vey_wallet_auth = []
    start_ltc_nodes = False
    start_xmr_nodes = False
    vey_addr = None
    extra_wait_time = 0
    max_fee: int = 10000

    @classmethod
    def prepareExtraCoins(cls):
        num_blocks = 300
        cls.vey_addr = cls.callveynodewallet(cls, 1, "get_address")["address"]
        if callrpc_xmr(VEY_BASE_RPC_PORT + 1, "get_block_count")["count"] < num_blocks:
            logging.info("Mining %d Veylorah blocks to %s.", num_blocks, cls.vey_addr)
            callrpc_xmr(
                VEY_BASE_RPC_PORT + 1,
                "generateblocks",
                {"wallet_address": cls.vey_addr, "amount_of_blocks": num_blocks},
            )
        logging.info(
            "VEY blocks: %d",
            callrpc_xmr(VEY_BASE_RPC_PORT + 1, "get_block_count")["count"],
        )
        # Let each wallet catch up with the blocks, a swap waits for a synced wallet
        for i in range(NUM_NODES):
            cls.callveynodewallet(cls, i, "refresh")

    @classmethod
    def tearDownClass(cls):
        logging.info("Finalising Veylorah Test")
        super().tearDownClass()

        stopDaemons(cls.vey_daemons)
        cls.vey_daemons.clear()

    @classmethod
    def coins_loop(cls):
        super().coins_loop()

        if cls.vey_addr is not None:
            callrpc_xmr(
                VEY_BASE_RPC_PORT + 0,
                "generateblocks",
                {"wallet_address": cls.vey_addr, "amount_of_blocks": 1},
            )

    @classmethod
    def prepareExtraDataDir(cls, i):
        if not cls.restore_instance:
            prepareVEYDataDir(cfg.TEST_DATADIRS, i, xmrDaemonConfFilename(VEYD))

        node_dir = os.path.join(cfg.TEST_DATADIRS, "vey_" + str(i))
        cls.vey_daemons.append(startXmrDaemon(node_dir, VEY_BINDIR, VEYD))
        logging.info("Started %s %d", VEYD, cls.vey_daemons[-1].handle.pid)
        waitForVEYNode(i)

        opts = [
            "--regtest",
            "--daemon-address=127.0.0.1:{}".format(VEY_BASE_RPC_PORT + i),
            "--no-dns",
            "--rpc-bind-port={}".format(VEY_BASE_WALLET_RPC_PORT + i),
            "--wallet-dir={}".format(os.path.join(node_dir, "wallets")),
            "--log-file={}".format(os.path.join(node_dir, "wallet.log")),
            (
                "--disable-rpc-login"
                if VEY_DISABLE_RPC_LOGIN
                else "--rpc-login=test{0}:test_pass{0}".format(i)
            ),
            "--shared-ringdb-dir={}".format(os.path.join(node_dir, "shared-ringdb")),
            "--allow-mismatched-daemon-version",
        ]
        cls.vey_daemons.append(
            startXmrWalletDaemon(node_dir, VEY_BINDIR, VEY_WALLET_RPC, opts=opts)
        )

        cls.vey_wallet_auth.append((f"test{i}", f"test_pass{i}"))

        waitForVEYNode(i, auth=cls.vey_wallet_auth[i])

        if not cls.restore_instance:
            logging.info("Creating VEY wallet %i", i)
            cls.callveynodewallet(
                cls,
                i,
                "create_wallet",
                {"filename": "testwallet", "language": "English"},
            )
        else:
            cls.callveynodewallet(cls, i, "open_wallet", {"filename": "testwallet"})

    @classmethod
    def addPIDInfo(cls, sc, i):
        sc.setDaemon(Coins.VEY, cls.vey_daemons[i])

    @classmethod
    def addCoinSettings(cls, settings, datadir, node_id):
        settings["chainclients"]["veylorah"] = {
            "connection_type": "rpc",
            "manage_daemon": False,
            "rpcport": VEY_BASE_RPC_PORT + node_id,
            "walletrpcport": VEY_BASE_WALLET_RPC_PORT + node_id,
            "walletrpcuser": "test" + str(node_id),
            "walletrpcpassword": "test_pass" + str(node_id),
            "wallet_name": "testwallet",
            "datadir": os.path.join(datadir, "vey_" + str(node_id)),
            "bindir": VEY_BINDIR,
        }

    def callveynodewallet(self, node_id, method, params=None):
        return callrpc_xmr(
            VEY_BASE_WALLET_RPC_PORT + node_id,
            method,
            params,
            auth=self.vey_wallet_auth[node_id],
        )

    def test_01_ads_part_coin(self):
        run_test_ads_success_path(self, Coins.PART, self.test_coin)

    def test_02_ads_coin_part(self):
        # Reverse bid
        run_test_ads_success_path(self, self.test_coin, Coins.PART)

    def test_03_ads_part_coin_both_refund(self):
        run_test_ads_both_refund(
            self, Coins.PART, self.test_coin, lock_value=BOTH_REFUND_LOCK
        )

    def test_04_ads_coin_part_both_refund(self):
        # Reverse bid
        run_test_ads_both_refund(
            self, self.test_coin, Coins.PART, lock_value=BOTH_REFUND_LOCK
        )

    def test_05_ads_part_coin_swipe_refund(self):
        run_test_ads_swipe_refund(self, Coins.PART, self.test_coin, lock_value=20)

    def test_06_ads_coin_part_swipe_refund(self):
        # Reverse bid
        run_test_ads_swipe_refund(self, self.test_coin, Coins.PART, lock_value=20)

    def test_07_ads_btc_coin(self):
        run_test_ads_success_path(self, Coins.BTC, self.test_coin)

    def test_08_ads_coin_btc(self):
        # Reverse bid
        run_test_ads_success_path(self, self.test_coin, Coins.BTC)
