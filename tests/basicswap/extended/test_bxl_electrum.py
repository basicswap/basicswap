#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""
BXL / BTC swaps on regtest. All clients use BXL through an Electrum server.

export BXL_NODE=/path/to/monnaie                 # BXL node, v1.5.1 or later
export BXL_ELECTRUM_SERVER=/path/to/electrum_bxl.py
export TEST_PATH=/tmp/test_bxl
mkdir -p ${TEST_PATH}/bin
cp -r ~/tmp/basicswap_bin/* ${TEST_PATH}/bin
export PYTHONPATH=$(pwd)
pytest -v -s tests/basicswap/extended/test_bxl_electrum.py
"""

import json
import logging
import os
import shutil
import subprocess
import sys
import threading
import time
from urllib.request import urlopen

import basicswap.config as cfg
from basicswap.basicswap_util import BidStates
from basicswap.chainparams import Coins
from basicswap.contrib.test_framework import segwit_addr
from basicswap.rpc import callrpc
from basicswap.util.daemon import Daemon
from tests.basicswap.test_electrum import (
    TestFunctions,
    modify_config,
    wait_for_bid_state,
    wait_for_bid_states,
    wait_for_offer,
)
from tests.basicswap.test_persistent import NUM_NODES, PORT_OFS, UI_PORT
from tests.basicswap.util.common import (
    post_json_api,
    prepare_balance,
    read_json_api,
    stopDaemons,
    wait_for_balance,
)
from tests.basicswap.util.harness import TEST_PATH, run_prepare
from tests.basicswap.util.mnemonics import mnemonics

logger = logging.getLogger()

BXL_NODE = os.path.expanduser(os.getenv("BXL_NODE", ""))
BXL_ELECTRUM_SERVER = os.path.expanduser(os.getenv("BXL_ELECTRUM_SERVER", ""))
BXL_P2P_PORT = 49835
BXL_RPC_PORT = 49836
BXL_ELECTRUM_PORT = 50011
BXL_BRANCH_RPC_PORT = 49838
RANDOMX_HEIGHT = 150
UNSPENT_ADDR = segwit_addr.encode_segwit_address(
    "rbxl", 0, b"\x01" * 20
)  # Nobody has the key


def bxl_rpc(method: str, params: list = [], port: int = BXL_RPC_PORT):
    return callrpc(port, "", method, params)


class Test(TestFunctions):
    __test__ = True
    test_coins_list = ["bitcoin", "bdlxs"]
    update_min = 1.5

    daemons = []
    bxl_thread = None
    bxl_mining = threading.Lock()  # Hold it to stop the chain

    @classmethod
    def startDaemon(cls, name: str, args: list):
        log = open(os.path.join(TEST_PATH, f"{name}.log"), "w")
        process = subprocess.Popen(
            args, stdin=subprocess.PIPE, stdout=log, stderr=log, cwd=TEST_PATH
        )
        cls.daemons.append(Daemon(process, [log], name))

    @classmethod
    def killDaemon(cls, name: str):
        daemon = next(d for d in cls.daemons if d.name == name)
        cls.daemons.remove(daemon)
        daemon.handle.kill()
        daemon.handle.wait()
        for fp in daemon.files:
            fp.close()

    @staticmethod
    def nodeArgs(node_dir: str, rpc_port: int) -> list:
        return [
            BXL_NODE,
            "--node",
            "--regtest",
            "--only-peers",
            "--datadir",
            node_dir,
            "--randomx-height",
            str(RANDOMX_HEIGHT),
            "--rpc-listen",
            f"127.0.0.1:{rpc_port}",
        ]

    @classmethod
    def waitFor(cls, check, what: str, seconds: int = 60):
        for i in range(seconds * 5):
            try:
                if check():
                    return
            except Exception:
                pass
            cls.delay_event.wait(0.2)
        raise ValueError(f"Timed out waiting for {what}")

    @classmethod
    def waitForNode(cls, port: int):
        cls.waitFor(
            lambda: bxl_rpc("getblockcount", port=port) is not None, "BXL node", 20
        )

    @classmethod
    def startElectrum(cls):
        cls.startDaemon(
            "bxl_electrum",
            [
                sys.executable,
                "-I",
                BXL_ELECTRUM_SERVER,
                "--network=regtest",
                f"--p2p=127.0.0.1:{BXL_P2P_PORT}",
                f"--rpc=127.0.0.1:{BXL_RPC_PORT}",
                "--listen=127.0.0.1:0",
                f"--listen-ws=127.0.0.1:{BXL_ELECTRUM_PORT}",
            ],
        )

    @classmethod
    def mineBXL(cls, num_blocks: int, addr: str):
        # A RandomX block after each SHA256d block, once they are allowed
        while num_blocks > 0:
            if bxl_rpc("getblockcount") + 1 < RANDOMX_HEIGHT:
                bxl_rpc("generate", [1, addr])
            else:
                bxl_rpc("generate", [1, addr, "sha256d"])
                bxl_rpc("generate", [1, addr, "randomx"])
                num_blocks -= 1
            num_blocks -= 1

    @classmethod
    def updateBXL(cls):
        while not cls.delay_event.wait(2):
            try:
                with cls.bxl_mining:
                    cls.mineBXL(2, UNSPENT_ADDR)
            except Exception as e:
                logger.warning(f"updateBXL error: {e}")

    @classmethod
    def setUpClass(cls):
        if not BXL_NODE or not BXL_ELECTRUM_SERVER:
            raise ValueError("Please set BXL_NODE and BXL_ELECTRUM_SERVER")
        node_dir = os.path.join(TEST_PATH, "bxl_node")
        shutil.rmtree(node_dir, ignore_errors=True)
        os.makedirs(node_dir)
        cls.addClassCleanup(stopDaemons, cls.daemons)
        cls.startDaemon(
            "bxl_node_0",
            cls.nodeArgs(node_dir, BXL_RPC_PORT)
            + ["--listen", f"127.0.0.1:{BXL_P2P_PORT}"],
        )
        cls.waitForNode(BXL_RPC_PORT)
        cls.mineBXL(3, UNSPENT_ADDR)
        cls.startElectrum()
        super().setUpClass()

        addr = read_json_api(UI_PORT, "wallets")["BXL"]["deposit_address"]
        cls.mineBXL(40, addr)
        cls.mineBXL(120, UNSPENT_ADDR)
        cls.bxl_thread = threading.Thread(target=cls.updateBXL)
        cls.bxl_thread.start()
        cls.addClassCleanup(cls.stopBXL)
        wait_for_balance(
            cls.delay_event,
            f"http://127.0.0.1:{UI_PORT}/json/wallets/bxl",
            "balance",
            500,
        )
        for port in (UI_PORT + 1, UI_PORT + 2):
            prepare_balance(cls.delay_event, Coins.BXL, 200, port, UI_PORT)
            prepare_balance(cls.delay_event, Coins.BTC, 200, port, UI_PORT)

    @classmethod
    def stopBXL(cls):
        cls.delay_event.set()
        cls.bxl_thread.join()

    @classmethod
    def modifyConfig(cls, test_path, i):
        modify_config(cls, test_path, i)
        config_path = os.path.join(test_path, f"client{i}", cfg.CONFIG_FILENAME)
        with open(config_path) as fp:
            settings = json.load(fp)
        settings["chainclients"]["bdlxs"]["blocks_confirmed"] = 3
        with open(config_path, "w") as fp:
            json.dump(settings, fp, indent=4)

    @classmethod
    def setupNodes(cls):
        for i in range(NUM_NODES):
            client_path = os.path.join(TEST_PATH, f"client{i}")
            shutil.rmtree(client_path, ignore_errors=True)
            run_prepare(
                i,
                client_path,
                os.path.join(TEST_PATH, "bin"),
                ",".join(cls.test_coins_list),
                mnemonics[i],
                num_nodes=NUM_NODES,
                use_rpcauth=True,
                extra_settings={"min_sequence_lock_seconds": 10, "altruistic": True},
                port_ofs=PORT_OFS,
                extra_args=[
                    f"--bxl-electrum-server=ws://127.0.0.1:{BXL_ELECTRUM_PORT}/electrum"
                ],
            )

    def test_00_pages(self):
        for page in ("wallets", "wallet/BXL", "offers", "newoffer", "settings"):
            url = f"http://127.0.0.1:{UI_PORT}/{page}"
            # The wallets page lists a coin once its balance has been read
            for _ in range(30):
                with urlopen(url, timeout=20) as response:
                    html = response.read().decode("utf-8")
                if "BDLXS" in html:
                    break
                time.sleep(1)
            self.assertIn("BDLXS", html, page)
        # The BXL node has no wallet, full node mode isn't offered
        start = html.index('name="connection_type_bdlxs"')
        options = html[start : html.index("</select>", start)]
        self.assertIn('value="electrum"', options)
        self.assertNotIn('value="rpc"', options)
        for icon in ("BDLXS.png", "BDLXS-20.png"):
            url = f"http://127.0.0.1:{UI_PORT}/static/images/coins/{icon}"
            with urlopen(url, timeout=20) as response:
                self.assertEqual(response.read(4), b"\x89PNG")

    def test_01_a_btc_to_bxl(self):
        self.do_test_01_full_swap(Coins.BTC, Coins.BXL)

    def test_01_b_bxl_to_btc(self):
        self.do_test_01_full_swap(Coins.BXL, Coins.BTC)

    def test_02_a_leader_recovers_btc(self):
        self.do_test_02_leader_recover_a_lock_tx(Coins.BTC, Coins.BXL)

    def test_02_b_leader_recovers_btc_reverse(self):
        self.do_test_02_leader_recover_a_lock_tx(Coins.BXL, Coins.BTC)

    def test_03_a_follower_takes_btc(self):
        self.do_test_03_follower_recover_a_lock_tx(Coins.BTC, Coins.BXL)

    def test_03_b_follower_takes_btc_reverse(self):
        self.do_test_03_follower_recover_a_lock_tx(Coins.BXL, Coins.BTC)

    def test_04_a_follower_recovers_bxl(self):
        self.do_test_04_follower_recover_b_lock_tx(Coins.BTC, Coins.BXL)

    def test_04_b_follower_recovers_bxl_reverse(self):
        self.do_test_04_follower_recover_b_lock_tx(Coins.BXL, Coins.BTC)

    def replaceBranch(self, height: int, num_blocks: int):
        """Replace the blocks above height with a branch of empty blocks."""
        node_dir = os.path.join(TEST_PATH, "bxl_branch")
        shutil.rmtree(node_dir, ignore_errors=True)
        os.makedirs(node_dir)
        port = BXL_BRANCH_RPC_PORT
        args = self.nodeArgs(node_dir, port)
        self.startDaemon("bxl_branch", args)
        self.waitForNode(port)
        for h in range(1, height + 1):
            bxl_rpc("submitblock", [bxl_rpc("getrawblock", [h])], port)
        bxl_rpc("generate", [num_blocks, UNSPENT_ADDR], port)
        tip = bxl_rpc("getbestblockhash", port=port)
        self.killDaemon("bxl_branch")
        self.startDaemon("bxl_branch", args + ["--peer", f"127.0.0.1:{BXL_P2P_PORT}"])
        self.waitFor(lambda: bxl_rpc("getbestblockhash") == tip, "the branch")
        self.killDaemon("bxl_branch")

    def startSwap(self) -> str:
        offer_id = post_json_api(
            self.port_node_0,
            "offers/new",
            {
                "addr_from": "-1",
                "coin_from": "BTC",
                "coin_to": "BXL",
                "amt_from": "1",
                "amt_to": "10",
                "lockhrs": "24",
                "swap_type": "adaptor_sig",
            },
        )["offer_id"]
        wait_for_offer(self.delay_event, self.port_node_1, offer_id)
        bid_id = post_json_api(
            self.port_node_1, "bids/new", {"offer_id": offer_id, "amount_from": "1"}
        )["bid_id"]
        wait_for_bid_state(
            self.delay_event, self.port_node_0, bid_id, BidStates.BID_RECEIVED
        )
        post_json_api(self.port_node_0, f"bids/{bid_id}", {"accept": True})
        return bid_id

    def waitCompleted(self, bid_id: str):
        wait_for_bid_states(
            self.delay_event,
            bid_id,
            self.port_node_0,
            BidStates.SWAP_COMPLETED,
            self.port_node_1,
            BidStates.SWAP_COMPLETED,
            240,
        )

    def test_05_electrum_server_outage(self):
        bid_id = self.startSwap()
        self.waitFor(
            lambda: bxl_rpc("getmempoolinfo")["size"] > 0, "the BXL lock tx", 120
        )
        self.killDaemon("bxl_electrum")
        self.delay_event.wait(25)
        self.startElectrum()
        self.waitCompleted(bid_id)

    def test_06_bxl_reorg(self):
        bid_id = self.startSwap()
        with self.bxl_mining:
            self.waitFor(
                lambda: bxl_rpc("getmempoolinfo")["size"] > 0, "the BXL lock tx", 120
            )
            height = bxl_rpc("getblockcount")
            self.mineBXL(1, UNSPENT_ADDR)
            self.assertEqual(bxl_rpc("getmempoolinfo")["size"], 0)
            self.delay_event.wait(10)  # Seen as confirmed by the clients
            self.replaceBranch(height, 3)
            self.assertEqual(bxl_rpc("getmempoolinfo")["size"], 1)
            self.delay_event.wait(10)
        self.waitCompleted(bid_id)
