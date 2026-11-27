#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2021-2024 tecnovert
# Copyright (c) 2024-2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""
export TEST_PATH=/tmp/test_persistent
mkdir -p ${TEST_PATH}/bin
cp -r ~/tmp/basicswap_bin/* ${TEST_PATH}/bin
export PYTHONPATH=$(pwd)
export XMR_RPC_USER=xmr_user
export XMR_RPC_PWD=xmr_pwd
python tests/basicswap/test_persistent.py

# Copy coin releases to permanent storage for faster subsequent startups
cp -r ${TEST_PATH}/bin/* ~/tmp/basicswap_bin/

# Continue existing chains with
export RESET_TEST=false

# Set coins started
export TEST_COINS_LIST="bitcoin,monero,litecoin"

"""

import json
import logging
import multiprocessing
import os
import random
import signal
import sys
import threading
import time
import unittest

import basicswap.config as cfg

from unittest.mock import patch

from basicswap.rpc_xmr import (
    callrpc_xmr,
)
from basicswap.rpc import (
    callrpc,
    close_rpc_connections,
)
from tests.basicswap.util.common import (
    BASE_RPC_PORT,
    BTC_BASE_RPC_PORT,
    LTC_BASE_RPC_PORT,
    make_boolean,
    post_json_api,
    read_json_api,
    waitForServer,
    PORT_OFS,
    UI_PORT,
)
from tests.basicswap.test_bch_xmr import (
    BCH_BASE_RPC_PORT,
)
from tests.basicswap.util.anvil import Anvil, KEY_0
from tests.basicswap.util.harness import (
    DASH_RPC_PORT_BASE,
    DECRED_WALLET_RPC_PORT_BASE,
    DOGE_BASE_RPC_PORT,
    FIRO_RPC_PORT_BASE,
    NMC_BASE_RPC_PORT,
    PIVX_RPC_PORT_BASE,
    TEST_PATH,
    TRUENORTH_RPC_PORT_BASE,
    XMR_BASE_RPC_PORT,
    prepare_nodes,
)
from basicswap.interface.dcr.rpc import callrpc as callrpc_dcr
import basicswap.bin.run as runSystem

test_path = os.path.expanduser(TEST_PATH)
RESET_TEST = make_boolean(os.getenv("RESET_TEST", True))

PARTICL_RPC_PORT_BASE = int(os.getenv("PARTICL_RPC_PORT_BASE", BASE_RPC_PORT))
BITCOIN_RPC_PORT_BASE = int(os.getenv("BITCOIN_RPC_PORT_BASE", BTC_BASE_RPC_PORT))
LITECOIN_RPC_PORT_BASE = int(os.getenv("LITECOIN_RPC_PORT_BASE", LTC_BASE_RPC_PORT))
DECRED_WALLET_RPC_PORT_BASE = int(
    os.getenv("DECRED_WALLET_RPC_PORT_BASE", DECRED_WALLET_RPC_PORT_BASE)
)
NAMECOIN_RPC_PORT_BASE = int(os.getenv("NAMECOIN_RPC_PORT_BASE", NMC_BASE_RPC_PORT))
XMR_BASE_RPC_PORT = int(os.getenv("XMR_BASE_RPC_PORT", XMR_BASE_RPC_PORT))
BITCOINCASH_RPC_PORT_BASE = int(
    os.getenv("BITCOINCASH_RPC_PORT_BASE", BCH_BASE_RPC_PORT)
)
DOGECOIN_RPC_PORT_BASE = int(os.getenv("DOGECOIN_RPC_PORT_BASE", DOGE_BASE_RPC_PORT))
TEST_COINS_LIST = os.getenv("TEST_COINS_LIST", "bitcoin,monero")
ANVIL_PORT = int(os.getenv("TEST_ANVIL_PORT", "8659"))

NUM_NODES = int(os.getenv("NUM_NODES", 3))
EXTRA_CONFIG_JSON = json.loads(os.getenv("EXTRA_CONFIG_JSON", "{}"))

SIMPLEX_SERVER_FINGERPRINT = os.getenv("SIMPLEX_SERVER_FINGERPRINT", "")
SIMPLEX_SERVER_PASSWORD = os.getenv("SIMPLEX_SERVER_PASSWORD", "password")
SIMPLEX_SERVER_HOST = os.getenv("SIMPLEX_SERVER_HOST", "127.0.0.1")
SIMPLEX_SERVER_PORT = os.getenv("SIMPLEX_SERVER_PORT", "5223")
SIMPLEX_SERVER_ADDRESS = os.getenv(
    "SIMPLEX_SERVER_ADDRESS",
    f"smp://{SIMPLEX_SERVER_FINGERPRINT}:{SIMPLEX_SERVER_PASSWORD}@{SIMPLEX_SERVER_HOST}:{SIMPLEX_SERVER_PORT}",
)
SIMPLEX_WS_PORT = int(os.getenv("SIMPLEX_WS_PORT", "5225"))
SIMPLEX_GROUP_LINK = os.getenv("SIMPLEX_GROUP_LINK", "")
SIMPLEX_CLIENT_PATH = os.path.expanduser(os.getenv("SIMPLEX_CLIENT_PATH", ""))

# Comma separated list of message networks to enable: smsg,simplex,nostr
# When empty, uses simplex if SIMPLEX_CLIENT_PATH is set, else the default (smsg).
TEST_MESSAGE_NETWORKS = os.getenv("TEST_MESSAGE_NETWORKS", "")
NOSTR_TEST_RELAYS = os.getenv("NOSTR_TEST_RELAYS", "ws://127.0.0.1:8765")

logger = logging.getLogger()
logger.level = logging.DEBUG
if not len(logger.handlers):
    logger.addHandler(logging.StreamHandler(sys.stdout))


def calldcrrpc(
    node_id, method, params=[], base_rpc_port=DECRED_WALLET_RPC_PORT_BASE + PORT_OFS
):
    auth = "user:dcr_pwd"
    return callrpc_dcr(base_rpc_port + node_id, auth, method, params)


def make_rpc_func(base_rpc_port, auth_template, default_wallet=None):

    def rpc_func(node_id, method, params=None, wallet=None, timeout=None):
        auth = auth_template.format(node_id)
        return callrpc(
            base_rpc_port + node_id,
            auth,
            method,
            params,
            wallet if wallet is not None else default_wallet,
            timeout=timeout,
        )

    return rpc_func


def updateThread(cls):
    while not cls.delay_event.is_set():
        try:
            if cls.btc_addr is not None:
                cls.callbtcrpc(0, "generatetoaddress", [1, cls.btc_addr])
            if cls.ltc_addr is not None:
                cls.callltcrpc(0, "generatetoaddress", [1, cls.ltc_addr])
            if cls.nmc_addr is not None:
                cls.callnmcrpc(0, "generatetoaddress", [1, cls.nmc_addr])
            if cls.pivx_addr is not None:
                cls.callpivxrpc(0, "generatetoaddress", [1, cls.pivx_addr])
            if cls.dash_addr is not None:
                cls.calldashrpc(0, "generatetoaddress", [1, cls.dash_addr])
            if cls.firo_addr is not None:
                cls.callfirorpc(0, "generatetoaddress", [1, cls.firo_addr])
            if cls.bch_addr is not None:
                cls.callbchrpc(0, "generatetoaddress", [1, cls.bch_addr])
            if cls.doge_addr is not None:
                cls.calldogerpc(0, "generatetoaddress", [1, cls.doge_addr])
            if cls.north_addr is not None:
                cls.callnorthrpc(0, "generatetoaddress", [1, cls.north_addr])
        except Exception as e:
            print(f"updateThread error: {e}")
        cls.delay_event.wait(random.uniform(cls.update_min, cls.update_max))


def updateThreadXMR(cls):
    xmr_auth = None
    if os.getenv("XMR_RPC_USER", "") != "":
        xmr_auth = (os.getenv("XMR_RPC_USER", ""), os.getenv("XMR_RPC_PWD", ""))

    while not cls.delay_event.is_set():
        try:
            if cls.xmr_addr is not None:
                callrpc_xmr(
                    XMR_BASE_RPC_PORT + 1,
                    "generateblocks",
                    {"wallet_address": cls.xmr_addr, "amount_of_blocks": 1},
                    auth=xmr_auth,
                )
        except Exception as e:
            print(f"updateThreadXMR error: {e}")
        cls.delay_event.wait(random.uniform(cls.xmr_update_min, cls.xmr_update_max))


def updateThreadDCR(cls):
    while not cls.delay_event.is_set():
        try:
            pass
            num_passed: int = 0
            for i in range(30):
                try:
                    calldcrrpc(0, "purchaseticket", [cls.dcr_acc, 0, 1])
                    num_passed += 1
                    if num_passed >= 5:
                        break
                    cls.delay_event.wait(0.1)
                except Exception as e:
                    if "double spend" in str(e):
                        pass
                    else:
                        logging.warning(f"updateThreadDCR purchaseticket {e}")
                    cls.delay_event.wait(0.5)
            try:
                if num_passed >= 5:
                    calldcrrpc(
                        0,
                        "generate",
                        [
                            1,
                        ],
                    )
            except Exception as e:
                logging.warning(f"updateThreadDCR generate {e}")
        except Exception as e:
            print("updateThreadDCR error", str(e))
        cls.delay_event.wait(random.uniform(cls.dcr_update_min, cls.dcr_update_max))


def signal_handler(self, sig, frame):
    if self.delay_event.is_set():
        return
    os.write(sys.stdout.fileno(), f"Signal {sig} detected.\n".encode("utf-8"))
    self.delay_event.set()


def run_process(client_id):
    client_path = os.path.join(test_path, f"client{client_id}")
    testargs = [
        "basicswap-run",
        "-datadir=" + client_path,
        "-regtest",
        f"-logprefix=BSX{client_id}",
    ]
    with patch.object(sys, "argv", testargs):
        runSystem.main()


def start_processes(self):
    multiprocessing.set_start_method("spawn")
    self.delay_event.clear()

    for i in range(NUM_NODES):
        self.processes.append(
            multiprocessing.Process(
                target=run_process,
                args=(i,),
            )
        )
        self.processes[-1].start()

    wallets_password: str = os.getenv("TEST_WALLET_ENCRYPTION_PWD", None)
    for i in range(NUM_NODES):
        waitForServer(self.delay_event, UI_PORT + i)
        if wallets_password:
            read_json_api(UI_PORT + i, "unlock", {"password": wallets_password})

    if "monero" in self.test_coins_list:
        try:
            for i in range(8):
                wallets = read_json_api(UI_PORT + 1, "wallets")
                if "XMR" in wallets and "main_address" in wallets["XMR"]:
                    break
                logging.info("Waiting for wallets output")
                self.delay_event.wait(1.0)
            self.xmr_addr = wallets["XMR"]["main_address"]
        except Exception as e:
            logging.error("{} - wallets json: {}".format(str(e), json.dumps(wallets)))
            raise

        xmr_auth = None
        if os.getenv("XMR_RPC_USER", "") != "":
            xmr_auth = (os.getenv("XMR_RPC_USER", ""), os.getenv("XMR_RPC_PWD", ""))

        num_blocks: int = 100
        if (
            callrpc_xmr(XMR_BASE_RPC_PORT + 1, "get_block_count", auth=xmr_auth)[
                "count"
            ]
            < num_blocks
        ):
            logging.info(f"Mining {num_blocks} Monero blocks to {self.xmr_addr}.")
            callrpc_xmr(
                XMR_BASE_RPC_PORT + 1,
                "generateblocks",
                {"wallet_address": self.xmr_addr, "amount_of_blocks": num_blocks},
                auth=xmr_auth,
            )
        logging.info(
            "XMR blocks: {}".format(
                callrpc_xmr(XMR_BASE_RPC_PORT + 1, "get_block_count", auth=xmr_auth)[
                    "count"
                ]
            )
        )

    self.callpartrpc = make_rpc_func(
        PARTICL_RPC_PORT_BASE + PORT_OFS, "test_part_{0}:test_part_pwd_{0}"
    )
    logging.info("Adding Particl anon outputs")
    outputs = []
    for i in range(48):
        sx_addr = self.callpartrpc(1, "getnewstealthaddress")
        outputs.append({"address": sx_addr, "amount": 0.5})
    self.callpartrpc(0, "sendtypeto", ["part", "anon", outputs])

    if "bitcoin" in self.test_coins_list:
        self.callbtcrpc = make_rpc_func(
            BITCOIN_RPC_PORT_BASE + PORT_OFS,
            "test_btc_{0}:test_btc_pwd_{0}",
            default_wallet="bsx_wallet",
        )
        self.btc_addr = self.callbtcrpc(0, "getnewaddress", ["mining_addr", "bech32"])
        num_blocks: int = 500  # Mine enough to activate segwit
        if self.callbtcrpc(0, "getblockcount") < num_blocks:
            logging.info(f"Mining {num_blocks} Bitcoin blocks to {self.btc_addr}")
            self.callbtcrpc(
                0, "generatetoaddress", [num_blocks, self.btc_addr], timeout=20
            )
        logging.info("BTC blocks: {}".format(self.callbtcrpc(0, "getblockcount")))

    if "litecoin" in self.test_coins_list:
        self.callltcrpc = make_rpc_func(
            LITECOIN_RPC_PORT_BASE + PORT_OFS, "test_ltc_{0}:test_ltc_pwd_{0}"
        )
        self.ltc_addr = self.callltcrpc(
            0, "getnewaddress", ["mining_addr"], wallet="bsx_wallet"
        )
        num_blocks: int = 431
        have_blocks: int = self.callltcrpc(0, "getblockcount")
        if have_blocks < 500:
            logging.info(f"Mining {num_blocks} Litecoin blocks to {self.ltc_addr}")
            self.callltcrpc(
                0,
                "generatetoaddress",
                [num_blocks - have_blocks, self.ltc_addr],
                wallet="bsx_wallet",
            )

            # https://github.com/litecoin-project/litecoin/issues/807
            # Block 432 is when MWEB activates. It requires a peg-in. You'll need to generate an mweb address and send some coins to it. Then it will allow you to mine the next block.
            mweb_addr = self.callltcrpc(
                0, "getnewaddress", ["mweb_addr", "mweb"], wallet="mweb"
            )
            self.callltcrpc(0, "sendtoaddress", [mweb_addr, 1.0], wallet="bsx_wallet")
            num_blocks = 69

            have_blocks: int = self.callltcrpc(0, "getblockcount")
            self.callltcrpc(
                0,
                "generatetoaddress",
                [500 - have_blocks, self.ltc_addr],
                wallet="bsx_wallet",
            )

    if "decred" in self.test_coins_list:
        # dcrwallet passes consensus methods like "generate" through to dcrd,
        # failing with "disconnected from consensus RPC" until its dcrd
        # connection is established.
        for i in range(30):
            try:
                if calldcrrpc(0, "walletinfo")["daemonconnected"]:
                    break
            except Exception as e:
                logging.warning(f"Waiting for DCR wallet RPC: {e}")
            self.delay_event.wait(1.0)
        else:
            raise ValueError("dcrwallet not connected to dcrd")
        if RESET_TEST:
            _ = calldcrrpc(0, "getnewaddress")
            # assert (addr == self.dcr_addr)
            self.dcr_acc = calldcrrpc(
                0,
                "getaccount",
                [
                    self.dcr_addr,
                ],
            )
            calldcrrpc(
                0,
                "generate",
                [
                    110,
                ],
            )
        else:
            self.dcr_acc = calldcrrpc(
                0,
                "getaccount",
                [
                    self.dcr_addr,
                ],
            )

        self.update_thread_dcr = threading.Thread(target=updateThreadDCR, args=(self,))
        self.update_thread_dcr.start()

    if "pivx" in self.test_coins_list:
        self.callpivxrpc = make_rpc_func(
            PIVX_RPC_PORT_BASE + PORT_OFS, "test_pivx_{0}:test_pivx_pwd_{0}"
        )
        self.pivx_addr = self.callpivxrpc(0, "getnewaddress", ["mining_addr"])
        num_blocks: int = (
            1352  # CHECKLOCKTIMEVERIFY soft-fork activates at (regtest) block height 1351.
        )
        have_blocks: int = self.callpivxrpc(0, "getblockcount")
        if have_blocks < num_blocks:
            logging.info(
                f"Mining {num_blocks - have_blocks} PIVX blocks to {self.pivx_addr}"
            )
            self.callpivxrpc(
                0,
                "generatetoaddress",
                [num_blocks - have_blocks, self.pivx_addr],
            )

    if "dash" in self.test_coins_list:
        self.calldashrpc = make_rpc_func(
            DASH_RPC_PORT_BASE + PORT_OFS, "test_dash_{0}:test_dash_pwd_{0}"
        )
        self.dash_addr = self.calldashrpc(0, "getnewaddress", ["mining_addr"])
        num_blocks: int = 200
        have_blocks: int = self.calldashrpc(0, "getblockcount")
        if have_blocks < num_blocks:
            logging.info(
                f"Mining {num_blocks - have_blocks} DASH blocks to {self.dash_addr}"
            )
            self.calldashrpc(
                0,
                "generatetoaddress",
                [num_blocks - have_blocks, self.dash_addr],
            )

    if "firo" in self.test_coins_list:
        self.callfirorpc = make_rpc_func(
            FIRO_RPC_PORT_BASE + PORT_OFS, "test_firo_{0}:test_firo_pwd_{0}"
        )
        self.firo_addr = self.callfirorpc(0, "getnewaddress", ["mining_addr"])
        num_blocks: int = 1352
        have_blocks: int = self.callfirorpc(0, "getblockcount")
        if have_blocks < num_blocks:
            logging.info(
                f"Mining {num_blocks - have_blocks} Firo blocks to {self.firo_addr}"
            )
            self.callfirorpc(
                0,
                "generatetoaddress",
                [num_blocks - have_blocks, self.firo_addr],
            )

    if "bitcoincash" in self.test_coins_list:
        self.callbchrpc = make_rpc_func(
            BITCOINCASH_RPC_PORT_BASE + PORT_OFS, "test_bch_{0}:test_bch_pwd_{0}"
        )
        self.bch_addr = self.callbchrpc(
            0, "getnewaddress", ["mining_addr"], wallet="bsx_wallet"
        )
        num_blocks: int = 200
        have_blocks: int = self.callbchrpc(0, "getblockcount")
        if have_blocks < num_blocks:
            logging.info(
                f"Mining {num_blocks - have_blocks} Bitcoincash blocks to {self.bch_addr}"
            )
            self.callbchrpc(
                0,
                "generatetoaddress",
                [num_blocks - have_blocks, self.bch_addr],
                wallet="bsx_wallet",
            )

    if "dogecoin" in self.test_coins_list:
        self.calldogerpc = make_rpc_func(
            DOGECOIN_RPC_PORT_BASE + PORT_OFS, "test_doge_{0}:test_doge_pwd_{0}"
        )
        self.doge_addr = self.calldogerpc(0, "getnewaddress", ["mining_addr"])
        num_blocks: int = 200
        have_blocks: int = self.calldogerpc(0, "getblockcount")
        if have_blocks < num_blocks:
            logging.info(
                f"Mining {num_blocks - have_blocks} Dogecoin blocks to {self.doge_addr}"
            )
            self.calldogerpc(
                0, "generatetoaddress", [num_blocks - have_blocks, self.doge_addr]
            )

    if "namecoin" in self.test_coins_list:
        self.callnmcrpc = make_rpc_func(
            NAMECOIN_RPC_PORT_BASE + PORT_OFS,
            "test_nmc_{0}:test_nmc_pwd_{0}",
            default_wallet="bsx_wallet",
        )
        self.nmc_addr = self.callnmcrpc(0, "getnewaddress", ["mining_addr", "bech32"])
        num_blocks: int = 500
        have_blocks: int = self.callnmcrpc(0, "getblockcount")
        if have_blocks < num_blocks:
            logging.info(
                f"Mining {num_blocks - have_blocks} Namecoin blocks to {self.nmc_addr}"
            )
            self.callnmcrpc(
                0, "generatetoaddress", [num_blocks - have_blocks, self.nmc_addr]
            )

    if "truenorth" in self.test_coins_list:
        self.callnorthrpc = make_rpc_func(
            TRUENORTH_RPC_PORT_BASE + PORT_OFS,
            "test_north_{0}:test_north_pwd_{0}",
            default_wallet="bsx_wallet",
        )
        self.north_addr = self.callnorthrpc(
            0, "getnewaddress", ["mining_addr", "bech32"]
        )
        num_blocks: int = 500
        have_blocks: int = self.callnorthrpc(0, "getblockcount")
        if have_blocks < num_blocks:
            logging.info(
                f"Mining {num_blocks - have_blocks} TrueNorth blocks to {self.north_addr}"
            )
            # Blocks are RandomX hashed, in batches an RPC call stays within its timeout
            while have_blocks < num_blocks:
                batch: int = min(20, num_blocks - have_blocks)
                self.callnorthrpc(0, "generatetoaddress", [batch, self.north_addr])
                have_blocks += batch

    if RESET_TEST:
        # Lower output split threshold for more stakeable outputs
        for i in range(NUM_NODES):
            self.callpartrpc(
                i,
                "walletsettings",
                [
                    "stakingoptions",
                    {"stakecombinethreshold": 100, "stakesplitthreshold": 200},
                ],
            )
    self.update_thread = threading.Thread(target=updateThread, args=(self,))
    self.update_thread.start()

    self.update_thread_xmr = threading.Thread(target=updateThreadXMR, args=(self,))
    self.update_thread_xmr.start()

    # Wait for height, or sequencelock is thrown off by genesis blocktime
    num_blocks = 3
    logging.info(f"Waiting for Particl chain height {num_blocks}")
    for i in range(60):
        if self.delay_event.is_set():
            raise ValueError("Test stopped.")
        particl_blocks = self.callpartrpc(0, "getblockcount")
        print("particl_blocks", particl_blocks)
        if particl_blocks >= num_blocks:
            break
        self.delay_event.wait(1)
    logging.info("PART blocks: %d", self.callpartrpc(0, "getblockcount"))
    assert particl_blocks >= num_blocks


def getSimplexNetworkConfig(i):
    simplex_options = {
        "type": "simplex",
        "server_address": SIMPLEX_SERVER_ADDRESS,
        "client_path": SIMPLEX_CLIENT_PATH,
        "ws_port": SIMPLEX_WS_PORT + i,
        "group_link": SIMPLEX_GROUP_LINK,
        "enabled": True,
    }
    return simplex_options


def getNostrNetworkConfig(i):
    from coincurve.keys import PrivateKey

    return {
        "type": "nostr",
        "relays": [r.strip() for r in NOSTR_TEST_RELAYS.split(",") if r.strip()],
        "private_key": PrivateKey().to_hex(),
        "enabled": True,
    }


def applyMessageNetworksConfig(settings, i, bridges=None) -> bool:
    """Set settings["networks"] from TEST_MESSAGE_NETWORKS, returns True if modified.

    bridges: optional list of network types to attach as ``bridged`` on the first
    configured network, e.g. ``["smsg"]``.  When omitted, reads
    ``TEST_MESSAGE_NETWORKS_BRIDGE`` (comma-separated types).
    """
    network_names = [n.strip() for n in TEST_MESSAGE_NETWORKS.split(",") if n.strip()]
    if len(network_names) < 1 and SIMPLEX_CLIENT_PATH != "":
        # Legacy behaviour: Simplex only when a client path is set
        network_names = ["simplex"]

    if len(network_names) < 1:
        return False

    if bridges is None:
        bridge_env = os.getenv("TEST_MESSAGE_NETWORKS_BRIDGE", "").strip()
        if bridge_env:
            bridges = [t.strip() for t in bridge_env.split(",") if t.strip()]

    logging.info(f"Setting message networks: {network_names}")
    networks = []
    for name in network_names:
        if name == "smsg":
            network = {"type": "smsg", "enabled": True}
        elif name == "simplex":
            network = getSimplexNetworkConfig(i)
        elif name == "nostr":
            network = getNostrNetworkConfig(i)
        else:
            raise ValueError(f"Unknown message network: {name}")
        networks.append(network)

    if bridges and len(networks) > 0:
        networks[0]["bridged"] = [{"type": t} for t in bridges]

    settings["networks"] = networks
    return True


def modifyConfig(test_path, i):
    config_path = os.path.join(test_path, f"client{i}", cfg.CONFIG_FILENAME)
    with open(config_path) as fp:
        settings = json.load(fp)

    applyMessageNetworksConfig(settings, i)

    with open(config_path, "w") as fp:
        json.dump(settings, fp, indent=4)


class BaseTestWithPrepare(unittest.TestCase):
    __test__ = False

    update_min = int(os.getenv("UPDATE_THREAD_MIN_WAIT", "1"))
    update_max = update_min * 4

    xmr_update_min = int(os.getenv("XMR_UPDATE_THREAD_MIN_WAIT", "1"))
    xmr_update_max = xmr_update_min * 4

    dcr_update_min = int(os.getenv("DCR_UPDATE_THREAD_MIN_WAIT", "1"))
    dcr_update_max = dcr_update_min * 4

    delay_event = threading.Event()
    update_thread = None
    update_thread_xmr = None
    update_thread_dcr = None
    processes = []
    anvil = None
    btc_addr = None
    ltc_addr = None
    dcr_addr = "SsppG7KLiH52NC7iJmUVGVq89FLS83E5vho"
    dcr_acc = None
    nmc_addr = None
    xmr_addr = None
    pivx_addr = None
    dash_addr = None
    firo_addr = None
    bch_addr = None
    doge_addr = None
    north_addr = None
    test_coins_list = TEST_COINS_LIST.split(",")

    def setUp(self):
        if self.delay_event.is_set():
            self.skipTest("Test stopped")
        super().setUp()

    @classmethod
    def modifyConfig(cls, test_path, i):
        modifyConfig(test_path, i)

    @classmethod
    def setupNodes(cls):
        logging.info(f"Preparing {NUM_NODES} nodes.")
        wallets_password: str = os.getenv("TEST_WALLET_ENCRYPTION_PWD", None)
        prepare_nodes(
            NUM_NODES,
            ",".join(cls.test_coins_list),
            True,
            {"min_sequence_lock_seconds": 60},
            PORT_OFS,
            wallets_password=wallets_password,
        )

    @classmethod
    def setUpClass(cls):
        cls.addClassCleanup(
            cls.finalise
        )  # tearDownClass is not run if setUpClass fails
        super().setUpClass()

        random.seed(time.time())

        if "ethereum" in cls.test_coins_list or "arc" in cls.test_coins_list:
            arc = "arc" in cls.test_coins_list
            if arc and "ethereum" in cls.test_coins_list:
                raise ValueError("Use one EVM chain per pair test")
            prefix = "ARC" if arc else "ETH"
            wallet = "USDC_ARC" if arc else "ETH"
            cls.anvil = Anvil(ANVIL_PORT, "swapfactory" if arc else "swapcreator")
            cls.enterClassContext(
                patch.dict(
                    os.environ,
                    {
                        f"{prefix}_RPC_URL": f"http://127.0.0.1:{ANVIL_PORT}",
                        f"{prefix}_CONTRACT_ADDRESS": cls.anvil.contract_address,
                    },
                )
            )

        if os.path.exists(test_path) and not RESET_TEST:
            logging.info(f"Continuing with existing directory: {test_path}")
        else:
            cls.setupNodes()
            for i in range(NUM_NODES):
                cls.modifyConfig(test_path, i)

        signal.signal(
            signal.SIGINT, lambda signal, frame: signal_handler(cls, signal, frame)
        )

        start_processes(cls)
        waitForServer(cls.delay_event, UI_PORT + 0)
        waitForServer(cls.delay_event, UI_PORT + 1)

        if cls.anvil is not None:
            address = post_json_api(
                UI_PORT + 0, f"wallets/{wallet}/nextdepositaddr", {}
            )
            txid = cls.anvil.iface(KEY_0).withdrawCoin("1000", address, False)
            cls.anvil.rpc.wait_receipt(bytes.fromhex(txid))

    @classmethod
    def finalise(cls):
        logging.info("Stopping test")
        cls.delay_event.set()
        if cls.update_thread:
            cls.update_thread.join()
        if cls.update_thread_xmr:
            cls.update_thread_xmr.join()
        if cls.update_thread_dcr:
            cls.update_thread_dcr.join()
        close_rpc_connections()
        for p in cls.processes:
            p.terminate()
        for p in cls.processes:
            p.join()
        cls.update_thread = None
        cls.update_thread_xmr = None
        cls.update_thread_dcr = None
        cls.processes = []
        if cls.anvil is not None:
            cls.anvil.stop()
            cls.anvil = None


class Test(BaseTestWithPrepare):
    def test_persistent(self):
        while not self.delay_event.is_set():
            logging.info("Looping indefinitely, ctrl+c to exit.")
            self.delay_event.wait(10)


if __name__ == "__main__":
    unittest.main()
