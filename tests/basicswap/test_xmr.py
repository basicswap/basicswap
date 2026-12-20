#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2020-2024 tecnovert
# Copyright (c) 2024-2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import json
import logging
import os
import random
import shutil
import signal
import sys
import threading
import time
import traceback
import unittest

from copy import deepcopy
from unittest.mock import patch

from coincurve.keys import PrivateKey

import basicswap.config as cfg
import basicswap.funds_proof as funds_proof
from basicswap.db import Concepts
from basicswap.basicswap import (
    Coins,
    BasicSwap,
    BidStates,
    SwapTypes,
    DebugTypes,
)
from basicswap.basicswap_util import (
    TxLockTypes,
    EventLogTypes,
    MessageTypes,
    XmrSplitMsgTypes,
)
from basicswap.messages_npb import XmrSplitMessage
from basicswap.util import COIN, format_amount, make_int, TemporaryError
from basicswap.util.address import toWIF
from basicswap.rpc import (
    callrpc,
)
from basicswap.rpc_xmr import (
    callrpc_xmr,
)
from basicswap.interface.xmr.xmr import (
    XMR_COIN,
    XMRTxOut,
)
from tests.basicswap.util.common import (
    ensureXmrProofOutputs,
    make_boolean,
    post_json_req,
    read_json_api,
    requireFundsProofs,
    callrpc_cli,
    prepareDataDir,
    prepare_balance,
    make_rpc_func,
    checkForks,
    stopDaemons,
    wait_for_bid,
    wait_for_event,
    wait_for_offer,
    wait_for_no_offer,
    wait_for_none_active,
    wait_for_balance,
    wait_for_unspent,
    waitForRPC,
    compare_bid_states,
    extract_states_from_xu_file,
    TEST_HTTP_HOST,
    TEST_HTTP_PORT,
    BASE_RPC_PORT,
    BASE_ZMQ_PORT,
    BTC_BASE_PORT,
    BTC_BASE_RPC_PORT,
    LTC_BASE_PORT,
    LTC_BASE_RPC_PORT,
    PREFIX_SECRET_KEY_REGTEST,
    BTC_USE_DESCRIPTORS,
    BTC_USE_LEGACY_KEY_PATHS,
    TEST_FUNDS_PROOF,
)
from basicswap.db_util import (
    remove_expired_data,
)
from basicswap.bin.run import startDaemon, startXmrDaemon, startXmrWalletDaemon

logger = logging.getLogger()

NUM_NODES = 3
NUM_XMR_NODES = 3
TEST_DIR = os.path.expanduser(os.getenv("TEST_DIR", cfg.TEST_DATADIRS))

XMR_BASE_P2P_PORT = 17792
XMR_BASE_RPC_PORT = 21792
XMR_BASE_ZMQ_PORT = 22792
XMR_BASE_WALLET_RPC_PORT = 23792
# monerod's log-level, as a level or categories, e.g. 1 or 0,blockchain:DEBUG
XMR_LOG_LEVEL = os.getenv("XMR_LOG_LEVEL", "")

signal_event = threading.Event()  # Set if test was cancelled
test_delay_event = threading.Event()
RESET_TEST = make_boolean(os.getenv("RESET_TEST", True))


def prepareXmrDataDir(datadir, node_id, conf_file, num_nodes=NUM_XMR_NODES):
    node_dir = os.path.join(datadir, "xmr_" + str(node_id))
    if not os.path.exists(node_dir):
        os.makedirs(node_dir)
    cfg_file_path = os.path.join(node_dir, conf_file)
    if os.path.exists(cfg_file_path):
        return
    with open(cfg_file_path, "w+") as fp:
        fp.write("regtest=1\n")
        fp.write("keep-fakechain=1\n")
        fp.write("data-dir={}\n".format(node_dir))
        fp.write("fixed-difficulty=1\n")
        # fp.write('offline=1\n')
        fp.write("p2p-bind-port={}\n".format(XMR_BASE_P2P_PORT + node_id))
        fp.write("rpc-bind-port={}\n".format(XMR_BASE_RPC_PORT + node_id))
        fp.write("p2p-bind-ip=127.0.0.1\n")
        fp.write("rpc-bind-ip=127.0.0.1\n")
        fp.write("prune-blockchain=1\n")
        fp.write("zmq-rpc-bind-port={}\n".format(XMR_BASE_ZMQ_PORT + node_id))
        fp.write("zmq-rpc-bind-ip=127.0.0.1\n")
        # Every client connects from 127.0.0.1, past the defaults of 25 per private ip and 100 in all
        fp.write("rpc-max-connections-per-private-ip=1000\n")
        fp.write("rpc-max-connections=1000\n")
        # Every peer connects from 127.0.0.1, past the default of one inbound p2p connection per ip
        fp.write("max-connections-per-ip={}\n".format(num_nodes))
        if XMR_LOG_LEVEL:
            fp.write("log-level={}\n".format(XMR_LOG_LEVEL))

        for i in range(0, num_nodes):
            if node_id == i:
                continue
            fp.write("add-exclusive-node=127.0.0.1:{}\n".format(XMR_BASE_P2P_PORT + i))


def prepare_swapclient_dir(
    datadir, node_id, network_key, network_pubkey, with_coins=set(), cls=None
):
    basicswap_dir = os.path.join(datadir, "basicswap_" + str(node_id))
    if not os.path.exists(basicswap_dir):
        os.makedirs(basicswap_dir)

    settings_path = os.path.join(basicswap_dir, cfg.CONFIG_FILENAME)
    settings = {
        "debug": True,
        "zmqhost": "tcp://127.0.0.1",
        "zmqport": BASE_ZMQ_PORT + node_id,
        "htmlhost": TEST_HTTP_HOST,
        "htmlport": TEST_HTTP_PORT + node_id,
        "network_key": network_key,
        "network_pubkey": network_pubkey,
        "chainclients": {
            "particl": {
                "connection_type": "rpc",
                "manage_daemon": False,
                "rpcport": BASE_RPC_PORT + node_id,
                "rpcuser": "test" + str(node_id),
                "rpcpassword": "test_pass" + str(node_id),
                "datadir": os.path.join(datadir, "part_" + str(node_id)),
                "bindir": cfg.PARTICL_BINDIR,
                "blocks_confirmed": 2,  # Faster testing
                "anon_tx_ring_size": 5,  # Faster testing
                "wallet_name": "bsx_wallet",
            },
            "bitcoin": {
                "connection_type": "rpc",
                "manage_daemon": False,
                "rpcport": BTC_BASE_RPC_PORT + node_id,
                "rpcuser": "test" + str(node_id),
                "rpcpassword": "test_pass" + str(node_id),
                "datadir": os.path.join(datadir, "btc_" + str(node_id)),
                "bindir": cfg.BITCOIN_BINDIR,
                "use_segwit": True,
                "use_descriptors": BTC_USE_DESCRIPTORS,
                "use_legacy_key_paths": BTC_USE_LEGACY_KEY_PATHS,
                "blocks_confirmed": 3,
                "wallet_name": "bsx_wallet",
            },
        },
        "check_progress_seconds": 2,
        "check_watched_seconds": 4,
        "check_expired_seconds": 60,
        "check_actions_seconds": 1,
        "check_split_messages_seconds": 2,
        "check_xmr_swaps_seconds": 1,
        "min_delay_event": 1,
        "max_delay_event": 4,
        "min_delay_event_short": 1,
        "max_delay_event_short": 3,
        "min_delay_retry": 2,
        "max_delay_retry": 10,
        "debug_ui": True,
        "restrict_unknown_seed_wallets": False,
        "check_updates": False,
    }

    if BTC_USE_DESCRIPTORS:
        settings["chainclients"]["bitcoin"]["watch_wallet_name"] = "bsx_watch"

    if Coins.XMR in with_coins:
        settings["chainclients"]["monero"] = {
            "connection_type": "rpc",
            "manage_daemon": False,
            "rpcport": XMR_BASE_RPC_PORT + node_id,
            "walletrpcport": XMR_BASE_WALLET_RPC_PORT + node_id,
            "walletrpcuser": "test" + str(node_id),
            "walletrpcpassword": "test_pass" + str(node_id),
            "wallet_name": "testwallet",
            "datadir": os.path.join(datadir, "xmr_" + str(node_id)),
            "bindir": cfg.XMR_BINDIR,
        }

    if Coins.LTC in with_coins:
        settings["chainclients"]["litecoin"] = {
            "connection_type": "rpc",
            "manage_daemon": False,
            "rpcport": LTC_BASE_RPC_PORT + node_id,
            "rpcuser": "test" + str(node_id),
            "rpcpassword": "test_pass" + str(node_id),
            "datadir": os.path.join(datadir, "ltc_" + str(node_id)),
            "bindir": cfg.LITECOIN_BINDIR,
            "use_segwit": True,
            "blocks_confirmed": 3,
            "wallet_name": "bsx_wallet",
        }

    if cls:
        cls.addCoinSettings(settings, datadir, node_id)

    with open(settings_path, "w") as fp:
        json.dump(settings, fp, indent=4)


def btcCli(cmd, node_id=0):
    return callrpc_cli(
        cfg.BITCOIN_BINDIR,
        os.path.join(TEST_DIR, "btc_" + str(node_id)),
        "regtest",
        cmd,
        cfg.BITCOIN_CLI,
    )


def ltcCli(cmd, node_id=0):
    return callrpc_cli(
        cfg.LITECOIN_BINDIR,
        os.path.join(TEST_DIR, "ltc_" + str(node_id)),
        "regtest",
        cmd,
        cfg.LITECOIN_CLI,
    )


def signal_handler(sig, frame):
    logging.info(f"signal {sig} detected.")
    signal_event.set()
    test_delay_event.set()


def waitForXMRNode(rpc_offset, max_tries=7):
    for i in range(max_tries + 1):
        try:
            callrpc_xmr(XMR_BASE_RPC_PORT + rpc_offset, "get_block_count")
            return
        except Exception as ex:
            if i < max_tries:
                logging.warning(
                    f"Can't connect to XMR RPC: {ex}. Retrying in {i + 1} second/s."
                )
                time.sleep(i + 1)
    raise ValueError("waitForXMRNode failed")


def waitForXMRWallet(rpc_offset, auth, max_tries=7):
    for i in range(max_tries + 1):
        try:
            callrpc_xmr(
                XMR_BASE_WALLET_RPC_PORT + rpc_offset, "get_languages", auth=auth
            )
            return
        except Exception as ex:
            if i < max_tries:
                logging.warning(
                    f"Can't connect to XMR wallet RPC: {ex}. Retrying in {i + 1} second/s."
                )
                time.sleep(i + 1)
    raise ValueError("waitForXMRWallet failed")


def callnoderpc(node_id, method, params=[], wallet=None, base_rpc_port=BASE_RPC_PORT):
    auth = "test{0}:test_pass{0}".format(node_id)
    return callrpc(base_rpc_port + node_id, auth, method, params, wallet)


pause_event = threading.Event()


def run_coins_loop(cls):
    while not test_delay_event.is_set():
        pause_event.wait()
        try:
            cls.coins_loop()
        except Exception as e:
            logging.warning("run_coins_loop " + str(e))
        test_delay_event.wait(cls.coins_loop_delay)


def run_loop(cls):
    while not test_delay_event.is_set():
        for c in cls.swap_clients:
            c.update()
        test_delay_event.wait(1.0)
    cls.run_loop_ended()


class BaseTest(unittest.TestCase):
    __test__ = False
    update_thread = None
    coins_update_thread = None
    swap_clients = []
    part_daemons = []
    btc_daemons = []
    ltc_daemons = []
    xmr_daemons = []
    xmr_wallet_auth = []
    restore_instance: bool = False
    extra_wait_time: int = 0
    num_nodes: int = NUM_NODES
    part_split_outputs: int = 0
    # Competing regtest stakes can spend outputs that exist on one branch only,
    # the other nodes then mark that branch invalid and never reorg onto it.
    part_staking_nodes: int = 1

    start_ltc_nodes: bool = False
    start_xmr_nodes: bool = True
    has_segwit: bool = True

    xmr_addr = None
    btc_addr = None
    ltc_addr = None
    coins_loop_delay = 1.0

    @classmethod
    def getRandomPubkey(cls):
        k = PrivateKey()
        return k.public_key.format()

    @classmethod
    def setUpClass(cls):
        if signal_event.is_set():
            raise ValueError("Test has been cancelled")
        test_delay_event.clear()
        random.seed(time.time())

        logger.propagate = False
        logger.handlers = []
        logger.setLevel(logging.INFO)  # DEBUG shows many messages from requests.post
        formatter = logging.Formatter("%(asctime)s %(levelname)s : %(message)s")
        stream_stdout = logging.StreamHandler(sys.stdout)
        stream_stdout.setFormatter(formatter)
        logger.addHandler(stream_stdout)

        logging.info("Setting up tests for class: " + cls.__name__)

        diagrams_dir = "doc/protocols/sequence_diagrams"
        cls.states_bidder = extract_states_from_xu_file(
            os.path.join(diagrams_dir, "ads.bidder.alt.xu"), "B"
        )
        cls.states_offerer = extract_states_from_xu_file(
            os.path.join(diagrams_dir, "ads.offerer.alt.xu"), "O"
        )

        cls.states_bidder_sh = extract_states_from_xu_file(
            os.path.join(diagrams_dir, "bidder.alt.xu"), "B"
        )
        cls.states_offerer_sh = extract_states_from_xu_file(
            os.path.join(diagrams_dir, "offerer.alt.xu"), "O"
        )

        if os.path.isdir(TEST_DIR):
            if RESET_TEST:
                logging.info("Removing test dir " + TEST_DIR)
                for name in os.listdir(TEST_DIR):
                    if name == "pivx-params":
                        continue
                    fullpath = os.path.join(TEST_DIR, name)
                    if os.path.isdir(fullpath):
                        shutil.rmtree(fullpath)
                    else:
                        os.remove(fullpath)
            else:
                logging.info("Restoring instance from " + TEST_DIR)
                cls.restore_instance = True
        else:
            logging.info("Creating test dir " + TEST_DIR)
        if not os.path.exists(TEST_DIR):
            os.makedirs(TEST_DIR)

        cls.stream_fp = logging.FileHandler(os.path.join(TEST_DIR, "test.log"))
        cls.stream_fp.setFormatter(formatter)
        logger.addHandler(cls.stream_fp)

        cls.prepareTestDir()

        try:
            logging.info("Preparing coin nodes")
            part_wallet_bin = "particl-wallet" + (".exe" if os.name == "nt" else "")
            for i in range(cls.num_nodes):
                if not cls.restore_instance:
                    data_dir = prepareDataDir(
                        TEST_DIR, i, "particl.conf", "part_", num_nodes=cls.num_nodes
                    )
                    if not os.path.exists(
                        os.path.join(
                            cfg.PARTICL_BINDIR,
                            part_wallet_bin,
                        )
                    ):
                        logging.warning(f"{part_wallet_bin} not found")
                    else:
                        try:
                            callrpc_cli(
                                cfg.PARTICL_BINDIR,
                                data_dir,
                                "regtest",
                                "-wallet=bsx_wallet -legacy create",
                                part_wallet_bin,
                            )
                        except Exception as e:
                            logging.warning(
                                f"particl-wallet create failed {e}, retrying without -legacy"
                            )
                            callrpc_cli(
                                cfg.PARTICL_BINDIR,
                                data_dir,
                                "regtest",
                                "-wallet=bsx_wallet create",
                                part_wallet_bin,
                            )

                cls.part_daemons.append(
                    startDaemon(
                        os.path.join(TEST_DIR, "part_" + str(i)),
                        cfg.PARTICL_BINDIR,
                        cfg.PARTICLD,
                        extra_config={"stdout_to_file": True},
                    )
                )
                logging.info(
                    "Started %s %d", cfg.PARTICLD, cls.part_daemons[-1].handle.pid
                )

            if not cls.restore_instance:
                for i in range(cls.num_nodes):
                    # Load mnemonics after all nodes have started to avoid staking getting stuck in TryToSync
                    rpc = make_rpc_func(i)
                    waitForRPC(rpc, test_delay_event)
                    rpc("reservebalance", [True, 1000000])
                    if i == 0:
                        rpc(
                            "extkeyimportmaster",
                            [
                                "abandon baby cabbage dad eager fabric gadget habit ice kangaroo lab absorb"
                            ],
                        )
                    elif i == 1:
                        rpc(
                            "extkeyimportmaster",
                            [
                                "pact mammal barrel matrix local final lecture chunk wasp survey bid various book strong spread fall ozone daring like topple door fatigue limb olympic",
                                "",
                                "true",
                            ],
                        )
                        rpc("getnewextaddress", ["lblExtTest"])
                        rpc("rescanblockchain")
                    else:
                        rpc("extkeyimportmaster", [rpc("mnemonic", ["new"])["master"]])
                    # Lower output split threshold for more stakeable outputs
                    rpc(
                        "walletsettings",
                        [
                            "stakingoptions",
                            {"stakecombinethreshold": 100, "stakesplitthreshold": 200},
                        ],
                    )
                    if i == 0 and cls.part_split_outputs > 0:
                        # Between the combine and split thresholds, so staking keeps each output whole
                        split_value = 150
                        count = min(
                            cls.part_split_outputs,
                            int(float(rpc("getbalance")) / 2 / split_value),
                        )
                        if count > 0:
                            outputs = {
                                rpc("getnewaddress"): split_value for _ in range(count)
                            }
                            rpc("sendmany", ["", outputs])
                callnoderpc(0, "reservebalance", [False])

                if cls.part_split_outputs > 0:
                    cls.preparePartStakeSources()
                if cls.part_staking_nodes > 1:
                    # Below this a stake can spend an output that only exists on the staker's fork
                    shared_stake_height = 24
                    for _ in range(120):
                        heights = [
                            make_rpc_func(i)("getblockcount")
                            for i in range(cls.num_nodes)
                        ]
                        if min(heights) >= shared_stake_height:
                            break
                        test_delay_event.wait(1)
                    else:
                        raise ValueError(
                            f"PART nodes did not reach height {shared_stake_height}"
                        )
                for i in range(1, cls.part_staking_nodes):
                    # Node 1 funds PART swaps, and staked coins can't be spent until they mature
                    reserve = [True, 2000] if i == 1 else [False]
                    make_rpc_func(i)("reservebalance", reserve)

            btc_wallet_bin = "bitcoin-wallet" + (".exe" if os.name == "nt" else "")
            for i in range(cls.num_nodes):
                if not cls.restore_instance:
                    data_dir = prepareDataDir(
                        TEST_DIR,
                        i,
                        "bitcoin.conf",
                        "btc_",
                        base_p2p_port=BTC_BASE_PORT,
                        base_rpc_port=BTC_BASE_RPC_PORT,
                        num_nodes=cls.num_nodes,
                    )
                    if not os.path.exists(
                        os.path.join(
                            cfg.BITCOIN_BINDIR,
                            btc_wallet_bin,
                        )
                    ):
                        logging.warning(f"{btc_wallet_bin} not found.")
                    else:
                        if BTC_USE_DESCRIPTORS:
                            # How to set blank and disable_private_keys with wallet util?
                            pass
                        else:
                            try:
                                callrpc_cli(
                                    cfg.BITCOIN_BINDIR,
                                    data_dir,
                                    "regtest",
                                    "-wallet=bsx_wallet -legacy create",
                                    btc_wallet_bin,
                                )
                            except Exception as e:
                                logging.warning(
                                    f"bitcoin-wallet create failed {e}, retrying without -legacy"
                                )
                                callrpc_cli(
                                    cfg.BITCOIN_BINDIR,
                                    data_dir,
                                    "regtest",
                                    "-wallet=bsx_wallet create",
                                    btc_wallet_bin,
                                )

                cls.btc_daemons.append(
                    startDaemon(
                        os.path.join(TEST_DIR, "btc_" + str(i)),
                        cfg.BITCOIN_BINDIR,
                        cfg.BITCOIND,
                        extra_config={"stdout_to_file": True},
                    )
                )
                logging.info(
                    "Started %s %d", cfg.BITCOIND, cls.part_daemons[-1].handle.pid
                )

                if BTC_USE_DESCRIPTORS:
                    rpc_func = make_rpc_func(i, base_rpc_port=BTC_BASE_RPC_PORT)
                    waitForRPC(
                        rpc_func, test_delay_event, rpc_command="getblockchaininfo"
                    )
                    # wallet_name, disable_private_keys, blank, passphrase, avoid_reuse, descriptors
                    rpc_func(
                        "createwallet", ["bsx_wallet", False, True, "", False, True]
                    )
                    rpc_func("createwallet", ["bsx_watch", True, True, "", False, True])
                else:
                    waitForRPC(
                        make_rpc_func(i, base_rpc_port=BTC_BASE_RPC_PORT),
                        test_delay_event,
                    )

            if cls.start_ltc_nodes:
                ltc_wallet_bin = "litecoin-wallet" + (".exe" if os.name == "nt" else "")
                for i in range(cls.num_nodes):
                    if not cls.restore_instance:
                        data_dir = prepareDataDir(
                            TEST_DIR,
                            i,
                            "litecoin.conf",
                            "ltc_",
                            base_p2p_port=LTC_BASE_PORT,
                            base_rpc_port=LTC_BASE_RPC_PORT,
                            num_nodes=cls.num_nodes,
                        )
                        if not os.path.exists(
                            os.path.join(cfg.LITECOIN_BINDIR, ltc_wallet_bin)
                        ):
                            logging.warning(f"{ltc_wallet_bin} not found.")
                        else:
                            callrpc_cli(
                                cfg.LITECOIN_BINDIR,
                                data_dir,
                                "regtest",
                                "-wallet=bsx_wallet create",
                                ltc_wallet_bin,
                            )

                    cls.ltc_daemons.append(
                        startDaemon(
                            os.path.join(TEST_DIR, "ltc_" + str(i)),
                            cfg.LITECOIN_BINDIR,
                            cfg.LITECOIND,
                            extra_config={"stdout_to_file": True},
                        )
                    )
                    logging.info(
                        "Started %s %d", cfg.LITECOIND, cls.part_daemons[-1].handle.pid
                    )

                    waitForRPC(
                        make_rpc_func(i, base_rpc_port=LTC_BASE_RPC_PORT),
                        test_delay_event,
                    )

            if cls.start_xmr_nodes:
                for i in range(cls.num_nodes):
                    if not cls.restore_instance:
                        prepareXmrDataDir(
                            TEST_DIR, i, "monerod.conf", num_nodes=cls.num_nodes
                        )

                    node_dir = os.path.join(TEST_DIR, "xmr_" + str(i))
                    cls.xmr_daemons.append(
                        startXmrDaemon(node_dir, cfg.XMR_BINDIR, cfg.XMRD)
                    )
                    logging.info(
                        "Started %s %d", cfg.XMRD, cls.xmr_daemons[-1].handle.pid
                    )
                    waitForXMRNode(i)

                    opts = [
                        "--daemon-address=127.0.0.1:{}".format(XMR_BASE_RPC_PORT + i),
                        "--no-dns",
                        "--rpc-bind-port={}".format(XMR_BASE_WALLET_RPC_PORT + i),
                        "--wallet-dir={}".format(os.path.join(node_dir, "wallets")),
                        "--log-file={}".format(os.path.join(node_dir, "wallet.log")),
                        "--rpc-login=test{0}:test_pass{0}".format(i),
                        "--shared-ringdb-dir={}".format(
                            os.path.join(node_dir, "shared-ringdb")
                        ),
                        "--allow-mismatched-daemon-version",
                    ]
                    cls.xmr_daemons.append(
                        startXmrWalletDaemon(
                            node_dir, cfg.XMR_BINDIR, cfg.XMR_WALLET_RPC, opts=opts
                        )
                    )

                for i in range(cls.num_nodes):
                    cls.xmr_wallet_auth.append((f"test{i}", f"test_pass{i}"))
                    logging.info(f"Creating XMR wallet {i}")

                    waitForXMRWallet(i, cls.xmr_wallet_auth[i])

                    if not cls.restore_instance:
                        cls.callxmrnodewallet(
                            cls,
                            i,
                            "create_wallet",
                            {"filename": "testwallet", "language": "English"},
                        )
                    else:
                        cls.callxmrnodewallet(
                            cls, i, "open_wallet", {"filename": "testwallet"}
                        )

            for i in range(cls.num_nodes):
                # Hook for descendant classes
                cls.prepareExtraDataDir(i)

            logging.info("Preparing swap clients.")
            if not cls.restore_instance:
                k = PrivateKey()
                cls.network_key = toWIF(PREFIX_SECRET_KEY_REGTEST, k.secret)
                cls.network_pubkey = k.public_key.format().hex()

            for i in range(cls.num_nodes):
                start_nodes = set()
                if cls.start_ltc_nodes:
                    start_nodes.add(Coins.LTC)
                if cls.start_xmr_nodes:
                    start_nodes.add(Coins.XMR)
                if not cls.restore_instance:
                    prepare_swapclient_dir(
                        TEST_DIR,
                        i,
                        cls.network_key,
                        cls.network_pubkey,
                        start_nodes,
                        cls,
                    )

                basicswap_dir = os.path.join(
                    os.path.join(TEST_DIR, "basicswap_" + str(i))
                )
                settings_path = os.path.join(basicswap_dir, cfg.CONFIG_FILENAME)
                with open(settings_path) as fs:
                    settings = json.load(fs)
                    if cls.restore_instance and i == 1:
                        cls.network_key = settings["network_key"]
                        cls.network_pubkey = settings["network_pubkey"]
                sc = BasicSwap(
                    basicswap_dir,
                    settings,
                    "regtest",
                    log_name=f"BasicSwap{i}",
                )
                cls.swap_clients.append(sc)
                if TEST_FUNDS_PROOF:
                    requireFundsProofs(sc, test_delay_event)
                sc.setDaemon(Coins.BTC, cls.btc_daemons[i])
                sc.setDaemon(Coins.PART, cls.part_daemons[i])

                if cls.start_ltc_nodes:
                    sc.setDaemon(Coins.LTC, cls.ltc_daemons[i])
                cls.addPIDInfo(sc, i)

                sc.start()
                if cls.start_xmr_nodes:
                    # Set XMR main wallet address
                    xmr_ci = sc.ci(Coins.XMR)
                    sc.setStringKV(
                        "main_wallet_addr_" + xmr_ci.coin_name().lower(),
                        xmr_ci.getMainWalletAddress(),
                    )

                if BTC_USE_DESCRIPTORS:
                    # sc.initialiseWallet(Coins.BTC)
                    # Import a random seed to keep the existing test behaviour. BTC core rescans even with timestamp: now.
                    sc.ci(Coins.BTC).initialiseWallet(random.randbytes(32))

            # Set future block rewards to nowhere (a random address), so wallet amounts stay constant
            void_block_rewards_pubkey = cls.getRandomPubkey()
            if cls.restore_instance:
                cls.btc_addr = (
                    cls.swap_clients[0]
                    .ci(Coins.BTC)
                    .pubkey_to_segwit_address(void_block_rewards_pubkey)
                )
                if cls.start_ltc_nodes:
                    cls.ltc_addr = (
                        cls.swap_clients[0]
                        .ci(Coins.LTC)
                        .pubkey_to_address(void_block_rewards_pubkey)
                    )
                if cls.start_xmr_nodes:
                    cls.xmr_addr = cls.callxmrnodewallet(cls, 1, "get_address")[
                        "address"
                    ]
            else:
                cls.btc_addr = callnoderpc(
                    0,
                    "getnewaddress",
                    ["mining_addr", "bech32"],
                    base_rpc_port=BTC_BASE_RPC_PORT,
                    wallet="bsx_wallet",
                )
                num_blocks = 400  # Mine enough to activate segwit
                logging.info(f"Mining {num_blocks} Bitcoin blocks to {cls.btc_addr}")
                callnoderpc(
                    0,
                    "generatetoaddress",
                    [num_blocks, cls.btc_addr],
                    base_rpc_port=BTC_BASE_RPC_PORT,
                )

                btc_addr1 = callnoderpc(
                    1,
                    "getnewaddress",
                    ["initial addr"],
                    base_rpc_port=BTC_BASE_RPC_PORT,
                    wallet="bsx_wallet",
                )
                for i in range(5):
                    callnoderpc(
                        0,
                        "sendtoaddress",
                        [btc_addr1, 100],
                        base_rpc_port=BTC_BASE_RPC_PORT,
                        wallet="bsx_wallet",
                    )

                # Switch addresses so wallet amounts stay constant
                num_blocks = 100
                cls.btc_addr = (
                    cls.swap_clients[0]
                    .ci(Coins.BTC)
                    .pubkey_to_segwit_address(void_block_rewards_pubkey)
                )
                logging.info(f"Mining {num_blocks} Bitcoin blocks to {cls.btc_addr}")
                callnoderpc(
                    0,
                    "generatetoaddress",
                    [num_blocks, cls.btc_addr],
                    base_rpc_port=BTC_BASE_RPC_PORT,
                )

                major_version = int(
                    str(
                        callnoderpc(
                            0, "getnetworkinfo", base_rpc_port=BTC_BASE_RPC_PORT
                        )["version"]
                    )[:2]
                )
                if major_version >= 23:
                    checkForks(
                        callnoderpc(
                            0, "getdeploymentinfo", base_rpc_port=BTC_BASE_RPC_PORT
                        )
                    )
                else:
                    checkForks(
                        callnoderpc(
                            0, "getblockchaininfo", base_rpc_port=BTC_BASE_RPC_PORT
                        )
                    )

                if cls.start_ltc_nodes:
                    num_blocks = 400
                    cls.ltc_addr = callnoderpc(
                        0,
                        "getnewaddress",
                        ["mining_addr", "bech32"],
                        base_rpc_port=LTC_BASE_RPC_PORT,
                        wallet="bsx_wallet",
                    )
                    logging.info(
                        f"Mining {num_blocks} Litecoin blocks to {cls.ltc_addr}"
                    )
                    callnoderpc(
                        0,
                        "generatetoaddress",
                        [num_blocks, cls.ltc_addr],
                        base_rpc_port=LTC_BASE_RPC_PORT,
                        wallet="bsx_wallet",
                    )

                    num_blocks = 31
                    cls.ltc_addr = (
                        cls.swap_clients[0]
                        .ci(Coins.LTC)
                        .pubkey_to_address(void_block_rewards_pubkey)
                    )
                    logging.info(
                        f"Mining {num_blocks} Litecoin blocks to {cls.ltc_addr}"
                    )
                    callnoderpc(
                        0,
                        "generatetoaddress",
                        [num_blocks, cls.ltc_addr],
                        base_rpc_port=LTC_BASE_RPC_PORT,
                        wallet="bsx_wallet",
                    )

                    # https://github.com/litecoin-project/litecoin/issues/807
                    # Block 432 is when MWEB activates. It requires a peg-in. You'll need to generate an mweb address and send some coins to it. Then it will allow you to mine the next block.
                    mweb_addr = callnoderpc(
                        2,
                        "getnewaddress",
                        ["mweb_addr", "mweb"],
                        base_rpc_port=LTC_BASE_RPC_PORT,
                        wallet="bsx_wallet",
                    )
                    callnoderpc(
                        0,
                        "sendtoaddress",
                        [mweb_addr, 1],
                        base_rpc_port=LTC_BASE_RPC_PORT,
                        wallet="bsx_wallet",
                    )

                    ltc_addr1 = callnoderpc(
                        1,
                        "getnewaddress",
                        ["initial addr"],
                        base_rpc_port=LTC_BASE_RPC_PORT,
                        wallet="bsx_wallet",
                    )
                    for i in range(5):
                        callnoderpc(
                            0,
                            "sendtoaddress",
                            [ltc_addr1, 100],
                            base_rpc_port=LTC_BASE_RPC_PORT,
                            wallet="bsx_wallet",
                        )

                    num_blocks = 69
                    cls.ltc_addr = (
                        cls.swap_clients[0]
                        .ci(Coins.LTC)
                        .pubkey_to_address(void_block_rewards_pubkey)
                    )
                    callnoderpc(
                        0,
                        "generatetoaddress",
                        [num_blocks, cls.ltc_addr],
                        base_rpc_port=LTC_BASE_RPC_PORT,
                        wallet="bsx_wallet",
                    )

                    checkForks(
                        callnoderpc(
                            0,
                            "getblockchaininfo",
                            base_rpc_port=LTC_BASE_RPC_PORT,
                            wallet="bsx_wallet",
                        )
                    )

                num_blocks = 100
                if cls.start_xmr_nodes:
                    cls.xmr_addr = cls.callxmrnodewallet(cls, 1, "get_address")[
                        "address"
                    ]
                    if (
                        callrpc_xmr(XMR_BASE_RPC_PORT + 1, "get_block_count")["count"]
                        < num_blocks
                    ):
                        logging.info(
                            "Mining %d Monero blocks to %s.", num_blocks, cls.xmr_addr
                        )
                        callrpc_xmr(
                            XMR_BASE_RPC_PORT + 1,
                            "generateblocks",
                            {
                                "wallet_address": cls.xmr_addr,
                                "amount_of_blocks": num_blocks,
                            },
                        )
                    logging.info(
                        "XMR blocks: %d",
                        callrpc_xmr(XMR_BASE_RPC_PORT + 1, "get_block_count")["count"],
                    )

                logging.info("Adding anon outputs")
                outputs = []
                for i in range(8):
                    sx_addr = callnoderpc(1, "getnewstealthaddress")
                    outputs.append({"address": sx_addr, "amount": 0.5})
                for i in range(7):
                    callnoderpc(0, "sendtypeto", ["part", "anon", outputs])

                part_addr1 = callnoderpc(1, "getnewaddress", ["initial addr"])
                part_addr2 = callnoderpc(1, "getnewaddress", ["initial addr 2"])
                callnoderpc(
                    0,
                    "sendtypeto",
                    [
                        "part",
                        "part",
                        [
                            {"address": part_addr1, "amount": 100},
                            {"address": part_addr2, "amount": 100},
                        ],
                    ],
                )

            cls.prepareExtraCoins()

            logging.info("Starting update thread.")
            signal.signal(signal.SIGINT, signal_handler)
            cls.startUpdateThread()

            pause_event.set()
            cls.coins_update_thread = threading.Thread(
                target=run_coins_loop, args=(cls,)
            )
            cls.coins_update_thread.start()

            cls.prepareBalances()
        except Exception:
            traceback.print_exc()
            cls.tearDownClass()
            raise ValueError("setUpClass() failed.")

    @classmethod
    def tearDownClass(cls):
        logging.info("Finalising")
        test_delay_event.set()
        # run_coins_loop waits on pause_event, which a test that stopped mining may leave clear
        pause_event.set()
        if cls.update_thread is not None:
            try:
                cls.update_thread.join()
            except Exception:
                logging.info("Failed to join update_thread")
        if cls.coins_update_thread is not None:
            try:
                cls.coins_update_thread.join()
            except Exception:
                logging.info("Failed to join coins_update_thread")
        logging.info("Stopping swap clients")
        for c in cls.swap_clients:
            c.finalise()

        logging.info("Stopping coin nodes")
        stopDaemons(cls.xmr_daemons)
        stopDaemons(cls.part_daemons)
        stopDaemons(cls.btc_daemons)
        stopDaemons(cls.ltc_daemons)

        cls.swap_clients.clear()
        cls.part_daemons.clear()
        cls.btc_daemons.clear()
        cls.ltc_daemons.clear()
        cls.xmr_daemons.clear()

        super(BaseTest, cls).tearDownClass()

    @classmethod
    def prepareTestDir(cls):
        pass

    @classmethod
    def addCoinSettings(cls, settings, datadir, node_id):
        pass

    @classmethod
    def prepareExtraDataDir(cls, i):
        pass

    @classmethod
    def addPIDInfo(cls, sc, i):
        pass

    @classmethod
    def prepareExtraCoins(cls):
        pass

    @classmethod
    def preparePartStakeSources(cls):
        pass

    @classmethod
    def prepareBalances(cls):
        pass

    @classmethod
    def coins_loop(cls):
        if cls.btc_addr is not None:
            btcCli("generatetoaddress 1 {}".format(cls.btc_addr))
        if cls.ltc_addr is not None:
            ltcCli("generatetoaddress 1 {}".format(cls.ltc_addr))
        if cls.xmr_addr is not None:
            callrpc_xmr(
                XMR_BASE_RPC_PORT + 1,
                "generateblocks",
                {"wallet_address": cls.xmr_addr, "amount_of_blocks": 1},
            )

    @classmethod
    def startUpdateThread(cls):
        cls.update_thread = threading.Thread(target=run_loop, args=(cls,))
        cls.update_thread.start()

    @classmethod
    def run_loop_ended(cls):
        pass

    @classmethod
    def waitForParticlHeight(cls, num_blocks, node_id=0):
        logging.info(
            f"Waiting for Particl chain height {num_blocks}",
        )
        for i in range(60):
            if test_delay_event.is_set():
                raise ValueError("Test stopped.")
            particl_blocks = callnoderpc(0, "getblockcount")
            print("particl_blocks", particl_blocks)
            if particl_blocks >= num_blocks:
                break
            test_delay_event.wait(1)
        logging.info("PART blocks: %d", callnoderpc(0, "getblockcount"))
        assert particl_blocks >= num_blocks

    def callxmrnodewallet(self, node_id, method, params=None):
        return callrpc_xmr(
            XMR_BASE_WALLET_RPC_PORT + node_id,
            method,
            params,
            auth=self.xmr_wallet_auth[node_id],
        )

    def getXmrBalance(self, js_wallets):
        return float(js_wallets[Coins.XMR.name]["unconfirmed"]) + float(
            js_wallets[Coins.XMR.name]["balance"]
        )

    def prepare_balance(
        self,
        coin,
        amount: float,
        port_target_node: int,
        port_take_from_node: int,
        test_balance: bool = True,
    ) -> None:
        prepare_balance(
            test_delay_event,
            coin,
            amount,
            port_target_node,
            port_take_from_node,
            test_balance,
        )


class Test(BaseTest):
    __test__ = True

    def notest_00_delay(self):
        test_delay_event.wait(100000)

    def test_007_corrupt_wallet(self):
        logging.info(f"---------- Test {Coins.XMR.name} corrupt wallet")
        swap_clients = self.swap_clients
        ci = swap_clients[0].ci(Coins.XMR)

        chain_client_settings = swap_clients[0].getChainClientSettings(Coins.XMR)
        wallet_name = chain_client_settings["wallet_name"]
        try:
            ci.rpc_wallet("close_wallet")
            logging.info(f"Closing {ci.coin_name()} wallet")
        except Exception as e:
            logging.info(f"Closing {ci.coin_name()} wallet failed with: {e}")

        walletpath = os.path.join(
            chain_client_settings.get("datadir", "none"), "wallets", wallet_name
        )
        shutil.copy(walletpath, walletpath + ".orig")

        # Failed to open wallet : basic_string::_M_replace_aux
        # wallet_cache_bytes = os.path.getsize(walletpath)
        # with open(walletpath, "wb") as fp:
        #    fp.write(os.urandom(wallet_cache_bytes))

        # Failed to open wallet : std::bad_alloc
        with open(walletpath, "ab") as fp:
            fp.write(os.urandom(1000))

        # TODO: Get "invalid signature"

        try:
            ci.openWallet(wallet_name)
        except Exception as e:
            logging.info(f"Opening {ci.coin_name()} wallet failed with: {e}")
            assert any(
                x in str(e)
                for x in (
                    "invalid signature",
                    "std::bad_alloc",
                    "basic_string::_M_replace_aux",
                )
            )
        else:
            raise ValueError("Should fail!")

        try:
            chain_client_settings["manage_wallet_daemon"] = True
            try:
                ci.openWallet(wallet_name)
            except Exception as e:
                logging.info(f"Opening {ci.coin_name()} wallet failed with: {e}")
                raise
        finally:
            chain_client_settings["manage_wallet_daemon"] = False

    def test_010_txn_size(self):
        logging.info(f"---------- Test {Coins.PART.name} txn_size")

        swap_clients = self.swap_clients
        ci = swap_clients[0].ci(Coins.PART)
        pi = swap_clients[0].pi(SwapTypes.XMR_SWAP)

        amount: int = ci.make_int(random.uniform(0.1, 2.0), r=1)

        # Record unspents before createSCLockTx as the used ones will be locked
        unspents = ci.rpc("listunspent")

        # fee_rate is in sats/kvB
        fee_rate: int = 1000

        a = ci.getNewRandomKey()
        b = ci.getNewRandomKey()

        A = ci.getPubkey(a)
        B = ci.getPubkey(b)
        lock_tx_script = pi.genScriptLockTxScript(ci, A, B)

        lock_tx = ci.createSCLockTx(amount, lock_tx_script)
        lock_tx = ci.fundSCLockTx(lock_tx, fee_rate)
        lock_tx = ci.signTxWithWallet(lock_tx)

        unspents_after = ci.rpc("listunspent")
        assert len(unspents) > len(unspents_after)

        tx_decoded = ci.rpc("decoderawtransaction", [lock_tx.hex()])
        txid = tx_decoded["txid"]

        vsize = tx_decoded["vsize"]
        expect_fee_int = round(fee_rate * vsize / 1000)

        out_value: int = 0
        for txo in tx_decoded["vout"]:
            if "value" in txo:
                out_value += ci.make_int(txo["value"])
        in_value: int = 0
        for txi in tx_decoded["vin"]:
            for utxo in unspents:
                if "vout" not in utxo:
                    continue
                if utxo["txid"] == txi["txid"] and utxo["vout"] == txi["vout"]:
                    in_value += ci.make_int(utxo["amount"])
                    break
        fee_value = in_value - out_value

        ci.rpc("sendrawtransaction", [lock_tx.hex()])
        rv = ci.rpc("gettransaction", [txid])
        wallet_tx_fee = -ci.make_int(rv["fee"])

        assert wallet_tx_fee == fee_value
        assert wallet_tx_fee == expect_fee_int

        addr_out = ci.getNewAddress(True)
        pkh_out = ci.decodeAddress(addr_out)
        fee_info = {}
        lock_spend_tx = ci.createSCLockSpendTx(
            lock_tx, lock_tx_script, pkh_out, fee_rate, fee_info=fee_info
        )
        vsize_estimated: int = fee_info["vsize"]

        tx_decoded = ci.rpc("decoderawtransaction", [lock_spend_tx.hex()])
        txid = tx_decoded["txid"]

        witness_stack = [
            b"",
            ci.signTx(a, lock_spend_tx, 0, lock_tx_script, amount),
            ci.signTx(b, lock_spend_tx, 0, lock_tx_script, amount),
            lock_tx_script,
        ]
        assert (
            len(witness_stack[1]) <= 71
        )  # Test for low-r, sig size is <= 70 + sighash_type
        assert len(witness_stack[2]) <= 71
        lock_spend_tx = ci.setTxSignature(lock_spend_tx, witness_stack)
        tx_decoded = ci.rpc("decoderawtransaction", [lock_spend_tx.hex()])
        vsize_actual: int = tx_decoded["vsize"]

        assert vsize_actual <= vsize_estimated and vsize_estimated - vsize_actual < 4
        assert ci.rpc("sendrawtransaction", [lock_spend_tx.hex()]) == txid

        expect_vsize: int = ci.xmr_swap_a_lock_spend_tx_vsize()
        assert expect_vsize >= vsize_actual
        assert expect_vsize - vsize_actual < 10

        seq = ci.getExpectedSequence(TxLockTypes.SEQUENCE_LOCK_BLOCKS, 8)
        refund_tx, _, _ = ci.createSCLockRefundTx(
            lock_tx, lock_tx_script, A, B, seq, seq, fee_rate
        )
        refund_guarded_spend_tx = ci.createSCLockSpendTx(
            lock_tx,
            lock_tx_script,
            pkh_out,
            fee_rate,
            tx_lock_refund_bytes=refund_tx,
        )
        spend_fee: int = amount - ci.getVoutValue(
            ci.loadTx(refund_guarded_spend_tx).vout[0]
        )
        assert spend_fee == ci.estLockSpendFee(fee_rate)

        # Test chain b (no-script) lock tx size
        v = ci.getNewRandomKey()
        s = ci.getNewRandomKey()
        S = ci.getPubkey(s)
        lock_tx_b_txid, lock_tx_b_vout = ci.publishBLockTx(v, S, amount, fee_rate)

        addr_out = ci.getNewAddress(True)
        lock_tx_b_spend_txid = ci.spendBLockTx(
            lock_tx_b_txid, addr_out, v, s, amount, fee_rate, 0
        )
        lock_tx_b_spend = ci.getTransaction(lock_tx_b_spend_txid)
        if lock_tx_b_spend is None:
            lock_tx_b_spend = ci.getWalletTransaction(lock_tx_b_spend_txid)
        lock_tx_b_spend_decoded = ci.rpc(
            "decoderawtransaction", [lock_tx_b_spend.hex()]
        )

        expect_vsize: int = ci.xmr_swap_b_lock_spend_tx_vsize()
        assert expect_vsize >= lock_tx_b_spend_decoded["vsize"]
        assert expect_vsize - lock_tx_b_spend_decoded["vsize"] < 10

    def test_010_xmr_txn_size(self):
        logging.info("---------- Test {} txn_size".format(Coins.XMR))

        swap_clients = self.swap_clients
        ci = swap_clients[1].ci(Coins.XMR)

        amount: int = ci.make_int(random.uniform(0.1, 2.0), r=1)
        fee_rate: int = 1000  # TODO: How to set feerate for rpc functions?

        v = ci.getNewRandomKey()
        s = ci.getNewRandomKey()
        S = ci.getPubkey(s)
        lock_tx_b_txid, lock_tx_b_vout = ci.publishBLockTx(v, S, amount, fee_rate)

        addr_out = ci.getNewAddress(True)
        for i in range(20):
            try:
                lock_tx_b_spend_txid = ci.spendBLockTx(
                    lock_tx_b_txid, addr_out, v, s, amount, fee_rate, 0
                )
                break
            except Exception as e:
                if isinstance(e, TemporaryError):
                    test_delay_event.wait(1)
                    continue
                else:
                    raise

        lock_tx_b_spend = ci.getTransaction(lock_tx_b_spend_txid)

        actual_size: int = len(lock_tx_b_spend["txs_as_hex"][0]) // 2
        expect_size: int = ci.xmr_swap_b_lock_spend_tx_vsize()
        assert expect_size >= actual_size
        assert expect_size - actual_size < 100  # TODO

    def test_011_smsgaddresses(self):
        logging.info("---------- Test address management and private offers")
        swap_clients = self.swap_clients
        js_1 = read_json_api(1801, "smsgaddresses")

        post_json = {
            "addressnote": "testing",
        }
        json_rv = read_json_api(1801, "smsgaddresses/new", post_json)
        new_address = json_rv["new_address"]
        new_address_pk = json_rv["pubkey"]

        js_2 = read_json_api(1801, "smsgaddresses")
        assert len(js_2) == len(js_1) + 1
        found = False
        for addr in js_2:
            if addr["addr"] == new_address:
                assert addr["note"] == "testing"
                found = True
        assert found is True

        found = False
        lks = callnoderpc(1, "smsglocalkeys")
        for key in lks["wallet_keys"]:
            if key["address"] == new_address:
                assert key["receive"] == "1"
                found = True
        assert found is True

        # Disable
        post_json = {
            "address": new_address,
            "addressnote": "testing2",
            "active_ind": "0",
        }
        json_rv = read_json_api(1801, "smsgaddresses/edit", post_json)
        assert json_rv["edited_address"] == new_address

        js_3 = read_json_api(1801, "smsgaddresses")
        assert len(js_3) == 0

        post_json = {
            "exclude_inactive": False,
        }
        js_3 = read_json_api(1801, "smsgaddresses", post_json)
        found = False
        for addr in js_3:
            if addr["addr"] == new_address:
                assert addr["note"] == "testing2"
                assert addr["active_ind"] == 0
                found = True
        assert found is True

        found = False
        lks = callnoderpc(1, "smsglocalkeys")
        for key in lks["wallet_keys"]:
            if key["address"] == new_address:
                found = True
        assert found is False

        # Re-enable
        post_json = {
            "address": new_address,
            "active_ind": "1",
        }
        json_rv = read_json_api(1801, "smsgaddresses/edit", post_json)
        assert json_rv["edited_address"] == new_address

        found = False
        lks = callnoderpc(1, "smsglocalkeys")
        for key in lks["wallet_keys"]:
            if key["address"] == new_address:
                assert key["receive"] == "1"
                found = True
        assert found is True

        post_json = {
            "addresspubkey": new_address_pk,
            "addressnote": "testing_add_addr",
        }
        json_rv = read_json_api(1800, "smsgaddresses/add", post_json)
        assert json_rv["added_address"] == new_address

        post_json = {
            "addr_to": new_address,
            "addr_from": -1,
            "coin_from": 1,
            "coin_to": 6,
            "amt_from": 1,
            "amt_to": 1,
            "lockhrs": 24,
        }
        rv = read_json_api(1800, "offers/new", post_json)
        offer_id_hex = rv["offer_id"]

        wait_for_offer(test_delay_event, swap_clients[1], bytes.fromhex(offer_id_hex))

        rv = read_json_api(1801, f"offers/{offer_id_hex}")
        assert rv[0]["addr_to"] == new_address

        rv = read_json_api(1800, f"offers/{offer_id_hex}")
        assert rv[0]["addr_to"] == new_address

        # Disable all
        json_rv = read_json_api(1800, "smsgaddresses/disableall", {})
        assert json_rv["num_disabled"] >= 1

    def test_01_part_xmr(self):
        logging.info("---------- Test PART to XMR")
        swap_clients = self.swap_clients

        start_xmr_amount = self.getXmrBalance(read_json_api(1800, "wallets"))
        js_1 = read_json_api(1801, "wallets")
        assert self.getXmrBalance(js_1) > 0.0

        offer_id = swap_clients[0].postOffer(
            Coins.PART,
            Coins.XMR,
            100 * COIN,
            0.11 * XMR_COIN,
            100 * COIN,
            SwapTypes.XMR_SWAP,
        )
        wait_for_offer(test_delay_event, swap_clients[1], offer_id)
        offers = swap_clients[1].listOffers(filters={"offer_id": offer_id})
        assert len(offers) == 1
        offer = offers[0]

        bid_id = swap_clients[1].postXmrBid(offer_id, offer.amount_from)

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )

        bid, xmr_swap = swap_clients[0].getXmrBid(bid_id)
        assert xmr_swap

        swap_clients[0].acceptXmrBid(bid_id)

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.SWAP_COMPLETED,
            wait_for=180,
        )
        wait_for_bid(
            test_delay_event,
            swap_clients[1],
            bid_id,
            BidStates.SWAP_COMPLETED,
            sent=True,
        )

        js_0_end = read_json_api(1800, "wallets")
        end_xmr_amount = self.getXmrBalance(js_0_end)
        xmr_amount_diff = end_xmr_amount - start_xmr_amount
        assert xmr_amount_diff > 10.9 and xmr_amount_diff < 11.0

        bid_id_hex = bid_id.hex()
        path = f"bids/{bid_id_hex}/states"
        offerer_states = read_json_api(1800, path)
        bidder_states = read_json_api(1801, path)

        assert compare_bid_states(offerer_states, self.states_offerer[0]) is True
        assert compare_bid_states(bidder_states, self.states_bidder[0]) is True

        # Test remove_expired_data
        remove_expired_data(
            swap_clients[0], -swap_clients[0]._expire_db_records_after * 2
        )
        offers = swap_clients[0].listOffers(filters={"offer_id": offer_id})
        assert len(offers) == 0

    def postPartXmrBid(self):
        swap_clients = self.swap_clients
        offer_id = swap_clients[0].postOffer(
            Coins.PART,
            Coins.XMR,
            10 * COIN,
            0.11 * XMR_COIN,
            10 * COIN,
            SwapTypes.XMR_SWAP,
        )
        wait_for_offer(test_delay_event, swap_clients[1], offer_id)
        offer = swap_clients[1].getOffer(offer_id)
        bid_id = swap_clients[1].postXmrBid(offer_id, offer.amount_from)
        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )
        return offer, bid_id

    def waitForBothCompleted(self, bid_id, id_offerer: int = 0, id_bidder: int = 1):
        wait_for_bid(
            test_delay_event,
            self.swap_clients[id_offerer],
            bid_id,
            BidStates.SWAP_COMPLETED,
            wait_for=180,
        )
        wait_for_bid(
            test_delay_event,
            self.swap_clients[id_bidder],
            bid_id,
            BidStates.SWAP_COMPLETED,
            sent=True,
            wait_for=180,
        )

    def test_01b_part_xmr_competing_accept_chunks(self):
        logging.info(
            "---------- Test PART to XMR, another accept's chunks arrive first"
        )
        swap_clients = self.swap_clients
        offer, bid_id = self.postPartXmrBid()

        bid, xmr_swap = swap_clients[1].getXmrBid(bid_id)
        split_size_init, split_size = xmr_swap.getMsgSplitInfo()
        other_parent = os.urandom(28)
        remaining: int = 48893 - split_size_init
        sequence: int = 1
        while remaining > 0:
            chunk_size: int = min(split_size, remaining)
            msg_data = XmrSplitMessage(
                msg_id=bid_id,
                msg_type=XmrSplitMsgTypes.BID_ACCEPT,
                sequence=sequence,
                dleag=os.urandom(chunk_size),
                parent_msg_id=other_parent,
            )
            swap_clients[1].processXmrSplitMessage(
                {
                    "msgid": os.urandom(28).hex(),
                    "from": offer.addr_from,
                    "to": bid.bid_addr,
                    "sent": int(time.time()),
                    "payloadversion": 2,
                    "hex": f"{MessageTypes.XMR_BID_SPLIT:02x}"
                    + msg_data.to_bytes().hex(),
                }
            )
            remaining -= chunk_size
            sequence += 1

        swap_clients[0].acceptXmrBid(bid_id)
        self.waitForBothCompleted(bid_id)

        cursor = swap_clients[1].openDB()
        try:
            parents = cursor.execute(
                "SELECT DISTINCT parent_msg_id FROM xmr_split_data WHERE bid_id = :bid_id",
                {"bid_id": bid_id},
            ).fetchall()
        finally:
            swap_clients[1].closeDB(cursor, commit=False)
        assert len(parents) == 2

    def test_01c_part_xmr_double_accept(self):
        logging.info("---------- Test PART to XMR, the offerer accepts twice")
        swap_clients = self.swap_clients
        offer, bid_id = self.postPartXmrBid()

        swap_clients[0].acceptXmrBid(bid_id)
        # As a failed save before a retry leaves it: the accept is out, the bid still acceptable
        bid, xmr_swap = swap_clients[0].getXmrBid(bid_id)
        bid.setState(BidStates.BID_RECEIVED)
        swap_clients[0].saveBid(bid_id, bid, xmr_swap=xmr_swap)
        swap_clients[0].acceptXmrBid(bid_id)

        self.waitForBothCompleted(bid_id)

    def test_01d_part_xmr_double_accept_first_kept(self):
        logging.info(
            "---------- Test PART to XMR, the offerer accepts twice, the bidder keeps the first"
        )
        swap_clients = self.swap_clients
        offer, bid_id = self.postPartXmrBid()

        swap_clients[0].acceptXmrBid(bid_id)
        for _ in range(60):
            bidder_bid, _ = swap_clients[1].getXmrBid(bid_id)
            if bidder_bid.state != BidStates.BID_SENT:
                break
            if test_delay_event.wait(1):
                raise ValueError("Test stopped.")
        assert bidder_bid.state != BidStates.BID_SENT
        bid, xmr_swap = swap_clients[0].getXmrBid(bid_id)
        bid.setState(BidStates.BID_RECEIVED)
        swap_clients[0].saveBid(bid_id, bid, xmr_swap=xmr_swap)
        swap_clients[0].acceptXmrBid(bid_id)

        self.waitForBothCompleted(bid_id)

    def test_01e_xmr_part_reverse_double_accept_first_kept(self):
        logging.info(
            "---------- Test XMR to PART, the offerer accepts a reverse bid twice, the bidder keeps the first"
        )
        swap_clients = self.swap_clients
        offer_id = swap_clients[1].postOffer(
            Coins.XMR,
            Coins.PART,
            1 * XMR_COIN,
            10 * COIN,
            1 * XMR_COIN,
            SwapTypes.XMR_SWAP,
        )
        wait_for_offer(test_delay_event, swap_clients[0], offer_id)
        offer = swap_clients[0].getOffer(offer_id)
        bid_id = swap_clients[0].postXmrBid(offer_id, offer.amount_from)
        wait_for_bid(
            test_delay_event,
            swap_clients[1],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )

        swap_clients[1].acceptADSReverseBid(bid_id)
        for _ in range(60):
            bidder_bid, _ = swap_clients[0].getXmrBid(bid_id)
            if bidder_bid.state != BidStates.BID_REQUEST_SENT:
                break
            if test_delay_event.wait(1):
                raise ValueError("Test stopped.")
        assert bidder_bid.state != BidStates.BID_REQUEST_SENT
        bid, xmr_swap = swap_clients[1].getXmrBid(bid_id)
        bid.setState(BidStates.BID_RECEIVED)
        swap_clients[1].saveBid(bid_id, bid, xmr_swap=xmr_swap)
        swap_clients[1].acceptADSReverseBid(bid_id)

        self.waitForBothCompleted(bid_id, id_offerer=1, id_bidder=0)

    def test_01f_xmr_part_reverse_double_accept_first_parts_lost(self):
        logging.info(
            "---------- Test XMR to PART, the offerer accepts a reverse bid twice, only the later's parts are sent"
        )
        swap_clients = self.swap_clients
        offer_id = swap_clients[1].postOffer(
            Coins.XMR,
            Coins.PART,
            1 * XMR_COIN,
            10 * COIN,
            1 * XMR_COIN,
            SwapTypes.XMR_SWAP,
        )
        wait_for_offer(test_delay_event, swap_clients[0], offer_id)
        offer = swap_clients[0].getOffer(offer_id)
        bid_id = swap_clients[0].postXmrBid(offer_id, offer.amount_from)
        wait_for_bid(
            test_delay_event,
            swap_clients[1],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )

        with patch.object(swap_clients[1], "sendXmrSplitMessages") as send_parts:
            swap_clients[1].acceptADSReverseBid(bid_id)
        send_parts.assert_called_once()
        for _ in range(60):
            bidder_bid, bidder_swap = swap_clients[0].getXmrBid(bid_id)
            if bidder_bid.state != BidStates.BID_REQUEST_SENT:
                break
            if test_delay_event.wait(1):
                raise ValueError("Test stopped.")
        assert bidder_bid.state == BidStates.BID_RECEIVING
        first_accept = bidder_swap.split_parent_msg_id
        assert first_accept is not None

        bid, xmr_swap = swap_clients[1].getXmrBid(bid_id)
        bid.setState(BidStates.BID_RECEIVED)
        swap_clients[1].saveBid(bid_id, bid, xmr_swap=xmr_swap)
        swap_clients[1].acceptADSReverseBid(bid_id)

        self.waitForBothCompleted(bid_id, id_offerer=1, id_bidder=0)
        _, bidder_swap = swap_clients[0].getXmrBid(bid_id)
        assert bidder_swap.split_parent_msg_id != first_accept

    def test_02_leader_recover_a_lock_tx(self):
        logging.info("---------- Test PART to XMR leader recovers coin a lock tx")
        swap_clients = self.swap_clients

        offer_id = swap_clients[0].postOffer(
            Coins.PART,
            Coins.XMR,
            101 * COIN,
            0.12 * XMR_COIN,
            101 * COIN,
            SwapTypes.XMR_SWAP,
            lock_type=TxLockTypes.SEQUENCE_LOCK_BLOCKS,
            lock_value=16,
        )
        wait_for_offer(test_delay_event, swap_clients[1], offer_id)
        offer = swap_clients[1].getOffer(offer_id)

        bid_id = swap_clients[1].postXmrBid(offer_id, offer.amount_from)

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )

        bid, xmr_swap = swap_clients[0].getXmrBid(bid_id)
        assert xmr_swap

        swap_clients[1].setBidDebugInd(bid_id, DebugTypes.BID_STOP_AFTER_COIN_A_LOCK)
        swap_clients[1].setBidDebugInd(
            bid_id, DebugTypes.BID_DONT_SPEND_COIN_A_LOCK_REFUND2, False
        )

        swap_clients[0].acceptXmrBid(bid_id)

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.XMR_SWAP_FAILED_REFUNDED,
            wait_for=180,
        )
        wait_for_bid(
            test_delay_event,
            swap_clients[1],
            bid_id,
            [
                BidStates.BID_STALLED_FOR_TEST,
                BidStates.XMR_SWAP_FAILED,
                BidStates.XMR_SWAP_FAILED_NOTHING_TO_RECOVER,
            ],
            sent=True,
        )

        bid_id_hex = bid_id.hex()
        path = f"bids/{bid_id_hex}/states"
        offerer_states = read_json_api(1800, path)

        assert compare_bid_states(offerer_states, self.states_offerer[1]) is True

    def test_03_follower_recover_a_lock_tx(self):
        logging.info("---------- Test PART to XMR follower recovers coin a lock tx")
        swap_clients = self.swap_clients

        swap_clients[1].ci(Coins.PART)._altruistic = False

        offer_id = swap_clients[0].postOffer(
            Coins.PART,
            Coins.XMR,
            101 * COIN,
            0.13 * XMR_COIN,
            101 * COIN,
            SwapTypes.XMR_SWAP,
            lock_type=TxLockTypes.SEQUENCE_LOCK_BLOCKS,
            lock_value=16,
        )
        wait_for_offer(test_delay_event, swap_clients[1], offer_id)
        offer = swap_clients[1].getOffer(offer_id)

        bid_id = swap_clients[1].postXmrBid(offer_id, offer.amount_from)

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )

        bid, xmr_swap = swap_clients[0].getXmrBid(bid_id)
        assert xmr_swap

        swap_clients[1].setBidDebugInd(bid_id, DebugTypes.DONT_SEND_COIN_B_LOCK, False)
        swap_clients[0].setBidDebugInd(
            bid_id, DebugTypes.BID_DONT_SPEND_COIN_A_LOCK_REFUND
        )

        swap_clients[0].acceptXmrBid(bid_id)

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.BID_STALLED_FOR_TEST,
            wait_for=220,
        )
        wait_for_bid(
            test_delay_event,
            swap_clients[1],
            bid_id,
            BidStates.XMR_SWAP_FAILED_SWIPED,
            wait_for=80,
            sent=True,
        )

        wait_for_none_active(test_delay_event, 1800)
        wait_for_none_active(test_delay_event, 1801)

        bid_id_hex = bid_id.hex()
        path = f"bids/{bid_id_hex}/states"
        bidder_states = read_json_api(1801, path)

        bidder_states = [s for s in bidder_states if s[1] != "Bid Stalled (debug)"]
        states_bidder_no_lock_b = [
            s for s in self.states_bidder[2] if s != "Bid Scriptless coin locked"
        ]
        states_bidder_stalled_first = [
            s
            for s in states_bidder_no_lock_b
            if s != "Bid Script pre-refund tx in chain"
        ]
        assert any(
            [
                compare_bid_states(bidder_states, self.states_bidder[2]),
                compare_bid_states(bidder_states, states_bidder_no_lock_b),
                compare_bid_states(bidder_states, states_bidder_stalled_first),
            ]
        )

    def test_03b_follower_recover_a_lock_tx_with_mercy(self):
        logging.info(
            "---------- Test PART to XMR follower recovers coin a lock tx with mercy output"
        )
        swap_clients = self.swap_clients

        swap_clients[1].ci(Coins.PART)._altruistic = True

        offer_id = swap_clients[0].postOffer(
            Coins.PART,
            Coins.XMR,
            101 * COIN,
            0.13 * XMR_COIN,
            101 * COIN,
            SwapTypes.XMR_SWAP,
            lock_type=TxLockTypes.SEQUENCE_LOCK_BLOCKS,
            lock_value=16,
        )
        wait_for_offer(test_delay_event, swap_clients[1], offer_id)
        offer = swap_clients[1].getOffer(offer_id)

        bid_id = swap_clients[1].postXmrBid(offer_id, offer.amount_from)

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )

        bid, xmr_swap = swap_clients[0].getXmrBid(bid_id)
        assert xmr_swap

        swap_clients[1].setBidDebugInd(bid_id, DebugTypes.BID_DONT_SPEND_COIN_B_LOCK)
        swap_clients[0].setBidDebugInd(
            bid_id, DebugTypes.BID_DONT_SPEND_COIN_A_LOCK_REFUND2
        )

        swap_clients[0].setBidDebugInd(
            bid_id, DebugTypes.WAIT_FOR_COIN_B_LOCK_BEFORE_REFUND, False
        )
        swap_clients[1].setBidDebugInd(
            bid_id, DebugTypes.WAIT_FOR_COIN_B_LOCK_BEFORE_REFUND, False
        )

        swap_clients[0].acceptXmrBid(bid_id)

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.XMR_SWAP_FAILED_SWIPED_USED_MERCY,
            wait_for=220,
        )
        wait_for_bid(
            test_delay_event,
            swap_clients[1],
            bid_id,
            BidStates.XMR_SWAP_FAILED_SWIPED,
            wait_for=120,
            sent=True,
        )

        wait_for_none_active(test_delay_event, 1800)
        wait_for_none_active(test_delay_event, 1801)

    def test_04_follower_recover_b_lock_tx(self):
        logging.info("---------- Test PART to XMR follower recovers coin b lock tx")

        swap_clients = self.swap_clients

        offer_id = swap_clients[0].postOffer(
            Coins.PART,
            Coins.XMR,
            101 * COIN,
            0.14 * XMR_COIN,
            101 * COIN,
            SwapTypes.XMR_SWAP,
            lock_type=TxLockTypes.SEQUENCE_LOCK_BLOCKS,
            lock_value=28,
        )
        wait_for_offer(test_delay_event, swap_clients[1], offer_id)
        offer = swap_clients[1].getOffer(offer_id)

        bid_id = swap_clients[1].postXmrBid(offer_id, offer.amount_from)
        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )

        bid, xmr_swap = swap_clients[0].getXmrBid(bid_id)
        assert xmr_swap

        swap_clients[1].setBidDebugInd(bid_id, DebugTypes.CREATE_INVALID_COIN_B_LOCK)

        swap_clients[0].acceptXmrBid(bid_id)

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.XMR_SWAP_FAILED_REFUNDED,
            wait_for=180,
        )
        wait_for_bid(
            test_delay_event,
            swap_clients[1],
            bid_id,
            BidStates.XMR_SWAP_FAILED_REFUNDED,
            sent=True,
        )

        bid_id_hex = bid_id.hex()
        path = f"bids/{bid_id_hex}/states"
        offerer_states = read_json_api(1800, path)
        bidder_states = read_json_api(1801, path)

        states_bidder_alt = deepcopy(self.states_bidder[1])
        states_bidder_alt[7] = "Bid Script pre-refund tx in chain"
        states_bidder_alt[8] = "Bid Scriptless coin locked"
        states_bidder_refund_first = [
            s for s in self.states_bidder[1] if s != "Bid Scriptless coin locked"
        ]
        assert compare_bid_states(offerer_states, self.states_offerer[1]) is True
        assert any(
            [
                compare_bid_states(bidder_states, self.states_bidder[1]),
                compare_bid_states(bidder_states, states_bidder_alt),
                compare_bid_states(bidder_states, states_bidder_refund_first),
            ]
        )

    def test_05_btc_xmr(self):
        logging.info("---------- Test BTC to XMR")
        swap_clients = self.swap_clients

        offer_id = swap_clients[0].postOffer(
            Coins.BTC,
            Coins.XMR,
            10 * COIN,
            100 * XMR_COIN,
            10 * COIN,
            SwapTypes.XMR_SWAP,
        )
        wait_for_offer(test_delay_event, swap_clients[1], offer_id)
        offers = swap_clients[1].listOffers(filters={"offer_id": offer_id})
        offer = offers[0]

        swap_clients[1].ci(Coins.XMR).setFeePriority(3)

        bid_id = swap_clients[1].postXmrBid(offer_id, offer.amount_from)

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )

        bid, xmr_swap = swap_clients[0].getXmrBid(bid_id)
        assert xmr_swap

        swap_clients[0].acceptXmrBid(bid_id)

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.SWAP_COMPLETED,
            wait_for=180,
        )
        wait_for_bid(
            test_delay_event,
            swap_clients[1],
            bid_id,
            BidStates.SWAP_COMPLETED,
            sent=True,
        )

        swap_clients[1].ci(Coins.XMR).setFeePriority(0)

    def test_05b_btc_xmr_withfee(self):
        logging.info("---------- Test BTC to XMR")
        swap_clients = self.swap_clients

        self.prepare_balance(Coins.BTC, 100.0, 1801, 1800)
        self.prepare_balance(Coins.XMR, 20.0, 1800, 1801)
        js_w1_before = read_json_api(1801, "wallets")
        ci1_btc = swap_clients[1].ci(Coins.BTC)
        btc_total = ci1_btc.make_int(js_w1_before["BTC"]["balance"]) + ci1_btc.make_int(
            js_w1_before["BTC"]["unconfirmed"]
        )

        try:
            offer_id = swap_clients[1].postOffer(
                Coins.BTC,
                Coins.XMR,
                btc_total,
                0,
                10 * COIN,
                SwapTypes.XMR_SWAP,
                extra_options={"amount_to": 10 * XMR_COIN},
            )
        except Exception as e:
            assert "Insufficient funds" in str(e)
        else:
            assert False, "Should fail"

        offer_id = swap_clients[1].postOffer(
            Coins.BTC,
            Coins.XMR,
            btc_total - 1 * COIN,
            0,
            10 * COIN,
            SwapTypes.XMR_SWAP,
            extra_options={"amount_to": 10 * XMR_COIN},
        )

        wait_for_offer(test_delay_event, swap_clients[0], offer_id)
        offers = swap_clients[0].listOffers(filters={"offer_id": offer_id})
        offer = offers[0]

        swap_clients[0].ci(Coins.XMR).setFeePriority(3)

        bid_id = swap_clients[0].postXmrBid(offer_id, offer.amount_from)

        wait_for_bid(
            test_delay_event,
            swap_clients[1],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )
        swap_clients[1].acceptXmrBid(bid_id)

        wait_for_bid(
            test_delay_event,
            swap_clients[1],
            bid_id,
            BidStates.SWAP_COMPLETED,
            wait_for=180,
        )
        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.SWAP_COMPLETED,
            sent=True,
        )

    def test_06_multiple_swaps(self):
        logging.info("---------- Test Multiple concurrent swaps")
        swap_clients = self.swap_clients

        js_w0_before = read_json_api(1800, "wallets")
        js_w1_before = read_json_api(1801, "wallets")

        amt_1 = make_int(random.uniform(0.001, 19.0), scale=8, r=1)
        amt_2 = make_int(random.uniform(0.001, 49.0), scale=8, r=1)

        rate_1 = make_int(random.uniform(80.0, 110.0), scale=12, r=1)
        rate_2 = make_int(random.uniform(0.01, 0.5), scale=12, r=1)

        logging.info("amt_1 {}, rate_1 {}".format(amt_1, rate_1))
        logging.info("amt_2 {}, rate_2 {}".format(amt_2, rate_2))
        offer1_id = swap_clients[0].postOffer(
            Coins.BTC, Coins.XMR, amt_1, rate_1, amt_1, SwapTypes.XMR_SWAP
        )
        offer2_id = swap_clients[0].postOffer(
            Coins.PART, Coins.XMR, amt_2, rate_2, amt_2, SwapTypes.XMR_SWAP
        )

        wait_for_offer(test_delay_event, swap_clients[1], offer1_id)
        offer1 = swap_clients[1].getOffer(offer1_id)
        wait_for_offer(test_delay_event, swap_clients[1], offer2_id)
        offer2 = swap_clients[1].getOffer(offer2_id)

        bid1_id = swap_clients[1].postXmrBid(offer1_id, offer1.amount_from)
        bid2_id = swap_clients[1].postXmrBid(offer2_id, offer2.amount_from)

        offer3_id = swap_clients[0].postOffer(
            Coins.PART,
            Coins.XMR,
            11 * COIN,
            0.15 * XMR_COIN,
            11 * COIN,
            SwapTypes.XMR_SWAP,
        )

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid1_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )
        swap_clients[0].acceptXmrBid(bid1_id)

        wait_for_offer(test_delay_event, swap_clients[1], offer3_id)
        offer3 = swap_clients[1].getOffer(offer3_id)
        bid3_id = swap_clients[1].postXmrBid(offer3_id, offer3.amount_from)

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid2_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )
        swap_clients[0].acceptXmrBid(bid2_id)

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid3_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )
        swap_clients[0].acceptXmrBid(bid3_id)

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid1_id,
            BidStates.SWAP_COMPLETED,
            wait_for=180,
        )
        wait_for_bid(
            test_delay_event,
            swap_clients[1],
            bid1_id,
            BidStates.SWAP_COMPLETED,
            sent=True,
        )

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid2_id,
            BidStates.SWAP_COMPLETED,
            wait_for=120,
        )
        wait_for_bid(
            test_delay_event,
            swap_clients[1],
            bid2_id,
            BidStates.SWAP_COMPLETED,
            sent=True,
        )

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid3_id,
            BidStates.SWAP_COMPLETED,
            wait_for=120,
        )
        wait_for_bid(
            test_delay_event,
            swap_clients[1],
            bid3_id,
            BidStates.SWAP_COMPLETED,
            sent=True,
        )

        wait_for_none_active(test_delay_event, 1800)
        wait_for_none_active(test_delay_event, 1801)

        js_w0_after = read_json_api(1800, "wallets")
        js_w1_after = read_json_api(1801, "wallets")
        assert (
            make_int(js_w1_after["BTC"]["balance"], scale=8, r=1)
            - (make_int(js_w1_before["BTC"]["balance"], scale=8, r=1) + amt_1)
            < 1000
        )
        logging.debug(
            "node0 PART difference: {}".format(
                make_int(js_w0_after["PART"]["balance"], scale=8, r=1)
                - (make_int(js_w0_before["PART"]["balance"], scale=8, r=1) + amt_1)
            )
        )  # TODO: exclude staking

    def test_07_revoke_offer(self):
        logging.info("---------- Test offer revocaction")
        swap_clients = self.swap_clients
        offer_id = swap_clients[0].postOffer(
            Coins.BTC,
            Coins.XMR,
            10 * COIN,
            100 * XMR_COIN,
            10 * COIN,
            SwapTypes.XMR_SWAP,
        )
        wait_for_offer(test_delay_event, swap_clients[1], offer_id)

        swap_clients[0].revokeOffer(offer_id)

        wait_for_no_offer(test_delay_event, swap_clients[1], offer_id)

    def test_08_withdraw(self):
        logging.info("---------- Test XMR withdrawals")
        swap_clients = self.swap_clients

        js_0 = read_json_api(1800, "wallets")
        address_to: str = js_0[Coins.XMR.name]["deposit_address"]

        assert swap_clients[0].ci(Coins.XMR).isAddressMine(address_to) is True
        assert swap_clients[1].ci(Coins.XMR).isAddressMine(address_to) is False

        js_1 = read_json_api(1801, "wallets")
        assert float(js_1[Coins.XMR.name]["balance"]) > 0.0

        post_json = {
            "value": 1.1,
            "address": address_to,
            "sweepall": False,
        }
        rv = read_json_api(1801, "wallets/xmr/withdraw", post_json)
        assert len(rv["txid"]) == 64

    def test_09_auto_accept(self):
        logging.info("---------- Test BTC to XMR auto accept")
        swap_clients = self.swap_clients
        amt_swap = make_int(random.uniform(0.01, 11.0), scale=8, r=1)
        rate_swap = make_int(random.uniform(10.0, 101.0), scale=12, r=1)
        offer_id = swap_clients[0].postOffer(
            Coins.BTC,
            Coins.XMR,
            amt_swap,
            rate_swap,
            amt_swap,
            SwapTypes.XMR_SWAP,
            auto_accept_bids=True,
        )
        wait_for_offer(test_delay_event, swap_clients[1], offer_id)
        offer = swap_clients[1].listOffers(filters={"offer_id": offer_id})[0]

        bid_id = swap_clients[1].postXmrBid(offer_id, offer.amount_from)
        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.SWAP_COMPLETED,
            wait_for=180,
        )
        wait_for_bid(
            test_delay_event,
            swap_clients[1],
            bid_id,
            BidStates.SWAP_COMPLETED,
            sent=True,
        )

    def test_09_1_auto_accept_multiple(self):
        logging.info("---------- Test BTC to XMR auto accept multiple bids")
        swap_clients = self.swap_clients
        swap_clients[0].updateAutomationStrategy(1, {"set_max_concurrent_bids": 5})
        self.addCleanup(
            swap_clients[0].updateAutomationStrategy, 1, {"set_max_concurrent_bids": 1}
        )
        amt_swap = make_int(10, scale=8, r=1)
        rate_swap = make_int(100, scale=12, r=1)
        min_bid = make_int(1, scale=8, r=1)

        extra_options = {
            "amount_negotiable": True,
            "automation_id": 1,
        }
        offer_id = swap_clients[0].postOffer(
            Coins.BTC,
            Coins.XMR,
            amt_swap,
            rate_swap,
            min_bid,
            SwapTypes.XMR_SWAP,
            extra_options=extra_options,
        )
        wait_for_offer(test_delay_event, swap_clients[1], offer_id)

        below_min_bid = min_bid - 1

        # Ensure bids below the minimum amount fails on sender and recipient.
        try:
            bid_id = swap_clients[1].postBid(offer_id, below_min_bid)
        except Exception as e:
            assert "Bid amount below minimum" in str(e)
        extra_bid_options = {
            "debug_skip_validation": True,
        }
        bid_id = swap_clients[1].postBid(
            offer_id, below_min_bid, extra_options=extra_bid_options
        )

        event = wait_for_event(
            test_delay_event, swap_clients[0], Concepts.NETWORK_MESSAGE, bid_id
        )
        assert "Bid amount below minimum" in event.event_msg

        bid_ids = []
        for i in range(5):
            bid_ids.append(swap_clients[1].postBid(offer_id, min_bid))

        # Should (temporarily) fail > max concurrent
        test_delay_event.wait(1.0)
        bid_id = swap_clients[1].postBid(offer_id, min_bid)
        logging.info("Waiting for bid {} to fail.".format(bid_id.hex()))
        event = wait_for_event(
            test_delay_event,
            swap_clients[0],
            Concepts.BID,
            bid_id,
            event_type=EventLogTypes.AUTOMATION_CONSTRAINT,
            wait_for=120,
        )
        assert "Already have 5 bids to complete" in event.event_msg

        for bid_id in bid_ids:
            wait_for_bid(
                test_delay_event,
                swap_clients[0],
                bid_id,
                BidStates.SWAP_COMPLETED,
                wait_for=240,
            )
            wait_for_bid(
                test_delay_event,
                swap_clients[1],
                bid_id,
                BidStates.SWAP_COMPLETED,
                sent=True,
                wait_for=40,
            )

        # Six bids of 1 should be active/completed
        amt_bid = make_int(4, scale=8, r=1)

        # Should fail > total value
        amt_bid += 1
        bid_id = swap_clients[1].postBid(offer_id, amt_bid)
        event = wait_for_event(
            test_delay_event,
            swap_clients[0],
            Concepts.BID,
            bid_id,
            event_type=EventLogTypes.AUTOMATION_CONSTRAINT,
            wait_for=40,
        )
        assert "Over remaining offer value" in event.event_msg

        # Should pass
        amt_bid -= 1
        bid_id = swap_clients[1].postBid(offer_id, amt_bid)
        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.SWAP_COMPLETED,
            wait_for=180,
        )
        wait_for_bid(
            test_delay_event,
            swap_clients[1],
            bid_id,
            BidStates.SWAP_COMPLETED,
            sent=True,
            wait_for=40,
        )

    def test_10_locked_refundtx(self):
        logging.info("---------- Test Refund tx is locked")
        swap_clients = self.swap_clients
        offer_id = swap_clients[0].postOffer(
            Coins.BTC,
            Coins.XMR,
            10 * COIN,
            100 * XMR_COIN,
            10 * COIN,
            SwapTypes.XMR_SWAP,
        )
        wait_for_offer(test_delay_event, swap_clients[1], offer_id)
        offers = swap_clients[1].listOffers(filters={"offer_id": offer_id})
        offer = offers[0]

        bid_id = swap_clients[1].postXmrBid(offer_id, offer.amount_from)

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )

        bid, xmr_swap = swap_clients[0].getXmrBid(bid_id)
        assert xmr_swap

        swap_clients[1].setBidDebugInd(bid_id, DebugTypes.BID_STOP_AFTER_COIN_A_LOCK)

        swap_clients[0].acceptXmrBid(bid_id)

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED,
            wait_for=180,
        )

        bid, xmr_swap = swap_clients[0].getXmrBid(bid_id)
        assert xmr_swap

        try:
            swap_clients[0].ci(Coins.BTC).publishTx(xmr_swap.a_lock_refund_tx)
            assert False, "Lock refund tx should be locked"
        except Exception as e:
            assert "non-BIP68-final" in str(e)

    def test_11_particl_anon(self):
        logging.info("---------- Test Particl anon transactions")
        swap_clients = self.swap_clients

        js_0 = read_json_api(1800, "wallets/part")
        assert float(js_0["anon_balance"]) == 0.0
        node0_anon_before = js_0["anon_balance"] + js_0["anon_pending"]

        wait_for_balance(
            test_delay_event,
            "http://127.0.0.1:1801/json/wallets/part",
            "balance",
            200.0,
        )
        js_1 = read_json_api(1801, "wallets/part")
        assert float(js_1["balance"]) > 200.0
        node1_anon_before = js_1["anon_balance"] + js_1["anon_pending"]

        post_json = {
            "value": 100,
            "address": js_1["stealth_address"],
            "subfee": False,
            "type_to": "anon",
        }
        json_rv = json.loads(
            post_json_req("http://127.0.0.1:1801/json/wallets/part/withdraw", post_json)
        )
        assert len(json_rv["txid"]) == 64

        logging.info("Waiting for anon balance")
        wait_for_balance(
            test_delay_event,
            "http://127.0.0.1:1801/json/wallets/part",
            "anon_balance",
            100.0 + node1_anon_before,
        )
        js_1 = read_json_api(1801, "wallets/part")
        node1_anon_before = js_1["anon_balance"] + js_1["anon_pending"]

        post_json = {
            "value": 10,
            "address": js_0["stealth_address"],
            "subfee": True,
            "type_from": "anon",
            "type_to": "blind",
        }
        json_rv = json.loads(
            post_json_req("http://127.0.0.1:1801/json/wallets/part/withdraw", post_json)
        )
        assert len(json_rv["txid"]) == 64

        logging.info("Waiting for blind balance")
        wait_for_balance(
            test_delay_event,
            "http://127.0.0.1:1800/json/wallets/part",
            "blind_balance",
            9.8,
        )
        if float(js_0["blind_balance"]) >= 10.0:
            raise ValueError("Expect blind balance < 10")

        amt_swap = make_int(random.uniform(0.1, 2.0), scale=8, r=1)
        rate_swap = make_int(random.uniform(2.0, 20.0), scale=8, r=1)
        offer_id = swap_clients[0].postOffer(
            Coins.BTC,
            Coins.PART_ANON,
            amt_swap,
            rate_swap,
            amt_swap,
            SwapTypes.XMR_SWAP,
        )
        wait_for_offer(test_delay_event, swap_clients[1], offer_id)
        offers = swap_clients[0].listOffers(filters={"offer_id": offer_id})
        offer = offers[0]

        bid_id = swap_clients[1].postXmrBid(offer_id, offer.amount_from)

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )

        bid, xmr_swap = swap_clients[0].getXmrBid(bid_id)
        assert xmr_swap
        amount_to = float(format_amount(bid.amount_to, 8))

        swap_clients[0].acceptXmrBid(bid_id)

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.SWAP_COMPLETED,
            wait_for=180,
        )
        wait_for_bid(
            test_delay_event,
            swap_clients[1],
            bid_id,
            BidStates.SWAP_COMPLETED,
            sent=True,
        )

        js_1 = read_json_api(1801, "wallets/part")
        assert js_1["anon_balance"] < node1_anon_before - amount_to

        js_0 = read_json_api(1800, "wallets/part")
        assert js_0["anon_balance"] + js_0["anon_pending"] > node0_anon_before + (
            amount_to - 0.05
        )

        # Test chain b (no-script) lock tx size
        ci = swap_clients[1].ci(Coins.PART_ANON)
        amount: int = ci.make_int(random.uniform(0.1, 2.0), r=1)
        fee_rate: int = 1000
        v = ci.getNewRandomKey()
        s = ci.getNewRandomKey()
        S = ci.getPubkey(s)
        lock_tx_b_txid, lock_tx_b_vout = ci.publishBLockTx(v, S, amount, fee_rate)

        addr_out = ci.getNewStealthAddress()
        lock_tx_b_spend_txid = None
        for i in range(20):
            try:
                lock_tx_b_spend_txid = ci.spendBLockTx(
                    lock_tx_b_txid, addr_out, v, s, amount, fee_rate, 0
                )
                break
            except Exception as e:
                print("spendBLockTx failed", str(e))
            test_delay_event.wait(2)
        assert lock_tx_b_spend_txid is not None

        lock_tx_b_spend = ci.getTransaction(lock_tx_b_spend_txid)
        if lock_tx_b_spend is None:
            lock_tx_b_spend = ci.getWalletTransaction(lock_tx_b_spend_txid)
        lock_tx_b_spend_decoded = ci.rpc(
            "decoderawtransaction", [lock_tx_b_spend.hex()]
        )

        expect_vsize: int = ci.xmr_swap_b_lock_spend_tx_vsize()
        assert expect_vsize >= lock_tx_b_spend_decoded["vsize"]
        assert expect_vsize - lock_tx_b_spend_decoded["vsize"] < 10

    def test_12_particl_blind(self):
        logging.info("---------- Test Particl blind transactions")
        swap_clients = self.swap_clients

        js_0 = read_json_api(1800, "wallets/part")
        node0_blind_before = js_0["blind_balance"] + js_0["blind_unconfirmed"]

        wait_for_balance(
            test_delay_event,
            "http://127.0.0.1:1801/json/wallets/part",
            "balance",
            200.0,
        )
        js_1 = read_json_api(1801, "wallets/part")
        assert float(js_1["balance"]) > 200.0
        node1_blind_before = js_1["blind_balance"] + js_1["blind_unconfirmed"]

        post_json = {
            "value": 100,
            "address": js_0["stealth_address"],
            "subfee": False,
            "type_to": "blind",
        }
        json_rv = json.loads(
            post_json_req("http://127.0.0.1:1800/json/wallets/part/withdraw", post_json)
        )
        assert len(json_rv["txid"]) == 64

        logging.info("Waiting for blind balance")
        wait_for_balance(
            test_delay_event,
            "http://127.0.0.1:1800/json/wallets/part",
            "blind_balance",
            100.0 + node0_blind_before,
        )
        js_0 = read_json_api(1800, "wallets/part")
        node0_blind_before = js_0["blind_balance"] + js_0["blind_unconfirmed"]

        coin_from = Coins.PART_BLIND
        coin_to = Coins.XMR
        ci_from = swap_clients[0].ci(coin_from)
        ci_to = swap_clients[0].ci(coin_to)
        amt_swap = ci_from.make_int(random.uniform(0.1, 2.0), r=1)
        rate_swap = ci_to.make_int(random.uniform(0.2, 20.0), r=1)
        offer_id = swap_clients[0].postOffer(
            coin_from, coin_to, amt_swap, rate_swap, amt_swap, SwapTypes.XMR_SWAP
        )
        wait_for_offer(test_delay_event, swap_clients[1], offer_id)
        offers = swap_clients[0].listOffers(filters={"offer_id": offer_id})
        offer = offers[0]

        bid_id = swap_clients[1].postXmrBid(offer_id, offer.amount_from)

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )

        swap_clients[0].acceptXmrBid(bid_id)

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.SWAP_COMPLETED,
            wait_for=180,
        )
        wait_for_bid(
            test_delay_event,
            swap_clients[1],
            bid_id,
            BidStates.SWAP_COMPLETED,
            sent=True,
        )

        amount_from = float(format_amount(amt_swap, 8))
        js_1 = read_json_api(1801, "wallets/part")
        node1_blind_after = js_1["blind_balance"] + js_1["blind_unconfirmed"]
        assert node1_blind_after > node1_blind_before + (amount_from - 0.05)

        js_0 = read_json_api(1800, "wallets/part")
        node0_blind_after = js_0["blind_balance"] + js_0["blind_unconfirmed"]
        assert node0_blind_after < node0_blind_before - amount_from

    def test_13_locked_xmr(self):
        logging.info("---------- Test PART to XMR leader recovers coin a lock tx")
        swap_clients = self.swap_clients

        # Fails in XMR 0.18.4
        # "Transaction cannot have non-zero unlock time"
        xmr_version = swap_clients[0].ci(Coins.XMR).getDaemonVersion()
        if xmr_version >= 65564:
            logging.warning(
                "XMR versions >= 0.18.4, can't create txns with non-zero unlock time."
            )
            self.skipTest(
                "XMR versions >= 0.18.4 can't create txns with non-zero unlock time"
            )

        amt_swap = make_int(random.uniform(0.1, 10.0), scale=8, r=1)
        rate_swap = make_int(random.uniform(2.0, 20.0), scale=12, r=1)
        offer_id = swap_clients[0].postOffer(
            Coins.PART, Coins.XMR, amt_swap, rate_swap, amt_swap, SwapTypes.XMR_SWAP
        )

        wait_for_offer(test_delay_event, swap_clients[1], offer_id)
        offer = swap_clients[1].getOffer(offer_id)
        bid_id = swap_clients[1].postXmrBid(offer_id, offer.amount_from)

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )
        swap_clients[1].setBidDebugInd(bid_id, DebugTypes.SEND_LOCKED_XMR)
        swap_clients[0].acceptXmrBid(bid_id)

        wait_for_event(
            test_delay_event,
            swap_clients[0],
            Concepts.BID,
            bid_id,
            event_type=EventLogTypes.LOCK_TX_B_INVALID,
            wait_for=180,
        )

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED,
            wait_for=180,
        )
        wait_for_bid(
            test_delay_event,
            swap_clients[1],
            bid_id,
            BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED,
            sent=True,
        )

        swap_clients[0].abandonBid(bid_id)
        swap_clients[1].abandonBid(bid_id)

    def test_14_sweep_balance(self):
        logging.info("---------- Test sweep balance offer")
        swap_clients = self.swap_clients

        # Disable staking
        walletsettings = callnoderpc(
            2,
            "walletsettings",
            [
                "stakingoptions",
            ],
        )
        walletsettings["enabled"] = False
        walletsettings = callnoderpc(
            2, "walletsettings", ["stakingoptions", walletsettings]
        )
        walletsettings = callnoderpc(
            2,
            "walletsettings",
            [
                "stakingoptions",
            ],
        )
        assert walletsettings["stakingoptions"]["enabled"] is False

        # Prepare balance
        js_w2 = read_json_api(1802, "wallets")
        if float(js_w2["PART"]["balance"]) < 100.0:
            post_json = {
                "value": 100,
                "address": js_w2["PART"]["deposit_address"],
                "subfee": False,
            }
            json_rv = read_json_api(
                TEST_HTTP_PORT + 0, "wallets/part/withdraw", post_json
            )
            assert len(json_rv["txid"]) == 64
            wait_for_balance(
                test_delay_event,
                "http://127.0.0.1:1802/json/wallets/part",
                "balance",
                100.0,
            )

        js_w2 = read_json_api(1802, "wallets")
        assert float(js_w2["PART"]["balance"]) >= 100.0

        js_w2 = read_json_api(1802, "wallets")
        post_json = {
            "value": float(js_w2["PART"]["balance"]),
            "address": read_json_api(1802, "wallets/part/nextdepositaddr", {}),
            "subfee": True,
        }
        json_rv = read_json_api(TEST_HTTP_PORT + 2, "wallets/part/withdraw", post_json)
        wait_for_balance(
            test_delay_event, "http://127.0.0.1:1802/json/wallets/part", "balance", 10.0
        )
        assert len(json_rv["txid"]) == 64

        # Create prefunded ITX
        ci = swap_clients[2].ci(Coins.PART)
        pi = swap_clients[2].pi(SwapTypes.XMR_SWAP)
        js_w2 = read_json_api(1802, "wallets")
        swap_value = ci.make_int(js_w2["PART"]["balance"])

        itx = pi.getFundedInitiateTxTemplate(ci, swap_value, True)
        itx_decoded = ci.describeTx(itx.hex())
        n = pi.findMockVout(ci, itx_decoded)
        value_after_subfee = ci.make_int(itx_decoded["vout"][n]["value"])
        assert value_after_subfee < swap_value
        swap_value = value_after_subfee
        wait_for_unspent(test_delay_event, ci, swap_value)

        extra_options = {"prefunded_itx": itx}
        offer_id = swap_clients[2].postOffer(
            Coins.PART,
            Coins.XMR,
            swap_value,
            2 * COIN,
            swap_value,
            SwapTypes.XMR_SWAP,
            extra_options=extra_options,
        )

        wait_for_offer(test_delay_event, swap_clients[1], offer_id)
        offer = swap_clients[1].getOffer(offer_id)
        bid_id = swap_clients[1].postBid(offer_id, offer.amount_from)

        wait_for_bid(
            test_delay_event,
            swap_clients[2],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )
        swap_clients[2].acceptBid(bid_id)

        wait_for_bid(
            test_delay_event,
            swap_clients[2],
            bid_id,
            BidStates.SWAP_COMPLETED,
            wait_for=180,
        )
        wait_for_bid(
            test_delay_event,
            swap_clients[1],
            bid_id,
            BidStates.SWAP_COMPLETED,
            sent=True,
            wait_for=180,
        )

        # Verify expected inputs were used
        bid, _, _, _, _ = swap_clients[2].getXmrBidAndOffer(bid_id)
        assert bid.xmr_a_lock_tx
        wtx = ci.rpc(
            "gettransaction",
            [
                bid.xmr_a_lock_tx.txid.hex(),
            ],
        )
        itx_after = ci.describeTx(wtx["hex"])
        assert len(itx_after["vin"]) == len(itx_decoded["vin"])
        for i, txin in enumerate(itx_decoded["vin"]):
            assert txin["txid"] == itx_after["vin"][i]["txid"]
            assert txin["vout"] == itx_after["vin"][i]["vout"]

    def test_15_missed_xmr_send(self):
        logging.info("---------- Test PART to XMR B lock tx is lost")
        swap_clients = self.swap_clients

        # - B_LOCK_TX_MISSED_SEND: Send XMR tx without recording txid to DB. XMR amount reduced to prevent swap from continuing.

        amt_swap = make_int(random.uniform(0.1, 10.0), scale=8, r=1)
        rate_swap = make_int(random.uniform(2.0, 20.0), scale=12, r=1)
        offer_id = swap_clients[0].postOffer(
            Coins.PART,
            Coins.XMR,
            amt_swap,
            rate_swap,
            amt_swap,
            SwapTypes.XMR_SWAP,
            lock_type=TxLockTypes.SEQUENCE_LOCK_BLOCKS,
            lock_value=28,
        )

        wait_for_offer(test_delay_event, swap_clients[1], offer_id)
        offer = swap_clients[1].getOffer(offer_id)
        bid_id = swap_clients[1].postXmrBid(offer_id, offer.amount_from)

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )
        swap_clients[1].setBidDebugInd(bid_id, DebugTypes.B_LOCK_TX_MISSED_SEND)
        swap_clients[0].acceptXmrBid(bid_id)

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.XMR_SWAP_FAILED_REFUNDED,
            wait_for=1800,
        )
        wait_for_bid(
            test_delay_event,
            swap_clients[1],
            bid_id,
            BidStates.XMR_SWAP_FAILED_REFUNDED,
            wait_for=30,
            sent=True,
        )

    def test_16_new_subaddress(self):
        logging.info("---------- Test that new subaddresses are created")

        current_subaddress = read_json_api(1800, "wallets/xmr")["deposit_address"]
        first_subaddress = read_json_api(1800, "wallets/xmr/nextdepositaddr", {})
        second_subaddress = read_json_api(1800, "wallets/xmr/nextdepositaddr", {})
        assert first_subaddress != second_subaddress
        assert first_subaddress != current_subaddress
        assert second_subaddress != current_subaddress

    def test_17_edit_bid_state(self):
        logging.info("---------- Test manually changing the state of a bid")
        # Stall the bid by setting a debug token.  Once it's stalled, clear the debug token and fix the bid state.
        swap_clients = self.swap_clients

        amt_swap = make_int(random.uniform(0.1, 10.0), scale=8, r=1)
        rate_swap = make_int(random.uniform(2.0, 20.0), scale=12, r=1)
        offer_id = swap_clients[0].postOffer(
            Coins.PART, Coins.XMR, amt_swap, rate_swap, amt_swap, SwapTypes.XMR_SWAP
        )

        wait_for_offer(test_delay_event, swap_clients[1], offer_id)
        bid_id = swap_clients[1].postXmrBid(offer_id, amt_swap)
        swap_clients[1].setBidDebugInd(bid_id, DebugTypes.BID_STOP_AFTER_COIN_A_LOCK)

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )
        swap_clients[0].acceptXmrBid(bid_id)

        wait_for_bid(
            test_delay_event,
            swap_clients[1],
            bid_id,
            BidStates.BID_STALLED_FOR_TEST,
            sent=True,
            wait_for=90,
        )
        data = {
            "debug_ind": int(DebugTypes.NONE),
            "bid_state": int(BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_SPEND_TX),
        }
        swap_clients[1].manualBidUpdate(bid_id, data)

        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.SWAP_COMPLETED,
            wait_for=180,
        )
        wait_for_bid(
            test_delay_event,
            swap_clients[1],
            bid_id,
            BidStates.SWAP_COMPLETED,
            sent=True,
        )

    def test_18_expire_offers(self):
        logging.info("---------- Test pruning expired offers")
        swap_clients = self.swap_clients
        offerer = swap_clients[0]

        unused_offer_ids = []
        for i in range(3):
            amt_swap = make_int(random.uniform(0.1, 2.0), scale=8, r=1)
            rate_swap = make_int(random.uniform(2.0, 20.0), scale=12, r=1)
            unused_offer_ids.append(
                offerer.postOffer(
                    Coins.PART,
                    Coins.XMR,
                    amt_swap,
                    rate_swap,
                    amt_swap,
                    SwapTypes.XMR_SWAP,
                )
            )

        amt_swap = make_int(random.uniform(0.1, 2.0), scale=8, r=1)
        rate_swap = make_int(random.uniform(2.0, 20.0), scale=12, r=1)
        bid_offer_id = offerer.postOffer(
            Coins.PART, Coins.XMR, amt_swap, rate_swap, amt_swap, SwapTypes.XMR_SWAP
        )
        wait_for_offer(test_delay_event, swap_clients[1], bid_offer_id)
        bid_id = swap_clients[1].postXmrBid(bid_offer_id, amt_swap)
        wait_for_bid(
            test_delay_event,
            offerer,
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )

        # Negative offset so every offer counts as expired.
        expire_all: int = -offerer._expire_db_records_after * 2

        remove_expired_data(offerer, expire_all, unused_offers_only=True)
        for offer_id in unused_offer_ids:
            assert len(offerer.listOffers(filters={"offer_id": offer_id})) == 0
        assert len(offerer.listOffers(filters={"offer_id": bid_offer_id})) == 1
        assert len(offerer.listBids(filters={"bid_id": bid_id})) == 1

        # The offer is only pruned once no bid on it is active.
        offerer.manualBidUpdate(bid_id, {"bid_state": int(BidStates.BID_ABANDONED)})
        remove_expired_data(offerer, expire_all)
        assert len(offerer.listOffers(filters={"offer_id": bid_offer_id})) == 0
        assert len(offerer.listBids(filters={"bid_id": bid_id})) == 0

    def test_19_lock_b_fee_outputs(self):
        logging.info("---------- Test lock tx b fee outputs, found by their view key")

        swap_clients = self.swap_clients
        ci0 = swap_clients[0].ci(Coins.XMR)
        ci1 = swap_clients[1].ci(Coins.XMR)

        fee_address = self.callxmrnodewallet(2, "get_address")["address"]
        subaddress = self.callxmrnodewallet(2, "create_address", {"account_index": 0})
        view_key = self.callxmrnodewallet(2, "query_key", {"key_type": "view_key"})[
            "key"
        ]
        other_view_key = self.callxmrnodewallet(
            0, "query_key", {"key_type": "view_key"}
        )["key"]

        fee_std = XMRTxOut(
            ci1.make_int(random.uniform(0.01, 0.1), r=1),
            ci1.getDestForAddress(fee_address),
        )
        fee_sub = XMRTxOut(
            ci1.make_int(random.uniform(0.01, 0.1), r=1),
            ci1.getDestForAddress(subaddress["address"]),
        )
        assert ci1.encodeScriptDest(fee_sub.scriptPubKey) == subaddress["address"]
        amount: int = ci1.make_int(random.uniform(0.1, 2.0), r=1)
        txid, _ = ci1.publishBLockTx(
            ci1.getNewRandomKey(),
            ci1.getPubkey(ci1.getNewRandomKey()),
            amount,
            1000,
            fee_outputs=[fee_std, fee_sub],
        )

        received = None
        for i in range(60):
            self.callxmrnodewallet(2, "refresh")
            try:
                received = self.callxmrnodewallet(
                    2, "get_transfer_by_txid", {"txid": txid.hex()}
                )["transfers"]
                break
            except Exception:
                test_delay_event.wait(1)
        assert received is not None
        assert sorted(
            (t["subaddr_index"]["minor"], t["amount"]) for t in received
        ) == sorted(
            [(0, fee_std.nValue), (subaddress["address_index"], fee_sub.nValue)]
        )
        for i in range(60):
            if ci0.rpc2("get_transactions", {"txs_hashes": [txid.hex()]}).get("txs"):
                break
            test_delay_event.wait(1)

        fees = [(fee_std, view_key), (fee_sub, view_key)]
        assert ci0.txFeeOutputsError(txid, fees) is None
        assert ci0.txFeeOutputsError(txid, fees[::-1]) is None
        indexes = ci0.txFeeOutputIndexes(txid, fees)
        assert len(set(indexes)) == 2
        assert ci0.txFeeOutputIndexes(txid, fees[::-1]) == indexes[::-1]
        short = fee_std._replace(nValue=fee_std.nValue - 1)
        assert (
            ci0.txFeeOutputsError(txid, [(short, view_key)])
            == f"Missing fee output 0, value {short.nValue}"
        )
        assert (
            ci0.txFeeOutputsError(txid, [(fee_std, other_view_key)])
            == "Fee output 0's view key isn't its address's"
        )
        assert (
            ci0.txFeeOutputsError(txid, [(fee_std, view_key), (fee_std, view_key)])
            == f"Missing fee output 1, value {fee_std.nValue}"
        )

    def test_20_funds_proof(self):
        logging.info("---------- Test bids prove their funds when the offer asks")
        swap_clients = self.swap_clients
        forward_id = swap_clients[0].postOffer(
            Coins.PART,
            Coins.XMR,
            10 * COIN,
            0.11 * XMR_COIN,
            10 * COIN,
            SwapTypes.XMR_SWAP,
            extra_options={"funds_proof": True},
        )
        reverse_id = swap_clients[1].postOffer(
            Coins.XMR,
            Coins.PART,
            1 * XMR_COIN,
            10 * COIN,
            1 * XMR_COIN,
            SwapTypes.XMR_SWAP,
            extra_options={"funds_proof": True},
        )
        for offer_id, offerer, bidder in ((forward_id, 0, 1), (reverse_id, 1, 0)):
            wait_for_offer(test_delay_event, swap_clients[bidder], offer_id)
            offer = swap_clients[bidder].getOffer(offer_id)
            assert offer.funds_proof
            with patch.object(funds_proof, "makeFundsProof", return_value=b""):
                unproven_id = swap_clients[bidder].postXmrBid(
                    offer_id, offer.amount_from
                )
            bid_id = swap_clients[bidder].postXmrBid(offer_id, offer.amount_from)
            wait_for_bid(
                test_delay_event,
                swap_clients[offerer],
                bid_id,
                BidStates.BID_RECEIVED,
                wait_for=(self.extra_wait_time + 40),
            )
            assert swap_clients[bidder].getBid(bid_id).funds_proof
            test_delay_event.wait(10)
            assert swap_clients[offerer].getBid(unproven_id) is None
            swap_clients[offerer].revokeOffer(offer_id)

    def test_21_funds_proof_of_the_follower(self):
        logging.info("---------- Test the leader holds the follower to its funds proof")
        leader, follower = self.swap_clients[0], self.swap_clients[1]
        amount_part, amount_xmr = 10 * COIN, 1 * XMR_COIN

        def onceSynced(call, *args, **kwargs):
            # A wallet a block behind its node counts as syncing
            for _ in range(30):
                try:
                    return call(*args, **kwargs)
                except TemporaryError:
                    test_delay_event.wait(1)
            return call(*args, **kwargs)

        def receivedBid(offerer, bidder, pair) -> bytes:
            offer_id = onceSynced(
                offerer.postOffer,
                *pair,
                SwapTypes.XMR_SWAP,
                extra_options={"funds_proof": True},
            )
            wait_for_offer(test_delay_event, bidder, offer_id)
            bid_id = onceSynced(
                bidder.postXmrBid, offer_id, bidder.getOffer(offer_id).amount_from
            )
            wait_for_bid(
                test_delay_event, offerer, bid_id, BidStates.BID_RECEIVED, wait_for=60
            )
            return bid_id

        part_to_xmr = (Coins.PART, Coins.XMR, amount_part, XMR_COIN // 10, amount_part)
        xmr_to_part = (Coins.XMR, Coins.PART, amount_xmr, amount_part, amount_xmr)

        bid_id = receivedBid(follower, leader, xmr_to_part)
        get_accept = follower.getADSBidIntentAcceptMessage

        def unprovenAccept(bid, xmr_swap):
            msg = get_accept(bid, xmr_swap)
            msg.funds_proof = b""
            return msg

        with patch.object(follower, "getADSBidIntentAcceptMessage", unprovenAccept):
            onceSynced(follower.acceptBid, bid_id)
        test_delay_event.wait(15)
        assert leader.getBid(bid_id).state == BidStates.BID_REQUEST_SENT
        follower.abandonBid(bid_id)
        leader.abandonBid(bid_id)

        bid_id = receivedBid(follower, leader, xmr_to_part)
        onceSynced(follower.acceptBid, bid_id)
        for swap_client, sent in ((leader, True), (follower, False)):
            wait_for_bid(
                test_delay_event,
                swap_client,
                bid_id,
                BidStates.SWAP_COMPLETED,
                sent=sent,
                wait_for=180,
            )
        assert leader.getBid(bid_id).offerer_funds_proof

        bid_ids = (
            receivedBid(leader, follower, part_to_xmr),
            receivedBid(follower, leader, xmr_to_part),
        )
        send_lock = leader.sendXmrBidCoinALockTx
        ready, spent = set(), threading.Event()

        def sendLockOnceSpent(bid_id, cursor):
            ready.add(bid_id)
            if not spent.is_set():
                raise TemporaryError("Waiting for the proven outputs to be spent")
            return send_lock(bid_id, cursor)

        with patch.object(leader, "sendXmrBidCoinALockTx", sendLockOnceSpent):
            onceSynced(leader.acceptBid, bid_ids[0])
            onceSynced(follower.acceptBid, bid_ids[1])
            for _ in range(120):
                if ready == set(bid_ids):
                    break
                test_delay_event.wait(1)
            assert ready == set(bid_ids)
            ci_xmr = follower.ci(Coins.XMR)
            address: str = ci_xmr.getMainWalletAddress()
            proofs = (
                follower.getBid(bid_ids[0]).funds_proof,
                follower.getBid(bid_ids[1]).offerer_funds_proof,
            )
            for proof in proofs:
                _, signature = proof.decode().split(":")
                for key_image in ci_xmr.reserveProofKeyImages(signature):
                    params = {"key_image": key_image.hex()}
                    with ci_xmr._mx_wallet:
                        ci_xmr.openWallet(ci_xmr._wallet_filename)
                        ci_xmr.rpc_wallet("thaw", params)
                        ci_xmr.rpc_wallet(
                            "sweep_single", {"address": address, **params}
                        )
            # The leader's node hears of the spends from the follower's
            for bid_id, proof in zip(bid_ids, proofs):
                commitment = leader.getBid(bid_id).funds_proof_commitment
                for _ in range(60):
                    if funds_proof.fundsProofError(
                        leader.ci(Coins.XMR), proof, commitment, 1
                    ):
                        break
                    test_delay_event.wait(1)
            spent.set()
            for bid_id in bid_ids:
                wait_for_event(
                    test_delay_event,
                    leader,
                    Concepts.BID,
                    bid_id,
                    event_type=EventLogTypes.SYSTEM_WARNING,
                    wait_for=60,
                )
        for bid_id in bid_ids:
            bid, xmr_swap = leader.getXmrBid(bid_id)
            assert bid.state == BidStates.BID_ABANDONED
            assert bid.xmr_a_lock_tx is None or not bid.xmr_a_lock_tx.state
            assert not leader.ci(Coins.PART).isWalletTransaction(xmr_swap.a_lock_tx)

    def test_22_funds_proof_outputs_spent_before_the_lock(self):
        logging.info("---------- Test lock B is sent once its proven outputs are spent")
        leader, follower = self.swap_clients[0], self.swap_clients[1]

        # A start thaws what a cut off call left frozen, not what the user froze
        ci_xmr = follower.ci(Coins.XMR)

        def frozenOutputs(call=None) -> set:
            with ci_xmr._mx_wallet:
                ci_xmr.openWallet(ci_xmr._wallet_filename)
                if call:
                    call()
                transfers = ci_xmr.rpc_wallet(
                    "incoming_transfers", {"transfer_type": "available"}
                )["transfers"]
            return {t["key_image"] for t in transfers if t["frozen"]}

        def freezeTwo() -> None:
            ci_xmr._freezeForCall({left_frozen})
            ci_xmr.rpc_wallet("freeze", {"key_image": users})

        assert frozenOutputs() == set()
        with ci_xmr._mx_wallet:
            ci_xmr.openWallet(ci_xmr._wallet_filename)
            users, left_frozen = list(ci_xmr._spendableAmounts())[:2]
        assert frozenOutputs(freezeTwo) == {users, left_frozen}
        cursor = follower.openDB()
        try:
            follower.relockHeldOutputs(cursor)
        finally:
            follower.closeDB(cursor)
        assert frozenOutputs() == {users}
        frozenOutputs(lambda: ci_xmr.rpc_wallet("thaw", {"key_image": users}))

        def spendProven(bid_id, coin, cursor) -> list:
            ci = follower.ci(coin)
            if coin == Coins.XMR:
                bid = follower.getBid(bid_id, cursor, with_txns=False)
                proven = list(ci.provenKeyImages(bid.funds_proof))
                address: str = ci.getMainWalletAddress()
                with ci._mx_wallet:
                    ci.openWallet(ci._wallet_filename)
                    for key_image in proven:
                        ci.rpc_wallet(
                            "sweep_single", {"address": address, "key_image": key_image}
                        )
            else:
                proven = json.loads(
                    follower.getStringKV(f"bid_prevouts:{bid_id.hex()}", cursor)
                )
                for prevout in proven:
                    ci.unlockPrevout(prevout, cursor=cursor)
                inputs = [{"txid": p["txid"], "vout": p["vout"]} for p in proven]
                txos = [
                    ci.getTxOut(bytes.fromhex(p["txid"]), p["vout"]) for p in proven
                ]
                value: int = sum(txo.nValue for txo in txos) - 10000
                address: str = ci.rpc_wallet("getnewaddress")
                outputs = {address: ci.format_amount(value)}
                tx = ci.rpc("createrawtransaction", [inputs, outputs])
                ci.publishTx(ci.signTxWithWallet(bytes.fromhex(tx)))
            return proven

        send_lock = follower.sendXmrBidCoinBLockTx
        for coin_to, rate in ((Coins.BTC, COIN // 100), (Coins.XMR, XMR_COIN // 10)):
            if coin_to == Coins.XMR:
                ensureXmrProofOutputs(follower, test_delay_event, XMR_COIN)
            offer_id = leader.postOffer(
                Coins.PART,
                coin_to,
                10 * COIN,
                rate,
                10 * COIN,
                SwapTypes.XMR_SWAP,
                extra_options={"funds_proof": True},
            )
            wait_for_offer(test_delay_event, follower, offer_id)
            bid_id = follower.postXmrBid(offer_id, 10 * COIN)
            wait_for_bid(
                test_delay_event, leader, bid_id, BidStates.BID_RECEIVED, wait_for=60
            )
            spent = []

            def sendLockOnceSpent(lock_bid_id, cursor):
                if not spent:
                    spent.extend(spendProven(lock_bid_id, coin_to, cursor))
                return send_lock(lock_bid_id, cursor)

            with patch.object(follower, "sendXmrBidCoinBLockTx", sendLockOnceSpent):
                leader.acceptBid(bid_id)
                for swap_client, sent in ((leader, False), (follower, True)):
                    wait_for_bid(
                        test_delay_event,
                        swap_client,
                        bid_id,
                        BidStates.SWAP_COMPLETED,
                        sent=sent,
                        wait_for=180,
                    )
            assert spent
            assert follower.getStringKV(f"bid_prevouts:{bid_id.hex()}") is None

    def test_23_two_bids_proven_with_one_output(self):
        logging.info("---------- Test one XMR output backs two bids, both complete")
        leader, follower = self.swap_clients[0], self.swap_clients[1]
        ci = follower.ci(Coins.XMR)
        ensureXmrProofOutputs(follower, test_delay_event, 2 * XMR_COIN)
        frozen = set()

        def leaveOneOutput(kept: str | None) -> str:
            # As if the user had frozen the others; the node's mining adds more
            with ci._mx_wallet:
                ci.openWallet(ci._wallet_filename)
                amounts = ci._spendableAmounts()
                kept = kept or max(amounts, key=amounts.get)
                for key_image in amounts.keys() - {kept}:
                    ci.rpc_wallet("freeze", {"key_image": key_image})
                    frozen.add(key_image)
            return kept

        bid_ids, kept = [], None
        try:
            for _ in range(2):
                offer_id = leader.postOffer(
                    Coins.PART,
                    Coins.XMR,
                    10 * COIN,
                    XMR_COIN // 10,
                    10 * COIN,
                    SwapTypes.XMR_SWAP,
                    extra_options={"funds_proof": True},
                )
                wait_for_offer(test_delay_event, follower, offer_id)
                kept = leaveOneOutput(kept)
                bid_ids.append(follower.postXmrBid(offer_id, 10 * COIN))
            proven = [
                ci.provenKeyImages(follower.getBid(bid_id).funds_proof)
                for bid_id in bid_ids
            ]
            assert proven == [{kept}, {kept}]
            for bid_id in bid_ids:
                wait_for_bid(
                    test_delay_event,
                    leader,
                    bid_id,
                    BidStates.BID_RECEIVED,
                    wait_for=60,
                )

            send_lock = follower.sendXmrBidCoinBLockTx

            def sendLockOnceBothAreOwed(bid_id, cursor):
                for owed_id in bid_ids:
                    bid = leader.getBid(owed_id)
                    if bid.xmr_a_lock_tx is None or not bid.xmr_a_lock_tx.state:
                        raise TemporaryError("Waiting for both coin A locks")
                return send_lock(bid_id, cursor)

            with patch.object(
                follower, "sendXmrBidCoinBLockTx", sendLockOnceBothAreOwed
            ):
                for bid_id in bid_ids:
                    leader.acceptBid(bid_id)
                for bid_id in bid_ids:
                    wait_for_bid(
                        test_delay_event,
                        follower,
                        bid_id,
                        BidStates.SWAP_COMPLETED,
                        sent=True,
                        wait_for=300,
                    )
        finally:
            with ci._mx_wallet:
                ci.openWallet(ci._wallet_filename)
                for key_image in frozen:
                    ci.rpc_wallet("thaw", {"key_image": key_image})

    def test_97_withdraw_all(self):
        logging.info("---------- Test XMR withdrawal all")

        wait_for_balance(
            test_delay_event,
            "http://127.0.0.1:1800/json/wallets/xmr",
            "unconfirmed",
            0.0,
        )
        wallets0 = read_json_api(TEST_HTTP_PORT + 0, "wallets")
        xmr_total = float(wallets0[Coins.XMR.name]["balance"])

        if xmr_total < 10.0:
            address_to = read_json_api(1800, "wallets")[Coins.XMR.name][
                "deposit_address"
            ]
            post_json = {
                "value": 10.0,
                "address": address_to,
                "sweepall": False,
            }
            json_rv = read_json_api(
                TEST_HTTP_PORT + 1, "wallets/xmr/withdraw", post_json
            )
            wait_for_balance(
                test_delay_event,
                "http://127.0.0.1:1800/json/wallets/xmr",
                "balance",
                10.0,
            )

        post_json = {
            "address": read_json_api(1801, "wallets")[Coins.XMR.name][
                "deposit_address"
            ],
            "sweepall": True,
        }
        json_rv = json.loads(
            post_json_req(
                "http://127.0.0.1:{}/json/wallets/xmr/withdraw".format(
                    TEST_HTTP_PORT + 0
                ),
                post_json,
            )
        )
        assert len(json_rv["txid"]) == 64

        try:
            logging.info("Disabling XMR mining")
            pause_event.clear()

            address_to = read_json_api(1800, "wallets")[Coins.XMR.name][
                "deposit_address"
            ]

            wallets1 = read_json_api(TEST_HTTP_PORT + 1, "wallets")
            xmr_total = float(wallets1[Coins.XMR.name]["balance"])
            assert xmr_total > 10

            post_json = {
                "address": address_to,
                "sweepall": True,
            }
            json_rv = json.loads(
                post_json_req(
                    "http://127.0.0.1:{}/json/wallets/xmr/withdraw".format(
                        TEST_HTTP_PORT + 1
                    ),
                    post_json,
                )
            )
            assert (
                "Balance must be fully confirmed to use sweep all" in json_rv["error"]
            )
        finally:
            logging.info("Restoring XMR mining")
            pause_event.set()


if __name__ == "__main__":
    unittest.main()
