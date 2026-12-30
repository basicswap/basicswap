#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""

# Ensure Electrumx is installed to a venv in ELECTRUMX_SRC_DIR/venv
# Example setup with default paths:

The leveldb system package may be required to install plyvel:
sudo pacman -S leveldb

cd ~/tmp/
git clone git@github.com:spesmilo/electrumx.git
cd electrumx
python3 -m venv venv
. venv/bin/activate
pip install ".[ujson]"

# Run test
export TEST_PATH=/tmp/test_electrum
mkdir -p ${TEST_PATH}/bin
cp -r ~/tmp/basicswap_bin/* ${TEST_PATH}/bin
export ELECTRUMX_SRC_DIR="~/tmp/electrumx"
export EXTRA_CONFIG_JSON=$(cat <<EOF | jq -r @json
{
  "btc0":["txindex=1","rpcworkqueue=1100"]
}
EOF
)
export TEST_COINS_LIST="bitcoin,monero"
export PYTHONPATH=$(pwd)
pytest -v -s --log-cli-level=DEBUG tests/basicswap/test_electrum.py

# Run select test
pytest -v -s  --log-cli-level=DEBUG tests/basicswap/test_electrum.py::Test::test_01_b_full_swap_xmr

# Run persistent test (loops until ctrl+c, not collected by pytest)
python tests/basicswap/test_electrum.py TestPersistent.test_persistent

# Optionally copy coin releases to permanent storage for faster subsequent startups
cp -r ${TEST_PATH}/bin/* ~/tmp/basicswap_bin/

"""

import json
import logging
import os
import random
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import basicswap.config as cfg
from basicswap.basicswap_util import (
    BidStates,
    DebugTypes,
    TxLockTypes,
    strBidState,
)
from basicswap.chainparams import (
    Coins,
    getCoinIdFromName,
    coins_without_segwit,
    scriptless_coins,
)
from basicswap.util import toBool
from basicswap.util.daemon import Daemon
from basicswap.wallet_manager import WalletManager
from basicswap.contrib.test_framework.messages import CTransaction

from tests.basicswap.util.common import (
    getTickerFromCoinId,
    prepare_balance,
    stopDaemons,
    post_json_api,
    read_json_api,
)
from tests.basicswap.util.harness import run_prepare, TEST_PATH
from tests.basicswap.test_persistent import (
    BaseTestWithPrepare,
    NUM_NODES,
    PORT_OFS,
    RESET_TEST,
)
from tests.basicswap.util.mnemonics import mnemonics
from basicswap.interface.btc.btc import BTCInterface
from basicswap.interface.electrum_blockchain import (
    BlockchainManager,
    HeaderNet,
    deserialize_header,
    hash_raw_header,
)
from basicswap.interface.electrumx import ElectrumConnection

logger = logging.getLogger()
logger.level = logging.DEBUG
if not len(logger.handlers):
    logger.addHandler(logging.StreamHandler(sys.stdout))


def modify_config(cls, test_path, i):
    from tests.basicswap.test_persistent import applyMessageNetworksConfig

    config_path = os.path.join(test_path, f"client{i}", cfg.CONFIG_FILENAME)
    with open(config_path) as fp:
        settings = json.load(fp)

    applyMessageNetworksConfig(settings, i)

    if i == 1:
        settings["debug_ui"] = True
    settings.update(
        {
            "fetchpricesthread": False,
            "check_progress_seconds": 2,
            "check_watched_seconds": 3,
            "check_expired_seconds": 60,
            "check_actions_seconds": 1,
            "check_xmr_swaps_seconds": 1,
            "min_delay_event": 1,
            "max_delay_event": 4,
            "min_delay_event_short": 1,
            "max_delay_event_short": 3,
            "min_delay_retry": 2,
            "max_delay_retry": 10,
        }
    )
    for coin_settings in settings["chainclients"].values():
        coin_settings["electrum_poll_interval"] = 5
        if coin_settings.get("connection_type") == "electrum":
            # A fresh regtest chain has no fee estimate
            coin_settings["override_feerate"] = 0.00001
    with open(config_path, "w") as fp:
        json.dump(settings, fp, indent=4)

    if "bitcoin" in cls.test_coins_list:
        btc_config_path = os.path.join(
            test_path, f"client{i}", "bitcoin", "bitcoin.conf"
        )
        with open(btc_config_path, "a") as fp:
            fp.write("minrelaytxfee=0.00001\n")


def wait_for_bid_state(
    delay_event, node_port: int, bid_id: str, state=None, wait_for: int = 30
) -> None:
    logger.info(f"TEST: wait_for_bid {bid_id}, node {node_port}, state {state}")

    pass_state_strs = []
    if isinstance(state, (list, tuple)):
        for s in state:
            pass_state_strs.append(strBidState(s))
    elif state is not None:
        pass_state_strs.append(strBidState(state))

    for i in range(wait_for):
        if delay_event.is_set():
            raise ValueError("Test stopped.")
        delay_event.wait(1)
        try:
            rv = read_json_api(node_port, f"bids/{bid_id}")
            if rv["bid_state"] in pass_state_strs or state is None:
                return
        except Exception as e:  # noqa: F841
            pass
            # logger.debug(f"TEST: wait_for_bid {bid_id}, error {e}")
    raise ValueError(f"wait_for_bid timed out {bid_id}.")


def wait_for_bid_states(
    delay_event,
    bid_id_hex: str,
    node_port_a: int,
    state_a,
    node_port_b: int,
    state_b,
    wait_for: int = 20,
    fail_fast_a: bool = True,
    fail_fast_b: bool = True,
    node_callback=None,
) -> None:
    for node_port, expect_state in (
        (node_port_a, state_a),
        (node_port_b, state_b),
    ):
        logger.info(
            f"TEST: wait_for_bid_states {bid_id_hex}, node {node_port}, state {expect_state}"
        )

    fail_fast = [fail_fast_a, fail_fast_b]
    pass_state_strs = [[], []]

    for n, state in enumerate(
        (
            state_a,
            state_b,
        )
    ):
        if isinstance(state, (list, tuple)):
            for s in state:
                pass_state_strs[n].append(strBidState(s))
            if BidStates.BID_ERROR in state:
                fail_fast[n] = False
        else:
            if state == BidStates.BID_ERROR:
                fail_fast[n] = False
            pass_state_strs[n].append(strBidState(state))

    for i in range(wait_for):
        if delay_event.is_set():
            raise ValueError("Test stopped.")
        delay_event.wait(1)

        num_passed: int = 0
        bid_states = [None] * 2
        for n, (node_port, expect_state) in enumerate(
            (
                (node_port_a, state_a),
                (node_port_b, state_b),
            )
        ):
            rv = read_json_api(node_port, f"bids/{bid_id_hex}")
            if "error" in rv and "Unknown bid id" in rv["error"]:
                continue
            bid_state = rv["bid_state"]
            bid_states[n] = bid_state
            if node_callback:
                node_callback(bid_id_hex, node_port, rv)
            if bid_state in pass_state_strs[n]:
                num_passed += 1
            else:
                if i > 0 and i % 10 == 0:
                    logger.debug(
                        f"TEST: wait_for_bid_states {bid_id_hex}, node {node_port}: Bid state {bid_state}, target {pass_state_strs[n]}."
                    )
                if fail_fast[n] and bid_state == strBidState(BidStates.BID_ERROR):
                    raise ValueError(
                        f"wait_for_bid_states {bid_id_hex}, node {node_port}: Bid state {bid_state}, target {pass_state_strs[n]}."
                    )

        if num_passed == 2:
            logger.debug(
                f"TEST: wait_for_bid_states found {bid_id_hex}, node {node_port}: Bid state {bid_states[0]}, target {pass_state_strs[0]}."
            )
            logger.debug(
                f"TEST: wait_for_bid_states found {bid_id_hex}, node {node_port}: Bid state {bid_states[1]}, target {pass_state_strs[1]}."
            )
            return

    raise ValueError(f"wait_for_bid_states timed out {bid_id_hex}.")


def wait_for_offer(
    delay_event, node_port: int, offer_id: str, state=None, wait_for: int = 30
) -> None:
    logger.info(f"TEST: wait_for_offer {offer_id}, node {node_port}, state {state}")

    for i in range(wait_for):
        if delay_event.is_set():
            raise ValueError("Test stopped.")
        delay_event.wait(1)
        try:
            rv = read_json_api(node_port, f"offers/{offer_id}")
            if any(offer["offer_id"] == offer_id for offer in rv):
                return
        except Exception as e:  # noqa: F841
            pass
            # logger.debug(f"TEST: wait_for_offer {offer_id}, error {e}")
    raise ValueError(f"wait_for_offer timed out {offer_id}.")


def is_reverse_bid(coin_from: Coins, coin_to: Coins):
    return True if coin_from in scriptless_coins + coins_without_segwit else False


def get_locked_utxos(node_id: int) -> dict:
    # Read the node's db directly, must not interfere with the running node.
    db_path = os.path.join(TEST_PATH, f"client{node_id}", "db_regtest.sqlite")
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
    try:
        rows = conn.execute(
            "SELECT txid, vout, bid_id FROM wallet_locked_utxos"
        ).fetchall()
        return {(txid, vout): bid_id for txid, vout, bid_id in rows}
    finally:
        conn.close()


class TestFunctions(BaseTestWithPrepare):
    __test__ = False

    port_node_0 = 12701
    port_node_1 = 12702
    port_node_2 = 12703

    def randomAmountStr(self, port: int, coin) -> str:
        # Never below the coin's minimum, which test_coins raises to mainnet's
        coins = read_json_api(port, "coins")
        min_amount = float(next(c["min_amount"] for c in coins if c["id"] == int(coin)))
        return f"{random.uniform(max(0.5, min_amount), 10.0):.{8}f}"

    def do_test_01_full_swap(
        self,
        coin_from: Coins,
        coin_to: Coins,
        port_node_from: int = port_node_0,
        port_node_to: int = port_node_1,
    ) -> None:
        logger.info(
            f"---------- Test {coin_from.name} ({port_node_from}) to {coin_to.name} ({port_node_to})"
        )

        ticker_from: str = getTickerFromCoinId(coin_from)
        ticker_to: str = getTickerFromCoinId(coin_to)

        amt_from_str = self.randomAmountStr(port_node_from, coin_from)
        amt_to_str = self.randomAmountStr(port_node_from, coin_to)
        data = {
            "addr_from": "-1",
            "coin_from": ticker_from,
            "coin_to": ticker_to,
            "amt_from": amt_from_str,
            "amt_to": amt_to_str,
            "lockhrs": "24",
            "swap_type": "adaptor_sig",
        }

        logger.info(
            f"Creating offer {amt_from_str} {ticker_from} -> {amt_to_str} {ticker_to}"
        )
        offer_id: str = post_json_api(port_node_from, "offers/new", data)["offer_id"]
        wait_for_offer(self.delay_event, port_node_to, offer_id)
        offer = read_json_api(port_node_to, f"offers/{offer_id}")[0]
        assert offer["offer_id"] == offer_id

        data = {
            "offer_id": offer_id,
            "amount_from": offer["amount_from"],
            "validmins": 60,
        }
        rv = post_json_api(port_node_to, "bids/new", data)
        bid_id: str = rv["bid_id"]
        wait_for_bid_state(
            self.delay_event, port_node_from, bid_id, BidStates.BID_RECEIVED
        )

        rv = post_json_api(port_node_from, f"bids/{bid_id}", {"accept": True})
        assert rv["bid_state"] in ("Accepted", "Request accepted")

        logger.info("Completing swap")
        wait_for_bid_states(
            self.delay_event,
            bid_id,
            port_node_from,
            BidStates.SWAP_COMPLETED,
            port_node_to,
            BidStates.SWAP_COMPLETED,
            240,
        )

    def do_test_02_leader_recover_a_lock_tx(
        self,
        coin_from: Coins,
        coin_to: Coins,
        port_node_from: int = port_node_0,
        port_node_to: int = port_node_1,
        lock_value: int = 12,
    ) -> None:
        logger.info(
            f"---------- Test {coin_from.name} ({port_node_from}) to {coin_to.name} ({port_node_to}) leader recovers coin a lock tx"
        )

        ticker_from: str = getTickerFromCoinId(coin_from)
        ticker_to: str = getTickerFromCoinId(coin_to)

        reverse_bid: bool = is_reverse_bid(coin_from, coin_to)
        port_offerer: int = port_node_from
        port_bidder: int = port_node_to
        port_leader: int = port_bidder if reverse_bid else port_offerer
        port_follower: int = port_offerer if reverse_bid else port_bidder
        logger.info(
            f"Offerer, bidder, leader, follower: {port_offerer}, {port_bidder}, {port_leader}, {port_follower}"
        )

        amt_from_str = self.randomAmountStr(port_node_from, coin_from)
        amt_to_str = self.randomAmountStr(port_node_from, coin_to)
        data = {
            "addr_from": "-1",
            "coin_from": ticker_from,
            "coin_to": ticker_to,
            "amt_from": amt_from_str,
            "amt_to": amt_to_str,
            "swap_type": "adaptor_sig",
            "lock_type": str(int(TxLockTypes.SEQUENCE_LOCK_BLOCKS)),
            "lock_blocks": str(lock_value),
        }

        logger.info(
            f"Creating offer {amt_from_str} {ticker_from} -> {amt_to_str} {ticker_to}"
        )
        offer_id: str = post_json_api(port_node_from, "offers/new", data)["offer_id"]
        wait_for_offer(self.delay_event, port_node_to, offer_id)
        offer = read_json_api(port_node_to, f"offers/{offer_id}")[0]
        assert offer["offer_id"] == offer_id

        data = {
            "offer_id": offer_id,
            "amount_from": offer["amount_from"],
            "validmins": 60,
        }
        rv = post_json_api(port_node_to, "bids/new", data)
        bid_id: str = rv["bid_id"]

        wait_for_bid_state(self.delay_event, port_follower, bid_id)
        rv = post_json_api(
            port_follower,
            f"bids/{bid_id}",
            {"debugind": DebugTypes.BID_STOP_AFTER_COIN_A_LOCK},
        )
        assert "bid_state" in rv  # Test that the return didn't fail

        wait_for_bid_state(
            self.delay_event, port_node_from, bid_id, BidStates.BID_RECEIVED
        )
        rv = post_json_api(port_offerer, f"bids/{bid_id}", {"accept": True})
        assert rv["bid_state"] in ("Accepted", "Request accepted")
        wait_for_bid_states(
            self.delay_event,
            bid_id,
            port_leader,
            BidStates.XMR_SWAP_FAILED_REFUNDED,
            port_follower,
            [
                BidStates.BID_STALLED_FOR_TEST,
                BidStates.XMR_SWAP_FAILED,
                BidStates.XMR_SWAP_FAILED_NOTHING_TO_RECOVER,
            ],
            240,
        )

    def do_test_03_follower_recover_a_lock_tx(
        self,
        coin_from: Coins,
        coin_to: Coins,
        port_node_from: int = port_node_0,
        port_node_to: int = port_node_1,
        lock_value: int = 12,
        with_mercy: bool = True,
    ) -> None:
        logger.info(
            "---------- Test {} ({}) to {} ({})  follower recovers coin a lock tx{}".format(
                coin_from.name,
                port_node_from,
                coin_to.name,
                port_node_to,
                " (with mercy tx)" if with_mercy else "",
            )
        )

        # Leader is too slow to recover the coin a lock tx and follower swipes it
        # Coin B lock tx remains unspent unless a mercy output revealing the follower's keyshare is sent

        ticker_from: str = getTickerFromCoinId(coin_from)
        ticker_to: str = getTickerFromCoinId(coin_to)

        reverse_bid: bool = is_reverse_bid(coin_from, coin_to)
        port_offerer: int = port_node_from
        port_bidder: int = port_node_to
        port_leader: int = port_bidder if reverse_bid else port_offerer
        port_follower: int = port_offerer if reverse_bid else port_bidder
        logger.info(
            f"Offerer, bidder, leader, follower: {port_offerer}, {port_bidder}, {port_leader}, {port_follower}"
        )

        amt_from_str = self.randomAmountStr(port_node_from, coin_from)
        amt_to_str = self.randomAmountStr(port_node_from, coin_to)
        data = {
            "addr_from": "-1",
            "coin_from": ticker_from,
            "coin_to": ticker_to,
            "amt_from": amt_from_str,
            "amt_to": amt_to_str,
            "swap_type": "adaptor_sig",
            "lock_type": str(int(TxLockTypes.SEQUENCE_LOCK_BLOCKS)),
            "lock_blocks": str(lock_value),
        }

        logger.info(
            f"Creating offer {amt_from_str} {ticker_from} -> {amt_to_str} {ticker_to}"
        )
        offer_id: str = post_json_api(port_node_from, "offers/new", data)["offer_id"]
        wait_for_offer(self.delay_event, port_node_to, offer_id)

        offer = read_json_api(port_node_to, f"offers/{offer_id}")[0]
        assert offer["offer_id"] == offer_id

        data = {
            "offer_id": offer_id,
            "amount_from": offer["amount_from"],
            "validmins": 60,
        }
        rv = post_json_api(port_node_to, "bids/new", data)
        bid_id: str = rv["bid_id"]

        wait_for_bid_state(self.delay_event, port_leader, bid_id)
        wait_for_bid_state(self.delay_event, port_follower, bid_id)
        rv = post_json_api(
            port_leader,
            f"bids/{bid_id}",
            {"debugind": DebugTypes.BID_DONT_SPEND_COIN_A_LOCK_REFUND2},
        )
        assert "bid_state" in rv  # Test that the return didn't fail
        rv = post_json_api(
            port_leader,
            f"bids/{bid_id}",
            {
                "debugind": DebugTypes.DONT_RELEASE_COIN_A_LOCK,
                "maindebugind": False,
            },
        )
        rv = post_json_api(
            port_follower,
            f"bids/{bid_id}",
            {"debugind": DebugTypes.BID_DONT_SPEND_COIN_B_LOCK},
        )
        assert "bid_state" in rv
        for node_port in (port_leader, port_follower):
            rv = post_json_api(
                port_follower,
                f"bids/{bid_id}",
                {
                    "debugind": DebugTypes.BID_DONT_SPEND_COIN_B_LOCK,
                    "maindebugind": False,
                },
            )
            assert "bid_state" in rv

        wait_for_bid_state(
            self.delay_event, port_node_from, bid_id, BidStates.BID_RECEIVED
        )
        rv = post_json_api(port_offerer, f"bids/{bid_id}", {"accept": True})
        assert rv["bid_state"] in ("Accepted", "Request accepted")

        expect_state = (
            BidStates.XMR_SWAP_FAILED_SWIPED_USED_MERCY
            if with_mercy
            else (BidStates.BID_STALLED_FOR_TEST, BidStates.XMR_SWAP_FAILED_SWIPED)
        )
        wait_for_bid_states(
            self.delay_event,
            bid_id,
            port_leader,
            expect_state,
            port_follower,
            BidStates.XMR_SWAP_FAILED_SWIPED,
            240,
        )
        rv = post_json_api(
            port_leader,
            f"bids/{bid_id}",
            {"show_extra": True, "with_events": True},
        )
        events = rv["events"]
        logger.info(f"Initiator events: {events}")
        if with_mercy:
            assert any(
                event["desc"] == "Lock tx B spend tx published" for event in events
            )
        rv = post_json_api(
            port_follower,
            f"bids/{bid_id}",
            {"show_extra": True, "with_events": True},
        )
        events = rv["events"]
        logger.info(f"Participant events: {events}")
        assert any(
            event["desc"] == "Lock tx A refund swipe tx published" for event in events
        )

    def do_test_04_follower_recover_b_lock_tx(
        self,
        coin_from: Coins,
        coin_to: Coins,
        port_node_from: int = port_node_0,
        port_node_to: int = port_node_1,
        lock_value: int = 16,
    ) -> None:
        logger.info(
            f"---------- Test {coin_from.name} ({port_node_from}) to {coin_to.name} ({port_node_to}) follower recovers coin b lock tx"
        )

        ticker_from: str = getTickerFromCoinId(coin_from)
        ticker_to: str = getTickerFromCoinId(coin_to)

        reverse_bid: bool = is_reverse_bid(coin_from, coin_to)
        port_offerer: int = port_node_from
        port_bidder: int = port_node_to
        port_leader: int = port_bidder if reverse_bid else port_offerer
        port_follower: int = port_offerer if reverse_bid else port_bidder
        logger.info(
            f"Offerer, bidder, leader, follower: {port_offerer}, {port_bidder}, {port_leader}, {port_follower}"
        )

        amt_from_str = self.randomAmountStr(port_node_from, coin_from)
        amt_to_str = self.randomAmountStr(port_node_from, coin_to)
        data = {
            "addr_from": "-1",
            "coin_from": ticker_from,
            "coin_to": ticker_to,
            "amt_from": amt_from_str,
            "amt_to": amt_to_str,
            "swap_type": "adaptor_sig",
            "lock_type": str(int(TxLockTypes.SEQUENCE_LOCK_BLOCKS)),
            "lock_blocks": str(lock_value),
        }

        logger.info(
            f"Creating offer {amt_from_str} {ticker_from} -> {amt_to_str} {ticker_to}"
        )
        offer_id: str = post_json_api(port_node_from, "offers/new", data)["offer_id"]
        wait_for_offer(self.delay_event, port_node_to, offer_id)
        offer = read_json_api(port_node_to, f"offers/{offer_id}")[0]
        assert offer["offer_id"] == offer_id

        data = {
            "offer_id": offer_id,
            "amount_from": offer["amount_from"],
            "validmins": 60,
        }
        rv = post_json_api(port_node_to, "bids/new", data)
        bid_id: str = rv["bid_id"]

        wait_for_bid_state(self.delay_event, port_follower, bid_id)
        rv = post_json_api(
            port_follower,
            f"bids/{bid_id}",
            {"debugind": DebugTypes.CREATE_INVALID_COIN_B_LOCK},
        )
        assert "bid_state" in rv

        wait_for_bid_state(
            self.delay_event, port_node_from, bid_id, BidStates.BID_RECEIVED
        )
        rv = post_json_api(port_offerer, f"bids/{bid_id}", {"accept": True})
        assert rv["bid_state"] in ("Accepted", "Request accepted")
        wait_for_bid_states(
            self.delay_event,
            bid_id,
            port_leader,
            BidStates.XMR_SWAP_FAILED_REFUNDED,
            port_follower,
            BidStates.XMR_SWAP_FAILED_REFUNDED,
            240,
        )
        rv = post_json_api(
            port_leader,
            f"bids/{bid_id}",
            {"show_extra": True, "with_events": True},
        )
        events = rv["events"]
        logger.info(f"Initiator events: {events}")
        participating_coin = coin_from if reverse_bid else coin_to
        if participating_coin in (Coins.XMR,):
            assert any(
                event["desc"] == "Detected invalid lock Tx B" for event in events
            )
        assert any(
            event["desc"] == "Lock tx A refund spend tx published" for event in events
        )
        rv = post_json_api(
            port_follower,
            f"bids/{bid_id}",
            {"show_extra": True, "with_events": True},
        )
        events = rv["events"]
        logger.info(f"Participant events: {events}")
        assert any(event["desc"] == "Lock tx B refund tx published" for event in events)


class Test(TestFunctions):
    __test__ = True
    update_min = 1.5
    daemons = []

    electrumx_port = 50001
    test_coin_a = Coins.PART
    test_coin_b_name: str = os.getenv("TEST_COIN_B", "bitcoin")
    test_coin_b = getCoinIdFromName(test_coin_b_name, True)

    test_coin_xmr = Coins.XMR

    @classmethod
    def addElectrumxDaemon(cls, coin_name: str, node_rpc_port: int, services_port: int):
        coin_type: Coins = getCoinIdFromName(coin_name)
        ticker: str = getTickerFromCoinId(coin_type)
        ticker_lc: str = ticker.lower()

        logger.info(f"Starting Electrumx for {ticker}")
        ELECTRUMX_SRC_DIR = os.path.expanduser(os.getenv("ELECTRUMX_SRC_DIR"))
        if ELECTRUMX_SRC_DIR is None:
            raise ValueError("Please set ELECTRUMX_SRC_DIR")
        ELECTRUMX_VENV = os.getenv(
            "ELECTRUMX_VENV", os.path.join(ELECTRUMX_SRC_DIR, "venv")
        )
        ELECTRUMX_DATADIR = os.getenv(
            f"ELECTRUMX_DATADIR_{ticker}",
            os.path.join(TEST_PATH, f"electrumx_{ticker_lc}"),
        )
        SSL_CERTFILE = f"{ELECTRUMX_DATADIR}/certfile.crt"
        SSL_KEYFILE = f"{ELECTRUMX_DATADIR}/keyfile.key"

        if os.path.isdir(ELECTRUMX_DATADIR):
            if RESET_TEST:
                logger.info("Removing " + ELECTRUMX_DATADIR)
                shutil.rmtree(ELECTRUMX_DATADIR)
        if not os.path.exists(ELECTRUMX_DATADIR):
            os.makedirs(os.path.join(ELECTRUMX_DATADIR, "db"))
            with open(os.path.join(ELECTRUMX_DATADIR, "banner"), "w") as fp:
                fp.write("TEST BANNER")
            try:
                stdout = subprocess.check_output(
                    [
                        "openssl",
                        "req",
                        "-nodes",
                        "-new",
                        "-x509",
                        "-keyout",
                        SSL_KEYFILE,
                        "-out",
                        SSL_CERTFILE,
                        "-subj",
                        '/C=CA/ST=Quebec/L=Montreal/O="Poutine LLC"/OU=devops/CN=*.poutine.net\n',
                    ],
                    text=True,
                )
                logger.info(f"openssl {stdout}")
            except subprocess.CalledProcessError as e:
                logger.info(f"Error openssl {e.output}")

        electrumx_env = {
            "COIN": coin_name.capitalize(),
            "NET": "regtest",
            "LOG_LEVEL": "debug",
            "DB_ENGINE": os.getenv("ELECTRUMX_DB_ENGINE", "leveldb"),
            "SERVICES": f"tcp://:{services_port},ssl://:{services_port + 1},rpc://",
            "CACHE_MB": "400",
            "DAEMON_URL": f"http://test_{ticker_lc}_0:test_{ticker_lc}_pwd_0@127.0.0.1:{node_rpc_port}",
            "DB_DIRECTORY": f"{ELECTRUMX_DATADIR}/db",
            "SSL_CERTFILE": f"{ELECTRUMX_DATADIR}/certfile.crt",
            "SSL_KEYFILE": f"{ELECTRUMX_DATADIR}/keyfile.key",
            "BANNER_FILE": f"{ELECTRUMX_DATADIR}/banner",
            "DAEMON_POLL_INTERVAL_BLOCKS": "1000",
            "DAEMON_POLL_INTERVAL_MEMPOOL": "1000",
            "LOG_FORMAT": "%(asctime)s %(levelname)s:%(name)s:%(message)s",
        }
        if not toBool(os.getenv("ELECTRUMX_THROTTLE", False)):
            electrumx_env["COST_SOFT_LIMIT"] = "0"
            electrumx_env["COST_HARD_LIMIT"] = "0"
        stdout_dest = open(f"{ELECTRUMX_DATADIR}/electrumx.log", "w")
        stderr_dest = stdout_dest
        cls.daemons.append(
            Daemon(
                subprocess.Popen(
                    [
                        os.path.join(ELECTRUMX_VENV, "bin", "python"),
                        os.path.join(ELECTRUMX_SRC_DIR, "electrumx_server"),
                    ],
                    shell=False,
                    stdin=subprocess.PIPE,
                    stdout=stdout_dest,
                    stderr=stderr_dest,
                    cwd=ELECTRUMX_SRC_DIR,
                    env=electrumx_env,
                ),
                [
                    stdout_dest,
                ],
                f"electrumx_{ticker_lc}",
            )
        )

    @classmethod
    def setUpClass(cls):
        core_port: int = 32793 if cls.test_coin_b_name == "bitcoin" else 35793
        cls.addElectrumxDaemon(cls.test_coin_b_name, core_port, cls.electrumx_port)
        super().setUpClass()

    @classmethod
    def modifyConfig(cls, test_path, i):
        modify_config(cls, test_path, i)

    @classmethod
    def setupNodes(cls):
        logger.info(f"Preparing {NUM_NODES} nodes.")

        bins_path = os.path.join(TEST_PATH, "bin")
        for i in range(NUM_NODES):
            logger.info(f"Preparing node: {i}.")
            client_path = os.path.join(TEST_PATH, f"client{i}")
            try:
                shutil.rmtree(client_path)
            except Exception as ex:
                logger.warning(f"setupNodes {ex}")

            extra_args = []
            if i == 1:
                if cls.test_coin_b_name == "litecoin":
                    extra_args = [
                        "--ltc-mode=electrum",
                        "--ltc-electrum-server=127.0.0.1:50001",
                    ]
                else:
                    extra_args = [
                        "--btc-mode=electrum",
                        "--btc-electrum-server=127.0.0.1:50001",
                    ]
            wallets_password: str = os.getenv("TEST_WALLET_ENCRYPTION_PWD", None)
            if wallets_password is not None:
                assert isinstance(wallets_password, str)
                logging.info("Using wallets password.")
                os.environ["WALLET_ENCRYPTION_PWD"] = wallets_password
            run_prepare(
                i,
                client_path,
                bins_path,
                ",".join(cls.test_coins_list),
                mnemonics[i] if i < len(mnemonics) else None,
                num_nodes=NUM_NODES,
                use_rpcauth=True,
                # do_test_03_follower_recover_a_lock_tx needs the swipe tx mercy output
                extra_settings={"min_sequence_lock_seconds": 10, "altruistic": True},
                port_ofs=PORT_OFS,
                extra_args=extra_args,
            )
            if wallets_password is not None:
                os.environ.pop("WALLET_ENCRYPTION_PWD", None)

    @classmethod
    def tearDownClass(cls):
        logger.info("Finalising Test")
        super().tearDownClass()
        stopDaemons(cls.daemons)

    def test_01_a_full_swap_xmr(self):
        prepare_balance(
            self.delay_event,
            self.test_coin_b,
            1000,
            self.port_node_1,
            self.port_node_0,
            True,
        )
        self.do_test_01_full_swap(self.test_coin_a, self.test_coin_b)

    def test_01_b_full_swap_xmr(self):
        prepare_balance(
            self.delay_event,
            self.test_coin_b,
            100,
            self.port_node_1,
            self.port_node_0,
            True,
        )
        self.do_test_01_full_swap(self.test_coin_b, self.test_coin_xmr)

    def test_01_c_full_swap_xmr_reverse(self):
        prepare_balance(
            self.delay_event,
            self.test_coin_b,
            100,
            self.port_node_1,
            self.port_node_0,
            True,
        )
        prepare_balance(
            self.delay_event,
            self.test_coin_xmr,
            1000,
            self.port_node_0,
            self.port_node_1,
            True,
        )
        self.do_test_01_full_swap(
            self.test_coin_xmr, self.test_coin_b, self.port_node_0, self.port_node_1
        )

    def test_02_a_leader_recover_a_lock_tx(self):
        prepare_balance(
            self.delay_event,
            self.test_coin_b,
            100,
            self.port_node_1,
            self.port_node_0,
            True,
        )
        prepare_balance(
            self.delay_event,
            self.test_coin_xmr,
            100,
            self.port_node_0,
            self.port_node_1,
            True,
        )
        self.do_test_02_leader_recover_a_lock_tx(
            self.test_coin_b, self.test_coin_xmr, self.port_node_1, self.port_node_0
        )

    def test_02_b_leader_recover_a_lock_tx_reverse(self):
        prepare_balance(
            self.delay_event,
            self.test_coin_xmr,
            100,
            self.port_node_0,
            self.port_node_1,
            True,
        )
        prepare_balance(
            self.delay_event,
            self.test_coin_b,
            100,
            self.port_node_1,
            self.port_node_0,
            True,
        )
        self.do_test_02_leader_recover_a_lock_tx(
            self.test_coin_xmr, self.test_coin_b, self.port_node_0, self.port_node_1
        )

    def test_03_a_follower_recover_a_lock_tx(self):
        prepare_balance(
            self.delay_event,
            self.test_coin_b,
            100,
            self.port_node_1,
            self.port_node_0,
            True,
        )
        prepare_balance(
            self.delay_event,
            self.test_coin_xmr,
            100,
            self.port_node_0,
            self.port_node_1,
            True,
        )
        self.do_test_03_follower_recover_a_lock_tx(
            self.test_coin_b, self.test_coin_xmr, self.port_node_0, self.port_node_1
        )

    def test_03_b_follower_recover_a_lock_tx_reverse(self):
        prepare_balance(
            self.delay_event,
            self.test_coin_b,
            100,
            self.port_node_1,
            self.port_node_0,
            True,
        )
        prepare_balance(
            self.delay_event,
            self.test_coin_xmr,
            100,
            self.port_node_0,
            self.port_node_1,
            True,
        )
        self.do_test_03_follower_recover_a_lock_tx(
            self.test_coin_xmr, self.test_coin_b, self.port_node_0, self.port_node_1
        )

    def test_04_a_follower_recover_b_lock_tx(self):
        prepare_balance(
            self.delay_event,
            self.test_coin_b,
            100,
            self.port_node_1,
            self.port_node_0,
            True,
        )
        prepare_balance(
            self.delay_event,
            self.test_coin_xmr,
            100,
            self.port_node_0,
            self.port_node_1,
            True,
        )
        self.do_test_04_follower_recover_b_lock_tx(
            self.test_coin_b, self.test_coin_xmr, self.port_node_1, self.port_node_0
        )

    def test_04_b_follower_recover_b_lock_tx_reverse(self):
        prepare_balance(
            self.delay_event,
            self.test_coin_b,
            100,
            self.port_node_1,
            self.port_node_0,
            True,
        )
        prepare_balance(
            self.delay_event,
            self.test_coin_xmr,
            100,
            self.port_node_0,
            self.port_node_1,
            True,
        )
        self.do_test_04_follower_recover_b_lock_tx(
            self.test_coin_xmr, self.test_coin_b, self.port_node_0, self.port_node_1
        )

    def test_06_preselect_bid_inputs(self):
        coin_from, coin_to = (self.test_coin_xmr, self.test_coin_b)
        logging.info(
            f"---------- Test {coin_from.name} to {coin_to.name} Preselected bid inputs"
        )

        port_node_from = self.port_node_0
        port_node_to = self.port_node_1

        prepare_balance(
            self.delay_event,
            self.test_coin_b,
            100,
            self.port_node_1,
            self.port_node_0,
            True,
        )
        prepare_balance(
            self.delay_event,
            self.test_coin_xmr,
            100,
            self.port_node_0,
            self.port_node_1,
            True,
        )

        ticker_from: str = getTickerFromCoinId(coin_from)
        ticker_to: str = getTickerFromCoinId(coin_to)

        reverse_bid: bool = is_reverse_bid(coin_from, coin_to)
        port_offerer: int = port_node_from
        port_bidder: int = port_node_to
        port_leader: int = port_bidder if reverse_bid else port_offerer
        port_follower: int = port_offerer if reverse_bid else port_bidder
        logger.info(
            f"Offerer, bidder, leader, follower: {port_offerer}, {port_bidder}, {port_leader}, {port_follower}"
        )

        amt_from_str = self.randomAmountStr(port_node_from, coin_from)
        amt_to_str = self.randomAmountStr(port_node_from, coin_to)
        data = {
            "addr_from": "-1",
            "coin_from": ticker_from,
            "coin_to": ticker_to,
            "amt_from": amt_from_str,
            "amt_to": amt_to_str,
            "swap_type": "adaptor_sig",
            "lockhrs": 24,
        }

        logger.info(
            f"Creating offer {amt_from_str} {ticker_from} -> {amt_to_str} {ticker_to}"
        )
        offer_id: str = post_json_api(port_node_from, "offers/new", data)["offer_id"]
        wait_for_offer(self.delay_event, port_node_to, offer_id)
        offer = read_json_api(port_node_to, f"offers/{offer_id}")[0]
        assert offer["offer_id"] == offer_id

        data = {
            "offer_id": offer_id,
            "amount_to": amt_to_str,
            "bid_rate": offer["rate"],
        }
        node_id_to: int = port_node_to - self.port_node_0
        locked_utxos_before: dict = get_locked_utxos(node_id_to)
        subfee_bid_data = read_json_api(port_node_to, "getsubfeebidtx", data)
        locked_utxos_after: dict = get_locked_utxos(node_id_to)
        # Expired locks may be lazily purged during funding, only check for additions.
        new_locked = [k for k in locked_utxos_after if k not in locked_utxos_before]
        assert not new_locked, f"getsubfeebidtx must not lock utxos: {new_locked}"
        assert offer["offer_id"] == offer_id

        prefunded_bid_tx = CTransaction()
        prefunded_bid_tx.deserialize(BytesIO(bytes.fromhex(subfee_bid_data["bid_tx"])))

        data = {
            "offer_id": offer_id,
            "amount_from": subfee_bid_data["amount_from"],
            "amount_to": subfee_bid_data["amount_to"],
            "prefunded_bid_tx": subfee_bid_data["bid_tx"],
            "validmins": 60,
        }

        rv = post_json_api(port_node_to, "bids/new", data)
        bid_id: str = rv["bid_id"]

        # Only check the prefunded tx's own inputs, other tests may hold locks.
        locked_utxos_after_bid: dict = get_locked_utxos(node_id_to)
        expected_bid_id: bytes = bytes.fromhex(bid_id)
        for vin in prefunded_bid_tx.vin:
            txid_hex: str = vin.prevout.hash.to_bytes(32, "big").hex()
            locked_bid_id = locked_utxos_after_bid.get((txid_hex, vin.prevout.n))
            assert locked_bid_id == expected_bid_id, (
                f"prefunded input {txid_hex}:{vin.prevout.n} not locked with bid_id, "
                f"got {locked_bid_id!r}"
            )

        wait_for_bid_state(
            self.delay_event, port_node_from, bid_id, BidStates.BID_RECEIVED
        )
        rv = post_json_api(port_offerer, f"bids/{bid_id}", {"accept": True})
        assert rv["bid_state"] in ("Accepted", "Request accepted")

        logger.info("Completing swap")
        wait_for_bid_states(
            self.delay_event,
            bid_id,
            port_node_from,
            BidStates.SWAP_COMPLETED,
            port_node_to,
            BidStates.SWAP_COMPLETED,
            240,
        )

        bid_info = read_json_api(port_node_to, f"bids/{bid_id}", {"show_extra": True})
        chain_a_lock_txid_hex: str = next(
            (t["txid"] for t in bid_info["txns"] if t["type"] == "Chain A Lock"), None
        )

        conn = ElectrumConnection("127.0.0.1", self.electrumx_port, use_ssl=False)
        conn.connect()
        try:
            _ = conn.call("server.version", ["2.0", "1.4"])
            chain_a_lock_txinfo = conn.call(
                "blockchain.transaction.get", [chain_a_lock_txid_hex, True]
            )
        finally:
            conn.disconnect()

        chain_a_lock_tx = CTransaction()
        chain_a_lock_tx.deserialize(BytesIO(bytes.fromhex(chain_a_lock_txinfo["hex"])))

        prefunded_inputs = {
            (vin.prevout.hash, vin.prevout.n) for vin in prefunded_bid_tx.vin
        }
        chain_inputs = {
            (vin.prevout.hash, vin.prevout.n) for vin in chain_a_lock_tx.vin
        }
        assert len(prefunded_inputs) == len(chain_inputs)
        for prefunded_input in prefunded_inputs:
            assert prefunded_input in chain_inputs


class TestPersistent(Test):
    __test__ = False

    def test_persistent(self):
        prepare_balance(
            self.delay_event,
            self.test_coin_xmr,
            100,
            self.port_node_0,
            self.port_node_1,
            True,
        )
        prepare_balance(
            self.delay_event,
            self.test_coin_b,
            100,
            self.port_node_1,
            self.port_node_0,
            True,
        )
        while not self.delay_event.is_set():
            logger.info("Looping indefinitely, ctrl+c to exit.")
            self.delay_event.wait(10)


# ---------------------------------------------------------------------------
# Unit tests, no daemons required
# ---------------------------------------------------------------------------


def dsha256(data: bytes) -> bytes:
    return sha256(sha256(data).digest()).digest()


GENESIS_HEADER_HEX = (
    "0100000000000000000000000000000000000000000000000000000000000000000000003b"
    "a3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff"
    "001d1dac2b7c"
)
GENESIS_COINBASE_TXID = (
    "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
)


def make_header(timestamp: int) -> bytes:
    header = bytearray(80)
    header[68:72] = struct.pack("<I", timestamp)
    return bytes(header)


class StubLog:
    def id(self, v, **kwargs):
        return str(v)

    def error(self, *args, **kwargs):
        pass

    def warning(self, *args, **kwargs):
        pass

    def info(self, *args, **kwargs):
        pass

    def debug(self, *args, **kwargs):
        pass


class SingleServerStub:
    def get_server_tips(self):
        return {}

    def primary_key(self):
        return "stub:50002"

    def server_caller(self, key):
        return self

    def failover(self, reason):
        pass

    def drop_server(self, key, reason):
        pass

    def switch_primary(self, key):
        return False


class MerkleStubServer(SingleServerStub):
    def __init__(self, merkle_result, header_hex, raise_on_merkle=False):
        self._merkle_result = merkle_result
        self._header_hex = header_hex
        self._raise_on_merkle = raise_on_merkle

    def get_merkle(self, txid, height):
        if self._raise_on_merkle:
            raise RuntimeError("no merkle support")
        return self._merkle_result

    def call(self, method, params):
        if method == "blockchain.block.header":
            return self._header_hex
        raise RuntimeError(f"unexpected call {method}")


class HeadersStubServer(SingleServerStub):
    def __init__(self, headers=None, raise_on_call=False):
        self._headers = headers or []
        self._raise_on_call = raise_on_call
        self.call_count = 0

    def call(self, method, params):
        self.call_count += 1
        if self._raise_on_call:
            raise RuntimeError("server error")
        if method == "blockchain.block.headers":
            joined = b"".join(self._headers)
            return {"hex": joined.hex(), "count": len(self._headers)}
        if method == "blockchain.block.header":
            return self._headers[-1].hex()
        raise RuntimeError(f"unexpected call {method}")


class StubBackend:
    def __init__(self, server, height=100, raise_on_height=False):
        self._server = server
        self._height = height
        self._raise_on_height = raise_on_height

    def getBlockHeight(self):
        if self._raise_on_height:
            raise RuntimeError("no connection")
        return self._height


HELD_HEADER_DIRS = []


def init_header_sync(ci) -> None:
    ci._merkle_block_hashes = {}
    ci._header_bc_mgr = None
    ci._header_syncs = {}
    ci._header_sync_lock = threading.Lock()
    ci._headers_synced = False


def hold_headers(ci, height: int, headers: list) -> None:
    headers_dir = tempfile.TemporaryDirectory()
    HELD_HEADER_DIRS.append(headers_dir)
    net = HeaderNet(
        genesis="00" * 32,
        checkpoints=[],
        testnet=True,
        max_target=(1 << 256) - 1,
        first_target=(1 << 256) - 1,
        target_timespan=14 * 24 * 60 * 60,
    )
    bc_mgr = BlockchainManager(
        headers_dir=Path(headers_dir.name), net=net, log=StubLog()
    )
    chain = bc_mgr.get_best_chain()
    with open(chain.path(), "wb") as fp:
        fp.seek(height * 80)
        fp.write(b"".join(headers))
    chain.update_size()
    ci._header_bc_mgr = bc_mgr
    ci._headers_synced = True


def make_merkle_interface(held_height: int = 1):
    ci = BTCInterface.__new__(BTCInterface)
    ci._log = StubLog()
    ci._merkle_verified = {}
    init_header_sync(ci)
    hold_headers(ci, held_height, [bytes.fromhex(GENESIS_HEADER_HEX)])
    return ci


def make_median_time_interface(backend):
    ci = BTCInterface.__new__(BTCInterface)
    ci._log = StubLog()
    ci._connection_type = "electrum"
    ci._backend = backend
    init_header_sync(ci)
    hold_headers(ci, 0, [])
    ci._median_time_cache = None
    ci._mtp_at_height_cache = {}
    return ci


class TestElectrumMerkleAdversarial(unittest.TestCase):
    def test_honest_server_verifies(self):
        ci = make_merkle_interface()
        server = MerkleStubServer({"merkle": [], "pos": 0}, GENESIS_HEADER_HEX)
        backend = StubBackend(server)
        self.assertTrue(ci._verifyTxMerkleElectrum(backend, GENESIS_COINBASE_TXID, 1))

    def test_phantom_height_bad_merkle_fails_closed(self):
        ci = make_merkle_interface(100000)
        server = MerkleStubServer({"merkle": ["cc" * 32], "pos": 0}, GENESIS_HEADER_HEX)
        backend = StubBackend(server)
        self.assertIs(
            ci._verifyTxMerkleElectrum(backend, GENESIS_COINBASE_TXID, 100000), False
        )

    def test_missing_merkle_support_fails_closed(self):
        ci = make_merkle_interface()
        server = MerkleStubServer(None, GENESIS_HEADER_HEX, raise_on_merkle=True)
        backend = StubBackend(server)
        # Transient/fetch failures return None: unverified, but not cached.
        self.assertIsNone(
            ci._verifyTxMerkleElectrum(backend, GENESIS_COINBASE_TXID, 100000)
        )

    def test_tampered_header_fails_closed(self):
        ci = make_merkle_interface()
        genesis = bytes.fromhex(GENESIS_HEADER_HEX)
        tampered = bytearray(genesis)
        tampered[4:36] = dsha256(genesis)
        tampered[76] ^= 0x01
        headers_dir = tempfile.TemporaryDirectory()
        HELD_HEADER_DIRS.append(headers_dir)
        net = HeaderNet(
            genesis=hash_raw_header(genesis),
            checkpoints=[],
            testnet=False,
            max_target=0x00000000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF,
            first_target=0x00000000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF,
            target_timespan=14 * 24 * 60 * 60,
        )
        chain = BlockchainManager(
            headers_dir=Path(headers_dir.name), net=net, log=StubLog()
        ).get_best_chain()
        chain.save_header(deserialize_header(genesis, 0))
        # A header that fails validation never reaches the chain proofs are checked against
        self.assertFalse(chain.can_connect(deserialize_header(bytes(tampered), 1)))
        server = MerkleStubServer({"merkle": [], "pos": 0}, bytes(tampered).hex())
        self.assertIsNone(
            ci._verifyTxMerkleElectrum(StubBackend(server), GENESIS_COINBASE_TXID, 2)
        )

    def test_zero_height_fails_closed(self):
        ci = make_merkle_interface()
        server = MerkleStubServer({"merkle": [], "pos": 0}, GENESIS_HEADER_HEX)
        backend = StubBackend(server)
        self.assertIsNone(ci._verifyTxMerkleElectrum(backend, GENESIS_COINBASE_TXID, 0))

    def test_verified_result_is_cached(self):
        ci = make_merkle_interface()
        server = MerkleStubServer({"merkle": [], "pos": 0}, GENESIS_HEADER_HEX)
        backend = StubBackend(server)
        self.assertTrue(ci._verifyTxMerkleElectrum(backend, GENESIS_COINBASE_TXID, 1))
        self.assertEqual(ci._merkle_verified.get(GENESIS_COINBASE_TXID), 1)


class DepthStubServer(SingleServerStub):
    # Only serves a valid merkle proof at valid_height, mimicking a server
    # that raises for get_merkle at any other (stale/wrong) height.
    def __init__(self, valid_height, header_hex):
        self._valid_height = valid_height
        self._header_hex = header_hex

    def get_merkle(self, txid, height):
        if height != self._valid_height:
            raise RuntimeError(f"tx not in block at height {height}")
        return {"merkle": [], "pos": 0}

    def call(self, method, params):
        if method == "blockchain.block.header":
            return self._header_hex
        raise RuntimeError(f"unexpected call {method}")


class DepthStubBackend:
    def __init__(self, server, confirmations, history_height):
        self._server = server
        self._confirmations = confirmations
        self._history_height = history_height

    def getTransaction(self, txid):
        return {"confirmations": self._confirmations}

    def getAddressHistory(self, address):
        return [{"txid": GENESIS_COINBASE_TXID, "height": self._history_height}]


class StubWalletManager:
    def __init__(self, cached=None):
        self._cached = cached
        self.cache_calls = []

    def getCachedTxConfirmations(self, coin_type, txid):
        return self._cached

    def cacheTxConfirmations(self, coin_type, txid, confirmations, block_height):
        self.cache_calls.append((txid, confirmations, block_height))


def make_depth_interface(backend, wm, chain_height):
    ci = BTCInterface.__new__(BTCInterface)
    ci._log = StubLog()
    ci._merkle_verified = {}
    init_header_sync(ci)
    hold_headers(ci, 101, [bytes.fromhex(GENESIS_HEADER_HEX)])
    ci.getBackend = lambda: backend
    ci.getWalletManager = lambda: wm
    ci.getChainHeight = lambda: chain_height
    ci.importWatchOnlyAddress = lambda addr, label: None
    ci.coin_type = lambda: Coins.BTC
    return ci


class TestElectrumDepthHeightRace(unittest.TestCase):
    # The chain height used to derive a block height from a confirmations
    # count can lag the server, sending merkle verification to the wrong
    # height. Verification must retry at the server-reported history height
    # and transient failures must not poison the confirmations cache.

    dest_address = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    txid = bytes.fromhex(GENESIS_COINBASE_TXID)

    def test_stale_chain_height_retries_history_height(self):
        # Tx confirmed at height 101, but our cached chain height is 100:
        # the derived height (100 - 1 + 1 = 100) fails, history height works.
        server = DepthStubServer(valid_height=101, header_hex=GENESIS_HEADER_HEX)
        backend = DepthStubBackend(server, confirmations=1, history_height=101)
        wm = StubWalletManager()
        ci = make_depth_interface(backend, wm, chain_height=100)

        rv = ci._getLockTxHeightElectrum(self.txid, self.dest_address, 0, 0)
        self.assertEqual(rv["height"], 101)
        self.assertEqual(rv["depth"], 1)
        self.assertEqual(wm.cache_calls, [(GENESIS_COINBASE_TXID, 1, 101)])

    def test_transient_verify_failure_not_cached(self):
        # No height verifies (server error): depth reports 0 but nothing is
        # cached, so the next poll re-queries immediately.
        server = DepthStubServer(valid_height=-1, header_hex=GENESIS_HEADER_HEX)
        backend = DepthStubBackend(server, confirmations=1, history_height=101)
        wm = StubWalletManager()
        ci = make_depth_interface(backend, wm, chain_height=100)

        rv = ci._getLockTxHeightElectrum(self.txid, self.dest_address, 0, 0)
        self.assertEqual(rv["depth"], 0)
        self.assertEqual(rv["height"], 0)
        self.assertEqual(wm.cache_calls, [])

    def test_stale_zero_cache_entry_is_requeried(self):
        # A (0, 0) cache entry from a previous failure must not pin the tx
        # at zero depth, a fresh query must run and verify.
        server = DepthStubServer(valid_height=101, header_hex=GENESIS_HEADER_HEX)
        backend = DepthStubBackend(server, confirmations=1, history_height=101)
        wm = StubWalletManager(cached=(0, 0))
        ci = make_depth_interface(backend, wm, chain_height=101)

        rv = ci._getLockTxHeightElectrum(self.txid, self.dest_address, 0, 0)
        self.assertEqual(rv["height"], 101)
        self.assertEqual(rv["depth"], 1)

    def test_verified_cache_entry_reports_min_one_conf(self):
        # A verified cached height must never report less than one
        # confirmation, even if the cached chain height lags the tx height.
        server = DepthStubServer(valid_height=101, header_hex=GENESIS_HEADER_HEX)
        backend = DepthStubBackend(server, confirmations=1, history_height=101)
        wm = StubWalletManager(cached=(1, 101))
        ci = make_depth_interface(backend, wm, chain_height=100)

        rv = ci._getLockTxHeightElectrum(self.txid, self.dest_address, 0, 0)
        self.assertEqual(rv["height"], 101)
        self.assertEqual(rv["depth"], 1)


class LockVoutStubBackend(DepthStubBackend):
    def __init__(self, server, tx_hex):
        super().__init__(server, confirmations=1, history_height=101)
        self._tx_hex = tx_hex

    def getTransaction(self, txid):
        if self._tx_hex is None:
            return None
        return {"confirmations": 1, "hex": self._tx_hex}

    def getTransactionRaw(self, txid):
        return self._tx_hex


class TestElectrumLockVout(unittest.TestCase):
    dest_address = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    dest_script = bytes.fromhex("0014751e76e8199196d454941c45d1b3a323f1433bd6")
    txid = bytes.fromhex(GENESIS_COINBASE_TXID)
    amount = 1234567

    def lookup(self, tx_hex, cached=None):
        server = DepthStubServer(valid_height=101, header_hex=GENESIS_HEADER_HEX)
        ci = make_depth_interface(
            LockVoutStubBackend(server, tx_hex),
            StubWalletManager(cached=cached),
            chain_height=101,
        )
        ci.getDestForAddress = lambda addr: self.dest_script
        return ci._getLockTxHeightElectrum(
            self.txid, self.dest_address, self.amount, 0, find_index=True
        )

    def tx_paying(self, script: bytes) -> str:
        from basicswap.contrib.test_framework.messages import (
            COutPoint,
            CTransaction,
            CTxIn,
            CTxOut,
        )

        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(1, 0))]
        tx.vout = [CTxOut(self.amount, script)]
        return tx.serialize_without_witness().hex()

    def test_unreadable_lock_tx_is_not_found_this_pass(self):
        # A failed fetch is not a wrong amount: the bid waits for the next pass
        self.assertIsNone(self.lookup(None))
        self.assertIsNone(self.lookup(None, cached=(1, 101)))

    def test_lock_tx_output_found(self):
        rv = self.lookup(self.tx_paying(self.dest_script))
        self.assertEqual((rv["index"], rv["value"]), (0, self.amount))

    def test_lock_tx_without_output_to_dest_has_no_index(self):
        # Read but paying elsewhere: checkBidState still refuses it
        rv = self.lookup(self.tx_paying(bytes.fromhex("0014" + "11" * 20)))
        self.assertIsNotNone(rv)
        self.assertNotIn("index", rv)
        self.assertNotIn("value", rv)


class TestElectrumErrorReplies(unittest.TestCase):
    def receive(self, line: bytes):
        import socket
        from basicswap.interface.electrumx import ElectrumConnection

        conn = ElectrumConnection("127.0.0.1", 0, use_ssl=False)
        conn._socket, peer = socket.socketpair()
        conn._connected = True
        try:
            peer.sendall(line + b"\n")
            return conn._receive_response_sync(1, timeout=2)
        finally:
            peer.close()
            conn._socket.close()

    def test_error_reply_and_unreadable_line_are_electrum_errors(self):
        from basicswap.interface.electrumx import ElectrumError

        with self.assertRaises(ElectrumError):
            self.receive(b'{"id": 1, "error": {"code": 1, "message": "daemon down"}}')
        with self.assertRaises(ElectrumError):
            self.receive(b"not json")
        self.assertEqual(self.receive(b'{"id": 1, "result": 0.0002}'), 0.0002)

    def test_fee_estimate_error_uses_cached_rate_or_retries(self):
        from basicswap.interface.electrumx import ElectrumError
        from basicswap.util import TemporaryError
        from basicswap.wallet_backend import ElectrumBackend

        def error_reply(method, params=None, timeout=10):
            raise ElectrumError("Electrum error: daemon down")

        backend = ElectrumBackend.__new__(ElectrumBackend)
        backend._background_mode = False
        backend._server = SimpleNamespace(call=error_reply)
        backend._cached_fee = {}
        backend._cached_fee_time = {}
        backend._fee_cache_ttl = 300
        with self.assertRaises(TemporaryError):
            backend.estimateFee(6)
        # A stale cached rate is still better than failing the redeem
        backend._cached_fee[6] = 0.0002
        backend._cached_fee_time[6] = 0
        self.assertEqual(backend.estimateFee(6), 0.0002)


class FindConfirmedStubBackend:
    def __init__(self, server, tx_height, chain_height):
        self._server = server
        self._tx_height = tx_height
        self._chain_height = chain_height

    def getTransaction(self, txid):
        return {"height": self._tx_height}

    def getBlockHeight(self):
        return self._chain_height


class TestElectrumFindConfirmedTxn(unittest.TestCase):
    def make_interface(self, server):
        ci = BTCInterface.__new__(BTCInterface)
        ci._log = StubLog()
        ci._merkle_verified = {}
        init_header_sync(ci)
        hold_headers(ci, 1, [bytes.fromhex(GENESIS_HEADER_HEX)])
        ci.blocks_confirmed = 1
        backend = FindConfirmedStubBackend(server, tx_height=1, chain_height=10)
        ci.getBackend = lambda: backend
        return ci

    def test_proved_height_confirms(self):
        ci = self.make_interface(
            MerkleStubServer({"merkle": [], "pos": 0}, GENESIS_HEADER_HEX)
        )
        rv = ci._findConfirmedTxnByHashElectrum(GENESIS_COINBASE_TXID)
        self.assertEqual(rv["height"], 1)

    def test_unproved_height_does_not_confirm(self):
        ci = self.make_interface(
            MerkleStubServer({"merkle": ["cc" * 32], "pos": 0}, GENESIS_HEADER_HEX)
        )
        self.assertIsNone(ci._findConfirmedTxnByHashElectrum(GENESIS_COINBASE_TXID))


class TxStubServer:
    def __init__(self, txs):
        self._txs = txs

    def call(self, method, params, timeout=10):
        tx = self._txs.get(params[0])
        if params[1] and isinstance(tx, str):
            return {"hex": tx}
        return tx

    def call_batch(self, calls, timeout=15):
        return [self.call(method, params) for method, params in calls]


class TestElectrumBackendTxid(unittest.TestCase):
    def setUp(self):
        from basicswap.wallet_backend import ElectrumBackend
        from basicswap.contrib.test_framework.messages import COutPoint, CTxIn, CTxOut
        from tests.basicswap.util.common import REQUIRED_SETTINGS

        txs = []
        for i in range(2):
            tx = CTransaction()
            tx.vin.append(CTxIn(COutPoint(i + 1, 0)))
            tx.vout.append(CTxOut(1000, bytes([0x00, 0x14]) + bytes([i]) * 20))
            tx.rehash()
            txs.append(tx)
        self.tx1, self.tx2 = txs
        self.tx2_hex = self.tx2.serialize().hex()

        settings = dict(REQUIRED_SETTINGS)
        settings.update(
            {"rpcport": 0, "rpcauth": "none", "connection_type": "electrum"}
        )
        self.settings = settings
        self.ci = BTCInterface(settings, "regtest")
        backend = ElectrumBackend.__new__(ElectrumBackend)
        backend._log = StubLog()
        backend._background_mode = False
        backend._txid_fn = None
        backend._tx_detail_cache = {}
        backend._tx_detail_cache_max = 10
        backend._server = TxStubServer(
            {
                self.tx1.hash: self.tx2_hex,
                self.tx2.hash: self.tx2_hex,
                "cc" * 32: {"confirmations": 1},
            }
        )
        self.ci.setBackend(backend)
        self.backend = backend

    def test_raw_tx_must_match_txid(self):
        self.assertIsNone(self.backend.getTransactionRaw(self.tx1.hash))
        self.assertEqual(self.backend.getTransactionRaw(self.tx2.hash), self.tx2_hex)

    def test_verbose_tx_must_carry_matching_hex(self):
        self.assertIsNone(self.backend.getTransaction(self.tx1.hash))
        self.assertIsNone(self.backend.getTransaction("cc" * 32))
        self.assertEqual(
            self.backend.getTransaction(self.tx2.hash)["hex"], self.tx2_hex
        )

    def test_btcb2_wallet_signing_uses_every_prevout(self):
        from basicswap.interface.btcb2.btcb2 import BTCB2Interface
        from basicswap.contrib.test_framework.messages import COutPoint, CTxIn

        ci = BTCB2Interface(self.settings, "regtest")
        key = bytes.fromhex("01" * 32)
        address = ci.pubkey_to_segwit_address(ci.getPubkey(key))
        wallet = Mock()
        wallet.getPrivateKey.return_value = key
        ci.getWalletManager = Mock(return_value=wallet)
        ci.checkSwapChain = Mock()
        backend = Mock()
        ci.setBackend(backend)

        tx = self.tx1
        tx.vin.append(CTxIn(COutPoint(2, 0)))
        prevtxs = [
            {
                "txid": f"{n:064x}",
                "vout": 0,
                "scriptPubKey": ci.getDestForAddress(address).hex(),
                "amount": amount,
            }
            for n, amount in ((1, 0.00005), (2, 0.00000029))
        ]
        signed = ci.loadTx(ci.signTxWithWallet(tx.serialize(), prevtxs))
        self.assertEqual(len(signed.wit.vtxinwit), 2)
        first = signed.wit.vtxinwit[0].scriptWitness.stack[0]
        self.assertEqual(first[-1], 0x21)
        prevtxs[1]["amount"] = 0.00000031
        changed = ci.loadTx(ci.signTxWithWallet(tx.serialize(), prevtxs))
        self.assertNotEqual(first, changed.wit.vtxinwit[0].scriptWitness.stack[0])

    def test_bitcoin_server_with_shared_genesis_is_rejected(self):
        from basicswap.interface.electrum_blockchain import InvalidHeader
        from basicswap.interface.btcb2.chainparams import FORK_HEIGHT
        from basicswap.util import TemporaryError
        from basicswap.wallet_backend import ElectrumBackend

        server = ElectrumBackend(
            Coins.BTCB2, StubLog(), ["localhost:50002:s"]
        ).getServer()
        # A BTC server supplies the same genesis and an 80-byte block at the split.
        responses = [["server", "1.4"], GENESIS_HEADER_HEX, "00" * 80]
        with (
            patch.object(ElectrumConnection, "connect"),
            patch.object(ElectrumConnection, "call", side_effect=responses * 2) as call,
            patch.object(ElectrumConnection, "disconnect") as disconnect,
        ):
            with self.assertRaises(TemporaryError):
                server.connect()
            with self.assertRaises(InvalidHeader):
                server._open_extra(server.get_sorted_servers()[0])
        call.assert_called_with("blockchain.block.header", [FORK_HEIGHT])
        self.assertEqual(disconnect.call_count, 2)
        self.assertEqual(server.get_server_tips(), {})
        self.assertFalse(server.getConnectionStatus()["connected"])

    def test_batches_drop_mismatched_txs(self):
        txids = [self.tx1.hash, self.tx2.hash]
        self.assertEqual(
            self.backend.getTransactionBatchRaw(txids),
            {self.tx1.hash: None, self.tx2.hash: self.tx2_hex},
        )
        batch = self.backend.getTransactionBatch(txids)
        self.assertIsNone(batch[self.tx1.hash])
        self.assertEqual(batch[self.tx2.hash]["hex"], self.tx2_hex)


class TestElectrumMedianTime(unittest.TestCase):
    def test_successful_fetch(self):
        timestamps = list(range(1000, 1011))
        headers = [make_header(t) for t in timestamps]
        backend = StubBackend(HeadersStubServer(headers), height=100)
        ci = make_median_time_interface(backend)
        hold_headers(ci, 90, headers)
        self.assertEqual(ci.getChainMedianTime(), 1005)

    def test_server_error_returns_none_without_cache(self):
        backend = StubBackend(HeadersStubServer(raise_on_call=True), height=100)
        ci = make_median_time_interface(backend)
        self.assertIsNone(ci.getChainMedianTime())

    def test_server_error_returns_none_despite_stale_cache(self):
        # The cache is only good for the height it was taken at.  A stale value
        # overstates csvLockRemaining by the length of the outage.
        backend = StubBackend(HeadersStubServer(raise_on_call=True), height=100)
        ci = make_median_time_interface(backend)
        ci._median_time_cache = 1005
        self.assertIsNone(ci.getChainMedianTime())

    def test_height_error_returns_none_despite_cache(self):
        # Without the height the cache can't be shown to still apply
        backend = StubBackend(HeadersStubServer(), height=100, raise_on_height=True)
        ci = make_median_time_interface(backend)
        ci._median_time_cache = 1005
        self.assertIsNone(ci.getChainMedianTime())

    def test_no_backend_returns_none(self):
        ci = make_median_time_interface(None)
        # useBackend() is False with no backend, rpc path raises -> fail soft
        ci.rpc = lambda *args: (_ for _ in ()).throw(RuntimeError("no rpc"))
        self.assertIsNone(ci.getChainMedianTime())

    def test_cache_reused_when_height_unchanged(self):
        timestamps = list(range(1000, 1011))
        headers = [make_header(t) for t in timestamps]
        server = HeadersStubServer(headers)
        backend = StubBackend(server, height=100)
        ci = make_median_time_interface(backend)
        hold_headers(ci, 90, headers)
        self.assertEqual(ci.getChainMedianTime(), 1005)
        self.assertEqual(ci.getChainMedianTime(), 1005)
        self.assertEqual(server.call_count, 0)

    def test_empty_headers_fails_soft(self):
        backend = StubBackend(HeadersStubServer(headers=[]), height=100)
        ci = make_median_time_interface(backend)
        self.assertIsNone(ci.getChainMedianTime())

    def test_csv_lock_not_mature_when_mtp_unknown(self):
        backend = StubBackend(HeadersStubServer(raise_on_call=True), height=100)
        ci = make_median_time_interface(backend)
        encoded_sequence = ci.getExpectedSequence(TxLockTypes.SEQUENCE_LOCK_TIME, 3600)
        self.assertFalse(
            ci.isCsvLockMature(
                TxLockTypes.SEQUENCE_LOCK_TIME,
                encoded_sequence,
                parent_block_height=50,
                parent_block_time=1000,
            )
        )

    def test_abs_lock_not_mature_when_mtp_unknown(self):
        backend = StubBackend(HeadersStubServer(raise_on_call=True), height=100)
        ci = make_median_time_interface(backend)
        self.assertFalse(ci.isAbsLockTimeMature(500000001))


class FakeDBCursor:
    def __init__(self):
        self.executed = []

    def execute(self, sql, params=None):
        self.executed.append((sql, params))
        return self

    def fetchall(self):
        return []

    def close(self):
        pass


class LockUTXOStubClient:
    def __init__(self, raise_on_add: bool = False, existing=None, locked_rows=None):
        self._raise_on_add = raise_on_add
        self._existing = existing
        self._locked_rows = locked_rows or []
        self.internal_cursor = FakeDBCursor()
        self.calls = []

    def openDB(self, cursor=None):
        self.calls.append(("openDB", cursor))
        return cursor if cursor is not None else self.internal_cursor

    def closeDB(self, cursor, commit=True):
        self.calls.append(("closeDB", cursor, commit))

    def commitDB(self):
        self.calls.append(("commitDB",))

    def rollbackDB(self):
        self.calls.append(("rollbackDB",))

    def queryOne(self, table, cursor, constraints):
        return self._existing

    def query(self, table, cursor, constraints):
        return list(self._locked_rows)

    def add(self, record, cursor):
        if self._raise_on_add:
            raise RuntimeError("db error")
        self.calls.append(("add", cursor))


def make_lock_wallet_manager(swap_client) -> WalletManager:
    wm = WalletManager.__new__(WalletManager)
    wm._swap_client = swap_client
    wm._log = StubLog()
    return wm


class TestLockUTXOCursor(unittest.TestCase):
    # With an external cursor lockUTXO must join the caller's transaction:
    # no commit (which would commit the caller's pending writes early) and
    # no rollback on failure (which would discard them).

    txid = "aa" * 32

    def test_external_cursor_no_commit(self):
        stub = LockUTXOStubClient()
        wm = make_lock_wallet_manager(stub)
        sentinel = FakeDBCursor()
        self.assertTrue(wm.lockUTXO(Coins.BTC, self.txid, 0, cursor=sentinel))
        names = [c[0] for c in stub.calls]
        self.assertNotIn("commitDB", names)
        self.assertNotIn("rollbackDB", names)
        self.assertNotIn("closeDB", names)
        self.assertIn(("openDB", sentinel), stub.calls)
        self.assertIn(("add", sentinel), stub.calls)

    def test_internal_cursor_commits(self):
        stub = LockUTXOStubClient()
        wm = make_lock_wallet_manager(stub)
        self.assertTrue(wm.lockUTXO(Coins.BTC, self.txid, 0))
        names = [c[0] for c in stub.calls]
        self.assertIn("commitDB", names)
        self.assertIn(("closeDB", stub.internal_cursor, False), stub.calls)

    def test_external_cursor_failure_no_rollback(self):
        stub = LockUTXOStubClient(raise_on_add=True)
        wm = make_lock_wallet_manager(stub)
        sentinel = FakeDBCursor()
        self.assertFalse(wm.lockUTXO(Coins.BTC, self.txid, 0, cursor=sentinel))
        names = [c[0] for c in stub.calls]
        self.assertNotIn("rollbackDB", names)
        self.assertNotIn("closeDB", names)

    def test_internal_cursor_failure_rolls_back(self):
        stub = LockUTXOStubClient(raise_on_add=True)
        wm = make_lock_wallet_manager(stub)
        self.assertFalse(wm.lockUTXO(Coins.BTC, self.txid, 0))
        names = [c[0] for c in stub.calls]
        self.assertIn("rollbackDB", names)

    def test_unlock_external_cursor_no_commit(self):
        row = SimpleNamespace(txid=self.txid, vout=0)
        stub = LockUTXOStubClient(existing=row)
        wm = make_lock_wallet_manager(stub)
        sentinel = FakeDBCursor()
        self.assertTrue(wm.unlockUTXO(Coins.BTC, self.txid, 0, cursor=sentinel))
        names = [c[0] for c in stub.calls]
        self.assertNotIn("commitDB", names)
        self.assertNotIn("rollbackDB", names)
        self.assertNotIn("closeDB", names)
        self.assertEqual(len(sentinel.executed), 1)

    def test_unlock_internal_cursor_commits(self):
        row = SimpleNamespace(txid=self.txid, vout=0)
        stub = LockUTXOStubClient(existing=row)
        wm = make_lock_wallet_manager(stub)
        self.assertTrue(wm.unlockUTXO(Coins.BTC, self.txid, 0))
        names = [c[0] for c in stub.calls]
        self.assertIn("commitDB", names)
        self.assertIn(("closeDB", stub.internal_cursor, False), stub.calls)
        self.assertEqual(len(stub.internal_cursor.executed), 1)

    def test_unlock_for_bid_external_cursor_no_commit(self):
        rows = [
            SimpleNamespace(txid=self.txid, vout=0),
            SimpleNamespace(txid=self.txid, vout=1),
        ]
        stub = LockUTXOStubClient(locked_rows=rows)
        wm = make_lock_wallet_manager(stub)
        sentinel = FakeDBCursor()
        count = wm.unlockUTXOsForBid(Coins.BTC, b"\xaa" * 28, cursor=sentinel)
        self.assertEqual(count, 2)
        names = [c[0] for c in stub.calls]
        self.assertNotIn("commitDB", names)
        self.assertNotIn("closeDB", names)
        self.assertEqual(len(sentinel.executed), 2)

    def test_is_locked_expired_external_cursor_no_commit(self):
        row = SimpleNamespace(expires_at=1)
        stub = LockUTXOStubClient(existing=row)
        wm = make_lock_wallet_manager(stub)
        sentinel = FakeDBCursor()
        self.assertFalse(wm.isUTXOLocked(Coins.BTC, self.txid, 0, cursor=sentinel))
        names = [c[0] for c in stub.calls]
        self.assertNotIn("commitDB", names)
        self.assertNotIn("closeDB", names)
        self.assertEqual(len(sentinel.executed), 1)

    def test_is_locked_active_external_cursor(self):
        row = SimpleNamespace(expires_at=0)
        stub = LockUTXOStubClient(existing=row)
        wm = make_lock_wallet_manager(stub)
        sentinel = FakeDBCursor()
        self.assertTrue(wm.isUTXOLocked(Coins.BTC, self.txid, 0, cursor=sentinel))
        names = [c[0] for c in stub.calls]
        self.assertNotIn("closeDB", names)
        self.assertEqual(len(sentinel.executed), 0)


if __name__ == "__main__":
    unittest.main()
