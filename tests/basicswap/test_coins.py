#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""
# Run test
export TEST_PATH=/tmp/test_coins
mkdir -p ${TEST_PATH}/bin
cp -r ~/tmp/basicswap_bin/* ${TEST_PATH}/bin

export TEST_COINS_LIST="bitcoin,monero"
export TEST_COIN_A="bitcoin"
export TEST_COIN_B="monero"
export PYTHONPATH=$(pwd)
pytest -v -s --log-cli-level=DEBUG tests/basicswap/test_coins.py

# Run select test
TEST_COIN_A="monero" TEST_COIN_B="bitcoin" pytest -v -s --log-cli-level=DEBUG tests/basicswap/test_coins.py::Test::test_set_destination

# Encrypt wallets
TEST_WALLET_ENCRYPTION_PWD=test_pwd pytest tests/basicswap/test_coins.py

# Optionally copy coin releases to permanent storage for faster subsequent startups
cp -r ${TEST_PATH}/bin/* ~/tmp/basicswap_bin/

"""

import json
import logging
import os
import shutil
import sqlite3
import sys
import time
import unittest

from basicswap.basicswap_util import (
    BidStates,
    DebugTypes,
)
import basicswap.config as cfg
from basicswap.chainparams import (
    chainparams,
    Coins,
    evm_contract_coins,
    Fiat,
    getCoinIdFromName,
    xmr_based_coins,
)
from basicswap.oracles import priceCoin

from basicswap.util import format_amount
from tests.basicswap.util.common import (
    getTickerFromCoinId,
    prepare_balance,
    wait_for_balance,
    post_json_api,
    read_json_api,
)
from tests.basicswap.test_electrum import (
    TestFunctions,
    is_reverse_bid,
    wait_for_bid_state,
    wait_for_bid_states,
    wait_for_offer,
)
from tests.basicswap.util.harness import run_prepare, TEST_PATH
from tests.basicswap.test_persistent import (
    NUM_NODES,
    PORT_OFS,
)
from tests.basicswap.util.mnemonics import mnemonics

logger = logging.getLogger()


def getBalance(js_wallets, coin) -> float:
    if coin == Coins.PART_BLIND:
        coin_ticker: str = "PART"
        balance_type: str = "blind_balance"
        unconfirmed_name: str = "blind_unconfirmed"
    elif coin == Coins.PART_ANON:
        coin_ticker: str = "PART"
        balance_type: str = "anon_balance"
        unconfirmed_name: str = "anon_pending"
    elif coin == Coins.PART:
        # PART stakes during the tests, moving the staked output's whole
        # value out of the spendable balance until the coinstake matures.
        coin_wallet = js_wallets[coin.name]
        return (
            float(coin_wallet["balance"])
            + float(coin_wallet["unconfirmed"])
            + float(coin_wallet.get("immature", 0.0))
            + float(coin_wallet.get("staked", 0.0))
        )
    else:
        coin_ticker: str = getTickerFromCoinId(coin)
        balance_type: str = "balance"
        unconfirmed_name: str = "unconfirmed"

    return float(js_wallets[coin_ticker][balance_type]) + float(
        js_wallets[coin_ticker][unconfirmed_name]
    )


logger.level = logging.DEBUG
if not len(logger.handlers):
    logger.addHandler(logging.StreamHandler(sys.stdout))


class Test(TestFunctions):
    __test__ = True
    update_min = 0.7

    test_coin_a = getCoinIdFromName(os.getenv("TEST_COIN_A", "bitcoin"), True)
    test_coin_b = getCoinIdFromName(os.getenv("TEST_COIN_B", "monero"), True)

    def isEvmPair(self) -> bool:
        return bool({self.test_coin_a, self.test_coin_b} & set(evm_contract_coins))

    def requireAdaptorPair(self):
        # Preselected lock inputs and a chosen destination are adaptor-signature only
        if self.isEvmPair():
            self.skipTest("adaptor-signature case")

    def requireEvmPair(self):
        if not self.isEvmPair():
            self.skipTest("EVM case")

    def evmPorts(self) -> tuple:
        """(EVM side's port, follower's port)"""
        return (
            (self.port_node_0, self.port_node_1)
            if self.test_coin_a in evm_contract_coins
            else (self.port_node_1, self.port_node_0)
        )

    def evmBid(self, evm_side_debug=None, follower_debug=None) -> tuple:
        """Node 0 offers coin A for coin B, node 1 bids; each side's debug state
        goes on its own bid before node 0 accepts."""
        evm_port, follower_port = self.evmPorts()
        data = {
            "addr_from": "-1",
            "coin_from": getTickerFromCoinId(self.test_coin_a),
            "coin_to": getTickerFromCoinId(self.test_coin_b),
            "amt_from": "1.0",
            "amt_to": "1.0",
            "lockhrs": "24",
            "swap_type": "adaptor_sig",
        }
        offer_id: str = post_json_api(self.port_node_0, "offers/new", data)["offer_id"]
        wait_for_offer(self.delay_event, self.port_node_1, offer_id)
        offer = read_json_api(self.port_node_1, f"offers/{offer_id}")[0]
        bid_id: str = post_json_api(
            self.port_node_1,
            "bids/new",
            {
                "offer_id": offer_id,
                "amount_from": offer["amount_from"],
                "validmins": 60,
            },
        )["bid_id"]
        wait_for_bid_state(self.delay_event, self.port_node_1, bid_id)
        wait_for_bid_state(
            self.delay_event, self.port_node_0, bid_id, BidStates.BID_RECEIVED
        )
        for port, debug_ind in (
            (evm_port, evm_side_debug),
            (follower_port, follower_debug),
        ):
            if debug_ind is not None:
                post_json_api(port, f"bids/{bid_id}", {"debugind": int(debug_ind)})
        post_json_api(self.port_node_0, f"bids/{bid_id}", {"accept": True})
        return bid_id, evm_port, follower_port

    def do_test_evm_follower_never_locks(self):
        bid_id, evm_port, follower_port = self.evmBid(
            follower_debug=DebugTypes.BID_STOP_AFTER_COIN_A_LOCK
        )
        wait_for_bid_state(
            self.delay_event, follower_port, bid_id, BidStates.BID_STALLED_FOR_TEST, 240
        )
        # Past the EVM side's lock deadline, short of timeout1
        self.anvil.warp(8 * 3600)
        wait_for_bid_state(
            self.delay_event, evm_port, bid_id, BidStates.XMR_SWAP_FAILED_REFUNDED, 240
        )

    def do_test_evm_claim_after_timeout1(self):
        bid_id, evm_port, follower_port = self.evmBid(
            evm_side_debug=DebugTypes.DONT_RELEASE_COIN_A_LOCK
        )
        wait_for_bid_state(
            self.delay_event, evm_port, bid_id, BidStates.XMR_SWAP_LOCK_RELEASED, 240
        )
        self.anvil.warp(24 * 3600 + 600)
        wait_for_bid_states(
            self.delay_event,
            bid_id,
            evm_port,
            BidStates.SWAP_COMPLETED,
            follower_port,
            BidStates.SWAP_COMPLETED,
            240,
        )

    def do_test_evm_follower_recovers_after_refund(self):
        bid_id, evm_port, follower_port = self.evmBid(
            follower_debug=DebugTypes.BID_DONT_SPEND_COIN_A_LOCK
        )
        wait_for_bid_state(
            self.delay_event, evm_port, bid_id, BidStates.XMR_SWAP_LOCK_RELEASED, 240
        )
        self.anvil.warp(48 * 3600 + 600)
        wait_for_bid_states(
            self.delay_event,
            bid_id,
            evm_port,
            BidStates.XMR_SWAP_FAILED_REFUNDED,
            follower_port,
            BidStates.XMR_SWAP_FAILED_REFUNDED,
            240,
        )

    def do_test_evm_follower_short_lock(self, follower_debug):
        evm_port, follower_port = self.evmPorts()
        follower_coin = (
            self.test_coin_b
            if self.test_coin_a in evm_contract_coins
            else self.test_coin_a
        )
        balance_before = getBalance(
            read_json_api(follower_port, "wallets"), follower_coin
        )
        bid_id, _, _ = self.evmBid(follower_debug=follower_debug)
        for _ in range(120):
            bid = read_json_api(follower_port, f"bids/{bid_id}", {"show_extra": True})
            if any(tx["type"] == "Chain B Lock" for tx in bid.get("txns", [])):
                break
            self.delay_event.wait(2)
        else:
            raise ValueError(f"No Chain B Lock recorded for bid {bid_id}")
        # Past the EVM side's lock deadline, short of timeout1
        self.anvil.warp(8 * 3600)
        wait_for_bid_states(
            self.delay_event,
            bid_id,
            evm_port,
            BidStates.XMR_SWAP_FAILED_REFUNDED,
            follower_port,
            BidStates.XMR_SWAP_FAILED_REFUNDED,
            240,
        )
        events = [
            e["desc"] for e in read_json_api(follower_port, f"bids/{bid_id}")["events"]
        ]
        assert any(e.startswith("Debug tweak applied") for e in events)
        if follower_debug == DebugTypes.B_LOCK_TX_MISSED_SEND:
            assert "Failed to publish lock tx B: Fail for debug event" in events
        # A second lock would be left at the joint address
        spent = balance_before - getBalance(
            read_json_api(follower_port, "wallets"), follower_coin
        )
        max_fee: float = 0.1 if follower_coin == Coins.PART_ANON else 0.02
        assert spent < max_fee, f"{follower_coin.name} spent {spent}"

    @classmethod
    def modifyConfig(cls, test_path, i):
        super().modifyConfig(test_path, i)
        # Regtest's minimums are lower, test_coins holds offers to mainnet's
        config_path = os.path.join(test_path, f"client{i}", cfg.CONFIG_FILENAME)
        with open(config_path) as fp:
            settings = json.load(fp)
        for coin_id in (cls.test_coin_a, cls.test_coin_b):
            base_coin = {
                Coins.PART_BLIND: Coins.PART,
                Coins.PART_ANON: Coins.PART,
                Coins.LTC_MWEB: Coins.LTC,
            }.get(coin_id, coin_id)
            params = chainparams[base_coin]
            settings["chainclients"][params["name"]]["min_amount"] = format_amount(
                params["mainnet"]["min_amount"], params["decimal_places"]
            )
        # test_09_earnest_burn seeds the prices its bidder reads
        settings["fetchpricesthread"] = False
        with open(config_path, "w") as fp:
            json.dump(settings, fp, indent=4)

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        if Coins.PART in (cls.test_coin_a, cls.test_coin_b):
            # A stake turns node 1's spendable PART into an immature coinstake its lock can't use
            cls.callpartrpc(1, "reservebalance", [True, 1000000])
        initial_amount: float = 200.0

        wallets_password: str = os.getenv("TEST_WALLET_ENCRYPTION_PWD", None)
        for i in range(NUM_NODES):
            node_port: int = 12700 + PORT_OFS + i
            if wallets_password:
                logger.info(f"Unlocking wallet at {node_port}.")
                read_json_api(node_port, "unlock", {"password": wallets_password})
            for coin_id in (cls.test_coin_a, cls.test_coin_b):
                if coin_id in (Coins.BCH, Coins.PIVX):
                    coin_ticker: str = coin_id.name
                    logger.info(f"Reseeding {coin_ticker} wallet at {node_port}.")
                    read_json_api(node_port, f"wallets/{coin_ticker}/reseed", {})

        for should_wait in (False, True):
            for coin_id in (cls.test_coin_a, cls.test_coin_b):
                if coin_id == Coins.XMR:
                    node_to = cls.port_node_0
                    node_from = cls.port_node_1
                    if cls.test_coin_a != Coins.XMR:
                        continue
                else:
                    node_to = cls.port_node_1
                    node_from = cls.port_node_0
                if should_wait:
                    coin_ticker: str = getTickerFromCoinId(coin_id)
                    if coin_id == Coins.PART_BLIND:
                        balance_type: str = "blind_balance"
                    elif coin_id == Coins.PART_ANON:
                        balance_type: str = "anon_balance"
                    else:
                        balance_type: str = "balance"
                    if coin_id in (Coins.PART_BLIND, Coins.PART_ANON):
                        wait_for_balance(
                            cls.delay_event,
                            f"http://127.0.0.1:{node_from}/json/wallets/{coin_ticker.lower()}",
                            balance_type,
                            initial_amount,
                            iterations=60,
                            delay_time=2,
                        )
                    wait_for_balance(
                        cls.delay_event,
                        f"http://127.0.0.1:{node_to}/json/wallets/{coin_ticker.lower()}",
                        balance_type,
                        initial_amount,
                        iterations=60,
                        delay_time=2,
                    )
                else:
                    if coin_id in (Coins.PART_BLIND, Coins.PART_ANON):
                        prepare_balance(
                            cls.delay_event,
                            coin_id,
                            initial_amount,
                            node_from,
                            node_from,
                            True,
                            wait_until_spendable=False,
                        )

                    prepare_balance(
                        cls.delay_event,
                        coin_id,
                        initial_amount,
                        node_to,
                        node_from,
                        True,
                        wait_until_spendable=False,
                    )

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
                extra_settings={
                    "min_sequence_lock_seconds": 10,
                    # do_test_03_follower_recover_a_lock_tx needs the swipe tx mercy output
                    "altruistic": True,
                    # Each anon input needs its own ring of distinct outputs, and the rig has few
                    "chainclients": {"particl": {"anon_tx_ring_size": 5}},
                },
                port_ofs=PORT_OFS,
                extra_args=extra_args,
            )
            if wallets_password is not None:
                os.environ.pop("WALLET_ENCRYPTION_PWD", None)

    def test_01_full_swap_xmr(self):
        prepare_balance(
            self.delay_event,
            self.test_coin_b,
            100,
            self.port_node_1,
            self.port_node_0,
            True,
        )
        self.do_test_01_full_swap(self.test_coin_a, self.test_coin_b)

    def test_02_leader_recover_a_lock_tx(self):
        prepare_balance(
            self.delay_event,
            self.test_coin_b,
            100,
            self.port_node_1,
            self.port_node_0,
            True,
        )
        if self.isEvmPair():
            return self.do_test_evm_follower_never_locks()
        self.do_test_02_leader_recover_a_lock_tx(self.test_coin_a, self.test_coin_b)

    def test_03_follower_recover_a_lock_tx(self):
        prepare_balance(
            self.delay_event,
            self.test_coin_b,
            100,
            self.port_node_1,
            self.port_node_0,
            True,
        )
        if self.isEvmPair():
            return self.do_test_evm_claim_after_timeout1()
        self.do_test_03_follower_recover_a_lock_tx(self.test_coin_a, self.test_coin_b)

    def test_04_follower_recover_b_lock_tx(self):
        prepare_balance(
            self.delay_event,
            self.test_coin_b,
            100,
            self.port_node_1,
            self.port_node_0,
            True,
        )
        if self.isEvmPair():
            return self.do_test_evm_follower_recovers_after_refund()
        self.do_test_04_follower_recover_b_lock_tx(self.test_coin_a, self.test_coin_b)

    def test_set_destination(self):
        self.requireAdaptorPair()
        prepare_balance(
            self.delay_event,
            self.test_coin_b,
            100,
            self.port_node_1,
            self.port_node_0,
            True,
        )
        coin_from, coin_to = (self.test_coin_a, self.test_coin_b)
        port_node_from, port_node_to = (self.port_node_0, self.port_node_1)
        logger.info(
            f"---------- Test {coin_from.name} ({port_node_from}) to {coin_to.name} ({port_node_to}) Set Destination"
        )

        ticker_from: str = coin_from.name
        ticker_to: str = coin_to.name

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
            "automation_strat_id": 1,
        }

        ticker_from: str = coin_from.name
        wallet_before = read_json_api(self.port_node_2, f"wallets/{ticker_from}")
        address_2: str = wallet_before["deposit_address"]

        logger.info(
            f"Creating offer {amt_from_str} {ticker_from} -> {amt_to_str} {ticker_to}"
        )
        offer_id: str = post_json_api(port_node_from, "offers/new", data)["offer_id"]
        wait_for_offer(self.delay_event, port_node_to, offer_id)
        offer = read_json_api(port_node_to, f"offers/{offer_id}")[0]
        data = {
            "offer_id": offer_id,
            "amount_from": offer["amount_from"],
            "validmins": 60,
            "destination_address": address_2,
        }
        logger.info(f"Sending bid with destination_address: {address_2}")
        rv = post_json_api(port_node_to, "bids/new", data)
        bid_id: str = rv["bid_id"]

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
        wait_for_balance(
            self.delay_event,
            f"http://127.0.0.1:{self.port_node_2}/json/wallets/{ticker_from}",
            ["balance", "unconfirmed"],
            float(wallet_before["balance"])
            + float(wallet_before["unconfirmed"])
            + 0.01,
            iterations=40,
            delay_time=1,
        )
        wallet_after = read_json_api(self.port_node_2, f"wallets/{ticker_from}")
        assert float(wallet_after["balance"]) + float(
            wallet_after["unconfirmed"]
        ) > float(wallet_before["balance"]) + float(wallet_before["unconfirmed"])

    def test_06_preselect_bid_inputs(self):
        self.requireAdaptorPair()
        coin_from, coin_to = (self.test_coin_a, self.test_coin_b)
        if not is_reverse_bid(coin_from, coin_to) and coin_to in xmr_based_coins + (
            Coins.PART_ANON,
            Coins.PART_BLIND,
        ):
            self.skipTest(f"{coin_to.name} as coin B can't preselect bid inputs")
        port_node_from, port_node_to = (self.port_node_0, self.port_node_1)
        logger.info(
            f"---------- Test {coin_from.name} ({port_node_from}) to {coin_to.name} ({port_node_to}) Preselected bid inputs"
        )
        prepare_balance(
            self.delay_event,
            self.test_coin_b,
            100,
            self.port_node_1,
            self.port_node_0,
            True,
        )
        ticker_from: str = coin_from.name
        ticker_to: str = coin_to.name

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
            "automation_strat_id": 1,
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
        # TODO: Check locked utxos
        subfee_bid_data = read_json_api(port_node_to, "getsubfeebidtx", data)

        data = {
            "offer_id": offer_id,
            "amount_from": subfee_bid_data["amount_from"],
            "amount_to": subfee_bid_data["amount_to"],
            "prefunded_bid_tx": subfee_bid_data["bid_tx"],
            "validmins": 60,
        }

        rv = post_json_api(port_node_to, "bids/new", data)
        bid_id: str = rv["bid_id"]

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
        # TODO: check lock tx a inputs match prefunded_bid_tx

    def test_07_follower_short_b_lock(self):
        self.requireEvmPair()
        prepare_balance(
            self.delay_event,
            self.test_coin_b,
            100,
            self.port_node_1,
            self.port_node_0,
            True,
        )
        self.do_test_evm_follower_short_lock(DebugTypes.CREATE_INVALID_COIN_B_LOCK)

    def test_08_follower_b_lock_send_missed(self):
        self.requireEvmPair()
        prepare_balance(
            self.delay_event,
            self.test_coin_b,
            100,
            self.port_node_1,
            self.port_node_0,
            True,
        )
        self.do_test_evm_follower_short_lock(DebugTypes.B_LOCK_TX_MISSED_SEND)

    def earnestBurnOffer(
        self, coin_from, coin_to, burn: str, amt_from: str | None = None
    ) -> dict:
        data = {
            "addr_from": "-1",
            "coin_from": getTickerFromCoinId(coin_from),
            "coin_to": getTickerFromCoinId(coin_to),
            "amt_from": (
                self.randomAmountStr(self.port_node_0, coin_from)
                if amt_from is None
                else amt_from
            ),
            "amt_to": self.randomAmountStr(self.port_node_0, coin_to),
            "lockhrs": "24",
            "swap_type": "adaptor_sig",
            "earnest_burn": burn,
        }
        return post_json_api(self.port_node_0, "offers/new", data)

    def earnestBurnBid(self, offer_id: str, addr_from: str) -> dict:
        wait_for_offer(self.delay_event, self.port_node_1, offer_id)
        offer = read_json_api(self.port_node_1, f"offers/{offer_id}")[0]
        data = {
            "offer_id": offer_id,
            "amount_from": offer["amount_from"],
            "validmins": 60,
            "addr_from": addr_from,
        }
        return post_json_api(self.port_node_1, "bids/new", data)

    def seedPrices(self, coin_a) -> None:
        # The bidder checks the burn amount in USD, the offerer values swaps in USD to waive it
        rates = {priceCoin(coin_a): 1.0, int(Coins.PART): 0.1}
        for client in ("client0", "client1"):
            self.seedClientPrices(client, rates)

    def seedClientPrices(self, client: str, rates: dict) -> None:
        db_path: str = os.path.join(TEST_PATH, client, "db_regtest.sqlite")
        assert os.path.exists(db_path), db_path
        conn = sqlite3.connect(db_path, timeout=30)
        try:
            for coin_id, rate in rates.items():
                conn.execute(
                    "INSERT INTO coinrates (currency_from, currency_to, rate, source, last_updated)"
                    " VALUES (?, ?, ?, ?, ?)",
                    (
                        coin_id,
                        int(Fiat.USD),
                        str(rate),
                        "coingecko.com",
                        int(time.time()),
                    ),
                )
            conn.commit()
        finally:
            conn.close()

    def earnestBurnSwap(self, coin_a, coin_b, offer_id: str, addr_from: str) -> list:
        self.seedPrices(coin_a)
        rv = self.earnestBurnBid(offer_id, addr_from)
        bid_id: str = rv["bid_id"]
        wait_for_bid_state(
            self.delay_event, self.port_node_0, bid_id, BidStates.BID_RECEIVED
        )
        rv = post_json_api(self.port_node_0, f"bids/{bid_id}", {"accept": True})
        assert rv["bid_state"] in ("Accepted", "Request accepted")
        wait_for_bid_states(
            self.delay_event,
            bid_id,
            self.port_node_0,
            BidStates.SWAP_COMPLETED,
            self.port_node_1,
            BidStates.SWAP_COMPLETED,
            300,
        )
        return [s[1] for s in read_json_api(self.port_node_0, f"bids/{bid_id}/states")]

    def test_09_earnest_burn(self):
        self.requireAdaptorPair()
        coin_a, coin_b = self.test_coin_a, self.test_coin_b
        if is_reverse_bid(coin_a, coin_b):
            logger.info("---------- Test a reverse offer can't carry an earnest burn")
            rv = self.earnestBurnOffer(coin_a, coin_b, "0.00000001")
            assert "forward adaptor-sig" in rv.get("error", ""), rv
            return

        prepare_balance(
            self.delay_event, coin_b, 100, self.port_node_1, self.port_node_0, True
        )
        # The bidder burns PART: a stake would make its PART immature
        type(self).callpartrpc(1, "reservebalance", [True, 1000000])
        prepare_balance(
            self.delay_event, Coins.PART, 10, self.port_node_1, self.port_node_0, True
        )
        # A new address has no history with the offerer, so it must burn
        addr_from = post_json_api(
            self.port_node_1, "smsgaddresses/new", {"addressnote": "earnest burn"}
        )["new_address"]
        offer_id = self.earnestBurnOffer(coin_a, coin_b, "0.00000001")["offer_id"]
        wait_for_offer(self.delay_event, self.port_node_1, offer_id)
        offer = read_json_api(self.port_node_1, f"offers/{offer_id}")[0]
        assert offer["earnest_burn"] == "0.00000001"

        if priceCoin(coin_a) != int(Coins.PART):
            logger.info("---------- Test the bidder refuses a burn it has no price for")
            rv = self.earnestBurnBid(offer_id, addr_from)
            assert "No recent" in rv.get("error", ""), rv

        logger.info("---------- Test an earnest burn before lock A")
        labels = self.earnestBurnSwap(coin_a, coin_b, offer_id, addr_from)
        assert labels.index("Bid Waiting for earnest burn") < labels.index(
            "Bid Exchanged script lock tx sigs msg"
        )

        logger.info(
            "---------- Test an address with a completed swap of the bid's value burns nothing"
        )
        offer_id = self.earnestBurnOffer(
            coin_a, coin_b, "0.00000001", amt_from=offer["amount_from"]
        )["offer_id"]
        labels = self.earnestBurnSwap(coin_a, coin_b, offer_id, addr_from)
        assert "Bid Waiting for earnest burn" not in labels

        logger.info("---------- Test a burn far above the lock fees is refused")
        offer_id = self.earnestBurnOffer(coin_a, coin_b, "1000")["offer_id"]
        self.seedPrices(coin_a)
        rv = self.earnestBurnBid(offer_id, addr_from)
        assert "more than" in rv.get("error", ""), rv


if __name__ == "__main__":
    unittest.main()
