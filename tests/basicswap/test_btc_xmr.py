#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2021-2024 tecnovert
# Copyright (c) 2024-2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import os
import random
import logging
import unittest

from unittest.mock import patch

from basicswap.basicswap import (
    BidStates,
    Coins,
    DebugTypes,
    SwapTypes,
)
from basicswap.basicswap_util import (
    ADAPTOR_SIG_LOCK_SPEND_FEE_BUFFER,
    TxLockTypes,
    EventLogTypes,
    TxTypes,
)
from basicswap.bidplanner import FILL_RECEIVE
from basicswap.db import Concepts
from basicswap.multibid import (
    ANCHOR_BEST,
    MIN_LEG_TIMEOUT_SECONDS,
    planMultiBid,
    placeMultiBid,
)
from basicswap.util import make_int
from basicswap.util.address import (
    b58decode,
    decodeAddress,
)
from basicswap.util.extkey import ExtKeyPair
from basicswap.interface.base import Curves
from tests.basicswap.util.common import (
    read_json_api,
    abandon_all_swaps,
    wait_for_balance,
    wait_for_bid,
    wait_for_bid_states,
    wait_for_event,
    wait_for_offer,
    wait_for_unspent,
    wait_for_none_active,
    BTC_BASE_RPC_PORT,
)
from basicswap.contrib.test_framework import segwit_addr
from basicswap.contrib.test_framework.descriptors import descsum_create
from basicswap.contrib.test_framework.messages import (
    from_hex,
    CTxIn,
    COutPoint,
    CTransaction,
    CTxInWitness,
)
from basicswap.contrib.test_framework.script import (
    CScript,
    OP_EQUAL,
    OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKSEQUENCEVERIFY,
)
from .test_xmr import BaseTest, test_delay_event, callnoderpc

logger = logging.getLogger()
test_seed = "8e54a313e6df8918df6d758fafdbf127a115175fdd2238d0e908dd8093c9ac3b"


class TestFunctions(BaseTest):
    base_rpc_port = None

    node_a_id = 0
    node_b_id = 1
    node_c_id = 2

    def callnoderpc(self, method, params=[], wallet=None, node_id=0):
        return callnoderpc(node_id, method, params, wallet, self.base_rpc_port)

    def mineBlock(self, num_blocks=1):
        if self.btc_addr is None:
            logging.info("BTC mining paused")
        else:
            self.callnoderpc("generatetoaddress", [num_blocks, self.btc_addr])

    def check_softfork_active(self, feature_name):
        deploymentinfo = self.callnoderpc("getdeploymentinfo")
        assert deploymentinfo["deployments"][feature_name]["active"] is True

    def getBalance(self, js_wallets, coin) -> float:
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
            coin_ticker: str = coin.name
            balance_type: str = "balance"
            unconfirmed_name: str = "unconfirmed"

        return float(js_wallets[coin_ticker][balance_type]) + float(
            js_wallets[coin_ticker][unconfirmed_name]
        )

    def do_test_01_full_swap(self, coin_from: Coins, coin_to: Coins) -> None:
        logging.info(f"---------- Test {coin_from.name} to {coin_to.name}")

        # Offerer sends the offer
        # Bidder sends the bid
        id_offerer: int = self.node_a_id
        id_bidder: int = self.node_b_id

        swap_clients = self.swap_clients
        reverse_bid: bool = swap_clients[0].is_reverse_ads_bid(coin_from, coin_to)
        ci_from = swap_clients[id_offerer].ci(coin_from)
        ci_to = swap_clients[id_bidder].ci(coin_to)

        self.prepare_balance(
            coin_from, 100.0, 1800 + id_offerer, 1801 if reverse_bid else 1800
        )

        # Leader sends the initial (chain a) lock tx.
        # Follower sends the participate (chain b) lock tx.
        id_leader: int = id_bidder if reverse_bid else id_offerer
        id_follower: int = id_offerer if reverse_bid else id_bidder
        logging.info(
            f"Offerer, bidder, leader, follower: {id_offerer}, {id_bidder}, {id_leader}, {id_follower}"
        )

        # js_0 = read_json_api(1800 + id_offerer, 'wallets')
        # node0_from_before: float = self.getBalance(js_0, coin_from)

        js_1 = read_json_api(1800 + id_bidder, "wallets")
        node1_from_before: float = self.getBalance(js_1, coin_from)

        node0_sent_messages_before: int = swap_clients[
            id_offerer
        ].num_smsg_messages_sent
        node1_sent_messages_before: int = swap_clients[id_bidder].num_smsg_messages_sent

        amt_swap = ci_from.make_int(random.uniform(0.1, 2.0), r=1)
        rate_swap = ci_to.make_int(random.uniform(0.2, 20.0), r=1)
        offer_id = swap_clients[id_offerer].postOffer(
            coin_from, coin_to, amt_swap, rate_swap, amt_swap, SwapTypes.XMR_SWAP
        )
        wait_for_offer(test_delay_event, swap_clients[id_bidder], offer_id)
        offer = swap_clients[id_bidder].listOffers(filters={"offer_id": offer_id})[0]
        assert offer.offer_id == offer_id

        post_json = {"with_extra_info": True}
        offer0 = read_json_api(
            1800 + id_offerer, f"offers/{offer_id.hex()}", post_json
        )[0]
        offer1 = read_json_api(
            1800 + id_offerer, f"offers/{offer_id.hex()}", post_json
        )[0]
        assert "lock_time_1" in offer0
        assert "lock_time_1" in offer1

        bid_id = swap_clients[id_bidder].postXmrBid(offer_id, offer.amount_from)

        wait_for_bid(
            test_delay_event,
            swap_clients[id_offerer],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )

        bid0 = read_json_api(1800 + id_offerer, f"bids/{bid_id.hex()}")
        bid1 = read_json_api(1800 + id_bidder, f"bids/{bid_id.hex()}")

        tolerance = 2
        assert bid0["ticker_from"] == ci_from.ticker()
        assert bid1["ticker_from"] == ci_from.ticker()
        assert bid0["ticker_to"] == ci_to.ticker()
        assert bid1["ticker_to"] == ci_to.ticker()
        assert abs(ci_from.make_int(bid0["amt_from"]) - amt_swap) <= tolerance
        assert abs(ci_from.make_int(bid1["amt_from"]) - amt_swap) <= tolerance
        assert abs(ci_to.make_int(bid0["bid_rate"]) - offer.rate) <= tolerance
        assert abs(ci_to.make_int(bid1["bid_rate"]) - offer.rate) <= tolerance
        assert bid0["reverse_bid"] == reverse_bid
        assert bid1["reverse_bid"] == reverse_bid

        found: bool = False
        bids0 = read_json_api(1800 + id_offerer, "bids")
        for bid in bids0:
            if bid["bid_id"] != bid_id.hex():
                continue
            assert bid["amount_from"] == bid1["amt_from"]
            assert bid["bid_rate"] == bid1["bid_rate"]
            found = True
            break
        assert found

        swap_clients[id_offerer].acceptBid(bid_id)

        wait_for_bid_states(
            test_delay_event,
            bid_id,
            swap_clients[id_offerer],
            BidStates.SWAP_COMPLETED,
            swap_clients[id_bidder],
            BidStates.SWAP_COMPLETED,
            wait_for=(self.extra_wait_time + 180),
        )

        amount_from = float(ci_from.format_amount(amt_swap))
        js_1_after = read_json_api(1800 + id_bidder, "wallets")
        node1_from_after = self.getBalance(js_1_after, coin_from)
        if coin_from is not Coins.PART:  # TODO: staking
            assert node1_from_after > node1_from_before + (amount_from - 0.05)

        # TODO: Discard block rewards
        # js_0_after = read_json_api(1800 + id_offerer, 'wallets')
        # node0_from_after: float = self.getBalance(js_0_after, coin_from)
        # assert (node0_from_after < node0_from_before - amount_from)

        scale_from = ci_from.exp()
        amount_to = int((amt_swap * rate_swap) // (10**scale_from))
        amount_to_float = float(ci_to.format_amount(amount_to))
        node1_to_after: float = self.getBalance(js_1_after, coin_to)
        node1_to_before: float = self.getBalance(js_1, coin_to)
        if False:  # TODO: set stakeaddress and xmr rewards to non wallet addresses
            assert node1_to_after < node1_to_before - amount_to_float

        node0_sent_messages_after: int = swap_clients[id_offerer].num_smsg_messages_sent
        node1_sent_messages_after: int = swap_clients[id_bidder].num_smsg_messages_sent
        node0_sent_messages: int = (
            node0_sent_messages_after - node0_sent_messages_before
        )
        node1_sent_messages: int = (
            node1_sent_messages_after - node1_sent_messages_before
        )
        split_msgs: int = (
            2
            if (
                ci_from.curve_type() != Curves.secp256k1
                or ci_to.curve_type() != Curves.secp256k1
            )
            else 0
        )
        assert node0_sent_messages == (
            3 + split_msgs if reverse_bid else 4 + split_msgs
        )
        assert node1_sent_messages == (
            4 + split_msgs if reverse_bid else 2 + split_msgs
        )

        post_json = {"show_extra": True}
        bid0 = read_json_api(1800 + id_offerer, f"bids/{bid_id.hex()}", post_json)
        bid1 = read_json_api(1800 + id_bidder, f"bids/{bid_id.hex()}", post_json)

        chain_a_lock_txid = None
        chain_b_lock_txid = None
        for tx in bid0["txns"]:
            if tx["type"] == "Chain A Lock Spend":
                chain_a_lock_txid = tx["txid"]
            elif tx["type"] == "Chain B Lock Spend":
                chain_b_lock_txid = tx["txid"]
        for tx in bid1["txns"]:
            if not chain_a_lock_txid and tx["type"] == "Chain A Lock Spend":
                chain_a_lock_txid = tx["txid"]
            elif not chain_b_lock_txid and tx["type"] == "Chain B Lock Spend":
                chain_b_lock_txid = tx["txid"]
        assert chain_a_lock_txid is not None
        assert chain_b_lock_txid is not None

    def do_test_02_leader_recover_a_lock_tx(
        self, coin_from: Coins, coin_to: Coins, lock_value: int = 32
    ) -> None:
        logging.info(
            f"---------- Test {coin_from.name} to {coin_to.name} leader recovers coin a lock tx"
        )

        id_offerer: int = self.node_a_id
        id_bidder: int = self.node_b_id

        swap_clients = self.swap_clients
        reverse_bid: bool = swap_clients[0].is_reverse_ads_bid(coin_from, coin_to)
        ci_from = swap_clients[id_offerer].ci(coin_from)
        ci_to = swap_clients[id_offerer].ci(coin_to)

        id_leader: int = id_bidder if reverse_bid else id_offerer
        id_follower: int = id_offerer if reverse_bid else id_bidder
        logging.info(
            f"Offerer, bidder, leader, follower: {id_offerer}, {id_bidder}, {id_leader}, {id_follower}"
        )

        # js_wl_before = read_json_api(1800 + id_leader, 'wallets')
        # wl_from_before = self.getBalance(js_wl_before, coin_from)

        amt_swap = ci_from.make_int(random.uniform(0.1, 2.0), r=1)
        rate_swap = ci_to.make_int(random.uniform(0.2, 20.0), r=1)
        offer_id = swap_clients[id_offerer].postOffer(
            coin_from,
            coin_to,
            amt_swap,
            rate_swap,
            amt_swap,
            SwapTypes.XMR_SWAP,
            lock_type=TxLockTypes.SEQUENCE_LOCK_BLOCKS,
            lock_value=lock_value,
        )
        wait_for_offer(test_delay_event, swap_clients[id_bidder], offer_id)
        offer = swap_clients[id_bidder].getOffer(offer_id)

        bid_id = swap_clients[id_bidder].postXmrBid(offer_id, offer.amount_from)
        wait_for_bid(
            test_delay_event,
            swap_clients[id_offerer],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )

        swap_clients[id_follower].setBidDebugInd(
            bid_id, DebugTypes.BID_STOP_AFTER_COIN_A_LOCK
        )
        swap_clients[id_offerer].acceptBid(bid_id)

        wait_for_bid_states(
            test_delay_event,
            bid_id,
            swap_clients[id_leader],
            BidStates.XMR_SWAP_FAILED_REFUNDED,
            swap_clients[id_follower],
            [
                BidStates.BID_STALLED_FOR_TEST,
                BidStates.XMR_SWAP_FAILED,
                BidStates.XMR_SWAP_FAILED_NOTHING_TO_RECOVER,
            ],
            wait_for=(self.extra_wait_time + 180),
        )

        # TODO: Discard block rewards
        # js_wl_after = read_json_api(1800 + id_leader, 'wallets')
        # wl_from_after = self.getBalance(js_wl_after, coin_from)
        # assert (node0_from_before - node0_from_after < 0.02)

    def do_test_02b_leader_confirm_refund_before_spend(
        self, coin_from: Coins, coin_to: Coins, lock_value: int = 12
    ) -> None:
        # Regression: the leader must not publish the coin a lock refund spend tx
        # (which reveals kbsl to the follower) until the lock refund tx has
        # confirmed.
        logging.info(
            f"---------- Test {coin_from.name} to {coin_to.name} leader confirms lock refund tx before revealing kbsl"
        )
        assert coin_from == self.test_coin_from, "Mining control is for the test coin"

        id_offerer: int = self.node_a_id
        id_bidder: int = self.node_b_id

        abandon_all_swaps(test_delay_event, self.swap_clients[id_offerer])
        abandon_all_swaps(test_delay_event, self.swap_clients[id_bidder])

        swap_clients = self.swap_clients
        assert not swap_clients[0].is_reverse_ads_bid(coin_from, coin_to)
        ci_from = swap_clients[id_offerer].ci(coin_from)
        ci_to = swap_clients[id_offerer].ci(coin_to)

        id_leader: int = id_offerer
        id_follower: int = id_bidder
        leader_client = swap_clients[id_leader]

        amt_swap = ci_from.make_int(random.uniform(0.1, 2.0), r=1)
        rate_swap = ci_to.make_int(random.uniform(0.2, 20.0), r=1)
        offer_id = swap_clients[id_offerer].postOffer(
            coin_from,
            coin_to,
            amt_swap,
            rate_swap,
            amt_swap,
            SwapTypes.XMR_SWAP,
            lock_type=TxLockTypes.SEQUENCE_LOCK_BLOCKS,
            lock_value=lock_value,
        )
        wait_for_offer(test_delay_event, swap_clients[id_bidder], offer_id)
        offer = swap_clients[id_bidder].getOffer(offer_id)

        bid_id = swap_clients[id_bidder].postXmrBid(offer_id, offer.amount_from)
        wait_for_bid(
            test_delay_event,
            swap_clients[id_offerer],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )

        mining_addr: str = self.getMiningAddr()
        self.pauseMining()
        try:
            swap_clients[id_follower].setBidDebugInd(
                bid_id, DebugTypes.BID_STOP_AFTER_COIN_A_LOCK
            )
            swap_clients[id_offerer].acceptBid(bid_id)

            # Leader broadcasts the coin a lock tx; confirm it and mature its CSV.
            wait_for_event(
                test_delay_event,
                leader_client,
                Concepts.BID,
                bid_id,
                event_type=EventLogTypes.LOCK_TX_A_PUBLISHED,
                wait_for=(self.extra_wait_time + 60),
            )
            self.callnoderpc("generatetoaddress", [lock_value + 2, mining_addr])

            # Leader now broadcasts the lock refund tx, which stays unconfirmed
            # because mining is paused.
            wait_for_event(
                test_delay_event,
                leader_client,
                Concepts.BID,
                bid_id,
                event_type=EventLogTypes.LOCK_TX_A_REFUND_TX_PUBLISHED,
                wait_for=(self.extra_wait_time + 60),
            )

            # While the refund tx is unconfirmed the refund spend must not be published
            for _i in range(20):
                if test_delay_event.is_set():
                    raise ValueError("Test stopped.")
                test_delay_event.wait(1)
                events = leader_client.getEvents(Concepts.BID, bid_id)
                assert not any(
                    e.event_type == EventLogTypes.LOCK_TX_A_REFUND_SPEND_TX_PUBLISHED
                    for e in events
                ), "Refund spend published before the lock refund tx confirmed"

            # Confirm the lock refund tx; the leader may now reveal kbsl.
            self.callnoderpc(
                "generatetoaddress", [ci_from.blocks_confirmed, mining_addr]
            )
            wait_for_event(
                test_delay_event,
                leader_client,
                Concepts.BID,
                bid_id,
                event_type=EventLogTypes.LOCK_TX_A_REFUND_SPEND_TX_PUBLISHED,
                wait_for=(self.extra_wait_time + 60),
            )
        finally:
            self.continueMining()

        wait_for_bid_states(
            test_delay_event,
            bid_id,
            swap_clients[id_leader],
            BidStates.XMR_SWAP_FAILED_REFUNDED,
            swap_clients[id_follower],
            [
                BidStates.BID_STALLED_FOR_TEST,
                BidStates.XMR_SWAP_FAILED,
                BidStates.XMR_SWAP_FAILED_NOTHING_TO_RECOVER,
            ],
            wait_for=(self.extra_wait_time + 180),
        )

    def _has_bid_event(self, swap_client, bid_id, event_type) -> bool:
        return any(
            e.event_type == event_type
            for e in swap_client.getEvents(Concepts.BID, bid_id)
        )

    def _assert_mercy_waits_for_swipe(
        self, bid_id, id_leader: int, id_follower: int, chain_a_coin
    ) -> None:
        # The keyshare must not be published while the swipe can still be
        # replaced.  Assert nothing is sent until the swipe has confirmed.
        swap_clients = self.swap_clients
        follower = swap_clients[id_follower]
        ci_from = follower.ci(chain_a_coin)

        # Hold the swipe unconfirmed.  Without this the swipe confirms sooner
        # than the send action's own delay, so nothing would be observed even
        # with the gate removed.
        mining_addr = self.getMiningAddr()
        self.pauseMining()
        try:
            for _i in range(self.extra_wait_time + 240):
                if test_delay_event.is_set():
                    raise ValueError("Test stopped.")
                # The follower publishes the swipe holding its db lock, so it
                # can't go out between this check and the block
                cursor = follower.openDB()
                try:
                    if self._has_bid_event(
                        follower,
                        bid_id,
                        EventLogTypes.LOCK_TX_A_REFUND_SWIPE_TX_PUBLISHED,
                    ):
                        break
                    self.callnoderpc("generatetoaddress", [1, mining_addr])
                finally:
                    follower.closeDB(cursor, commit=False)
                test_delay_event.wait(1)
            else:
                raise ValueError("Swipe tx not published")

            bid, xmr_swap = follower.getXmrBid(bid_id)
            swipe_txid: str = ci_from.getTxid(xmr_swap.a_lock_refund_swipe_tx).hex()

            # The swipe must not carry the keyshare itself any more
            swipe_raw = self.callnoderpc(
                "getrawtransaction", [swipe_txid, True], None, id_follower
            )
            assert (
                ci_from.extractMercyKeyshare(swipe_raw) is None
            ), "Swipe tx still carries the keyshare"

            for _i in range(75):
                if test_delay_event.is_set():
                    raise ValueError("Test stopped.")
                raw = self.callnoderpc(
                    "getrawtransaction", [swipe_txid, True], None, id_follower
                )
                assert (
                    raw.get("confirmations", 0) < ci_from.blocks_confirmed
                ), "Swipe confirmed while mining was paused, test can't conclude"
                assert not self._has_bid_event(
                    follower, bid_id, EventLogTypes.MERCY_TX_PUBLISHED
                ), "Mercy tx sent before the swipe confirmed"
                bid, _ = follower.getXmrBid(bid_id)
                assert (
                    TxTypes.MERCY not in bid.txns
                ), "Mercy tx recorded before the swipe confirmed"
                test_delay_event.wait(1)
        finally:
            self.continueMining()

        # Once confirmed the keyshare is sent, and reaches the leader
        wait_for_event(
            test_delay_event,
            follower,
            Concepts.BID,
            bid_id,
            event_type=EventLogTypes.MERCY_TX_PUBLISHED,
            wait_for=(self.extra_wait_time + 180),
        )
        wait_for_event(
            test_delay_event,
            swap_clients[id_leader],
            Concepts.BID,
            bid_id,
            event_type=EventLogTypes.MERCY_TX_FOUND,
            wait_for=(self.extra_wait_time + 180),
        )

        # It spends the swipe's payout, which is what makes the send gateable
        # and how the leader finds it
        bid, xmr_swap = follower.getXmrBid(bid_id)
        mercy_txid: str = bid.txns[TxTypes.MERCY].txid.hex()
        mercy_raw = self.callnoderpc(
            "getrawtransaction", [mercy_txid, True], None, id_follower
        )
        assert mercy_raw["vin"][0]["txid"] == swipe_txid
        assert mercy_raw["vin"][0]["vout"] == 0

    def do_test_03_follower_recover_a_lock_tx(
        self,
        coin_from,
        coin_to,
        lock_value: int = 32,
        with_mercy: bool = False,
        invalid_mercy: bool = False,
        stranded_payout: bool = False,
    ):
        logging.info(
            "---------- Test {} to {} follower recovers coin a lock tx{}".format(
                coin_from.name, coin_to.name, " (with mercy tx)" if with_mercy else ""
            )
        )

        # Leader is too slow to recover the coin a lock tx and follower swipes it
        # Coin B lock tx remains unspent unless a mercy output revealing the follower's keyshare is sent

        id_offerer: int = self.node_a_id
        id_bidder: int = self.node_b_id

        abandon_all_swaps(test_delay_event, self.swap_clients[id_offerer])
        abandon_all_swaps(test_delay_event, self.swap_clients[id_bidder])

        swap_clients = self.swap_clients
        reverse_bid: bool = swap_clients[0].is_reverse_ads_bid(coin_from, coin_to)
        ci_from = swap_clients[id_offerer].ci(coin_from)
        ci_to = swap_clients[id_offerer].ci(coin_to)

        id_leader: int = id_bidder if reverse_bid else id_offerer
        id_follower: int = id_offerer if reverse_bid else id_bidder
        logging.info(
            f"Offerer, bidder, leader, follower: {id_offerer}, {id_bidder}, {id_leader}, {id_follower}"
        )

        swap_clients[id_follower].ci(
            coin_to if reverse_bid else coin_from
        )._altruistic = (with_mercy or stranded_payout)

        default_watch_timeout = swap_clients[id_leader]._mercy_watch_timeout_blocks
        self.addCleanup(
            setattr,
            swap_clients[id_leader],
            "_mercy_watch_timeout_blocks",
            default_watch_timeout,
        )
        # A leader that is never sent a mercy tx holds the bid open until the
        # watch times out, don't wait out the default for it here.
        swap_clients[id_leader]._mercy_watch_timeout_blocks = 100 if with_mercy else 6

        amt_swap = ci_from.make_int(random.uniform(0.1, 2.0), r=1)
        rate_swap = ci_to.make_int(random.uniform(0.2, 20.0), r=1)
        offer_id = swap_clients[id_offerer].postOffer(
            coin_from,
            coin_to,
            amt_swap,
            rate_swap,
            amt_swap,
            SwapTypes.XMR_SWAP,
            lock_type=TxLockTypes.SEQUENCE_LOCK_BLOCKS,
            lock_value=lock_value,
        )
        wait_for_offer(test_delay_event, swap_clients[id_bidder], offer_id)
        offer = swap_clients[id_bidder].getOffer(offer_id)

        bid_id = swap_clients[id_bidder].postXmrBid(offer_id, offer.amount_from)
        wait_for_bid(
            test_delay_event,
            swap_clients[id_offerer],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )

        swap_clients[id_leader].setBidDebugInd(
            bid_id, DebugTypes.BID_DONT_SPEND_COIN_A_LOCK_REFUND2
        )
        swap_clients[id_leader].setBidDebugInd(
            bid_id, DebugTypes.DONT_RELEASE_COIN_A_LOCK, False
        )
        if invalid_mercy:
            swap_clients[id_follower].setBidDebugInd(
                bid_id, DebugTypes.MAKE_INVALID_MERCY_TX, False
            )
        debug_type = DebugTypes.BID_DONT_SPEND_COIN_B_LOCK
        swap_clients[id_follower].setBidDebugInd(bid_id, debug_type)

        swap_clients[id_leader].setBidDebugInd(
            bid_id, DebugTypes.WAIT_FOR_COIN_B_LOCK_BEFORE_PREREFUND, False
        )
        swap_clients[id_follower].setBidDebugInd(
            bid_id, DebugTypes.WAIT_FOR_COIN_B_LOCK_BEFORE_PREREFUND, False
        )
        swap_clients[id_leader].setBidDebugInd(
            bid_id, DebugTypes.WAIT_FOR_COIN_B_LOCK_BEFORE_REFUND, False
        )
        swap_clients[id_follower].setBidDebugInd(
            bid_id, DebugTypes.WAIT_FOR_COIN_B_LOCK_BEFORE_REFUND, False
        )

        swap_clients[id_offerer].acceptBid(bid_id)

        if stranded_payout:
            # The swipe pays KA_SWIPE, then no mercy tx is queued to move it.
            for i in range(120):
                _, xmr_swap = swap_clients[id_follower].getXmrBid(bid_id)
                if xmr_swap is not None and xmr_swap.a_lock_refund_swipe_tx:
                    break
                test_delay_event.wait(1)
            else:
                raise ValueError("Follower did not build the swipe tx")
            swap_clients[id_follower].ci(
                coin_to if reverse_bid else coin_from
            )._altruistic = False

        if with_mercy and not invalid_mercy:
            self._assert_mercy_waits_for_swipe(
                bid_id, id_leader, id_follower, coin_to if reverse_bid else coin_from
            )

        expect_state = (
            BidStates.XMR_SWAP_FAILED_SWIPED_MERCY_UNUSED
            if invalid_mercy
            else (
                BidStates.XMR_SWAP_FAILED_SWIPED_USED_MERCY
                if with_mercy
                else (BidStates.BID_STALLED_FOR_TEST, BidStates.XMR_SWAP_FAILED_SWIPED)
            )
        )

        if with_mercy is False:
            # Can't set XMR_SWAP_FAILED_SWIPED, the leader waits for a mercy tx
            expect_state = expect_state + (BidStates.XMR_SWAP_SCRIPT_TX_PREREFUND,)

        wait_for_bid_states(
            test_delay_event,
            bid_id,
            swap_clients[id_leader],
            expect_state,
            swap_clients[id_follower],
            BidStates.XMR_SWAP_FAILED_SWIPED,
            wait_for=(self.extra_wait_time + 240),
        )

        # TODO: Exclude block rewards
        # js_w1_after = read_json_api(1800 + id_bidder, 'wallets')
        # node1_from_before = self.getBalance(js_w1_before, coin_from)
        # node1_from_after = self.getBalance(js_w1_after, coin_from)
        # amount_from = float(format_amount(amt_swap, 8))
        # assert (node1_from_after - node1_from_before > (amount_from - 0.02))

        if invalid_mercy:
            assert self._has_bid_event(
                swap_clients[id_leader], bid_id, EventLogTypes.MERCY_TX_UNUSABLE
            ), "Leader did not record the unusable mercy tx"

        if stranded_payout:
            follower = swap_clients[id_follower]
            ci_swipe = follower.ci(coin_to if reverse_bid else coin_from)
            bid, _ = follower.getXmrBid(bid_id)
            assert TxTypes.SWIPE_SWEEP not in bid.txns
            swipe_txid = bid.txns[TxTypes.XMR_SWAP_A_LOCK_REFUND_SWIPE].txid
            for i in range(120):
                if ci_swipe.getTxOutInfo(swipe_txid, 0) is not None:
                    break
                test_delay_event.wait(1)

            sweep_txid = follower.sweepSwipePayout(bid_id)
            assert sweep_txid is not None
            sweep_raw = self.callnoderpc(
                "getrawtransaction", [sweep_txid, True], None, id_follower
            )
            assert sweep_raw["vin"][0]["txid"] == swipe_txid.hex()
            assert sweep_raw["vin"][0]["vout"] == 0
            bid, _ = follower.getXmrBid(bid_id)
            assert bid.txns[TxTypes.SWIPE_SWEEP].txid.hex() == sweep_txid
            assert self._has_bid_event(
                follower, bid_id, EventLogTypes.SWIPE_PAYOUT_SWEPT
            ), "Follower did not record the sweep"

        swap_clients[id_offerer].abandonBid(bid_id)

        wait_for_none_active(test_delay_event, 1800 + id_offerer)
        wait_for_none_active(test_delay_event, 1800 + id_bidder)

        if with_mercy is False and id_leader != id_offerer:
            # Only when the leader isn't the bid abandoned above, that tears the
            # watch down before it can time out.
            assert self._has_bid_event(
                swap_clients[id_leader], bid_id, EventLogTypes.MERCY_TX_NOT_FOUND
            ), "Leader did not record giving up on the mercy tx"

            # Test manually redeeming the no-script lock tx
            offerer_key = read_json_api(
                1800 + id_offerer,
                f"bids/{bid_id.hex()}",
                {"chainbkeysplit": True},
            )["splitkey"]
            data = {"spendchainblocktx": True, "remote_key": offerer_key}
            redeemed_txid = read_json_api(
                1800 + id_bidder, f"bids/{bid_id.hex()}", data
            )["txid"]
            assert len(redeemed_txid) == 64

    def do_test_04_follower_recover_b_lock_tx(
        self, coin_from, coin_to, lock_value: int = 64
    ):
        logging.info(
            f"---------- Test {coin_from.name} to {coin_to.name} follower recovers coin b lock tx"
        )

        id_offerer: int = self.node_a_id
        id_bidder: int = self.node_b_id

        swap_clients = self.swap_clients
        reverse_bid: bool = swap_clients[0].is_reverse_ads_bid(coin_from, coin_to)
        ci_from = swap_clients[id_offerer].ci(coin_from)
        ci_to = swap_clients[id_offerer].ci(coin_to)

        id_offerer: int = id_offerer
        id_bidder: int = id_bidder
        id_leader: int = id_bidder if reverse_bid else id_offerer
        id_follower: int = id_offerer if reverse_bid else id_bidder
        logging.info(
            f"Offerer, bidder, leader, follower: {id_offerer}, {id_bidder}, {id_leader}, {id_follower}"
        )

        js_w0_before = read_json_api(1800 + id_offerer, "wallets")
        js_w1_before = read_json_api(1800 + id_bidder, "wallets")

        amt_swap = ci_from.make_int(random.uniform(0.1, 2.0), r=1)
        rate_swap = ci_to.make_int(random.uniform(0.2, 20.0), r=1)
        logging.info(
            f"amount from, rate, amount to: {amt_swap}, {rate_swap}, {amt_swap * rate_swap}"
        )
        offer_id = swap_clients[id_offerer].postOffer(
            coin_from,
            coin_to,
            amt_swap,
            rate_swap,
            amt_swap,
            SwapTypes.XMR_SWAP,
            lock_type=TxLockTypes.SEQUENCE_LOCK_BLOCKS,
            lock_value=lock_value,
        )
        wait_for_offer(test_delay_event, swap_clients[id_bidder], offer_id)
        offer = swap_clients[id_bidder].getOffer(offer_id)

        bid_id = swap_clients[id_bidder].postXmrBid(offer_id, offer.amount_from)
        wait_for_bid(
            test_delay_event,
            swap_clients[id_offerer],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )

        swap_clients[id_follower].setBidDebugInd(
            bid_id, DebugTypes.CREATE_INVALID_COIN_B_LOCK
        )
        swap_clients[id_offerer].acceptBid(bid_id)

        wait_for_bid_states(
            test_delay_event,
            bid_id,
            swap_clients[id_leader],
            BidStates.XMR_SWAP_FAILED_REFUNDED,
            swap_clients[id_follower],
            BidStates.XMR_SWAP_FAILED_REFUNDED,
            wait_for=(self.extra_wait_time + 240),
        )

        js_w0_after = read_json_api(1800 + id_offerer, "wallets")
        js_w1_after = read_json_api(1800 + id_bidder, "wallets")

        node0_from_before = self.getBalance(js_w0_before, coin_from)
        node0_from_after = self.getBalance(js_w0_after, coin_from)
        logging.info(
            "node0 end coin_from balance {}, diff {}".format(
                node0_from_after, node0_from_after - node0_from_before
            )
        )
        node0_to_before = self.getBalance(js_w0_before, coin_to)
        node0_to_after = self.getBalance(js_w0_after, coin_to)
        logging.info(
            "node0 end coin_to balance {}, diff {}".format(
                node0_to_after, node0_to_after - node0_to_before
            )
        )
        max_fee_from: float = 0.1 if coin_from == Coins.PART_ANON else 0.02
        if coin_from != Coins.PART:  # TODO: Discard block rewards
            assert node0_from_before - node0_from_after < max_fee_from

        node1_from_before = self.getBalance(js_w1_before, coin_from)
        node1_from_after = self.getBalance(js_w1_after, coin_from)
        logging.info(
            "node1 end coin_from balance {}, diff {}".format(
                node1_from_after, node1_from_after - node1_from_before
            )
        )
        node1_to_before = self.getBalance(js_w1_before, coin_to)
        node1_to_after = self.getBalance(js_w1_after, coin_to)
        logging.info(
            "node1 end coin_to balance {}, diff {}".format(
                node1_to_after, node1_to_after - node1_to_before
            )
        )

        max_fee_to: float = 0.1 if coin_to == Coins.PART_ANON else 0.02
        assert node1_to_before - node1_to_after < max_fee_to

    def do_test_05_self_bid(self, coin_from, coin_to):
        logging.info(f"---------- Test {coin_from.name} to {coin_to.name} Same Client")

        id_both: int = self.node_b_id
        swap_clients = self.swap_clients
        ci_from = swap_clients[id_both].ci(coin_from)
        ci_to = swap_clients[id_both].ci(coin_to)

        amt_swap = ci_from.make_int(random.uniform(0.1, 2.0), r=1)
        rate_swap = ci_to.make_int(random.uniform(0.2, 20.0), r=1)

        offer_id = swap_clients[id_both].postOffer(
            coin_from,
            coin_to,
            amt_swap,
            rate_swap,
            amt_swap,
            SwapTypes.XMR_SWAP,
            auto_accept_bids=True,
        )
        bid_id = swap_clients[id_both].postXmrBid(offer_id, amt_swap)

        wait_for_bid(
            test_delay_event,
            swap_clients[id_both],
            bid_id,
            BidStates.SWAP_COMPLETED,
            wait_for=(self.extra_wait_time + 180),
        )

    def do_test_20_multi_offer_batched(self, coin_from, coin_to):
        logging.info(
            f"---------- Test batched multi-offer buy {coin_from.name} to {coin_to.name}"
        )

        id_bidder: int = self.node_b_id
        # One offer from each maker, so the coin A locks are independent.
        makers = ((self.node_a_id, 2.0), (self.node_c_id, 1.0))
        swap_clients = self.swap_clients
        ci_from = swap_clients[id_bidder].ci(coin_from)
        ci_to = swap_clients[id_bidder].ci(coin_to)

        # The bidder pays coin_to, so is the follower and publishes the coin B locks.
        self.prepare_balance(coin_to, 100.0, 1800 + id_bidder, 1801)
        for maker_id, amount in makers:
            self.prepare_balance(coin_from, amount + 10.0, 1800 + maker_id, 1800)

        rate: int = ci_to.make_int(1.0, r=1)
        offer_ids = []
        maker_before = []
        for maker_id, amount in makers:
            amt = ci_from.make_int(amount)
            offer_ids.append(
                swap_clients[maker_id].postOffer(
                    coin_from,
                    coin_to,
                    amt,
                    rate,
                    amt,
                    SwapTypes.XMR_SWAP,
                    auto_accept_bids=True,
                )
            )
            js = read_json_api(1800 + maker_id, "wallets")
            maker_before.append(self.getBalance(js, coin_to))
        for offer_id in offer_ids:
            wait_for_offer(test_delay_event, swap_clients[id_bidder], offer_id)

        target = ci_from.make_int(sum(amount for _, amount in makers))
        plan, _, _ = planMultiBid(
            swap_clients[id_bidder],
            coin_from,
            coin_to,
            FILL_RECEIVE,
            target,
            anchor=ANCHOR_BEST,
            slip_percent=50.0,
            max_bids=len(makers),
        )
        assert plan.num_bids == len(makers)

        legs = [{"offer_id": leg.offer_id, "amount": leg.amount} for leg in plan.legs]
        placed, failed, plan_id = placeMultiBid(
            swap_clients[id_bidder], legs, leg_timeout_seconds=MIN_LEG_TIMEOUT_SECONDS
        )
        assert len(placed) == len(makers) and len(failed) == 0

        bid_ids = [bytes.fromhex(p["bid_id"]) for p in placed]
        for bid_id in bid_ids:
            wait_for_bid(
                test_delay_event,
                swap_clients[id_bidder],
                bid_id,
                BidStates.SWAP_COMPLETED,
                sent=True,
                wait_for=(self.extra_wait_time + MIN_LEG_TIMEOUT_SECONDS + 300),
            )

        lock_txids = set()
        for bid_id in bid_ids:
            _, xmr_swap = swap_clients[id_bidder].getXmrBid(bid_id)
            lock_txids.add(bytes(xmr_swap.b_lock_tx_id))
        assert (
            len(lock_txids) == 1
        ), f"expected one batched coin B lock tx, got {len(lock_txids)}"

        # Each maker must have been paid its own leg, not some shared total.
        for (maker_id, amount), before in zip(makers, maker_before):
            wait_for_balance(
                test_delay_event,
                f"http://127.0.0.1:{1800 + maker_id}/json/wallets/{coin_to.name.lower()}",
                ["balance", "unconfirmed"],
                before + amount - 0.1,
            )

    def do_test_21_multi_offer_straggler_drop(self, coin_from, coin_to):
        logging.info(
            f"---------- Test multi-offer straggler drop + retry {coin_from.name} to {coin_to.name}"
        )

        id_bidder: int = self.node_b_id
        swap_clients = self.swap_clients
        ci_from = swap_clients[id_bidder].ci(coin_from)
        ci_to = swap_clients[id_bidder].ci(coin_to)

        # Two makers that accept, and a third offer that never does. The bidder's
        # leg to it stays BID_SENT, so the batch must hold for the ready legs and
        # then drop the straggler once the timeout lapses.
        ready_makers = ((self.node_a_id, 2.0), (self.node_c_id, 1.0))
        straggler_maker: int = self.node_a_id
        straggler_amount: float = 1.0

        # Drop the straggler well inside the 5 minute default, but leave the
        # ready legs room to lock together on a loaded machine: below this they
        # race, and the batch splits before the straggler is even the question.
        # Restored so later tests in the class do not inherit it.
        default_leg_timeout = swap_clients[id_bidder]._plan_leg_timeout
        self.addCleanup(
            setattr, swap_clients[id_bidder], "_plan_leg_timeout", default_leg_timeout
        )
        swap_clients[id_bidder]._plan_leg_timeout = 90

        self.prepare_balance(coin_to, 100.0, 1800 + id_bidder, 1801)
        # node_a funds two coin A locks: a ready leg now, the retried leg later.
        self.prepare_balance(coin_from, 20.0, 1800 + self.node_a_id, 1800)
        self.prepare_balance(coin_from, 20.0, 1800 + self.node_c_id, 1800)

        rate: int = ci_to.make_int(1.0, r=1)

        def post(maker_id: int, amount: float, auto: bool) -> bytes:
            amt = ci_from.make_int(amount)
            return swap_clients[maker_id].postOffer(
                coin_from,
                coin_to,
                amt,
                rate,
                amt,
                SwapTypes.XMR_SWAP,
                auto_accept_bids=auto,
            )

        ready_offers = [post(mid, amt, True) for mid, amt in ready_makers]
        straggler_offer = post(straggler_maker, straggler_amount, False)
        for offer_id in ready_offers + [straggler_offer]:
            wait_for_offer(test_delay_event, swap_clients[id_bidder], offer_id)

        # classify_offers skips the non-auto-accept straggler, so the legs are
        # assembled directly rather than through planMultiBid.
        legs = [
            {"offer_id": oid, "amount": ci_from.make_int(amt)}
            for oid, (_, amt) in zip(ready_offers, ready_makers)
        ]
        legs.append(
            {"offer_id": straggler_offer, "amount": ci_from.make_int(straggler_amount)}
        )
        placed, failed, plan_id = placeMultiBid(swap_clients[id_bidder], legs)
        assert len(placed) == 3 and len(failed) == 0

        bids = {
            bytes.fromhex(p["offer_id"]): bytes.fromhex(p["bid_id"]) for p in placed
        }
        ready_bids = [bids[oid] for oid in ready_offers]
        straggler_bid = bids[straggler_offer]

        # The two accepted legs complete, batched into a single coin B lock tx.
        for bid_id in ready_bids:
            wait_for_bid(
                test_delay_event,
                swap_clients[id_bidder],
                bid_id,
                BidStates.SWAP_COMPLETED,
                sent=True,
                wait_for=(self.extra_wait_time + 300),
            )

        # The never-accepted leg is abandoned once a ready leg waited out the
        # timeout. Abandoning deactivates it, so listBids (and wait_for_bid) no
        # longer return it; read it straight from the bid store instead.
        straggler_state = None
        # The drop lands one leg timeout after the ready legs are held.
        for _ in range(self.extra_wait_time + 180):
            leg_bid, _ = swap_clients[id_bidder].getXmrBid(straggler_bid)
            straggler_state = leg_bid.state if leg_bid else None
            if straggler_state == BidStates.BID_ABANDONED:
                break
            test_delay_event.wait(1)
        assert (
            straggler_state == BidStates.BID_ABANDONED
        ), f"straggler not abandoned, state {straggler_state}"

        batch_lock_txids = set()
        for bid_id in ready_bids:
            _, xmr_swap = swap_clients[id_bidder].getXmrBid(bid_id)
            batch_lock_txids.add(bytes(xmr_swap.b_lock_tx_id))
        assert (
            len(batch_lock_txids) == 1
        ), f"expected one batched coin B lock tx, got {len(batch_lock_txids)}"

        # Retry the shortfall against the same offer, reusing the plan. It is a
        # fresh cohort, so it must lock in its own tx, not the funded batch.
        retry_legs = [
            {"offer_id": straggler_offer, "amount": ci_from.make_int(straggler_amount)}
        ]
        placed_r, failed_r, plan_id_r = placeMultiBid(
            swap_clients[id_bidder], retry_legs, plan_id=plan_id
        )
        assert plan_id_r == plan_id and len(placed_r) == 1 and len(failed_r) == 0
        retry_bid = bytes.fromhex(placed_r[0]["bid_id"])

        # This offer does not auto-accept, so accept the retry by hand.
        wait_for_bid(
            test_delay_event,
            swap_clients[straggler_maker],
            retry_bid,
            BidStates.BID_RECEIVED,
        )
        swap_clients[straggler_maker].acceptXmrBid(retry_bid)

        wait_for_bid(
            test_delay_event,
            swap_clients[id_bidder],
            retry_bid,
            BidStates.SWAP_COMPLETED,
            sent=True,
            wait_for=(self.extra_wait_time + 300),
        )

        _, retry_swap = swap_clients[id_bidder].getXmrBid(retry_bid)
        assert (
            bytes(retry_swap.b_lock_tx_id) not in batch_lock_txids
        ), "retry leg must lock in its own tx, not the batch"

    def do_test_27_partial_inflight_lock_reuse(self, coin_from, coin_to):
        """An in-flight coin B lock only covers the legs it pays: a batch that
        matches it must record those legs and let the rest lock themselves."""
        logging.info(
            f"---------- Test partial in-flight coin B lock reuse {coin_from.name} to {coin_to.name}"
        )

        id_bidder: int = self.node_b_id
        swap_clients = self.swap_clients
        ci_from = swap_clients[id_bidder].ci(coin_from)
        ci_to = swap_clients[id_bidder].ci(coin_to)

        ready_makers = ((self.node_a_id, 2.0), (self.node_c_id, 1.0))
        straggler_maker: int = self.node_a_id
        straggler_amount: float = 1.0

        default_leg_timeout = swap_clients[id_bidder]._plan_leg_timeout
        self.addCleanup(
            setattr, swap_clients[id_bidder], "_plan_leg_timeout", default_leg_timeout
        )
        swap_clients[id_bidder]._plan_leg_timeout = 300

        self.prepare_balance(coin_to, 100.0, 1800 + id_bidder, 1801)
        self.prepare_balance(coin_from, 20.0, 1800 + self.node_a_id, 1800)
        self.prepare_balance(coin_from, 20.0, 1800 + self.node_c_id, 1800)

        rate: int = ci_to.make_int(1.0, r=1)

        def post(maker_id: int, amount: float, auto: bool) -> bytes:
            amt = ci_from.make_int(amount)
            return swap_clients[maker_id].postOffer(
                coin_from,
                coin_to,
                amt,
                rate,
                amt,
                SwapTypes.XMR_SWAP,
                auto_accept_bids=auto,
            )

        ready_offers = [post(mid, amt, True) for mid, amt in ready_makers]
        straggler_offer = post(straggler_maker, straggler_amount, False)
        for offer_id in ready_offers + [straggler_offer]:
            wait_for_offer(test_delay_event, swap_clients[id_bidder], offer_id)

        legs = [
            {"offer_id": oid, "amount": ci_from.make_int(amt)}
            for oid, (_, amt) in zip(ready_offers, ready_makers)
        ]
        legs.append(
            {"offer_id": straggler_offer, "amount": ci_from.make_int(straggler_amount)}
        )
        placed, failed, _ = placeMultiBid(swap_clients[id_bidder], legs)
        assert len(placed) == 3 and len(failed) == 0

        bids = {
            bytes.fromhex(p["offer_id"]): bytes.fromhex(p["bid_id"]) for p in placed
        }
        ready_bids = [bids[oid] for oid in ready_offers]
        straggler_bid = bids[straggler_offer]

        # The ready legs hold for the unaccepted straggler, which is the window
        # the lock is published in.
        for bid_id in ready_bids:
            wait_for_bid(
                test_delay_event,
                swap_clients[id_bidder],
                bid_id,
                BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED,
                sent=True,
                wait_for=(self.extra_wait_time + 300),
            )

        # Freeze the coin B chain so the published lock stays in the mempool,
        # where findTxB cannot see it. Coin A keeps mining, so the straggler
        # can still become ready.
        xmr_addr = self.xmr_addr
        self.addCleanup(setattr, type(self), "xmr_addr", xmr_addr)
        type(self).xmr_addr = None

        pre_bid = ready_bids[0]
        bid, xmr_swap = swap_clients[id_bidder].getXmrBid(pre_bid)
        _, xmr_offer = swap_clients[id_bidder].getXmrOffer(bid.offer_id)
        pre_txid, _ = ci_to.publishBLockTx(
            xmr_swap.vkbv, xmr_swap.pkbs, bid.amount_to, xmr_offer.b_fee_rate
        )
        logging.info(f"Published an unrecorded coin B lock: {pre_txid.hex()}")

        wait_for_bid(
            test_delay_event,
            swap_clients[straggler_maker],
            straggler_bid,
            BidStates.BID_RECEIVED,
        )
        swap_clients[straggler_maker].acceptXmrBid(straggler_bid)

        # The batch now matches a tx that pays one of its three locks.
        for _ in range(self.extra_wait_time + 300):
            _, pre_swap = swap_clients[id_bidder].getXmrBid(pre_bid)
            if pre_swap is not None and pre_swap.b_lock_tx_id is not None:
                break
            test_delay_event.wait(1)

        type(self).xmr_addr = xmr_addr

        all_bids = ready_bids + [straggler_bid]
        for bid_id in all_bids:
            wait_for_bid(
                test_delay_event,
                swap_clients[id_bidder],
                bid_id,
                BidStates.SWAP_COMPLETED,
                sent=True,
                wait_for=(self.extra_wait_time + 300),
            )

        _, pre_swap = swap_clients[id_bidder].getXmrBid(pre_bid)
        assert (
            bytes(pre_swap.b_lock_tx_id) == pre_txid
        ), "the paid leg must keep the tx that pays it"
        for bid_id in all_bids:
            if bid_id == pre_bid:
                continue
            _, other_swap = swap_clients[id_bidder].getXmrBid(bid_id)
            assert (
                bytes(other_swap.b_lock_tx_id) != pre_txid
            ), "a leg the tx does not pay must lock in its own tx"

    def do_test_22_reverse_self_bid_batch(self, coin_from, coin_to):
        """A reverse-ADS plan containing a self-bid leg must not lock coin B for
        a leg the bidder leads: on a reverse bid the maker owes coin B, so
        paying it here would fund both sides of that swap."""
        logging.info(
            f"---------- Test reverse self-bid batch {coin_from.name} to {coin_to.name}"
        )

        swap_clients = self.swap_clients
        id_bidder: int = self.node_b_id
        id_maker: int = self.node_a_id
        assert swap_clients[id_bidder].is_reverse_ads_bid(
            coin_from, coin_to
        ), "this reproduction needs a reverse-ADS pair"

        ci_from = swap_clients[id_bidder].ci(coin_from)
        ci_to = swap_clients[id_bidder].ci(coin_to)

        # The bidder leads, so it funds coin A (coin_to) for both legs, and owes
        # coin B (coin_from) only for the offer it makes itself.
        self.prepare_balance(coin_to, 100.0, 1800 + id_bidder, 1800)
        self.prepare_balance(coin_from, 20.0, 1800 + id_bidder, 1801)
        self.prepare_balance(coin_from, 20.0, 1800 + id_maker, 1801)

        amount = ci_from.make_int(1.0)
        rate: int = ci_to.make_int(1.0, r=1)
        offers = {}
        for owner in (id_bidder, id_maker):
            offers[owner] = swap_clients[owner].postOffer(
                coin_from,
                coin_to,
                amount,
                rate,
                amount,
                SwapTypes.XMR_SWAP,
                auto_accept_bids=True,
            )
        for owner, offer_id in offers.items():
            wait_for_offer(test_delay_event, swap_clients[id_bidder], offer_id)

        js_before = read_json_api(1800 + id_bidder, "wallets")
        bidder_b_before = self.getBalance(js_before, coin_from)

        # Pick both offers by hand so the bidder's own offer is included.
        plan, _, _ = planMultiBid(
            swap_clients[id_bidder],
            coin_from,
            coin_to,
            FILL_RECEIVE,
            amount * 2,
            manual_offers=list(offers.values()),
        )
        assert plan.num_bids == 2, f"expected both legs, got {plan.num_bids}"

        legs = [{"offer_id": leg.offer_id, "amount": leg.amount} for leg in plan.legs]
        placed, failed, _ = placeMultiBid(swap_clients[id_bidder], legs)
        assert len(placed) == 2 and len(failed) == 0

        bids = {
            bytes.fromhex(p["bid_id"]): bytes.fromhex(p["offer_id"]) for p in placed
        }
        for bid_id in bids:
            wait_for_bid(
                test_delay_event,
                swap_clients[id_bidder],
                bid_id,
                BidStates.SWAP_COMPLETED,
                sent=True,
                wait_for=(self.extra_wait_time + 300),
            )

        # The two legs have different coin B payers, so they must never share a
        # lock tx: one is ours to fund, the other is the maker's.
        lock_txids = {}
        for bid_id, offer_id in bids.items():
            _, xmr_swap = swap_clients[id_bidder].getXmrBid(bid_id)
            lock_txids[offer_id] = bytes(xmr_swap.b_lock_tx_id)
        assert (
            lock_txids[offers[id_bidder]] != lock_txids[offers[id_maker]]
        ), "batched the maker's coin B lock into our own: we funded a leg we lead"

        # And we should be out only the one lock we owe, not both.
        js_after = read_json_api(1800 + id_bidder, "wallets")
        bidder_b_after = self.getBalance(js_after, coin_from)
        spent = bidder_b_before - bidder_b_after
        assert spent < 1.5, f"bidder spent {spent} coin B, expected roughly one leg"

    def sweepToOneOutput(self, ci) -> None:
        """Leave the wallet holding a single spendable output."""
        # Earlier tests in the class can leave inputs locked, which would hide
        # part of the balance from the sweep.
        ci.rpc_wallet("lockunspent", [True])
        addr = ci.rpc_wallet("getnewaddress")
        ci.rpc_wallet(
            "sendtoaddress", [addr, ci.rpc_wallet("getbalance"), "", "", True]
        )
        self.waitForOutputs(ci, 1)

    def splitToOutputs(self, ci, count: int, value: float) -> None:
        """Leave the wallet holding at least count outputs of value each."""
        ci.rpc_wallet("lockunspent", [True])
        ci.rpc_wallet(
            "sendmany",
            ["", {ci.rpc_wallet("getnewaddress"): value for _ in range(count)}],
        )
        self.waitForOutputs(ci, count, value)

    def waitForOutputs(self, ci, count: int, value: float = 0.0) -> None:
        for i in range(120):
            if test_delay_event.is_set():
                raise ValueError("Test stopped.")
            test_delay_event.wait(1)
            unspents = [
                u
                for u in ci.rpc_wallet("listunspent", [1])
                if u["spendable"] and u["amount"] >= value
            ]
            if len(unspents) >= count:
                return
        raise ValueError(f"Wallet holds {len(unspents)} outputs, expected {count}")

    def waitForCoinALocks(self, id_bidder: int, bid_ids) -> set:
        """Wait for every bid to have funded its coin A lock, and return the
        distinct lock txids."""
        for i in range(180):
            if test_delay_event.is_set():
                raise ValueError("Test stopped.")
            test_delay_event.wait(1)
            lock_txids = set()
            for bid_id in bid_ids:
                _, xmr_swap = self.swap_clients[id_bidder].getXmrBid(bid_id)
                if xmr_swap is None or xmr_swap.a_lock_tx_id is None:
                    break
                lock_txids.add(bytes(xmr_swap.a_lock_tx_id))
            else:
                return lock_txids
        raise ValueError(f"Only {len(lock_txids)} of {len(bid_ids)} legs funded")

    def setupLeaderPlan(self, coin_from, coin_to, num_legs: int, leg_amount: float):
        """Post num_legs offers the bidder will lead on, and return their ids."""
        swap_clients = self.swap_clients
        id_bidder: int = self.node_b_id
        assert swap_clients[id_bidder].is_reverse_ads_bid(
            coin_from, coin_to
        ), "the bidder only leads on a reverse-ADS pair"

        ci_from = swap_clients[id_bidder].ci(coin_from)
        ci_to = swap_clients[id_bidder].ci(coin_to)

        # The bidder leads and funds coin A (coin_to); the makers owe coin B.
        self.prepare_balance(coin_to, 100.0, 1800 + id_bidder, 1800)
        makers = [self.node_a_id, self.node_c_id]
        for maker_id in makers:
            self.prepare_balance(
                coin_from, num_legs * leg_amount + 10.0, 1800 + maker_id, 1801
            )

        amount = ci_from.make_int(leg_amount)
        rate: int = ci_to.make_int(1.0, r=1)
        offer_ids = []
        for i in range(num_legs):
            offer_ids.append(
                swap_clients[makers[i % len(makers)]].postOffer(
                    coin_from,
                    coin_to,
                    amount,
                    rate,
                    amount,
                    SwapTypes.XMR_SWAP,
                    auto_accept_bids=True,
                )
            )
        for offer_id in offer_ids:
            wait_for_offer(test_delay_event, swap_clients[id_bidder], offer_id)
        return offer_ids, amount

    def do_test_23_leader_plan_single_utxo(self, coin_from, coin_to, num_legs: int = 3):
        """Every leg of a plan the bidder leads funds its own coin A lock, and
        all of them are funded before any is broadcast, so an unbroadcast leg's
        change cannot fund the next. From one output the plan must split the
        wallet first, and spend those outputs without waiting for them."""
        logging.info(
            f"---------- Test leader-side plan from one output {coin_from.name} to {coin_to.name}"
        )

        swap_clients = self.swap_clients
        id_bidder: int = self.node_b_id
        ci_to = swap_clients[id_bidder].ci(coin_to)
        offer_ids, amount = self.setupLeaderPlan(
            coin_from, coin_to, num_legs, leg_amount=1.0
        )
        self.sweepToOneOutput(ci_to)

        plan, _, _ = planMultiBid(
            swap_clients[id_bidder],
            coin_from,
            coin_to,
            FILL_RECEIVE,
            amount * num_legs,
            max_bids=num_legs,
            manual_offers=offer_ids,
        )
        assert plan.num_bids == num_legs

        legs = [{"offer_id": leg.offer_id, "amount": leg.amount} for leg in plan.legs]

        # No blocks while the wallet is split and the legs are funded, so every
        # leg has to spend an output that is still in the mempool.
        mining_addr, self.__class__.btc_addr = self.btc_addr, None
        try:
            placed, failed, _ = placeMultiBid(swap_clients[id_bidder], legs)
            assert len(placed) == num_legs and len(failed) == 0
            bid_ids = [bytes.fromhex(p["bid_id"]) for p in placed]
            lock_txids = self.waitForCoinALocks(id_bidder, bid_ids)
        finally:
            self.__class__.btc_addr = mining_addr

        assert (
            len(lock_txids) == num_legs
        ), f"expected {num_legs} coin A locks, got {len(lock_txids)}"

        for bid_id in bid_ids:
            wait_for_bid(
                test_delay_event,
                swap_clients[id_bidder],
                bid_id,
                BidStates.SWAP_COMPLETED,
                sent=True,
                wait_for=(self.extra_wait_time + 300),
            )

    def do_test_24_leader_plan_per_leg_outputs(
        self, coin_from, coin_to, num_legs: int = 3
    ):
        """Given an output per leg, a plan the bidder leads funds every leg from
        its own inputs and each leg gets its own coin A lock."""
        logging.info(
            f"---------- Test leader-side plan with an output per leg {coin_from.name} to {coin_to.name}"
        )

        swap_clients = self.swap_clients
        id_bidder: int = self.node_b_id
        leg_amount: float = 1.0
        offer_ids, amount = self.setupLeaderPlan(
            coin_from, coin_to, num_legs, leg_amount
        )
        self.splitToOutputs(
            swap_clients[id_bidder].ci(coin_to), num_legs, leg_amount + 1.0
        )

        plan, _, _ = planMultiBid(
            swap_clients[id_bidder],
            coin_from,
            coin_to,
            FILL_RECEIVE,
            amount * num_legs,
            max_bids=num_legs,
            manual_offers=offer_ids,
        )
        assert plan.num_bids == num_legs

        legs = [{"offer_id": leg.offer_id, "amount": leg.amount} for leg in plan.legs]
        placed, failed, _ = placeMultiBid(swap_clients[id_bidder], legs)
        assert len(placed) == num_legs and len(failed) == 0

        bid_ids = [bytes.fromhex(p["bid_id"]) for p in placed]
        for bid_id in bid_ids:
            wait_for_bid(
                test_delay_event,
                swap_clients[id_bidder],
                bid_id,
                BidStates.SWAP_COMPLETED,
                sent=True,
                wait_for=(self.extra_wait_time + 300),
            )

        # The leader cannot batch, so every leg must have its own coin A lock.
        lock_txids = set()
        for bid_id in bid_ids:
            _, xmr_swap = swap_clients[id_bidder].getXmrBid(bid_id)
            lock_txids.add(bytes(xmr_swap.a_lock_tx_id))
        assert (
            len(lock_txids) == num_legs
        ), f"expected {num_legs} coin A locks, got {len(lock_txids)}"

        assert (
            swap_clients[id_bidder].ci(coin_to).rpc_wallet("listlockunspent") == []
        ), "plan left inputs locked in the wallet"

    def do_test_25_secret_hash_plan(self, coin_from, coin_to, num_legs: int = 3):
        """A secret-hash plan locks every leg's HTLC in one transaction, so the
        legs neither chain on each other's change nor need an output each."""
        logging.info(
            f"---------- Test secret-hash plan {coin_from.name} to {coin_to.name}"
        )

        swap_clients = self.swap_clients
        id_bidder: int = self.node_b_id
        id_maker: int = self.node_c_id
        assert not swap_clients[id_bidder].is_reverse_ads_bid(
            coin_from, coin_to
        ), "a secret-hash plan must not take the leader path"

        ci_from = swap_clients[id_bidder].ci(coin_from)
        ci_to = swap_clients[id_bidder].ci(coin_to)
        leg_amount: float = 1.0

        self.prepare_balance(coin_to, 100.0, 1800 + id_bidder, 1800)
        self.prepare_balance(
            coin_from, num_legs * leg_amount + 10.0, 1800 + id_maker, 1800
        )

        amount = ci_from.make_int(leg_amount)
        rate: int = ci_to.make_int(1.0, r=1)
        offer_ids = []
        for i in range(num_legs):
            offer_ids.append(
                swap_clients[id_maker].postOffer(
                    coin_from,
                    coin_to,
                    amount,
                    rate,
                    amount,
                    SwapTypes.SELLER_FIRST,
                    auto_accept_bids=True,
                )
            )
        for offer_id in offer_ids:
            wait_for_offer(test_delay_event, swap_clients[id_bidder], offer_id)

        # One output, which one batched participate tx can spend for every leg.
        self.sweepToOneOutput(ci_to)

        plan, _, _ = planMultiBid(
            swap_clients[id_bidder],
            coin_from,
            coin_to,
            FILL_RECEIVE,
            amount * num_legs,
            max_bids=num_legs,
            manual_offers=offer_ids,
        )
        assert plan.num_bids == num_legs, f"expected {num_legs}, got {plan.num_bids}"

        legs = [{"offer_id": leg.offer_id, "amount": leg.amount} for leg in plan.legs]
        placed, failed, _ = placeMultiBid(
            swap_clients[id_bidder], legs, leg_timeout_seconds=MIN_LEG_TIMEOUT_SECONDS
        )
        assert len(placed) == num_legs and len(failed) == 0

        bid_ids = [bytes.fromhex(p["bid_id"]) for p in placed]
        for bid_id in bid_ids:
            wait_for_bid(
                test_delay_event,
                swap_clients[id_bidder],
                bid_id,
                BidStates.SWAP_COMPLETED,
                sent=True,
                wait_for=(self.extra_wait_time + MIN_LEG_TIMEOUT_SECONDS + 300),
            )

        ptx_txids, ptx_vouts = set(), set()
        for bid_id in bid_ids:
            bid = swap_clients[id_bidder].getBid(bid_id)
            assert bid.participate_tx is not None, "leg published no participate tx"
            ptx_txids.add(bid.participate_tx.txid.hex())
            ptx_vouts.add((bid.participate_tx.txid.hex(), bid.participate_tx.vout))
        assert (
            len(ptx_txids) == 1
        ), f"expected one batched participate tx, got {len(ptx_txids)}"
        assert (
            len(ptx_vouts) == num_legs
        ), f"expected {num_legs} outputs in it, got {len(ptx_vouts)}"

        # An HTLC output per leg and one change output, nothing chained.
        tx = ci_to.rpc("getrawtransaction", [ptx_txids.pop(), True])
        assert (
            len(tx["vout"]) <= num_legs + 1
        ), f"batched participate tx has {len(tx['vout'])} outputs"

    def do_test_26_blind_leader_plan(self, coin_from, coin_to, num_legs: int = 3):
        """A plan the bidder leads on a blinded coin funds a lock per leg from
        blinded outputs. The wallet holds fewer of those than the plan has legs,
        so it has to split itself first and pin each leg to its own."""
        logging.info(
            f"---------- Test blind leader plan {coin_from.name} to {coin_to.name}"
        )

        swap_clients = self.swap_clients
        id_bidder: int = self.node_b_id
        id_maker: int = self.node_a_id
        assert swap_clients[id_bidder].is_reverse_ads_bid(
            coin_from, coin_to
        ), "the bidder only leads on a reverse-ADS pair"

        ci_from = swap_clients[id_bidder].ci(coin_from)
        ci_to = swap_clients[id_bidder].ci(coin_to)
        leg_amount: float = 1.0

        # The bidder leads and funds coin A (coin_to); the maker owes coin B.
        # Ask for what the plan needs: a blinded balance takes time to mature
        # and a larger request just makes the wait more likely to lapse.
        self.prepare_balance(
            coin_to, num_legs * leg_amount + 5.0, 1800 + id_bidder, 1800
        )
        self.prepare_balance(
            coin_from, num_legs * leg_amount + 10.0, 1800 + id_maker, 1801
        )

        outputs_before = len(ci_to.getSpendableOutputs())
        logging.info(f"Bidder holds {outputs_before} blinded outputs")

        amount = ci_from.make_int(leg_amount)
        rate: int = ci_to.make_int(1.0, r=1)
        offer_ids = []
        for i in range(num_legs):
            offer_ids.append(
                swap_clients[id_maker].postOffer(
                    coin_from,
                    coin_to,
                    amount,
                    rate,
                    amount,
                    SwapTypes.XMR_SWAP,
                    auto_accept_bids=True,
                )
            )
        for offer_id in offer_ids:
            wait_for_offer(test_delay_event, swap_clients[id_bidder], offer_id)

        plan, _, _ = planMultiBid(
            swap_clients[id_bidder],
            coin_from,
            coin_to,
            FILL_RECEIVE,
            amount * num_legs,
            max_bids=num_legs,
            manual_offers=offer_ids,
        )
        assert plan.num_bids == num_legs, f"expected {num_legs}, got {plan.num_bids}"

        legs = [{"offer_id": leg.offer_id, "amount": leg.amount} for leg in plan.legs]
        placed, failed, _ = placeMultiBid(swap_clients[id_bidder], legs)
        assert len(placed) == num_legs and len(failed) == 0

        bid_ids = [bytes.fromhex(p["bid_id"]) for p in placed]
        for bid_id in bid_ids:
            wait_for_bid(
                test_delay_event,
                swap_clients[id_bidder],
                bid_id,
                BidStates.SWAP_COMPLETED,
                sent=True,
                wait_for=(self.extra_wait_time + 600),
            )

        # A blinded lock cannot be batched, so every leg funds its own.
        lock_txids = set()
        for bid_id in bid_ids:
            _, xmr_swap = swap_clients[id_bidder].getXmrBid(bid_id)
            lock_txids.add(bytes(xmr_swap.a_lock_tx_id))
        assert (
            len(lock_txids) == num_legs
        ), f"expected {num_legs} coin A locks, got {len(lock_txids)}"

    def do_test_27_secret_hash_straggler(self, coin_from, coin_to):
        """A leg whose initiate txn is still coming holds its sibling's
        participate txn. Without the hold the ready leg sends as soon as it can
        and the two never share a transaction."""
        logging.info(
            f"---------- Test secret-hash straggler hold {coin_from.name} to {coin_to.name}"
        )

        swap_clients = self.swap_clients
        id_bidder: int = self.node_b_id
        id_maker: int = self.node_c_id
        ci_from = swap_clients[id_bidder].ci(coin_from)
        ci_to = swap_clients[id_bidder].ci(coin_to)
        leg_amount: float = 1.0

        self.prepare_balance(coin_to, 100.0, 1800 + id_bidder, 1800)
        self.prepare_balance(coin_from, 2 * leg_amount + 10.0, 1800 + id_maker, 1800)

        amount = ci_from.make_int(leg_amount)
        rate: int = ci_to.make_int(1.0, r=1)
        # The second offer does not auto-accept, so its leg lags behind the
        # first and the first has to wait for it.
        offer_ids = [
            swap_clients[id_maker].postOffer(
                coin_from,
                coin_to,
                amount,
                rate,
                amount,
                SwapTypes.SELLER_FIRST,
                auto_accept_bids=auto,
            )
            for auto in (True, False)
        ]
        for offer_id in offer_ids:
            wait_for_offer(test_delay_event, swap_clients[id_bidder], offer_id)

        # planMultiBid skips offers without auto accept, so the legs are
        # assembled directly rather than through it.
        legs = [{"offer_id": offer_id, "amount": amount} for offer_id in offer_ids]
        # Long enough that the hold outlasts accepting the lagging leg by hand.
        placed, failed, _ = placeMultiBid(
            swap_clients[id_bidder], legs, leg_timeout_seconds=300
        )
        assert len(placed) == 2 and len(failed) == 0
        bids = {
            bytes.fromhex(p["offer_id"]): bytes.fromhex(p["bid_id"]) for p in placed
        }
        lagging_bid = bids[offer_ids[1]]

        # Let the auto-accepted leg reach ready with the other still unaccepted,
        # so holding is the only way the two can share a transaction.
        wait_for_bid(
            test_delay_event,
            swap_clients[id_bidder],
            bids[offer_ids[0]],
            BidStates.SWAP_INITIATED,
            sent=True,
            wait_for=(self.extra_wait_time + 180),
        )
        wait_for_bid(
            test_delay_event,
            swap_clients[id_maker],
            lagging_bid,
            BidStates.BID_RECEIVED,
        )
        swap_clients[id_maker].acceptBid(lagging_bid)

        for bid_id in bids.values():
            wait_for_bid(
                test_delay_event,
                swap_clients[id_bidder],
                bid_id,
                BidStates.SWAP_COMPLETED,
                sent=True,
                wait_for=(self.extra_wait_time + 600),
            )

        ptx_txids = set()
        for bid_id in bids.values():
            bid = swap_clients[id_bidder].getBid(bid_id)
            assert bid.participate_tx is not None, "leg published no participate tx"
            ptx_txids.add(bid.participate_tx.txid.hex())
        assert (
            len(ptx_txids) == 1
        ), f"the ready leg did not wait for the lagging one, got {len(ptx_txids)} txs"

    def do_test_08_insufficient_funds(self, coin_from, coin_to):
        logging.info(
            f"---------- Test {coin_from.name} to {coin_to.name} Insufficient Funds"
        )

        swap_clients = self.swap_clients
        reverse_bid: bool = swap_clients[0].is_reverse_ads_bid(coin_from, coin_to)

        id_offerer: int = self.node_c_id
        id_bidder: int = self.node_b_id

        self.prepare_balance(
            coin_from,
            10.0,
            1800 + id_offerer,
            1801 if coin_from in (Coins.XMR,) else 1800,
        )
        jsw = read_json_api(1800 + id_offerer, "wallets")
        balance_from_before: float = self.getBalance(jsw, coin_from)
        self.prepare_balance(
            coin_to,
            round(balance_from_before * 3, 8),
            1800 + id_bidder,
            1801 if coin_to in (Coins.XMR,) else 1800,
        )

        swap_clients = self.swap_clients
        ci_from = swap_clients[id_offerer].ci(coin_from)
        ci_to = swap_clients[id_bidder].ci(coin_to)

        amt_swap: int = ci_from.make_int(balance_from_before, r=1)
        rate_swap: int = ci_to.make_int(2.0, r=1)

        try:
            offer_id = swap_clients[id_offerer].postOffer(
                coin_from,
                coin_to,
                amt_swap,
                rate_swap,
                amt_swap,
                SwapTypes.XMR_SWAP,
                auto_accept_bids=True,
            )
        except Exception as e:
            assert "Insufficient funds" in str(e)
        else:
            assert False, "Should fail"

        # Test that postbid errors when offer is for the full balance
        id_offerer_test_bid = id_bidder
        id_bidder_test_bid = id_offerer
        amt_swap_test_bid_to: int = ci_from.make_int(balance_from_before, r=1)
        amt_swap_test_bid_from: int = ci_to.make_int(1.0)
        offer_id = swap_clients[id_offerer_test_bid].postOffer(
            coin_to,
            coin_from,
            amt_swap_test_bid_from,
            0,
            amt_swap_test_bid_from,
            SwapTypes.XMR_SWAP,
            extra_options={"amount_to": amt_swap_test_bid_to},
        )
        wait_for_offer(test_delay_event, swap_clients[id_bidder_test_bid], offer_id)
        try:
            bid_id = swap_clients[id_bidder_test_bid].postBid(
                offer_id, amt_swap_test_bid_from
            )
        except Exception as e:
            assert "Insufficient funds" in str(e)
        else:
            assert False, "Should fail"

        amt_swap -= ci_from.make_int(1)
        rate_swap = ci_to.make_int(1.0, r=1)
        offer_id = swap_clients[id_offerer].postOffer(
            coin_from,
            coin_to,
            amt_swap,
            rate_swap,
            amt_swap,
            SwapTypes.XMR_SWAP,
            auto_accept_bids=True,
        )
        wait_for_offer(test_delay_event, swap_clients[id_bidder], offer_id)

        # First bid should work
        bid_id = swap_clients[id_bidder].postXmrBid(offer_id, amt_swap)
        wait_for_bid(
            test_delay_event,
            swap_clients[id_offerer],
            bid_id,
            (
                (BidStates.SWAP_COMPLETED, BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED)
                if reverse_bid
                else (BidStates.BID_ACCEPTED, BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED)
            ),
            wait_for=120,
        )

        # Should be out of funds for second bid (over remaining offer value causes a hard auto accept fail)
        bid_id = swap_clients[id_bidder].postXmrBid(offer_id, amt_swap)
        wait_for_bid(
            test_delay_event,
            swap_clients[id_offerer],
            bid_id,
            BidStates.BID_AACCEPT_FAIL,
            wait_for=40,
        )
        event = wait_for_event(
            test_delay_event,
            swap_clients[id_offerer],
            Concepts.BID,
            bid_id,
            event_type=EventLogTypes.AUTOMATION_CONSTRAINT,
        )
        assert "Over remaining offer value" in event.event_msg
        try:
            swap_clients[id_offerer].acceptBid(bid_id)
        except Exception as e:
            assert "Insufficient funds" in str(e) or "Balance too low" in str(e)
        else:
            assert False, "Should fail"

    def do_test_09_expire_accepted(self, coin_from, coin_to):
        logging.info(
            f"---------- Test {coin_from.name} to {coin_to.name} Expire Accepted"
        )

        swap_clients = self.swap_clients
        reverse_bid: bool = swap_clients[0].is_reverse_ads_bid(coin_from, coin_to)

        id_offerer: int = self.node_a_id
        id_bidder: int = self.node_b_id

        # Leader sends the initial (chain a) lock tx.
        # Follower sends the participate (chain b) lock tx.
        id_leader: int = id_bidder if reverse_bid else id_offerer
        id_follower: int = id_offerer if reverse_bid else id_bidder
        coin_leader: int = coin_to if reverse_bid else coin_from

        swap_clients = self.swap_clients
        reverse_bid: bool = swap_clients[0].is_reverse_ads_bid(coin_from, coin_to)
        ci_from = swap_clients[id_offerer].ci(coin_from)
        ci_to = swap_clients[id_bidder].ci(coin_to)

        self.prepare_balance(
            coin_from, 100.0, 1800 + id_offerer, 1801 if reverse_bid else 1800
        )

        amt_swap = ci_from.make_int(random.uniform(0.1, 2.0), r=1)
        rate_swap = ci_to.make_int(random.uniform(0.2, 20.0), r=1)
        offer_id = swap_clients[id_offerer].postOffer(
            coin_from, coin_to, amt_swap, rate_swap, amt_swap, SwapTypes.XMR_SWAP
        )
        wait_for_offer(test_delay_event, swap_clients[id_bidder], offer_id)
        offer = swap_clients[id_bidder].listOffers(filters={"offer_id": offer_id})[0]
        bid_id = swap_clients[id_bidder].postXmrBid(offer_id, offer.amount_from)

        wait_for_bid(
            test_delay_event,
            swap_clients[id_offerer],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )

        try:
            self.pauseMining()
            old_check_expired_seconds = swap_clients[0].check_expired_seconds

            swap_clients[id_offerer].acceptBid(bid_id)

            wait_for_event(
                test_delay_event,
                swap_clients[id_follower],
                Concepts.BID,
                bid_id,
                event_type=EventLogTypes.LOCK_TX_A_IN_MEMPOOL,
                wait_for=90,
            )

            post_json = {"show_extra": True}
            bid = read_json_api(1800 + id_leader, f"bids/{bid_id.hex()}", post_json)

            chain_a_lock_txid = None
            for tx in bid["txns"]:
                if tx["type"] == "Chain A Lock":
                    chain_a_lock_txid = tx["txid"]
            assert chain_a_lock_txid

            if coin_leader == Coins.BTC:
                # Test that the lock tx is removed if replaced (RBF)
                ci_btc_l = swap_clients[id_leader].ci(coin_leader)
                rv = ci_btc_l.rpc_wallet(
                    "psbtbumpfee",
                    [
                        chain_a_lock_txid,
                    ],
                )
                rv = ci_btc_l.rpc_wallet(
                    "walletprocesspsbt",
                    [
                        rv["psbt"],
                    ],
                )
                rv = ci_btc_l.rpc_wallet(
                    "finalizepsbt",
                    [
                        rv["psbt"],
                    ],
                )
                new_tx_hex = rv["hex"]
                new_txid = ci_btc_l.rpc_wallet(
                    "sendrawtransaction",
                    [
                        new_tx_hex,
                    ],
                )
                assert new_txid != chain_a_lock_txid

                """
                # Conflicts not detected with gettxout in getLockTxHeight
                wait_for_event(
                    test_delay_event,
                    swap_clients[id_follower],
                    Concepts.BID,
                    bid_id,
                    event_type=EventLogTypes.LOCK_TX_A_CONFLICTS,
                    wait_for=90,
                )
                """
                found_mempool: bool = False
                for i in range(16):
                    try:
                        _ = ci_btc_l.rpc("getmempoolentry", [new_txid])
                        found_mempool = True
                        break
                    except Exception as e:
                        if "Transaction not in mempool" not in str(e):
                            raise
                    test_delay_event.wait(1)
                assert found_mempool is True
                try:
                    _ = ci_btc_l.rpc("getmempoolentry", [chain_a_lock_txid])
                except Exception as e:
                    if "Transaction not in mempool" not in str(e):
                        raise
                else:
                    raise ValueError("Old tx should not be in mempool")

                # Mine the replacement tx
                ci_btc_l.rpc_wallet("generatetoaddress", [1, self.old_btc_addr])

            for node_id in (id_leader, id_follower):
                swap_clients[node_id].setMockTimeOffset(13 * 3600)
                swap_clients[node_id].check_expired_seconds = 2

            wait_for_bid(
                test_delay_event,
                swap_clients[id_follower],
                bid_id,
                BidStates.SWAP_TIMEDOUT,
                sent=None,
                wait_for=(self.extra_wait_time + 40),
            )

            # Leader (which funded the lock tx) should not timeout.
            wait_for_bid(
                test_delay_event,
                swap_clients[id_leader],
                bid_id,
                BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_SPEND_TX,
                sent=None,
                wait_for=(self.extra_wait_time + 40),
            )

        finally:
            self.continueMining()
            for node_id in (id_leader, id_follower):
                swap_clients[node_id].setMockTimeOffset(0)
                swap_clients[node_id].check_expired_seconds = old_check_expired_seconds

    def do_test_10_underfunded_lock_a(self, coin_from, coin_to):
        logging.info(
            f"---------- Test {coin_from.name} to {coin_to.name} Underfunded Lock A"
        )

        # Test that the follower detects and logs an invalid chain a lock tx,
        # then keeps checking until timing out the bid

        swap_clients = self.swap_clients
        reverse_bid: bool = swap_clients[0].is_reverse_ads_bid(coin_from, coin_to)

        id_offerer: int = self.node_a_id
        id_bidder: int = self.node_b_id

        # Leader sends the initial (chain a) lock tx.
        # Follower sends the participate (chain b) lock tx.
        id_leader: int = id_bidder if reverse_bid else id_offerer
        id_follower: int = id_offerer if reverse_bid else id_bidder

        swap_clients = self.swap_clients
        reverse_bid: bool = swap_clients[0].is_reverse_ads_bid(coin_from, coin_to)
        ci_from = swap_clients[id_offerer].ci(coin_from)
        ci_to = swap_clients[id_bidder].ci(coin_to)

        self.prepare_balance(
            coin_from, 100.0, 1800 + id_offerer, 1801 if reverse_bid else 1800
        )
        amt_swap: int = ci_from.make_int(random.uniform(0.1, 2.0), r=1)
        rate_swap: int = ci_to.make_int(random.uniform(0.2, 20.0), r=1)
        offer_id: bytes = swap_clients[id_offerer].postOffer(
            coin_from, coin_to, amt_swap, rate_swap, amt_swap, SwapTypes.XMR_SWAP
        )
        wait_for_offer(test_delay_event, swap_clients[id_bidder], offer_id)
        offer = swap_clients[id_bidder].listOffers(filters={"offer_id": offer_id})[0]
        bid_id: bytes = swap_clients[id_bidder].postXmrBid(offer_id, offer.amount_from)

        wait_for_bid(
            test_delay_event,
            swap_clients[id_offerer],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )

        swap_clients[id_leader].setBidDebugInd(
            bid_id, DebugTypes.CREATE_INVALID_COIN_A_LOCK
        )
        try:
            swap_clients[id_offerer].acceptBid(bid_id)

            wait_for_event(
                test_delay_event,
                swap_clients[id_follower],
                Concepts.BID,
                bid_id,
                event_type=EventLogTypes.LOCK_TX_A_INVALID,
                wait_for=90,
            )
            wait_for_bid(
                test_delay_event,
                swap_clients[id_follower],
                bid_id,
                BidStates.BID_ERROR,
                sent=None,
                wait_for=(self.extra_wait_time + 10),
            )
        finally:
            for node_id in (id_leader, id_follower):
                swap_clients[node_id].abandonBid(bid_id)


class BasicSwapTest(TestFunctions):

    test_fee_rate: int = 1000  # sats/kvB
    expected_addresses = {
        "external": "bcrt1qps7hnjd866e9ynxadgseprkc2l56m00dvwargr",
        "internal": "bcrt1qdl9ryxkqjltv42lhfnqgdjf9tagxsjpp2xak9a",
    }

    @classmethod
    def setUpClass(cls):
        super().setUpClass()

    @classmethod
    def addCoinSettings(cls, settings, datadir, node_id):
        settings["fetchpricesthread"] = False

    def getMiningAddr(self):
        return self.btc_addr

    def pauseMining(self):
        logging.info(f"Pausing BTC mining to {self.btc_addr}")
        self.old_btc_addr: str = self.__class__.btc_addr
        self.__class__.btc_addr = None

    def continueMining(self):
        logging.info(f"Resuming BTC mining to {self.old_btc_addr}")
        self.__class__.btc_addr = self.old_btc_addr

    def test_001_nested_segwit(self):
        # p2sh-p2wpkh
        logging.info(
            "---------- Test {} p2sh nested segwit".format(self.test_coin_from.name)
        )
        ci = self.swap_clients[0].ci(self.test_coin_from)
        if hasattr(ci, "_use_descriptors") and ci._use_descriptors:
            logging.warning("Skipping test")
            return

        addr_p2sh_segwit = ci.rpc_wallet(
            "getnewaddress", ["segwit test", "p2sh-segwit"]
        )
        addr_info = ci.rpc_wallet(
            "getaddressinfo",
            [
                addr_p2sh_segwit,
            ],
        )
        assert addr_info["script"] == "witness_v0_keyhash"

        txid = ci.rpc_wallet("sendtoaddress", [addr_p2sh_segwit, 1.0])
        assert len(txid) == 64

        self.mineBlock()
        ro = ci.rpc("scantxoutset", ["start", ["addr({})".format(addr_p2sh_segwit)]])
        assert len(ro["unspents"]) == 1
        assert ro["unspents"][0]["txid"] == txid

        tx_wallet = ci.rpc_wallet(
            "gettransaction",
            [
                txid,
            ],
        )["hex"]
        tx = ci.rpc(
            "decoderawtransaction",
            [
                tx_wallet,
            ],
        )

        prevout_n = -1
        for txo in tx["vout"]:
            if addr_p2sh_segwit == txo["scriptPubKey"]["address"]:
                prevout_n = txo["n"]
                break
        assert prevout_n > -1

        tx_funded = ci.rpc(
            "createrawtransaction",
            [[{"txid": txid, "vout": prevout_n}], {addr_p2sh_segwit: 0.99}],
        )
        tx_signed = ci.rpc_wallet(
            "signrawtransactionwithwallet",
            [
                tx_funded,
            ],
        )["hex"]
        tx_funded_decoded = ci.rpc(
            "decoderawtransaction",
            [
                tx_funded,
            ],
        )
        tx_signed_decoded = ci.rpc(
            "decoderawtransaction",
            [
                tx_signed,
            ],
        )
        assert tx_funded_decoded["txid"] != tx_signed_decoded["txid"]

        # Add scriptsig for txids to match
        addr_p2sh_segwit_info = ci.rpc_wallet(
            "getaddressinfo",
            [
                addr_p2sh_segwit,
            ],
        )
        decoded_tx = from_hex(CTransaction(), tx_funded)
        decoded_tx.vin[0].scriptSig = bytes.fromhex("16" + addr_p2sh_segwit_info["hex"])
        txid_with_scriptsig = decoded_tx.rehash()
        assert txid_with_scriptsig == tx_signed_decoded["txid"]

    def test_002_native_segwit(self):
        # p2wpkh
        logging.info(
            "---------- Test {} native segwit".format(self.test_coin_from.name)
        )
        ci = self.swap_clients[0].ci(self.test_coin_from)

        addr_segwit = ci.rpc_wallet("getnewaddress", ["segwit test", "bech32"])
        addr_info = ci.rpc_wallet(
            "getaddressinfo",
            [
                addr_segwit,
            ],
        )
        assert addr_info["iswitness"] is True

        txid = ci.rpc_wallet("sendtoaddress", [addr_segwit, 1.0])
        assert len(txid) == 64
        tx_wallet = ci.rpc_wallet(
            "gettransaction",
            [
                txid,
            ],
        )["hex"]
        tx = ci.rpc(
            "decoderawtransaction",
            [
                tx_wallet,
            ],
        )

        self.mineBlock()
        ro = ci.rpc("scantxoutset", ["start", ["addr({})".format(addr_segwit)]])
        assert len(ro["unspents"]) == 1
        assert ro["unspents"][0]["txid"] == txid

        prevout_n = -1
        for txo in tx["vout"]:
            if addr_segwit == txo["scriptPubKey"]["address"]:
                prevout_n = txo["n"]
                break
        assert prevout_n > -1

        tx_funded = ci.rpc(
            "createrawtransaction",
            [[{"txid": txid, "vout": prevout_n}], {addr_segwit: 0.99}],
        )
        tx_signed = ci.rpc_wallet(
            "signrawtransactionwithwallet",
            [
                tx_funded,
            ],
        )["hex"]
        tx_funded_decoded = ci.rpc(
            "decoderawtransaction",
            [
                tx_funded,
            ],
        )
        tx_signed_decoded = ci.rpc(
            "decoderawtransaction",
            [
                tx_signed,
            ],
        )
        prev_txo = tx["vout"][tx_signed_decoded["vin"][0]["vout"]]
        prevscript: bytes = bytes.fromhex(prev_txo["scriptPubKey"]["hex"])
        assert ci.isScriptP2WPKH(prevscript) is True
        txin_witness = tx_signed_decoded["vin"][0]["txinwitness"]
        assert len(txin_witness) == 2
        txin_witness_0 = bytes.fromhex(txin_witness[0])
        assert len(txin_witness_0) > 68 and len(txin_witness_0) <= 72
        assert len(bytes.fromhex(txin_witness[1])) == 33
        assert tx_funded_decoded["txid"] == tx_signed_decoded["txid"]

    def test_003_cltv(self):
        logging.info("---------- Test {} cltv".format(self.test_coin_from.name))
        ci = self.swap_clients[0].ci(self.test_coin_from)

        self.check_softfork_active("bip65")

        chain_height = self.callnoderpc("getblockcount")
        script = CScript(
            [
                chain_height + 3,
                OP_CHECKLOCKTIMEVERIFY,
            ]
        )

        script_dest = ci.getScriptDest(script)
        tx = CTransaction()
        tx.nVersion = ci.txVersion()
        tx.vout.append(ci.txoType()(ci.make_int(1.1), script_dest))
        tx_hex = tx.serialize().hex()
        tx_funded = ci.rpc_wallet("fundrawtransaction", [tx_hex])
        utxo_pos = 0 if tx_funded["changepos"] == 1 else 1
        tx_signed = ci.rpc_wallet(
            "signrawtransactionwithwallet",
            [
                tx_funded["hex"],
            ],
        )["hex"]
        txid = ci.rpc(
            "sendrawtransaction",
            [
                tx_signed,
            ],
        )

        addr_out = ci.rpc_wallet("getnewaddress", ["cltv test", "bech32"])
        pkh = ci.decodeSegwitAddress(addr_out)
        script_out = ci.getScriptForPubkeyHash(pkh)

        tx_spend = CTransaction()
        tx_spend.nVersion = ci.txVersion()
        tx_spend.nLockTime = chain_height + 3
        tx_spend.vin.append(CTxIn(COutPoint(int(txid, 16), utxo_pos)))
        tx_spend.vout.append(ci.txoType()(ci.make_int(1.0999), script_out))
        tx_spend.wit.vtxinwit.append(CTxInWitness())
        tx_spend.wit.vtxinwit[0].scriptWitness.stack = [
            script,
        ]
        tx_spend_hex = tx_spend.serialize().hex()

        tx_spend.nLockTime = chain_height + 2
        tx_spend_invalid_hex = tx_spend.serialize().hex()

        for tx_hex in [tx_spend_invalid_hex, tx_spend_hex]:
            try:
                txid = self.callnoderpc(
                    "sendrawtransaction",
                    [
                        tx_hex,
                    ],
                )
            except Exception as e:
                assert "non-final" in str(e)
            else:
                assert False, "Should fail"

        self.mineBlock(5)
        try:
            txid = ci.rpc(
                "sendrawtransaction",
                [
                    tx_spend_invalid_hex,
                ],
            )
        except Exception as e:
            assert "Locktime requirement not satisfied" in str(e)
        else:
            assert False, "Should fail"

        txid = ci.rpc(
            "sendrawtransaction",
            [
                tx_spend_hex,
            ],
        )
        self.mineBlock()
        ro = ci.rpc_wallet(
            "listreceivedbyaddress",
            [
                0,
            ],
        )
        sum_addr = 0
        for entry in ro:
            if entry["address"] == addr_out:
                sum_addr += entry["amount"]
        assert sum_addr == 1.0999

        # Ensure tx was mined
        tx_wallet = ci.rpc_wallet(
            "gettransaction",
            [
                txid,
            ],
        )
        assert len(tx_wallet["blockhash"]) == 64

    def test_004_csv(self):
        logging.info("---------- Test {} csv".format(self.test_coin_from.name))
        ci = self.swap_clients[0].ci(self.test_coin_from)

        self.check_softfork_active("csv")

        script = CScript(
            [
                3,
                OP_CHECKSEQUENCEVERIFY,
            ]
        )

        script_dest = ci.getScriptDest(script)
        tx = CTransaction()
        tx.nVersion = ci.txVersion()
        tx.vout.append(ci.txoType()(ci.make_int(1.1), script_dest))
        tx_hex = tx.serialize().hex()
        tx_funded = ci.rpc_wallet("fundrawtransaction", [tx_hex])
        utxo_pos = 0 if tx_funded["changepos"] == 1 else 1
        tx_signed = ci.rpc_wallet(
            "signrawtransactionwithwallet",
            [
                tx_funded["hex"],
            ],
        )["hex"]
        txid = ci.rpc(
            "sendrawtransaction",
            [
                tx_signed,
            ],
        )

        addr_out = ci.rpc_wallet("getnewaddress", ["csv test", "bech32"])
        pkh = ci.decodeSegwitAddress(addr_out)
        script_out = ci.getScriptForPubkeyHash(pkh)

        # Double check output type
        prev_tx = ci.rpc(
            "decoderawtransaction",
            [
                tx_signed,
            ],
        )
        assert (
            prev_tx["vout"][utxo_pos]["scriptPubKey"]["type"] == "witness_v0_scripthash"
        )

        tx_spend = CTransaction()
        tx_spend.nVersion = ci.txVersion()
        tx_spend.vin.append(CTxIn(COutPoint(int(txid, 16), utxo_pos), nSequence=3))
        tx_spend.vout.append(ci.txoType()(ci.make_int(1.0999), script_out))
        tx_spend.wit.vtxinwit.append(CTxInWitness())
        tx_spend.wit.vtxinwit[0].scriptWitness.stack = [
            script,
        ]
        tx_spend_hex = tx_spend.serialize().hex()
        try:
            txid = ci.rpc(
                "sendrawtransaction",
                [
                    tx_spend_hex,
                ],
            )
        except Exception as e:
            assert "non-BIP68-final" in str(e)
        else:
            assert False, "Should fail"

        self.mineBlock(3)
        txid = ci.rpc(
            "sendrawtransaction",
            [
                tx_spend_hex,
            ],
        )
        self.mineBlock(1)
        ro = ci.rpc_wallet(
            "listreceivedbyaddress",
            [
                0,
            ],
        )
        sum_addr = 0
        for entry in ro:
            if entry["address"] == addr_out:
                sum_addr += entry["amount"]
        assert sum_addr == 1.0999

        # Ensure tx was mined
        tx_wallet = ci.rpc_wallet(
            "gettransaction",
            [
                txid,
            ],
        )
        assert len(tx_wallet["blockhash"]) == 64

    def test_005_watchonly(self):
        logging.info("---------- Test {} watchonly".format(self.test_coin_from.name))
        ci = self.swap_clients[0].ci(self.test_coin_from)
        ci1 = self.swap_clients[1].ci(self.test_coin_from)

        addr = ci.rpc_wallet("getnewaddress", ["watchonly test", "bech32"])
        ci1.importWatchOnlyAddress(addr, "")
        txid = ci.rpc_wallet("sendtoaddress", [addr, 1.0])
        tx_hex = ci.rpc(
            "getrawtransaction",
            [
                txid,
            ],
        )
        ci1.rpc_wallet(
            "sendrawtransaction",
            [
                tx_hex,
            ],
        )
        ro = ci1.rpc_wallet_watch(
            "gettransaction",
            [
                txid,
            ],
        )
        assert ro["txid"] == txid
        balances = ci1.rpc_wallet_watch("getbalances")
        watched = balances["mine" if ci1._use_descriptors else "watchonly"]
        assert watched["trusted"] + watched["untrusted_pending"] >= 1.0

    def test_006_getblock_verbosity(self):
        logging.info(
            "---------- Test {} getblock verbosity".format(self.test_coin_from.name)
        )

        best_hash = self.callnoderpc("getbestblockhash")
        block = self.callnoderpc("getblock", [best_hash, 2])
        assert "vin" in block["tx"][0]

    def test_007_hdwallet(self):
        logging.info("---------- Test {} hdwallet".format(self.test_coin_from.name))
        ci = self.swap_clients[0].ci(self.test_coin_from)

        if hasattr(ci, "_use_descriptors") and ci._use_descriptors:
            logging.warning("Skipping test")
            return

        test_wif: str = (
            self.swap_clients[0]
            .ci(self.test_coin_from)
            .encodeKey(bytes.fromhex(test_seed))
        )
        new_wallet_name: str = random.randbytes(10).hex()
        # wallet_name, wallet_name, blank, passphrase, avoid_reuse, descriptors
        self.callnoderpc(
            "createwallet", [new_wallet_name, False, True, "", False, False]
        )
        self.callnoderpc("sethdseed", [True, test_wif], wallet=new_wallet_name)

        wi = self.callnoderpc("getwalletinfo", wallet=new_wallet_name)
        assert wi["hdseedid"] == "3da5c0af91879e8ce97d9a843874601c08688078"

        addr = self.callnoderpc("getnewaddress", wallet=new_wallet_name)
        addr_info = self.callnoderpc(
            "getaddressinfo",
            [
                addr,
            ],
            wallet=new_wallet_name,
        )
        assert addr_info["hdmasterfingerprint"] == "a55b7ea9"
        assert addr_info["hdkeypath"] == "m/0'/0'/0'"
        assert addr == self.expected_addresses["external"]

        addr_change = self.callnoderpc("getrawchangeaddress", wallet=new_wallet_name)
        addr_info = self.callnoderpc(
            "getaddressinfo",
            [
                addr_change,
            ],
            wallet=new_wallet_name,
        )
        assert addr_info["hdmasterfingerprint"] == "a55b7ea9"
        assert addr_info["hdkeypath"] == "m/0'/1'/0'"
        assert addr_change == self.expected_addresses["internal"]

        self.callnoderpc("unloadwallet", [new_wallet_name])

        address_chains = ci.getWalletKeyChains(bytes.fromhex(test_seed))
        for chain in ["external", "internal"]:
            extkey_data = b58decode(address_chains[chain])[4:-4]
            ek = ExtKeyPair()
            ek.decode(extkey_data)
            addr0h = ci.encodeSegwitAddress(
                ci.getPubkeyHash(ek.derive_path("0h").get_pubkey())
            )
            assert addr0h == self.expected_addresses[chain]

        self.swap_clients[0].initialiseWallet(Coins.BTC, raise_errors=True)
        assert self.swap_clients[0].checkWalletSeed(Coins.BTC) is True
        for i in range(1500):
            ci.rpc_wallet("getnewaddress")
        assert self.swap_clients[0].checkWalletSeed(Coins.BTC) is True

        rv = read_json_api(1800, "getcoinseed", {"coin": "XMR"})
        assert (
            rv["address"]
            == "47H7UDLzYEsR28BWttxp59SP1UVSxs4VKDJYSfmz7Wd4Fue5VWuoV9x9eejunwzVSmHWN37gBkaAPNf9VD4bTvwQKsBVWyK"
        )

    def test_008_gettxout(self):
        logging.info("---------- Test {} gettxout".format(self.test_coin_from.name))

        swap_client = self.swap_clients[0]
        ci = swap_client.ci(self.test_coin_from)

        addr_1 = ci.getNewAddress(True, "gettxout test 1")
        txid = ci.rpc_wallet("sendtoaddress", [addr_1, 1.0])
        assert len(txid) == 64

        self.mineBlock()

        unspents = ci.rpc_wallet(
            "listunspent",
            [
                0,
                999999999,
                [
                    addr_1,
                ],
            ],
        )
        assert len(unspents) == 1

        utxo = unspents[0]
        txout = ci.rpc("gettxout", [utxo["txid"], utxo["vout"]])
        if "address" in txout["scriptPubKey"]:
            assert addr_1 == txout["scriptPubKey"]["address"]
        else:
            assert addr_1 in txout["scriptPubKey"]["addresses"]
        # Spend
        addr_2 = ci.getNewAddress(True, "gettxout test 2")
        tx_funded = ci.rpc(
            "createrawtransaction",
            [[{"txid": utxo["txid"], "vout": utxo["vout"]}], {addr_2: 0.99}],
        )
        tx_signed = ci.rpc_wallet(
            "signrawtransactionwithwallet",
            [
                tx_funded,
            ],
        )["hex"]
        ci.rpc(
            "sendrawtransaction",
            [
                tx_signed,
            ],
        )

        # utxo should be unavailable when spent in the mempool
        txout = ci.rpc("gettxout", [utxo["txid"], utxo["vout"]])
        assert txout is None

    def test_009_scantxoutset(self):
        logging.info("---------- Test {} scantxoutset".format(self.test_coin_from.name))
        ci = self.swap_clients[0].ci(self.test_coin_from)

        addr_1 = ci.getNewAddress(True, "scantxoutset test")
        txid = ci.rpc_wallet("sendtoaddress", [addr_1, 1.0])
        assert len(txid) == 64

        self.mineBlock()

        ro = ci.rpc("scantxoutset", ["start", ["addr({})".format(addr_1)]])
        assert len(ro["unspents"]) == 1
        assert ro["unspents"][0]["txid"] == txid

    def test_010_txn_size(self):
        logging.info("---------- Test {} txn_size".format(self.test_coin_from.name))

        swap_clients = self.swap_clients
        ci = swap_clients[0].ci(self.test_coin_from)
        pi = swap_clients[0].pi(SwapTypes.XMR_SWAP)

        amount: int = ci.make_int(random.uniform(0.1, 2.0), r=1)

        # Record unspents before createSCLockTx as the used ones will be locked
        unspents = ci.rpc_wallet("listunspent")
        lockedunspents_before = ci.rpc_wallet("listlockunspent")
        a = ci.getNewRandomKey()
        b = ci.getNewRandomKey()

        A = ci.getPubkey(a)
        B = ci.getPubkey(b)
        lock_tx_script = pi.genScriptLockTxScript(ci, A, B)

        lock_tx = ci.createSCLockTx(amount, lock_tx_script)
        lock_tx = ci.fundSCLockTx(lock_tx, self.test_fee_rate)
        lock_tx = ci.signTxWithWallet(lock_tx)

        # Check that inputs were locked
        lockedunspents = ci.rpc_wallet("listlockunspent")
        assert len(lockedunspents) > len(lockedunspents_before)
        unspents_after = ci.rpc_wallet("listunspent")
        for utxo in unspents_after:
            for locked_utxo in lockedunspents:
                if (
                    locked_utxo["txid"] == utxo["txid"]
                    and locked_utxo["vout"] == utxo["vout"]
                ):
                    raise ValueError("Locked utxo in listunspent")

        tx_decoded = ci.rpc("decoderawtransaction", [lock_tx.hex()])
        txid = tx_decoded["txid"]

        vsize = tx_decoded["vsize"]
        expect_fee_int = round(self.test_fee_rate * vsize / 1000)

        tx_obj = ci.loadTx(lock_tx)
        vsize_from_ci = ci.getTxVSize(tx_obj)
        assert vsize == vsize_from_ci
        tx_no_witness = tx_obj.serialize_without_witness()

        dummy_witness_stack = []
        for txi in tx_obj.vin:
            dummy_witness_stack.append(ci.getP2WPKHDummyWitness())
        witness_bytes_len_est: int = ci.getWitnessStackSerialisedLength(
            dummy_witness_stack
        )
        tx_obj_no_witness = ci.loadTx(tx_no_witness)
        vsize_estimated = ci.getTxVSize(
            tx_obj_no_witness, add_witness_bytes=witness_bytes_len_est
        )
        assert vsize <= vsize_estimated and vsize_estimated - vsize < 4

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
        rv = ci.rpc_wallet("gettransaction", [txid])
        wallet_tx_fee = -ci.make_int(rv["fee"])

        assert wallet_tx_fee == fee_value
        assert wallet_tx_fee == expect_fee_int

        addr_out = ci.getNewAddress(True)
        pkh_out = ci.decodeAddress(addr_out)
        fee_info = {}
        lock_spend_tx = ci.createSCLockSpendTx(
            lock_tx, lock_tx_script, pkh_out, self.test_fee_rate, fee_info=fee_info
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
        lock_spend_tx = ci.setTxSignature(lock_spend_tx, witness_stack)
        tx_decoded = ci.rpc("decoderawtransaction", [lock_spend_tx.hex()])
        vsize_actual: int = tx_decoded["vsize"]

        assert vsize_actual <= vsize_estimated and vsize_estimated - vsize_actual < 4
        assert ci.rpc("sendrawtransaction", [lock_spend_tx.hex()]) == txid

        expect_vsize: int = ci.xmr_swap_a_lock_spend_tx_vsize()
        assert expect_vsize >= vsize_actual
        assert expect_vsize - vsize_actual <= 10

        seq = ci.getExpectedSequence(TxLockTypes.SEQUENCE_LOCK_BLOCKS, 8)
        refund_tx, _, _ = ci.createSCLockRefundTx(
            lock_tx, lock_tx_script, A, B, seq, seq, self.test_fee_rate
        )
        refund_guarded_spend_tx = ci.createSCLockSpendTx(
            lock_tx,
            lock_tx_script,
            pkh_out,
            self.test_fee_rate,
            tx_lock_refund_bytes=refund_tx,
        )
        spend_fee: int = amount - ci.getVoutValue(
            ci.loadTx(refund_guarded_spend_tx).vout[0]
        )
        assert spend_fee == ci.estLockSpendFee(self.test_fee_rate)

        # Test chain b (no-script) lock tx size
        v = ci.getNewRandomKey()
        s = ci.getNewRandomKey()
        S = ci.getPubkey(s)
        lock_tx_b_txid, lock_tx_b_vout = ci.publishBLockTx(
            v, S, amount, self.test_fee_rate
        )

        addr_out = ci.getNewAddress(True)
        lock_tx_b_spend_txid = ci.spendBLockTx(
            lock_tx_b_txid, addr_out, v, s, amount, self.test_fee_rate, 0
        )
        lock_tx_b_spend = ci.getTransaction(lock_tx_b_spend_txid)
        if lock_tx_b_spend is None:
            lock_tx_b_spend = ci.getWalletTransaction(lock_tx_b_spend_txid)
        lock_tx_b_spend_decoded = ci.rpc(
            "decoderawtransaction", [lock_tx_b_spend.hex()]
        )

        expect_vsize: int = ci.xmr_swap_b_lock_spend_tx_vsize()
        assert expect_vsize >= lock_tx_b_spend_decoded["vsize"]
        assert expect_vsize - lock_tx_b_spend_decoded["vsize"] <= 10

    def test_017_lock_spend_not_replaceable(self):
        # The pre-refund tx must not be able to replace a broadcast lock spend tx,
        # alone (RBF rule 3) or paired with the refund spend tx (package RBF)
        logging.info(
            "---------- Test {} lock spend tx not replaceable".format(
                self.test_coin_from.name
            )
        )
        if self.test_coin_from not in (Coins.BTC, Coins.NORTH):
            return  # submitpackage

        swap_clients = self.swap_clients
        ci = swap_clients[0].ci(self.test_coin_from)
        pi = swap_clients[0].pi(SwapTypes.XMR_SWAP)

        amount: int = ci.make_int(random.uniform(0.1, 2.0), r=1)
        a = ci.getNewRandomKey()
        b = ci.getNewRandomKey()
        A = ci.getPubkey(a)
        B = ci.getPubkey(b)
        lock_tx_script = pi.genScriptLockTxScript(ci, A, B)

        lock_tx = ci.createSCLockTx(amount, lock_tx_script)
        lock_tx = ci.fundSCLockTx(lock_tx, self.test_fee_rate)
        lock_tx = ci.signTxWithWallet(lock_tx)

        lock_value: int = 8
        seq = ci.getExpectedSequence(TxLockTypes.SEQUENCE_LOCK_BLOCKS, lock_value)
        refund_tx, refund_script, refund_value = ci.createSCLockRefundTx(
            lock_tx, lock_tx_script, A, B, seq, seq, self.test_fee_rate
        )

        addr_out = ci.getNewAddress(True)
        pkh_out = ci.decodeAddress(addr_out)
        refund_spend_tx = ci.createSCLockRefundSpendTx(
            refund_tx, refund_script, pkh_out, self.test_fee_rate
        )
        lock_spend_tx = ci.createSCLockSpendTx(
            lock_tx,
            lock_tx_script,
            pkh_out,
            self.test_fee_rate,
            tx_lock_refund_bytes=refund_tx,
        )

        refund_fee: int = amount - refund_value
        spend_fee: int = amount - ci.loadTx(lock_spend_tx).vout[0].nValue
        logging.info(
            f"Lock refund tx fee: {refund_fee}, lock spend tx fee: {spend_fee}"
        )
        assert spend_fee == refund_fee + ADAPTOR_SIG_LOCK_SPEND_FEE_BUFFER

        def sign_2of2(tx, script, prevout_value, branch=None):
            witness_stack = [
                b"",
                ci.signTx(a, tx, 0, script, prevout_value),
                ci.signTx(b, tx, 0, script, prevout_value),
            ]
            if branch is not None:
                witness_stack.append(branch)
            witness_stack.append(script)
            return ci.setTxSignature(tx, witness_stack)

        lock_spend_tx = sign_2of2(lock_spend_tx, lock_tx_script, amount)
        refund_tx = sign_2of2(refund_tx, lock_tx_script, amount)
        refund_spend_tx = sign_2of2(
            refund_spend_tx, refund_script, refund_value, bytes((1,))
        )

        mining_addr: str = self.getMiningAddr()
        self.pauseMining()
        try:
            ci.rpc("sendrawtransaction", [lock_tx.hex()])
            # Confirm the lock tx and mature the pre-refund tx's csv
            self.callnoderpc("generatetoaddress", [lock_value + 2, mining_addr])

            # The follower claims, the lock spend tx is now in the mempool
            ci.rpc("sendrawtransaction", [lock_spend_tx.hex()])

            # Alone the pre-refund tx pays less than the lock spend tx, rbf rule 3
            try:
                ci.rpc("sendrawtransaction", [refund_tx.hex()])
            except Exception as e:
                logging.info(f"Lock refund tx alone rejected: {e}")
                assert "insufficient fee" in str(e)
            else:
                assert False, "Should fail"

            # Together they would pay more, but the refund spend tx's csv keeps it out
            # of the mempool until the lock refund tx has confirmed, so the pair can
            # never be submitted as a package
            tx_errors = []
            try:
                rv = ci.rpc(
                    "submitpackage",
                    [[refund_tx.hex(), refund_spend_tx.hex()]],
                )
                package_msg = rv["package_msg"]
                # Per tx failures are reported in tx-results, not package_msg
                for tx_result in rv.get("tx-results", {}).values():
                    if "error" in tx_result:
                        tx_errors.append(tx_result["error"])
            except Exception as e:
                package_msg = str(e)
            assert package_msg != "success", package_msg
            reasons: str = " ".join([package_msg] + tx_errors)
            logging.info(f"Lock refund tx package rejected: {reasons}")
            assert "non-BIP68-final" in reasons or "feerate diagram" in reasons, reasons

            # The lock spend tx is still the one in the mempool
            assert ci.getTxid(lock_spend_tx).hex() in ci.rpc("getrawmempool")
        finally:
            self.continueMining()

    def test_011_p2sh(self):
        # Not used in bsx for native-segwit coins
        logging.info("---------- Test {} p2sh".format(self.test_coin_from.name))

        ci = self.swap_clients[0].ci(self.test_coin_from)

        script = CScript(
            [
                2,
                2,
                OP_EQUAL,
            ]
        )

        script_dest = ci.get_p2sh_script_pubkey(script)
        tx = CTransaction()
        tx.nVersion = ci.txVersion()
        tx.vout.append(ci.txoType()(ci.make_int(1.1), script_dest))
        tx_hex = tx.serialize().hex()
        tx_funded = ci.rpc_wallet("fundrawtransaction", [tx_hex])
        utxo_pos = 0 if tx_funded["changepos"] == 1 else 1
        tx_signed = ci.rpc_wallet(
            "signrawtransactionwithwallet",
            [
                tx_funded["hex"],
            ],
        )["hex"]
        txid = ci.rpc(
            "sendrawtransaction",
            [
                tx_signed,
            ],
        )

        addr_out = ci.rpc_wallet("getnewaddress", ["csv test", "bech32"])
        pkh = ci.decodeSegwitAddress(addr_out)
        script_out = ci.getScriptForPubkeyHash(pkh)

        # Double check output type
        prev_tx = ci.rpc(
            "decoderawtransaction",
            [
                tx_signed,
            ],
        )
        assert prev_tx["vout"][utxo_pos]["scriptPubKey"]["type"] == "scripthash"

        tx_spend = CTransaction()
        tx_spend.nVersion = ci.txVersion()
        tx_spend.vin.append(
            CTxIn(
                COutPoint(int(txid, 16), utxo_pos),
                scriptSig=CScript(
                    [
                        script,
                    ]
                ),
            )
        )
        tx_spend.vout.append(ci.txoType()(ci.make_int(1.0999), script_out))
        tx_spend_hex = tx_spend.serialize().hex()

        txid = ci.rpc(
            "sendrawtransaction",
            [
                tx_spend_hex,
            ],
        )
        self.mineBlock(1)
        ro = ci.rpc_wallet(
            "listreceivedbyaddress",
            [
                0,
            ],
        )
        sum_addr = 0
        for entry in ro:
            if entry["address"] == addr_out:
                sum_addr += entry["amount"]
        assert sum_addr == 1.0999

        # Ensure tx was mined
        tx_wallet = ci.rpc_wallet(
            "gettransaction",
            [
                txid,
            ],
        )
        assert len(tx_wallet["blockhash"]) == 64

    def test_012_p2sh_p2wsh(self):
        # Not used in bsx for native-segwit coins
        logging.info("---------- Test {} p2sh-p2wsh".format(self.test_coin_from.name))

        ci = self.swap_clients[0].ci(self.test_coin_from)

        script = CScript(
            [
                2,
                2,
                OP_EQUAL,
            ]
        )

        script_dest = ci.getP2SHP2WSHDest(script)
        tx = CTransaction()
        tx.nVersion = ci.txVersion()
        tx.vout.append(ci.txoType()(ci.make_int(1.1), script_dest))
        tx_hex = tx.serialize().hex()
        tx_funded = ci.rpc_wallet("fundrawtransaction", [tx_hex])
        utxo_pos = 0 if tx_funded["changepos"] == 1 else 1
        tx_signed = ci.rpc_wallet(
            "signrawtransactionwithwallet",
            [
                tx_funded["hex"],
            ],
        )["hex"]
        txid = ci.rpc(
            "sendrawtransaction",
            [
                tx_signed,
            ],
        )

        addr_out = ci.rpc_wallet("getnewaddress", ["csv test", "bech32"])
        pkh = ci.decodeSegwitAddress(addr_out)
        script_out = ci.getScriptForPubkeyHash(pkh)

        # Double check output type
        prev_tx = ci.rpc(
            "decoderawtransaction",
            [
                tx_signed,
            ],
        )
        assert prev_tx["vout"][utxo_pos]["scriptPubKey"]["type"] == "scripthash"

        tx_spend = CTransaction()
        tx_spend.nVersion = ci.txVersion()
        tx_spend.vin.append(
            CTxIn(
                COutPoint(int(txid, 16), utxo_pos),
                scriptSig=ci.getP2SHP2WSHScriptSig(script),
            )
        )
        tx_spend.vout.append(ci.txoType()(ci.make_int(1.0999), script_out))
        tx_spend.wit.vtxinwit.append(CTxInWitness())
        tx_spend.wit.vtxinwit[0].scriptWitness.stack = [
            script,
        ]
        tx_spend_hex = tx_spend.serialize().hex()

        txid = ci.rpc(
            "sendrawtransaction",
            [
                tx_spend_hex,
            ],
        )
        self.mineBlock(1)
        ro = ci.rpc_wallet(
            "listreceivedbyaddress",
            [
                0,
            ],
        )
        sum_addr = 0
        for entry in ro:
            if entry["address"] == addr_out:
                sum_addr += entry["amount"]
        assert sum_addr == 1.0999

        # Ensure tx was mined
        tx_wallet = ci.rpc_wallet(
            "gettransaction",
            [
                txid,
            ],
        )
        assert len(tx_wallet["blockhash"]) == 64

    def test_013_descriptor_wallet(self):
        logging.info(f"---------- Test {self.test_coin_from.name} descriptor wallet")

        ci = self.swap_clients[0].ci(self.test_coin_from)

        ek = ExtKeyPair()
        ek.set_seed(bytes.fromhex(test_seed))
        ek_encoded: str = ci.encode_secret_extkey(ek.encode_v())
        new_wallet_name = "descriptors_" + random.randbytes(10).hex()
        new_watch_wallet_name = "watch_descriptors_" + random.randbytes(10).hex()
        # wallet_name, disable_private_keys, blank, passphrase, avoid_reuse, descriptors
        ci.rpc("createwallet", [new_wallet_name, False, True, "", False, True])
        ci.rpc("createwallet", [new_watch_wallet_name, True, True, "", False, True])

        desc_external = descsum_create(f"wpkh({ek_encoded}/0h/0h/*h)")
        desc_internal = descsum_create(f"wpkh({ek_encoded}/0h/1h/*h)")
        self.callnoderpc(
            "importdescriptors",
            [
                [
                    {
                        "desc": desc_external,
                        "timestamp": "now",
                        "active": True,
                        "range": [0, 10],
                        "next_index": 0,
                    },
                    {
                        "desc": desc_internal,
                        "timestamp": "now",
                        "active": True,
                        "internal": True,
                    },
                ],
            ],
            wallet=new_wallet_name,
        )

        addr = self.callnoderpc(
            "getnewaddress", ["test descriptors"], wallet=new_wallet_name
        )
        addr_info = self.callnoderpc(
            "getaddressinfo",
            [
                addr,
            ],
            wallet=new_wallet_name,
        )
        assert addr_info["hdmasterfingerprint"] == "a55b7ea9"
        assert addr_info["hdkeypath"] == "m/0h/0h/0h"
        if self.test_coin_from == Coins.BTC:
            assert addr == self.expected_addresses["external"]
        else:
            addr_decoded = ci.decodeAddress(addr)
            expected_decoded = bytes(
                segwit_addr.decode_segwit_address(
                    "bcrt", self.expected_addresses["external"]
                )[1]
            )
            assert addr_decoded == expected_decoded

        addr_change = self.callnoderpc("getrawchangeaddress", wallet=new_wallet_name)
        addr_info = self.callnoderpc(
            "getaddressinfo",
            [
                addr_change,
            ],
            wallet=new_wallet_name,
        )
        assert addr_info["hdmasterfingerprint"] == "a55b7ea9"
        # Node 0's wallet shares this seed and may have used the first change keys
        assert addr_info["hdkeypath"].startswith("m/0h/1h/")

        addr_change_0h: str = ci.encodeSegwitAddress(
            bytes(
                segwit_addr.decode_segwit_address(
                    "bcrt", self.expected_addresses["internal"]
                )[1]
            )
        )
        addr_info = self.callnoderpc(
            "getaddressinfo",
            [
                addr_change_0h,
            ],
            wallet=new_wallet_name,
        )
        assert addr_info["ismine"] is True
        assert addr_info["hdmasterfingerprint"] == "a55b7ea9"
        assert addr_info["hdkeypath"] == "m/0h/1h/0h"

        if not ci.canExportToElectrum():
            address_chains = ci.getWalletKeyChains(bytes.fromhex(test_seed))
            for chain in ["external", "internal"]:
                extkey_data = b58decode(address_chains[chain])[4:-4]
                ek = ExtKeyPair()
                ek.decode(extkey_data)
                addr0h = ci.encodeSegwitAddress(
                    ci.getPubkeyHash(ek.derive_path("0h").get_pubkey())
                )
                if self.test_coin_from == Coins.BTC:
                    assert addr0h == self.expected_addresses[chain]
                else:
                    pass
                    # TODO: derive expected keys

        desc_watch = descsum_create(f"addr({addr})")
        self.callnoderpc(
            "importdescriptors",
            [
                [
                    {"desc": desc_watch, "timestamp": "now", "active": False},
                ],
            ],
            wallet=new_watch_wallet_name,
        )
        ci.rpc_wallet("sendtoaddress", [addr, 1])
        found: bool = False
        for i in range(10):
            txn_list = self.callnoderpc(
                "listtransactions", ["*", 100, 0, True], wallet=new_watch_wallet_name
            )
            test_delay_event.wait(1)
            if len(txn_list) > 0:
                found = True
                break
        assert found

        # Test that addresses can be generated beyond range in listdescriptors
        for i in range(2000):
            self.callnoderpc(
                "getnewaddress",
                [
                    f"t{i}",
                ],
                wallet=new_wallet_name,
            )

        # https://github.com/bitcoin/bitcoin/issues/10542
        # https://github.com/bitcoin/bitcoin/issues/26046
        sign_for_address: str = self.callnoderpc(
            "getnewaddress",
            [
                "sign address",
            ],
            wallet=new_wallet_name,
        )
        priv_keys = self.callnoderpc("listdescriptors", [True], wallet=new_wallet_name)
        addr_info = self.callnoderpc(
            "getaddressinfo", [sign_for_address], wallet=new_wallet_name
        )
        hdkeypath = addr_info["hdkeypath"]

        sign_for_address_key = None
        for descriptor in priv_keys["descriptors"]:
            if descriptor["active"] is False or descriptor["internal"] is True:
                continue
            desc = descriptor["desc"]
            assert desc.startswith("wpkh(")
            ext_key = desc[5:].split(")")[0].split("/", 1)[0]
            ext_key_data = decodeAddress(ext_key)[4:]
            ci_part = self.swap_clients[0].ci(Coins.PART)
            ext_key_data_part = ci_part.encode_secret_extkey(ext_key_data)
            rv = ci_part.rpc_wallet("extkey", ["info", ext_key_data_part, hdkeypath])
            extkey_derived = rv["key_info"]["result"]
            ext_key_data = decodeAddress(extkey_derived)[4:]
            ek = ExtKeyPair()
            ek.decode(ext_key_data)
            addr = ci.encodeSegwitAddress(ci.getAddressHashFromKey(ek._key))
            assert addr == sign_for_address
            sign_for_address_key = ci.encodeKey(ek._key)
            break
        assert sign_for_address_key is not None
        sign_message: str = "Would be better if dumpprivkey or signmessage worked"
        sig = self.callnoderpc(
            "signmessagewithprivkey",
            [sign_for_address_key, sign_message],
            wallet=new_wallet_name,
        )
        assert ci.verifyMessage(sign_for_address, sign_message, sig)

        self.callnoderpc("unloadwallet", [new_wallet_name])
        self.callnoderpc("unloadwallet", [new_watch_wallet_name])

    def test_014_encrypt_existing_wallet(self):
        logging.info(
            f"---------- Test {self.test_coin_from.name} encrypt existing wallet"
        )

        ci = self.swap_clients[0].ci(self.test_coin_from)
        wallet_name = "encrypt_existing_wallet"

        ci.createWallet(wallet_name)
        ci.setActiveWallet(wallet_name)
        chain_client_settings = self.swap_clients[0].getChainClientSettings(
            self.test_coin_from
        )
        try:
            chain_client_settings["manage_daemon"] = True
            ci.initialiseWallet(ci.getNewRandomKey())

            original_seed_id = ci.getWalletSeedID()

            addr1 = ci.getNewAddress(True)
            addr1_info = ci.rpc_wallet(
                "getaddressinfo",
                [
                    addr1,
                ],
            )

            addr_int1 = ci.rpc_wallet("getrawchangeaddress")
            addr_int1_info = ci.rpc_wallet(
                "getaddressinfo",
                [
                    addr_int1,
                ],
            )

            ci.encryptWallet("test.123")

            after_seed_id = ci.getWalletSeedID()

            addr2 = ci.getNewAddress(True)
            addr2_info = ci.rpc_wallet(
                "getaddressinfo",
                [
                    addr2,
                ],
            )

            addr_int2 = ci.rpc_wallet("getrawchangeaddress")
            addr_int2_info = ci.rpc_wallet(
                "getaddressinfo",
                [
                    addr_int2,
                ],
            )

            key_id_field: str = (
                "hdmasterkeyid"
                if "hdmasterkeyid" in addr1_info
                else "hdmasterfingerprint"
            )
            assert addr1_info[key_id_field] == addr2_info[key_id_field]
            assert addr_int1_info[key_id_field] == addr_int2_info[key_id_field]
            assert addr1_info[key_id_field] == addr_int1_info[key_id_field]
            assert original_seed_id == after_seed_id
        finally:
            ci.setActiveWallet("bsx_wallet")
            chain_client_settings["manage_daemon"] = False

    def test_015_changetype(self):
        logging.info(f"---------- Test {self.test_coin_from.name} changetype")
        ci = self.swap_clients[0].ci(self.test_coin_from)
        if hasattr(ci, "_use_descriptors") and ci._use_descriptors:
            logging.warning("Skipping test")
            return

        addr_p2sh = ci.rpc_wallet(
            "getnewaddress", ["test_015_changetype", "p2sh-segwit"]
        )
        txid = ci.rpc_wallet("sendtoaddress", [addr_p2sh, 1])

        tx_hex = ci.rpc_wallet("gettransaction", [txid])["hex"]
        tx = ci.rpc_wallet("decoderawtransaction", [tx_hex])
        change_vout: int = -1
        for vout in tx["vout"]:
            if "address" in vout["scriptPubKey"]:
                if vout["scriptPubKey"]["address"] == addr_p2sh:
                    continue
            else:
                if addr_p2sh in vout["scriptPubKey"]["addresses"]:
                    continue
            change_vout = vout["n"]
            assert vout["scriptPubKey"]["type"] == "witness_v0_keyhash"
        assert change_vout > -1
        ci.rpc_wallet("sendtoaddress", [addr_p2sh, 2])
        ci.rpc_wallet("sendtoaddress", [addr_p2sh, 3])

        txid = ci.combine_non_segwit_prevouts()
        tx_hex = ci.rpc_wallet("gettransaction", [txid])["hex"]
        tx = ci.rpc_wallet("decoderawtransaction", [tx_hex])

        assert len(tx["vin"]) == 3
        for vin in tx["vin"]:
            assert len(vin["scriptSig"]["hex"]) > 0
        for vout in tx["vout"]:
            assert vout["scriptPubKey"]["type"] == "witness_v0_keyhash"

    def test_016_gettransaction(self):
        logging.info(f"---------- Test {self.test_coin_from.name} gettransaction")

        # Check that gettransaction finds txns in the mempool

        ci0 = self.swap_clients[0].ci(self.test_coin_from)
        ci1 = self.swap_clients[1].ci(self.test_coin_from)
        pi = self.swap_clients[0].pi(SwapTypes.XMR_SWAP)

        networkinfo: str = ci1.rpc("getnetworkinfo")
        core_version = networkinfo["version"]
        logging.info(f"core_version {core_version}")

        A = ci0.getPubkey(ci0.getNewRandomKey())
        B = ci0.getPubkey(ci0.getNewRandomKey())
        lock_tx_script = pi.genScriptLockTxScript(ci0, A, B)

        lock_tx = ci0.createSCLockTx(ci0.make_int(1.16), lock_tx_script)
        lock_tx = ci0.fundSCLockTx(lock_tx, self.test_fee_rate)
        lock_tx = ci0.signTxWithWallet(lock_tx)
        script_addr: str = ci0.encodeScriptDest(ci0.getScriptDest(lock_tx_script))

        ci1.importWatchOnlyAddress(script_addr, "")

        try:
            mining_address: str = self.getMiningAddr()
            self.pauseMining()
            txid_hex: str = ci0.rpc("sendrawtransaction", [lock_tx.hex()])
            found_mempool: bool = False
            for i in range(16):
                try:
                    _ = ci1.rpc("getmempoolentry", [txid_hex])
                    found_mempool = True
                    break
                except Exception as e:
                    if "Transaction not in mempool" not in str(e):
                        raise
                test_delay_event.wait(1)
            assert found_mempool is True
            # ci1.rpc_wallet_watch("importaddress", [script_addr])
            # Importing after the tx is in the mempool works for BTC 290300, not for LTC 210505
            test_delay_event.wait(1)

            include_watchonly: bool = True
            txinfo = ci1.rpc_wallet_watch(
                "gettransaction", [txid_hex, include_watchonly]
            )
            assert txinfo["confirmations"] == 0
            assert txinfo["txid"] == txid_hex

            ci0.rpc_wallet("generatetoaddress", [1, mining_address])
            found_mined: bool = False
            for i in range(16):
                txinfo = ci1.rpc_wallet_watch("gettransaction", [txid_hex])
                if txinfo["confirmations"] > 0:
                    found_mined = True
                    break
                test_delay_event.wait(1)
            assert found_mined is True
        finally:
            self.continueMining()

    def test_01_0_lock_bad_prevouts(self):
        logging.info(f"---------- Test {self.test_coin_from.name} lock_bad_prevouts")
        # Lock non segwit prevouts created in earlier tests
        for i in range(2):
            ci = self.swap_clients[i].ci(self.test_coin_from)
            if hasattr(ci, "lockNonSegwitPrevouts"):
                ci.lockNonSegwitPrevouts()

    def test_01_a_full_swap(self):
        if not self.has_segwit:
            return
        self.do_test_01_full_swap(self.test_coin_from, Coins.XMR)

    def test_01_b_full_swap_reverse(self):
        if not self.has_segwit:
            return
        self.prepare_balance(Coins.XMR, 100.0, 1800, 1801)
        self.do_test_01_full_swap(Coins.XMR, self.test_coin_from)

    def test_01_e_dropped_lock_spend(self):
        if not self.has_segwit:
            return
        coin_from = self.test_coin_from
        logging.info(
            f"---------- Test {coin_from.name} to XMR, follower lock spend dropped once"
        )
        swap_clients = self.swap_clients
        ci_from = swap_clients[0].ci(coin_from)
        ci_to = swap_clients[0].ci(Coins.XMR)

        amt_swap = ci_from.make_int(random.uniform(0.1, 2.0), r=1)
        rate_swap = ci_to.make_int(random.uniform(0.2, 20.0), r=1)
        offer_id = swap_clients[0].postOffer(
            coin_from,
            Coins.XMR,
            amt_swap,
            rate_swap,
            amt_swap,
            SwapTypes.XMR_SWAP,
            auto_accept_bids=True,
        )
        wait_for_offer(test_delay_event, swap_clients[1], offer_id)
        bid_id = swap_clients[1].postXmrBid(offer_id, amt_swap)
        swap_clients[1].setBidDebugInd(bid_id, DebugTypes.SKIP_FIRST_REDEEM_BROADCAST)

        rebroadcast_seconds = swap_clients[1]._redeem_rebroadcast_seconds
        ci1_from_settings = swap_clients[1].getChainClientSettings(coin_from)
        old_override_feerate1 = ci1_from_settings.get("override_feerate", None)
        try:
            swap_clients[1]._redeem_rebroadcast_seconds = 10
            wait_for_event(
                test_delay_event,
                swap_clients[1],
                Concepts.BID,
                bid_id,
                EventLogTypes.DEBUG_TWEAK_APPLIED,
                wait_for=180,
            )
            # The redeem is presigned, raise the fee estimate before its rebroadcast
            ci1_from_settings["override_feerate"] = 0.002
            if coin_from == Coins.BTC:
                wait_for_event(
                    test_delay_event,
                    swap_clients[1],
                    Concepts.BID,
                    bid_id,
                    EventLogTypes.TX_CPFP_BUMPED,
                    wait_for=60,
                )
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
                wait_for=60,
            )
        finally:
            swap_clients[1]._redeem_rebroadcast_seconds = rebroadcast_seconds
            ci1_from_settings["override_feerate"] = old_override_feerate1

    def test_01_c_full_swap_to_part(self):
        if not self.has_segwit:
            return
        self.do_test_01_full_swap(self.test_coin_from, Coins.PART)

    def test_01_d_full_swap_from_part(self):
        self.do_test_01_full_swap(Coins.PART, self.test_coin_from)

    def test_02_a_leader_recover_a_lock_tx(self):
        if not self.has_segwit:
            return
        self.do_test_02_leader_recover_a_lock_tx(self.test_coin_from, Coins.XMR)

    def test_02_b_leader_recover_a_lock_tx_reverse(self):
        if not self.has_segwit:
            return
        # Reversed, so the bidder funds the bid in coin_from
        self.prepare_balance(self.test_coin_from, 100.0, 1801, 1800)
        self.prepare_balance(Coins.XMR, 100.0, 1800, 1801)
        self.do_test_02_leader_recover_a_lock_tx(Coins.XMR, self.test_coin_from)

    def test_02_c_leader_recover_a_lock_tx_to_part(self):
        if not self.has_segwit:
            return
        self.do_test_02_leader_recover_a_lock_tx(self.test_coin_from, Coins.PART)

    def test_02_leader_recover_a_lock_tx_from_part(self):
        self.prepare_balance(self.test_coin_from, 100.0, 1801, 1800)
        self.do_test_02_leader_recover_a_lock_tx(Coins.PART, self.test_coin_from)

    def test_02_e_leader_confirm_refund_before_spend(self):
        if not self.has_segwit:
            return
        if self.test_coin_from not in (Coins.BTC, Coins.NORTH):
            return
        self.do_test_02b_leader_confirm_refund_before_spend(
            self.test_coin_from, Coins.XMR
        )

    def test_03_a_follower_recover_a_lock_tx(self):
        if not self.has_segwit:
            return
        self.do_test_03_follower_recover_a_lock_tx(self.test_coin_from, Coins.XMR)

    def test_03_b_follower_recover_a_lock_tx_reverse(self):
        if not self.has_segwit:
            return
        self.prepare_balance(Coins.XMR, 100.0, 1800, 1801)
        self.do_test_03_follower_recover_a_lock_tx(Coins.XMR, self.test_coin_from)

    def test_03_c_follower_recover_a_lock_tx_to_part(self):
        if not self.has_segwit:
            return
        self.do_test_03_follower_recover_a_lock_tx(self.test_coin_from, Coins.PART)

    def test_03_d_follower_recover_a_lock_tx_from_part(self):
        self.do_test_03_follower_recover_a_lock_tx(Coins.PART, self.test_coin_from)

    def test_03_g_follower_recover_a_lock_tx_invalid_mercy(self):
        if not self.has_segwit:
            return
        self.do_test_03_follower_recover_a_lock_tx(
            self.test_coin_from, Coins.XMR, with_mercy=True, invalid_mercy=True
        )

    def test_03_e_follower_recover_a_lock_tx_mercy_release(self):
        if not self.has_segwit:
            return
        self.do_test_03_follower_recover_a_lock_tx(
            self.test_coin_from, Coins.XMR, with_mercy=True
        )

    def test_03_f_follower_recover_a_lock_tx_mercy_release_reverse(self):
        if not self.has_segwit:
            return
        self.prepare_balance(Coins.XMR, 100.0, 1800, 1801)
        self.prepare_balance(self.test_coin_from, 100.0, 1801, 1800)
        self.do_test_03_follower_recover_a_lock_tx(
            Coins.XMR, self.test_coin_from, with_mercy=True
        )

    def test_03_h_follower_sweeps_stranded_swipe_payout(self):
        if not self.has_segwit:
            return
        self.do_test_03_follower_recover_a_lock_tx(
            self.test_coin_from, Coins.XMR, stranded_payout=True
        )

    def test_04_a_follower_recover_b_lock_tx(self):
        if not self.has_segwit:
            return
        self.do_test_04_follower_recover_b_lock_tx(self.test_coin_from, Coins.XMR)

    def test_04_b_follower_recover_b_lock_tx_reverse(self):
        if not self.has_segwit:
            return
        self.prepare_balance(Coins.XMR, 100.0, 1800, 1801)
        self.do_test_04_follower_recover_b_lock_tx(Coins.XMR, self.test_coin_from)

    def test_04_c_follower_recover_b_lock_tx_to_part(self):
        if not self.has_segwit:
            return
        self.do_test_04_follower_recover_b_lock_tx(self.test_coin_from, Coins.PART)

    def test_04_d_follower_recover_b_lock_tx_from_part(self):
        self.do_test_04_follower_recover_b_lock_tx(Coins.PART, self.test_coin_from)

    def test_05_self_bid(self):
        if not self.has_segwit:
            return
        self.do_test_05_self_bid(self.test_coin_from, Coins.XMR)

    def test_05_self_bid_to_part(self):
        if not self.has_segwit:
            return
        self.do_test_05_self_bid(self.test_coin_from, Coins.PART)

    def test_05_self_bid_from_part(self):
        if not self.has_segwit:
            return
        self.do_test_05_self_bid(Coins.PART, self.test_coin_from)

    def test_05_self_bid_rev(self):
        if not self.has_segwit:
            return
        self.do_test_05_self_bid(Coins.XMR, self.test_coin_from)

    def test_20_multi_offer_batched_xmr(self):
        if not self.has_segwit:
            return
        self.do_test_20_multi_offer_batched(self.test_coin_from, Coins.XMR)

    def test_20_multi_offer_batched_btc(self):
        if not self.has_segwit:
            return
        # Follower is a script coin, so the batched coin B lock is a single
        # pay-to-many transaction rather than a Monero transfer.
        self.do_test_20_multi_offer_batched(Coins.PART, self.test_coin_from)

    def test_21_multi_offer_straggler_drop_xmr(self):
        if not self.has_segwit:
            return
        self.do_test_21_multi_offer_straggler_drop(self.test_coin_from, Coins.XMR)

    def test_22_reverse_self_bid_batch(self):
        if not self.has_segwit:
            return
        # XMR as coin_from makes this a reverse bid: the bidder leads.
        self.do_test_22_reverse_self_bid_batch(Coins.XMR, self.test_coin_from)

    def test_23_leader_plan_single_utxo(self):
        if not self.has_segwit:
            return
        self.do_test_23_leader_plan_single_utxo(Coins.XMR, self.test_coin_from)

    def test_24_leader_plan_per_leg_outputs(self):
        if not self.has_segwit:
            return
        self.do_test_24_leader_plan_per_leg_outputs(Coins.XMR, self.test_coin_from)

    def test_27_partial_inflight_lock_reuse_xmr(self):
        if not self.has_segwit:
            return
        self.do_test_27_partial_inflight_lock_reuse(self.test_coin_from, Coins.XMR)

    def test_25_secret_hash_plan(self):
        if not self.has_segwit:
            return
        # strict_swap_type is off in regtest, so this pair can be secret hash.
        self.do_test_25_secret_hash_plan(Coins.PART, self.test_coin_from)

    def test_27_secret_hash_straggler(self):
        if not self.has_segwit:
            return
        self.do_test_27_secret_hash_straggler(Coins.PART, self.test_coin_from)

    def test_06_preselect_inputs(self):
        tla_from: str = self.test_coin_from.name
        logging.info(f"---------- Test {tla_from} Preselected inputs")
        swap_clients = self.swap_clients

        self.prepare_balance(self.test_coin_from, 100.0, 1802, 1800)

        js_w2 = read_json_api(1802, "wallets")
        assert float(js_w2[tla_from]["balance"]) >= 100.0

        js_w2 = read_json_api(1802, "wallets")
        post_json = {
            "value": float(js_w2[tla_from]["balance"]),
            "address": read_json_api(
                1802, "wallets/{}/nextdepositaddr".format(tla_from.lower()), {}
            ),
            "subfee": True,
        }
        json_rv = read_json_api(
            1802, "wallets/{}/withdraw".format(tla_from.lower()), post_json
        )
        wait_for_balance(
            test_delay_event,
            "http://127.0.0.1:1802/json/wallets/{}".format(tla_from.lower()),
            "balance",
            10.0,
        )
        assert len(json_rv["txid"]) == 64

        # Create prefunded ITX
        ci = swap_clients[2].ci(self.test_coin_from)
        ci_to = swap_clients[2].ci(Coins.XMR)
        pi = swap_clients[2].pi(SwapTypes.XMR_SWAP)
        js_w2 = read_json_api(1802, "wallets")
        swap_value = ci.make_int(js_w2[tla_from]["balance"])
        assert swap_value > ci.make_int(95)

        itx = pi.getFundedInitiateTxTemplate(ci, swap_value, True)
        itx_decoded = ci.describeTx(itx.hex())
        n = pi.findMockVout(ci, itx_decoded)
        value_after_subfee = ci.make_int(itx_decoded["vout"][n]["value"])
        assert value_after_subfee < swap_value
        swap_value = value_after_subfee
        wait_for_unspent(test_delay_event, ci, swap_value)

        extra_options = {"prefunded_itx": itx}
        rate_swap = ci_to.make_int(random.uniform(0.2, 20.0), r=1)
        offer_id = swap_clients[2].postOffer(
            self.test_coin_from,
            Coins.XMR,
            swap_value,
            rate_swap,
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
            wait_for=120,
        )
        wait_for_bid(
            test_delay_event,
            swap_clients[1],
            bid_id,
            BidStates.SWAP_COMPLETED,
            sent=True,
            wait_for=120,
        )

        # Verify expected inputs were used
        bid, _, _, _, _ = swap_clients[2].getXmrBidAndOffer(bid_id)
        assert bid.xmr_a_lock_tx
        wtx = ci.rpc_wallet(
            "gettransaction",
            [
                bid.xmr_a_lock_tx.txid.hex(),
            ],
        )
        itx_after = ci.describeTx(wtx["hex"])
        assert len(itx_after["vin"]) == len(itx_decoded["vin"])
        for i, txin in enumerate(itx_decoded["vin"]):
            txin_after = itx_after["vin"][i]
            assert txin["txid"] == txin_after["txid"]
            assert txin["vout"] == txin_after["vout"]

    def test_06_b_preselect_bid_inputs(self):
        coin_from, coin_to = (Coins.PART, self.test_coin_from)
        logging.info(
            f"---------- Test {coin_from.name} to {coin_to.name} Preselected bid inputs"
        )

        id_offerer, id_bidder = (1, 0)
        swap_clients = self.swap_clients
        ci_from = swap_clients[id_offerer].ci(coin_from)
        ci_to = swap_clients[id_bidder].ci(coin_to)

        amt_swap: int = ci_from.make_int(random.uniform(0.1, 2.0), r=1)
        min_swap: int = ci_from.make_int(0.0001)
        rate_swap: int = ci_to.make_int(random.uniform(0.2, 20.0), r=1)

        extra_options = {
            "amount_negotiable": True,
            "automation_id": 1,
        }
        offer_id = swap_clients[id_offerer].postOffer(
            coin_from,
            coin_to,
            amt_swap,
            rate_swap,
            min_swap,
            SwapTypes.XMR_SWAP,
            extra_options=extra_options,
        )

        wait_for_offer(test_delay_event, swap_clients[id_bidder], offer_id)
        offer = swap_clients[id_bidder].getOffer(offer_id)

        amount_to = (offer.amount_from * offer.rate) // ci_from.COIN()
        prefunded_tx_data = swap_clients[id_bidder].createSubfeeBidTx(
            offer_id, amount_to, offer.rate
        )
        ptx_decoded = ci_to.describeTx(prefunded_tx_data["bid_tx"].hex())
        ci_to.rpc_wallet("lockunspent", [False, ptx_decoded["vin"]])

        bid_tx = prefunded_tx_data["bid_tx"]
        amount_from = prefunded_tx_data["amount_from"]

        extra_options = {"prefunded_tx": bid_tx}
        bid_id = swap_clients[id_bidder].postBid(
            offer_id, amount_from, extra_options=extra_options
        )

        wait_for_bid(
            test_delay_event,
            swap_clients[id_offerer],
            bid_id,
            BidStates.SWAP_COMPLETED,
            wait_for=120,
        )
        wait_for_bid(
            test_delay_event,
            swap_clients[id_bidder],
            bid_id,
            BidStates.SWAP_COMPLETED,
            sent=True,
            wait_for=120,
        )

        # Verify expected inputs were used
        bid, _, _, _, _ = swap_clients[id_bidder].getXmrBidAndOffer(bid_id)
        assert bid.xmr_b_lock_tx
        wtx = ci_to.rpc_wallet(
            "gettransaction",
            [
                bid.xmr_b_lock_tx.txid.hex(),
            ],
        )
        ptx_after = ci_to.describeTx(wtx["hex"])
        assert len(ptx_after["vin"]) == len(ptx_decoded["vin"])
        for i, txin in enumerate(ptx_decoded["vin"]):
            txin_after = ptx_after["vin"][i]
            assert txin["txid"] == txin_after["txid"]
            assert txin["vout"] == txin_after["vout"]

    def test_06_c_preselect_reverse_bid_inputs(self):
        coin_from, coin_to = (Coins.XMR, self.test_coin_from)
        logging.info(
            f"---------- Test {coin_from.name} to {coin_to.name} Preselected reverse bid inputs"
        )

        id_offerer, id_bidder = (1, 0)
        swap_clients = self.swap_clients
        ci_from = swap_clients[id_offerer].ci(coin_from)
        ci_to = swap_clients[id_bidder].ci(coin_to)

        amt_swap: int = ci_from.make_int(random.uniform(0.1, 2.0), r=1)
        min_swap: int = ci_from.make_int(0.0001)
        rate_swap: int = ci_to.make_int(random.uniform(0.2, 20.0), r=1)

        extra_options = {
            "amount_negotiable": True,
            "automation_id": 1,
        }
        offer_id = swap_clients[id_offerer].postOffer(
            coin_from,
            coin_to,
            amt_swap,
            rate_swap,
            min_swap,
            SwapTypes.XMR_SWAP,
            extra_options=extra_options,
        )

        wait_for_offer(test_delay_event, swap_clients[id_bidder], offer_id)
        offer = swap_clients[id_bidder].getOffer(offer_id)

        amount_to = (offer.amount_from * offer.rate) // ci_from.COIN()
        prefunded_tx_data = swap_clients[id_bidder].createSubfeeBidTx(
            offer_id, amount_to, offer.rate
        )
        ptx_decoded = ci_to.describeTx(prefunded_tx_data["bid_tx"].hex())
        ci_to.rpc_wallet("lockunspent", [False, ptx_decoded["vin"]])

        bid_tx = prefunded_tx_data["bid_tx"]
        amount_from = prefunded_tx_data["amount_from"]

        extra_options = {"prefunded_tx": bid_tx}
        bid_id = swap_clients[id_bidder].postBid(
            offer_id, amount_from, extra_options=extra_options
        )

        wait_for_bid(
            test_delay_event,
            swap_clients[id_offerer],
            bid_id,
            BidStates.SWAP_COMPLETED,
            wait_for=180,
        )
        wait_for_bid(
            test_delay_event,
            swap_clients[id_bidder],
            bid_id,
            BidStates.SWAP_COMPLETED,
            sent=True,
            wait_for=120,
        )

        # Verify expected inputs were used
        bid, _, _, _, _ = swap_clients[id_bidder].getXmrBidAndOffer(bid_id)
        assert bid.xmr_a_lock_tx
        wtx = ci_to.rpc_wallet(
            "gettransaction",
            [
                bid.xmr_a_lock_tx.txid.hex(),
            ],
        )
        ptx_after = ci_to.describeTx(wtx["hex"])
        assert len(ptx_after["vin"]) == len(ptx_decoded["vin"])
        for i, txin in enumerate(ptx_decoded["vin"]):
            txin_after = ptx_after["vin"][i]
            assert txin["txid"] == txin_after["txid"]
            assert txin["vout"] == txin_after["vout"]

    def test_07_expire_stuck_accepted(self):
        coin_from, coin_to = (self.test_coin_from, Coins.XMR)
        logging.info(
            f"---------- Test {coin_from.name} to {coin_to.name} expires bid stuck on accepted"
        )

        swap_clients = self.swap_clients
        ci_to = swap_clients[0].ci(coin_to)

        amt_swap = make_int(random.uniform(0.1, 2.0), scale=8, r=1)
        rate_swap = ci_to.make_int(random.uniform(0.2, 20.0), r=1)

        offer_id = swap_clients[0].postOffer(
            coin_from,
            coin_to,
            amt_swap,
            rate_swap,
            amt_swap,
            SwapTypes.XMR_SWAP,
            auto_accept_bids=True,
        )
        wait_for_offer(test_delay_event, swap_clients[1], offer_id)
        bid_id = swap_clients[1].postXmrBid(offer_id, amt_swap)
        swap_clients[1].abandonBid(bid_id)
        wait_for_bid(
            test_delay_event,
            swap_clients[0],
            bid_id,
            BidStates.BID_ACCEPTED,
            wait_for=(self.extra_wait_time + 40),
        )

        try:
            swap_clients[0].setMockTimeOffset(7200)
            old_check_expired_seconds = swap_clients[0].check_expired_seconds
            swap_clients[0].check_expired_seconds = 1

            wait_for_bid(
                test_delay_event,
                swap_clients[0],
                bid_id,
                BidStates.SWAP_TIMEDOUT,
                wait_for=180,
            )
        finally:
            swap_clients[0].check_expired_seconds = old_check_expired_seconds
            swap_clients[0].setMockTimeOffset(0)

    def test_08_insufficient_funds(self):
        self.do_test_08_insufficient_funds(self.test_coin_from, Coins.XMR)

    def test_08_insufficient_funds_rev(self):
        self.do_test_08_insufficient_funds(Coins.XMR, self.test_coin_from)

    def test_09_expire_accepted(self):
        self.do_test_09_expire_accepted(self.test_coin_from, Coins.XMR)

    def test_09_expire_accepted_rev(self):
        self.do_test_09_expire_accepted(Coins.XMR, self.test_coin_from)

    def test_10_underfunded_lock_a(self):
        self.do_test_10_underfunded_lock_a(self.test_coin_from, Coins.XMR)

    def test_10_underfunded_lock_a_rev(self):
        self.do_test_10_underfunded_lock_a(Coins.XMR, self.test_coin_from)

    def test_11_fee_validation(self):
        coin_from, coin_to = (self.test_coin_from, Coins.XMR)
        logging.info(
            f"---------- Test {coin_from.name} to {coin_to.name} expires bid stuck on accepted"
        )

        swap_clients = self.swap_clients
        ci_from = swap_clients[0].ci(coin_from)
        ci_to = swap_clients[0].ci(coin_to)

        ci1_from = swap_clients[1].ci(coin_from)
        ci1_to = swap_clients[1].ci(coin_to)

        ci_from_settings = swap_clients[0].getChainClientSettings(coin_from)
        ci1_from_settings = swap_clients[1].getChainClientSettings(coin_from)
        old_override_feerate = ci_from_settings.get("override_feerate", None)
        old_override_feerate1 = ci1_from_settings.get("override_feerate", None)
        old_min_relay_fee = ci_from_settings.get("min_relay_fee", None)
        old_min_relay_fee1 = ci1_from_settings.get("min_relay_fee", None)
        old_low_feerate = ci_from._low_feerate
        old_low_feerate1 = ci1_from._low_feerate
        old_high_feerate = ci_from._high_feerate
        old_high_feerate1 = ci1_from._high_feerate
        old_high_multiplier = ci_from._high_estimated_feerate_multiplier
        old_high_multiplier1 = ci1_from._high_estimated_feerate_multiplier

        networkinfo = ci_from.rpc("getnetworkinfo")
        # BTC v29.1 relayfee dropped to 100
        assert ci_from.make_int(networkinfo["relayfee"]) == 100
        # The default min_relay_fee setting would floor every rate below at 1000
        ci_from_settings["min_relay_fee"] = networkinfo["relayfee"]
        ci1_from_settings["min_relay_fee"] = networkinfo["relayfee"]
        assert ci_from.make_int(networkinfo["relayfee"]) == ci_from.make_int(
            ci_from.get_fee_rate()[0]
        )

        amt_swap = ci_from.make_int(random.uniform(0.1, 2.0), r=1)
        rate_swap = ci_to.make_int(random.uniform(0.2, 20.0), r=1)

        offer_id = swap_clients[0].postOffer(
            coin_from,
            coin_to,
            amt_swap,
            rate_swap,
            amt_swap,
            SwapTypes.XMR_SWAP,
        )

        amt_swap_reverse = ci1_to.make_int(random.uniform(0.1, 2.0), r=1)
        offer_reverse_id = swap_clients[1].postOffer(
            coin_to,
            coin_from,
            amt_swap_reverse,
            rate_swap,
            amt_swap_reverse,
            SwapTypes.XMR_SWAP,
        )

        try:
            # Set override_feerate to increase feerate from get_fee_rate()
            ci_from_settings["override_feerate"] = ci_from.format_amount(120)
            ci1_from_settings["override_feerate"] = ci1_from.format_amount(120)
            try:
                swap_clients[0].postXmrBid(offer_id, amt_swap)
            except Exception as e:
                assert "Fee rate too low, 100 < 120, override_feerate" in str(e)
            else:
                assert False, "Should fail"

            # Test reverse bid, low fee
            try:
                swap_clients[1].postXmrBid(offer_reverse_id, amt_swap_reverse)
            except Exception as e:
                assert "Fee rate too low, 100 < 120, override_feerate" in str(e)
            else:
                assert False, "Should fail"

            # Clear override_feerate (get_fee_rate()), set low_feerate (validateFeeRate())
            ci_from_settings["override_feerate"] = None
            ci1_from_settings["override_feerate"] = None
            ci_from._low_feerate = 120
            ci1_from._low_feerate = 120
            try:
                swap_clients[0].postOffer(
                    coin_from,
                    coin_to,
                    amt_swap,
                    rate_swap,
                    amt_swap,
                    SwapTypes.XMR_SWAP,
                )
            except Exception as e:
                assert "Fee rate too low, 100 < 120, set_value" in str(e)
            else:
                assert False, "Should fail"

            # Test reverse offer, low fee
            try:
                swap_clients[1].postOffer(
                    coin_to,
                    coin_from,
                    amt_swap_reverse,
                    rate_swap,
                    amt_swap_reverse,
                    SwapTypes.XMR_SWAP,
                )
            except Exception as e:
                assert "Fee rate too low, 100 < 120, set_value" in str(e)
            else:
                assert False, "Should fail"

            ci_from._low_feerate = 0
            ci1_from._low_feerate = 0
            ci_from._high_estimated_feerate_multiplier = (
                0  # Disable high fee from estimate
            )
            ci_from._high_feerate = (
                80  # ci_from_settings["high_feerate"] = ci_from.format_amount(80)
            )
            try:
                swap_clients[0].postXmrBid(offer_id, amt_swap)
            except Exception as e:
                assert "Fee rate too high, 100 > 80, set_value" in str(e)
            else:
                assert False, "Should fail"

            # Test reverse bid, high fee
            ci1_from._high_estimated_feerate_multiplier = 0
            ci1_from._high_feerate = 80
            try:
                swap_clients[1].postXmrBid(offer_reverse_id, amt_swap_reverse)
            except Exception as e:
                assert "Fee rate too high, 100 > 80, set_value" in str(e)
            else:
                assert False, "Should fail"

            try:
                swap_clients[0].postOffer(
                    coin_from,
                    coin_to,
                    amt_swap,
                    rate_swap,
                    amt_swap,
                    SwapTypes.XMR_SWAP,
                )
            except Exception as e:
                assert "Fee rate too high, 100 > 80, set_value" in str(e)
            else:
                assert False, "Should fail"

            # Test reverse offer, high fee
            try:
                swap_clients[1].postOffer(
                    coin_to,
                    coin_from,
                    amt_swap_reverse,
                    rate_swap,
                    amt_swap_reverse,
                    SwapTypes.XMR_SWAP,
                )
            except Exception as e:
                assert "Fee rate too high, 100 > 80, set_value" in str(e)
            else:
                assert False, "Should fail"

        finally:
            ci_from_settings["override_feerate"] = old_override_feerate
            ci1_from_settings["override_feerate"] = old_override_feerate1
            ci_from_settings["min_relay_fee"] = old_min_relay_fee
            ci1_from_settings["min_relay_fee"] = old_min_relay_fee1
            ci_from._low_feerate = old_low_feerate
            ci1_from._low_feerate = old_low_feerate1
            ci_from._high_feerate = old_high_feerate
            ci1_from._high_feerate = old_high_feerate1
            ci_from._high_estimated_feerate_multiplier = old_high_multiplier
            ci1_from._high_estimated_feerate_multiplier = old_high_multiplier1


class TestBTC(BasicSwapTest):
    __test__ = True
    test_coin_from = Coins.BTC
    start_ltc_nodes = False
    base_rpc_port = BTC_BASE_RPC_PORT

    def test_003_api(self):
        logging.info("---------- Test API")

        help_output = read_json_api(1800, "help")
        assert "getcoinseed" in help_output["commands"]

        rv = read_json_api(1800, "getcoinseed", {})
        assert "error" in rv

        rv = read_json_api(1800, "getcoinseed", {"coin": "PART"})
        assert "seed is set from the Basicswap mnemonic" in rv["error"]

        rv = read_json_api(1800, "getcoinseed", {"coin": "BTC"})
        assert rv["seed"] == test_seed
        assert rv["seed_id"] in (
            "3da5c0af91879e8ce97d9a843874601c08688078",
            "4a231080ec6f4078e543d39cc6dcf0b922c9b16b",
            "44c597105a996e6c4234f7dc3593dde8bd0b1062",
        )
        assert rv["seed_id"] == rv["expected_seed_id"]

        rv = read_json_api(
            1800,
            "identities/ppCsRro5po7Yu6kyu5XjSyr3A1PPdk9j1F",
            {"set_label": "test 1"},
        )
        assert isinstance(rv, dict)
        assert rv["address"] == "ppCsRro5po7Yu6kyu5XjSyr3A1PPdk9j1F"
        assert rv["label"] == "test 1"
        rv = read_json_api(
            1800,
            "identities/ppCsRro5po7Yu6kyu5XjSyr3A1PPdk9j1F",
            {"set_label": "test 2"},
        )
        assert isinstance(rv, dict)
        assert rv["address"] == "ppCsRro5po7Yu6kyu5XjSyr3A1PPdk9j1F"
        assert rv["label"] == "test 2"

        rv = read_json_api(
            1800,
            "identities/pPCsRro5po7Yu6kyu5XjSyr3A1PPdk9j1F",
            {"set_label": "test 3"},
        )
        assert rv["error"] == "Invalid identity address"

        rv = read_json_api(
            1800,
            "identities/ppCsRro5po7Yu6kyu5XjSyr3A1PPdk9j1F",
            {"set_note": "note 1"},
        )
        assert isinstance(rv, dict)
        assert rv["address"] == "ppCsRro5po7Yu6kyu5XjSyr3A1PPdk9j1F"
        assert rv["label"] == "test 2"
        assert rv["note"] == "note 1"

        rv = read_json_api(
            1800,
            "identities/ppCsRro5po7Yu6kyu5XjSyr3A1PPdk9j1F",
            {"set_automation_override": 1},
        )
        assert isinstance(rv, dict)
        assert rv["automation_override"] == 1

        rv = read_json_api(
            1800,
            "identities/ppCsRro5po7Yu6kyu5XjSyr3A1PPdk9j1F",
            {"set_visibility_override": "hide"},
        )
        assert isinstance(rv, dict)
        assert rv["visibility_override"] == 1

        rv = read_json_api(1800, "automationstrategies")
        assert len(rv) == 2

        rv = read_json_api(1800, "automationstrategies/1")
        assert rv["label"] == "Accept All"

        sx_addr = read_json_api(1800, "wallets/part/newstealthaddress", {})
        assert (
            callnoderpc(
                0,
                "getaddressinfo",
                [
                    sx_addr,
                ],
            )["isstealthaddress"]
            is True
        )

        rv = read_json_api(1800, "wallets/part")
        assert "locked_utxos" in rv

        rv = read_json_api(
            1800, "validateamount", {"coin": "part", "amount": 0.000000015}
        )
        assert "Mantissa too long" in rv["error"]

        rv = read_json_api(
            1800,
            "validateamount",
            {"coin": "part", "amount": 0.000000015, "method": "roundoff"},
        )
        assert rv == "0.00000002"

        rv = read_json_api(
            1800,
            "validateamount",
            {"coin": "part", "amount": 0.000000015, "method": "rounddown"},
        )
        assert rv == "0.00000001"

    def test_009_wallet_encryption(self):

        for coin in ("btc", "part", "xmr"):
            jsw = read_json_api(1800, f"wallets/{coin}")
            assert jsw["encrypted"] is False
            assert jsw["locked"] is False

        read_json_api(
            1800, "setpassword", {"oldpassword": "", "newpassword": "notapassword123"}
        )

        # Entire system is locked with Particl wallet
        jsw = read_json_api(1800, "wallets/btc")
        assert "must be unlocked" in jsw["error"]

        read_json_api(1800, "unlock", {"coin": "part", "password": "notapassword123"})

        for coin in ("btc", "xmr"):
            jsw = read_json_api(1800, f"wallets/{coin}")
            assert jsw["encrypted"] is True
            assert jsw["locked"] is True

        read_json_api(1800, "lock", {"coin": "part"})
        jsw = read_json_api(1800, "wallets/part")
        assert "must be unlocked" in jsw["error"]

        read_json_api(
            1800,
            "setpassword",
            {"oldpassword": "notapassword123", "newpassword": "notapassword456"},
        )
        read_json_api(1800, "unlock", {"password": "notapassword456"})

        for coin in ("part", "btc", "xmr"):
            jsw = read_json_api(1800, f"wallets/{coin}")
            assert jsw["encrypted"] is True
            assert jsw["locked"] is False

    def test_010_wallet_encryption_recovers(self):
        password = "notapassword456"

        def assert_needs_password(ci) -> None:
            is_xmr = ci.coin_type() == Coins.XMR
            wrong = "" if is_xmr else "wrongpassword"
            for attempt, opens in ((wrong, False), (password, True)):
                ci.lockWallet()
                try:
                    ci.unlockWallet(attempt, check_seed=False)
                    if is_xmr:
                        ci.getMainWalletAddress()
                    opened = True
                except Exception:
                    opened = False
                assert opened is opens, (ci.coin_name(), attempt)

        sc = self.swap_clients[0]
        if not sc.ci(Coins.PART).isWalletEncrypted():
            sc.changeWalletPasswords("", password)
        sc.unlockWallets(password)
        coins = sc.getListOfWalletCoins()

        with patch.object(
            sc.ci(coins[-1]), "changeWalletPassword", side_effect=ValueError("test")
        ):
            with self.assertRaises(ValueError):
                sc.changeWalletPasswords(password, "notapassword789")
        for c in coins:
            assert_needs_password(sc.ci(c))

        ci_xmr = sc.ci(Coins.XMR)
        ci_xmr.changeWalletPassword(password, "")
        sc.lockWallets()
        sc.unlockWallets(password)
        assert_needs_password(ci_xmr)

        sc.lockWallets()
        wallet_path = os.path.join(
            sc.getChainClientSettings(Coins.XMR)["datadir"],
            "wallets",
            ci_xmr._wallet_filename,
        )
        assert os.path.isfile(wallet_path)
        for path in (wallet_path, wallet_path + ".keys"):
            os.rename(path, path + ".moved")
        try:
            sc.unlockWallets(password)
        finally:
            for path in (wallet_path, wallet_path + ".keys"):
                os.rename(path + ".moved", path)
        assert_needs_password(ci_xmr)
        sc.unlockWallets(password)

        sc2 = self.swap_clients[2]
        coins2 = sc2.getListOfWalletCoins()
        assert sc2.getLockedState()[0] is False
        with patch.object(
            sc2.ci(coins2[1]), "changeWalletPassword", side_effect=ValueError("test")
        ):
            with self.assertRaises(ValueError):
                sc2.changeWalletPasswords("", password)
        assert sc2.getLockedState()[0] is True
        sc2.unlockWallets(password)
        for c in coins2:
            assert_needs_password(sc2.ci(c))
        sc2.unlockWallets(password)

    def test_01_full_swap(self):
        abandon_all_swaps(test_delay_event, self.swap_clients[0])
        wait_for_none_active(test_delay_event, 1800)
        js_0 = read_json_api(1800, "wallets")
        if not js_0["PART"]["encrypted"]:
            read_json_api(
                1800,
                "setpassword",
                {"oldpassword": "", "newpassword": "notapassword123"},
            )
            read_json_api(1800, "unlock", {"password": "notapassword123"})
        js_0 = read_json_api(1800, "wallets")
        assert js_0["PART"]["encrypted"] is True
        assert js_0["PART"]["locked"] is False

        super().test_01_a_full_swap()


class TestBTC_PARTB(TestFunctions):
    __test__ = True
    test_coin_from = Coins.BTC
    test_coin_to = Coins.PART_BLIND
    start_ltc_nodes = False
    base_rpc_port = BTC_BASE_RPC_PORT

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        if False:
            for client in cls.swap_clients:
                client.log.safe_logs = True
                client.log.safe_logs_prefix = b"tests"

    def test_01_a_full_swap(self):
        self.prepare_balance(self.test_coin_to, 100.0, 1801, 1800)
        self.do_test_01_full_swap(self.test_coin_from, self.test_coin_to)

    def test_01_b_full_swap_reverse(self):
        self.extra_wait_time = 60
        try:
            self.prepare_balance(self.test_coin_to, 100.0, 1800, 1800)
            self.do_test_01_full_swap(self.test_coin_to, self.test_coin_from)
        finally:
            self.extra_wait_time = 0

    def test_26_blind_leader_plan(self):
        # Anon inherits this and cannot run it: it is a scriptless coin, so it is
        # never the lock's chain.
        if self.test_coin_to != Coins.PART_BLIND:
            return
        # XMR as coin_from makes this a reverse bid: the bidder leads and funds
        # a blinded lock per leg.
        self.do_test_26_blind_leader_plan(Coins.XMR, self.test_coin_to)

    def test_02_a_leader_recover_a_lock_tx(self):
        self.prepare_balance(self.test_coin_to, 100.0, 1801, 1800)
        self.do_test_02_leader_recover_a_lock_tx(self.test_coin_from, self.test_coin_to)

    def test_02_b_leader_recover_a_lock_tx_reverse(self):
        self.prepare_balance(self.test_coin_to, 100.0, 1800, 1800)
        self.do_test_02_leader_recover_a_lock_tx(self.test_coin_to, self.test_coin_from)

    def test_03_a_follower_recover_a_lock_tx(self):
        self.prepare_balance(self.test_coin_to, 100.0, 1801, 1800)
        self.do_test_03_follower_recover_a_lock_tx(
            self.test_coin_from, self.test_coin_to
        )

    def test_03_b_follower_recover_a_lock_tx_reverse(self):
        self.prepare_balance(self.test_coin_to, 100.0, 1800, 1800)
        self.do_test_03_follower_recover_a_lock_tx(
            self.test_coin_to, self.test_coin_from, lock_value=12
        )

    def test_04_a_follower_recover_b_lock_tx(self):
        self.prepare_balance(self.test_coin_to, 100.0, 1801, 1800)
        self.do_test_04_follower_recover_b_lock_tx(
            self.test_coin_from, self.test_coin_to
        )

    def test_04_b_follower_recover_b_lock_tx_reverse(self):
        self.prepare_balance(self.test_coin_to, 100.0, 1800, 1800)
        self.do_test_04_follower_recover_b_lock_tx(
            self.test_coin_to, self.test_coin_from
        )


class TestBTC_PARTA(TestBTC_PARTB):
    __test__ = True
    test_coin_to = Coins.PART_ANON


if __name__ == "__main__":
    unittest.main()
