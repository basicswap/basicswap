# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import logging
import sqlite3
import unittest
from types import SimpleNamespace

import basicswap.reputation as reputation
from basicswap.basicswap import BasicSwap
from basicswap.basicswap_util import (
    BidStates,
    SwapTypes,
    TxLockTypes,
    TxStates,
    firstStateTimes,
)
from basicswap.chainparams import Coins, Fiat
from basicswap.db import (
    Bid,
    EvmXmrSwap,
    KnownIdentity,
    Offer,
    SwapTx,
    create_db_,
)
from basicswap.interface.btc.btc import BTCInterface
from basicswap.protocols.atomic_swap_1 import buildContractScript
from tests.basicswap.util.common import REQUIRED_SETTINGS


class TestReputation(unittest.TestCase):
    PRICES = {int(Coins.BTC): 50000.0, int(Coins.XMR): 200.0}

    def record(self, swaps) -> KnownIdentity:
        identity = KnownIdentity(active_ind=1, address="bidder", created_at=1)
        for usd, completed in swaps:
            reputation.updateReputation(identity, usd, completed)
        return identity

    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        create_db_(self.db, logging.getLogger("test"))

    def tearDown(self):
        self.db.close()

    def addPrice(self, coin, rate, last_updated, source="a", currency=Fiat.USD):
        self.db.execute(
            "INSERT INTO coinrates (currency_from, currency_to, rate, source, last_updated)"
            " VALUES (?, ?, ?, ?, ?)",
            (int(coin), int(currency), str(rate), source, last_updated),
        )

    def swapClient(self, median_time: int | None = 0, evm_swap=None) -> SimpleNamespace:
        """A node on a BTC-like chain whose block 99 has this median time."""
        settings = dict(REQUIRED_SETTINGS, rpcport=0, rpcauth="none")
        ci = BTCInterface(settings, "regtest")
        ci._getMedianTimePastAtHeight = lambda height: (
            median_time if height == 99 else -(10**6)
        )
        interfaces = {Coins.BTC: ci, Coins.LTC: BTCInterface(settings, "regtest")}
        interfaces[Coins.LTC]._getMedianTimePastAtHeight = lambda height: (
            5000 if height == 199 else -(10**6)
        )
        swap_client = SimpleNamespace(
            scriptless_coins=[Coins.XMR],
            coins_without_segwit=[Coins.DOGE],
            evm_contract_coins=[Coins.ETH],
            _sc_lock_release_min_margin=3600,
            ci=lambda coin: interfaces.get(coin, coin),
            getBLockMinMargin=lambda ci: 7200 if ci == Coins.XMR else 9000,
            getConfirmAllowance=lambda ci: 1000 if ci is interfaces[Coins.BTC] else 300,
            getTime=lambda: 1,
            rows={},
        )
        swap_client.is_reverse_ads_bid = lambda a, b: BasicSwap.is_reverse_ads_bid(
            swap_client, a, b
        )
        swap_client.is_coin_from_b_lock = lambda a, b: BasicSwap.is_coin_from_b_lock(
            swap_client, a, b
        )
        swap_client.bidAmountCoin = lambda *a: BasicSwap.bidAmountCoin(swap_client, *a)
        swap_client.queryOne = lambda table, cursor, query: (
            evm_swap if table is EvmXmrSwap else swap_client.rows.get(query["address"])
        )
        swap_client.add = lambda row, cursor, upsert: swap_client.rows.update(
            {row.address: row}
        )
        return swap_client

    def test_usd_value_uses_the_coins_decimals_and_needs_a_price(self):
        self.assertAlmostEqual(
            reputation.usdValue(self.PRICES, Coins.BTC, 10**6), 500, places=2
        )
        self.assertEqual(reputation.usdValue(self.PRICES, Coins.XMR, 5 * 10**12), 1000)
        self.assertIsNone(reputation.usdValue(self.PRICES, Coins.LTC, 10**8))

    def test_usd_decades(self):
        for usd, decade in (
            (0.5, 0),
            (9.99, 0),
            (10, 1),
            (999, 2),
            (1000, 3),
            (99999, 4),
            (100000, 5),
            (10**9, 5),
        ):
            self.assertEqual(reputation.usdDecade(usd), decade, usd)

    def test_a_decade_counter_rises_by_one_to_ten_and_falls_by_three_to_minus_ten(self):
        identity = self.record([(50000, True)] * 12)
        self.assertEqual(identity.reputation_usd_under_100k, 10)
        self.assertIsNone(identity.reputation_usd_under_10k)
        identity = self.record([(50000, True), (50000, False)])
        self.assertEqual(identity.reputation_usd_under_100k, -2)
        identity = self.record([(500, False)] * 5)
        self.assertEqual(identity.reputation_usd_under_1k, -10)

    def test_completed_swaps_count_by_the_part_of_a_larger_one_they_were_worth(self):
        values = (10_000, 99_000, 100_000, 200_000, 1_000_000)
        for usd, expect in (
            (99_000, [10, 10, 9, 4, 0]),
            (10_000, [10, 1, 1, 0, 0]),
            (10, [0, 0, 0, 0, 0]),
        ):
            identity = self.record([(usd, True)] * 12)
            self.assertEqual(
                [reputation.reputationFor(identity, value) for value in values],
                expect,
                usd,
            )

    def test_a_failed_swap_counts_in_full_at_every_value(self):
        identity = self.record([(5, False)] + [(5_000, True)] * 5 + [(500, True)] * 10)
        self.assertEqual(
            [reputation.reputationFor(identity, v) for v in (5, 5_000, 10_000, 10**6)],
            [10, 3, 0, -3],
        )
        self.assertEqual(reputation.reputationFor(self.record([]), 5), 0)

    def test_a_score_is_shown_from_0_to_100_with_50_for_no_record(self):
        unseen = reputation.reputationFor(self.record([]), 5)
        self.assertEqual(
            [reputation.reliability(score) for score in (-10, -3, unseen, 1, 10)],
            [0, 35, 50, 55, 100],
        )

    def test_a_point_needs_the_whole_value(self):
        for completed, value, expect in ((99.99, 100, 0), (100, 100, 1), (0.01, 0, 1)):
            identity = self.record([(completed, True)])
            self.assertEqual(reputation.reputationFor(identity, value), expect, value)

    def test_the_value_of_completed_swaps_follows_the_last_ones(self):
        identity = self.record([(90_000, False)] + [(10_000, True)] * 30)
        self.assertEqual(identity.completed_usd_e2_under_100k, 10_000 * 100)
        reputation.updateReputation(identity, 90_000, True)
        self.assertEqual(identity.completed_usd_e2_under_100k, 18_000 * 100)
        reputation.updateReputation(identity, 50_000, False)
        self.assertEqual(identity.completed_usd_e2_under_100k, 18_000 * 100)

    def test_a_bids_amount_is_in_coin_to_only_for_reverse_adaptor_sig_bids(self):
        sc = self.swapClient()
        for swap_type, coin_from, coin_to, coin in (
            (SwapTypes.XMR_SWAP, Coins.BTC, Coins.XMR, Coins.BTC),
            (SwapTypes.XMR_SWAP, Coins.XMR, Coins.BTC, Coins.BTC),
            (SwapTypes.XMR_SWAP, Coins.DOGE, Coins.XMR, Coins.XMR),
            (SwapTypes.SELLER_FIRST, Coins.DOGE, Coins.BTC, Coins.DOGE),
        ):
            self.assertEqual(
                BasicSwap.bidAmountCoin(
                    sc, int(swap_type), int(coin_from), int(coin_to)
                ),
                coin,
                (swap_type, coin_from, coin_to),
            )

    LOCKED = BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED
    BOTH_LOCKED = BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED
    RELEASED = BidStates.XMR_SWAP_LOCK_RELEASED
    REFUNDED = BidStates.XMR_SWAP_FAILED_REFUNDED
    FORWARD = (SwapTypes.XMR_SWAP, Coins.BTC, Coins.XMR)
    REVERSE = (SwapTypes.XMR_SWAP, Coins.XMR, Coins.BTC)
    SECRET_HASH = (SwapTypes.SELLER_FIRST, Coins.BTC, Coins.LTC)

    def scored(
        self,
        pair,
        *states,
        lock_type=TxLockTypes.SEQUENCE_LOCK_TIME,
        lock_a=True,
        lock_b=False,
        txs=(),
        **client,
    ) -> dict:
        """scoredSides for a bid that went through states, each a (state, time) or at 10.
        Lock A is in block 100, its refund opens 20480 s after block 99's median time.
        """
        swap_type, coin_from, coin_to = pair
        offer = Offer(
            swap_type=int(swap_type),
            coin_from=int(coin_from),
            coin_to=int(coin_to),
            addr_from="maker",
            lock_type=int(lock_type),
            lock_value=20000,
        )
        bid = Bid(bid_id=b"bid", bid_addr="bidder", amount=10**8)
        for entry in (BidStates.BID_ACCEPTED, *states):
            bid.setState(*(entry if isinstance(entry, tuple) else (entry, 10)))
        if lock_a and swap_type == SwapTypes.XMR_SWAP:
            bid.xmr_a_lock_tx = SwapTx(block_height=100, block_time=3600)
        if lock_b or self.BOTH_LOCKED in firstStateTimes(bid.states):
            bid.xmr_b_lock_tx = SwapTx(chain_height=0)
        for name, tx in zip(("initiate_tx", "participate_tx"), txs):
            setattr(bid, name, tx)
        if swap_type == SwapTypes.EVM_XMR_SWAP:
            client.setdefault("evm_swap", EvmXmrSwap(timeout1=20000))
        return reputation.scoredSides(self.swapClient(**client), offer, bid, None)

    def test_first_state_times(self):
        bid = Bid()
        for state, state_time in ((5, 100), (9, 200), (5, 300)):
            bid.setState(state, state_time)
        self.assertEqual(firstStateTimes(bid.states), {5: 100, 9: 200})
        self.assertEqual(firstStateTimes(None), {})

    def test_both_sides_of_a_completed_swap_are_scored(self):
        for pair in (self.FORWARD, self.REVERSE):
            self.assertEqual(
                self.scored(pair, self.LOCKED, BidStates.SWAP_COMPLETED),
                {"maker": True, "bidder": True},
            )

    def test_a_bid_that_did_not_end_as_failed_scores_nobody(self):
        for state in (BidStates.BID_ABANDONED, BidStates.BID_REJECTED, self.RELEASED):
            self.assertEqual(self.scored(self.FORWARD, self.LOCKED, state), {})

    def test_the_side_that_broke_off_an_adaptor_sig_swap_is_scored(self):
        evm_maker = (SwapTypes.EVM_XMR_SWAP, Coins.ETH, Coins.XMR)
        evm_bidder = (SwapTypes.EVM_XMR_SWAP, Coins.XMR, Coins.ETH)
        for pair, leader, follower in (
            (self.FORWARD, "maker", "bidder"),
            (self.REVERSE, "bidder", "maker"),
            (evm_maker, "maker", "bidder"),
            (evm_bidder, "bidder", "maker"),
        ):
            for states, expect in (
                ((), {}),
                ((self.LOCKED,), {follower: False}),
                ((self.LOCKED, self.BOTH_LOCKED), {leader: False}),
                ((self.LOCKED, self.BOTH_LOCKED, self.RELEASED), {follower: False}),
            ):
                for ended in (
                    self.REFUNDED,
                    BidStates.XMR_SWAP_FAILED_SWIPED,
                    BidStates.XMR_SWAP_FAILED_NOTHING_TO_RECOVER,
                ):
                    with self.subTest(pair=pair, states=states, ended=ended):
                        self.assertEqual(self.scored(pair, *states, ended), expect)

    def test_nobody_is_scored_where_a_slow_chain_left_too_little_time(self):
        # To lock takes 7200 s in XMR and 9000 in BTC, to release 3600, on EVM both to lock
        evm = (SwapTypes.EVM_XMR_SWAP, Coins.ETH, Coins.XMR)
        for pair, states, last, side in (
            (self.FORWARD, (self.LOCKED,), 20480 - 7200, "bidder"),
            (self.REVERSE, (self.LOCKED,), 20480 - 7200, "maker"),
            (self.FORWARD, (self.LOCKED, self.BOTH_LOCKED), 20480 - 3600, "maker"),
            (evm, (self.LOCKED,), 20000 - 7200 - 3600, "bidder"),
            (evm, (self.LOCKED, self.BOTH_LOCKED), 20000 - 3600, "maker"),
        ):
            *before, state = states
            for at, expect in ((last, {side: False}), (last + 1, {})):
                with self.subTest(pair=pair, state=state, at=at):
                    self.assertEqual(
                        self.scored(pair, *before, (state, at), self.REFUNDED), expect
                    )

    def test_the_time_left_follows_the_chains_median_time(self):
        for median_time in (-3000, 500):
            last: int = median_time + 20480 - 7200
            for at, expect in ((last, {"bidder": False}), (last + 1, {})):
                self.assertEqual(
                    self.scored(
                        self.FORWARD,
                        (self.LOCKED, at),
                        self.REFUNDED,
                        median_time=median_time,
                    ),
                    expect,
                )

    def test_nobody_is_scored_where_the_timelock_cannot_be_read(self):
        evm = (SwapTypes.EVM_XMR_SWAP, Coins.ETH, Coins.XMR)
        ended = (self.LOCKED, self.REFUNDED)
        self.assertEqual(self.scored(self.FORWARD, *ended, median_time=None), {})
        self.assertEqual(self.scored(self.FORWARD, *ended, lock_a=False), {})
        self.assertEqual(self.scored(evm, *ended, evm_swap=None), {})
        self.assertEqual(self.scored(self.FORWARD, *ended, lock_b=True), {})

    def test_block_count_locks_have_no_time_to_run_out(self):
        for lock_type in (
            TxLockTypes.SEQUENCE_LOCK_BLOCKS,
            TxLockTypes.ABS_LOCK_BLOCKS,
        ):
            self.assertEqual(
                self.scored(
                    self.FORWARD,
                    (self.LOCKED, 10**9),
                    self.REFUNDED,
                    lock_type=lock_type,
                ),
                {"bidder": False},
            )

    def initiateTx(self, state=TxStates.TX_REFUNDED, script=None) -> SwapTx:
        return SwapTx(state=state, block_height=100, block_time=3600, script=script)

    def participateTx(self, state=TxStates.TX_REFUNDED, script=None) -> SwapTx:
        return SwapTx(state=state, block_height=200, block_time=9000, script=script)

    def test_a_refunded_secret_hash_swap_is_no_completed_one(self):
        initiated, both = BidStates.SWAP_INITIATED, BidStates.SWAP_PARTICIPATING
        redeemed = TxStates.TX_REDEEMED
        itx, ptx = self.initiateTx, self.participateTx
        done = {"maker": True, "bidder": True}
        for states, txs, expect in (
            ((initiated, both), (itx(redeemed), ptx(redeemed)), done),
            ((initiated,), (itx(),), {"bidder": False}),
            ((initiated, both), (itx(), ptx()), {"maker": False}),
            ((initiated, both), (itx(redeemed), ptx()), {"maker": False}),
            ((initiated, both), (itx(), ptx(redeemed)), {}),
            ((initiated,), (), {}),
        ):
            ended = BidStates.SWAP_COMPLETED if txs else BidStates.BID_ERROR
            with self.subTest(states=states, txs=len(txs)):
                self.assertEqual(
                    self.scored(self.SECRET_HASH, *states, ended, txs=txs), expect
                )
        # The maker locks first in every secret hash swap, whatever its coin
        for pair in (self.SECRET_HASH, (SwapTypes.SELLER_FIRST, Coins.DOGE, Coins.BTC)):
            for states, expect in (((), {}), ((initiated,), {"bidder": False})):
                self.assertEqual(
                    self.scored(
                        pair,
                        *states,
                        BidStates.BID_ERROR,
                        txs=(itx(),),
                        lock_type=TxLockTypes.SEQUENCE_LOCK_BLOCKS,
                    ),
                    expect,
                )

    def test_a_secret_hash_swaps_two_timelocks(self):
        initiated, both = BidStates.SWAP_INITIATED, BidStates.SWAP_PARTICIPATING

        def script(unlock_time: int) -> bytearray:
            return buildContractScript(unlock_time, bytes(32), bytes(20), bytes(20))

        # To participate takes half the lock and both allowances, to redeem LTC's allowance
        spare: int = 10000 + 1000 + 300
        for lock_type, scripts, itx_opens, ptx_opens in (
            (TxLockTypes.SEQUENCE_LOCK_TIME, (None, None), 20480, 5000 + 10240),
            (TxLockTypes.ABS_LOCK_TIME, (script(70000), script(50000)), 70000, 50000),
        ):
            txs = (
                self.initiateTx(script=scripts[0]),
                self.participateTx(script=scripts[1]),
            )
            for before, state, last, side in (
                ((), initiated, itx_opens - spare, "bidder"),
                ((initiated,), both, ptx_opens - 300, "maker"),
            ):
                for at, expect in ((last, {side: False}), (last + 1, {})):
                    with self.subTest(lock_type=lock_type, state=state, at=at):
                        self.assertEqual(
                            self.scored(
                                self.SECRET_HASH,
                                *before,
                                (state, at),
                                BidStates.SWAP_COMPLETED,
                                lock_type=lock_type,
                                txs=txs,
                            ),
                            expect,
                        )

    def test_a_swap_is_valued_at_its_coins_newest_price_of_any_age(self):
        sc = self.swapClient()
        offer = Offer(
            swap_type=int(SwapTypes.XMR_SWAP),
            coin_from=int(Coins.PART_ANON),
            coin_to=int(Coins.BTC),
        )
        bid = Bid(amount=5 * 10**8)
        self.assertIsNone(reputation.swapUsdValue(sc, offer, bid, self.db.cursor()))
        self.addPrice(Coins.PART, 3, last_updated=100, source="a")
        self.addPrice(Coins.PART, 2, last_updated=200, source="b")
        self.addPrice(Coins.PART, 1, last_updated=150, source="c")
        self.addPrice(Coins.PART, 9, last_updated=300, currency=Fiat.EUR)
        self.addPrice(Coins.BTC, 50000, last_updated=400)
        self.assertEqual(reputation.swapUsdValue(sc, offer, bid, self.db.cursor()), 10)

    def test_a_swap_is_valued_by_its_other_coin_where_one_never_had_a_price(self):
        sc = self.swapClient()
        cursor = self.db.cursor()
        self.addPrice(Coins.BTC, 50000, last_updated=100)
        # A reverse adaptor-sig bid's amount is in coin_to
        for swap_type, coin_from, coin_to, amount, amount_to in (
            (SwapTypes.XMR_SWAP, Coins.BTC, Coins.XMR, 10**5, 10**12),
            (SwapTypes.XMR_SWAP, Coins.PART, Coins.BTC, 9 * 10**8, 10**5),
            (SwapTypes.XMR_SWAP, Coins.BTC, Coins.PART_ANON, 10**5, 9 * 10**8),
            (SwapTypes.XMR_SWAP, Coins.XMR, Coins.BTC, 10**5, 10**12),
            (SwapTypes.XMR_SWAP, Coins.BTC, Coins.DOGE, 10**5, 9 * 10**8),
            (SwapTypes.XMR_SWAP, Coins.DOGE, Coins.BTC, 10**5, 9 * 10**8),
            (SwapTypes.SELLER_FIRST, Coins.DOGE, Coins.BTC, 9 * 10**8, 10**5),
        ):
            with self.subTest(swap_type=swap_type, coins=(coin_from, coin_to)):
                offer = Offer(
                    swap_type=int(swap_type),
                    coin_from=int(coin_from),
                    coin_to=int(coin_to),
                )
                bid = Bid(amount=amount, amount_to=amount_to)
                self.assertEqual(reputation.swapUsdValue(sc, offer, bid, cursor), 50)
        offer = Offer(
            swap_type=int(SwapTypes.XMR_SWAP),
            coin_from=int(Coins.PART),
            coin_to=int(Coins.BTC),
        )
        bid = Bid(amount=10**8, amount_to=10**12)
        reverse = Offer(
            swap_type=int(SwapTypes.XMR_SWAP),
            coin_from=int(Coins.XMR),
            coin_to=int(Coins.PART),
        )
        self.addPrice(Coins.XMR, 150, last_updated=100)
        self.assertEqual(reputation.swapUsdValue(sc, reverse, bid, cursor), 150)

        # The first coin's own price comes first, and an old bid has no amount_to
        bid = Bid(amount=10**8, amount_to=10**5)
        self.addPrice(Coins.PART, 2, last_updated=1)
        self.assertEqual(reputation.swapUsdValue(sc, offer, bid, cursor), 2)
        self.db.execute("DELETE FROM coinrates WHERE currency_from = 1")
        self.assertIsNone(reputation.swapUsdValue(sc, offer, Bid(amount=10**8), cursor))

    def test_a_finished_bid_updates_each_sides_counter_in_its_coins_usd_decade(self):
        sc = self.swapClient()
        self.addPrice(Coins.BTC, 50000, last_updated=1)
        cursor = self.db.cursor()
        offer = Offer(
            swap_type=int(SwapTypes.XMR_SWAP),
            coin_from=int(Coins.XMR),
            coin_to=int(Coins.BTC),
            addr_from="maker",
            lock_type=int(TxLockTypes.SEQUENCE_LOCK_TIME),
            lock_value=20000,
        )
        sc.getOffer = lambda offer_id, cursor: offer
        bid = Bid(offer_id=b"", bid_addr="bidder", amount=10**8)
        bid.xmr_a_lock_tx = SwapTx(block_height=100, block_time=3600)
        bid.setState(self.LOCKED, 10)
        for state in (BidStates.SWAP_COMPLETED, BidStates.SWAP_COMPLETED):
            bid.setState(state)
            BasicSwap.updateIdentityBidState(sc, cursor, bid)
        bidder, maker = sc.rows["bidder"], sc.rows["maker"]
        self.assertEqual(bidder.num_sent_bids_successful, 2)
        self.assertEqual(maker.num_recv_bids_successful, 2)
        self.assertEqual(bidder.reputation_usd_under_100k, 2)
        self.assertEqual(maker.reputation_usd_under_100k, 2)

        # The maker follows on a reverse offer, and never locked its coin
        bid.setState(self.REFUNDED)
        BasicSwap.updateIdentityBidState(sc, cursor, bid)
        self.assertEqual(maker.reputation_usd_under_100k, -1)
        self.assertEqual(bidder.reputation_usd_under_100k, 2)

        self.db.execute("DELETE FROM coinrates")
        BasicSwap.updateIdentityBidState(sc, cursor, bid)
        self.assertEqual(bidder.num_sent_bids_failed, 2)
        self.assertEqual(maker.num_recv_bids_failed, 2)
        self.assertEqual(maker.reputation_usd_under_100k, -1)

        bid.setState(BidStates.BID_REJECTED)
        BasicSwap.updateIdentityBidState(sc, cursor, bid)
        self.assertEqual(maker.num_recv_bids_rejected, 1)
        self.assertEqual(maker.reputation_usd_under_100k, -1)

    def test_the_identity_pages_values_start_each_decade(self):
        for (_, value), decade in zip(reputation.REPUTATION_VALUES, range(6)):
            self.assertEqual(value, 10**decade)
            self.assertEqual(reputation.usdDecade(value), decade)
            self.assertLess(reputation.usdDecade(value - 0.01), max(decade, 1))
