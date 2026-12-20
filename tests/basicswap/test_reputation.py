# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import unittest
from types import SimpleNamespace

import basicswap.reputation as reputation
from basicswap.basicswap import BasicSwap
from basicswap.basicswap_util import BidStates, SwapTypes
from basicswap.chainparams import Coins
from basicswap.db import KnownIdentity


class TestReputation(unittest.TestCase):
    PRICES = {int(Coins.BTC): 50000.0, int(Coins.XMR): 200.0}

    def record(self, swaps) -> KnownIdentity:
        identity = KnownIdentity(active_ind=1, address="bidder", created_at=1)
        for usd, completed in swaps:
            reputation.updateReputation(identity, usd, completed)
        return identity

    def swapClient(self, prices: dict) -> SimpleNamespace:
        swap_client = SimpleNamespace(
            scriptless_coins=[Coins.XMR],
            coins_without_segwit=[Coins.DOGE],
            evm_contract_coins=[],
            lookupFiatRates=lambda coins, refresh: prices,
            getTime=lambda: 1,
            rows={},
        )
        swap_client.is_reverse_ads_bid = lambda a, b: BasicSwap.is_reverse_ads_bid(
            swap_client, a, b
        )
        swap_client.bidAmountCoin = lambda *a: BasicSwap.bidAmountCoin(swap_client, *a)
        swap_client.queryOne = lambda table, cursor, query: swap_client.rows.get(
            query["address"]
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

    def test_a_bids_amount_is_in_coin_to_only_for_reverse_adaptor_sig_bids(self):
        sc = self.swapClient({})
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

    def test_a_finished_bid_updates_the_bidders_counter_in_its_coins_usd_decade(self):
        sc = self.swapClient({int(Coins.BTC): 50000.0})
        reverse = SimpleNamespace(
            swap_type=SwapTypes.XMR_SWAP,
            coin_from=Coins.XMR,
            coin_to=Coins.BTC,
            addr_from="offerer",
        )
        sc.getOffer = lambda offer_id, cursor: reverse
        bid = SimpleNamespace(offer_id=b"", bid_addr="bidder", amount=10**8)
        for state in (BidStates.SWAP_COMPLETED, BidStates.SWAP_COMPLETED):
            bid.state = state
            BasicSwap.updateIdentityBidState(sc, None, bid)
        bidder, offerer = sc.rows["bidder"], sc.rows["offerer"]
        self.assertEqual(bidder.num_sent_bids_successful, 2)
        self.assertEqual(bidder.reputation_usd_under_100k, 2)
        self.assertEqual(offerer.num_recv_bids_successful, 2)
        self.assertIsNone(offerer.reputation_usd_under_100k)

        bid.state = BidStates.XMR_SWAP_FAILED
        BasicSwap.updateIdentityBidState(sc, None, bid)
        self.assertEqual(bidder.reputation_usd_under_100k, -1)

        sc.lookupFiatRates = lambda coins, refresh: {}
        BasicSwap.updateIdentityBidState(sc, None, bid)
        self.assertEqual(bidder.num_sent_bids_failed, 2)
        self.assertEqual(bidder.reputation_usd_under_100k, -1)

    def test_the_identity_page_lists_each_decades_counter(self):
        from basicswap.ui.page_identity import REPUTATION_COLUMNS, REPUTATION_LABELS

        self.assertEqual(len(REPUTATION_LABELS), len(REPUTATION_COLUMNS))
        identity = self.record([(50000, True), (5, False)])
        shown = dict(
            (label, getattr(identity, column))
            for label, column in zip(REPUTATION_LABELS, REPUTATION_COLUMNS)
        )
        self.assertEqual(shown["Under $100k"], 1)
        self.assertEqual(shown["Under $10"], -3)
