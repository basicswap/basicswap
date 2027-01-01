#!/usr/bin/env python
# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import json
import logging
import threading
import unittest

from types import SimpleNamespace

from basicswap.basicswap_util import (
    ADAPTOR_SIG_LOCK_SPEND_FEE_BUFFER,
    BidStates,
    SwapTypes,
    TxLockTypes,
)
from basicswap.bidplanner import (
    AUTO_ACCEPT_ANY,
    AUTO_ACCEPT_NONE,
    FILL_RECEIVE,
    FILL_SPEND,
    REASON_FEE_TOO_HIGH,
    REASON_LOCK_TOO_SHORT,
    REASON_MIN_TOO_HIGH,
    REASON_NO_AUTO_ACCEPT,
    REASON_NOT_NEEDED,
    REASON_NOT_PICKED,
    REASON_OVER_LIMIT,
    REASON_OWN,
)
from basicswap.chainparams import Coins
from basicswap.interface.btc.btc import BTCInterface
from basicswap.interface.eth.eth import ETHInterface
from basicswap.interface.ltc.ltc import LTCInterface
from basicswap.interface.xmr.xmr import XMRInterface
from basicswap.js_server import js_bids_bulk
from basicswap.multibid import (
    ANCHOR_BEST,
    ANCHOR_MARKET,
    PLAN_ID_LENGTH,
    assign_prevouts,
    describePlan,
    placeMultiBid,
    planMultiBid,
)
from basicswap.util import format_amount, make_int

EXP = {Coins.XMR: 12, Coins.LTC: 8, Coins.BTC: 8, Coins.ETH: 8}
XMR_TX_WEIGHTS = {1: 1604, 2: 2216}


def units(v: float, coin_type) -> int:
    return make_int(v, EXP[coin_type])


def xmr(v: float) -> int:
    return units(v, Coins.XMR)


def ltc(v: float) -> int:
    return units(v, Coins.LTC)


def exclusions(plan):
    return [(entry.offer_id, entry.reason) for entry in plan.excluded]


def make_ci(cls, balance: int = 0, fee_rate: float = 0.0, redeem_fee_rate=None):
    ci = cls.__new__(cls)
    ci._conf_target = 2
    ci._use_segwit = True
    ci._fee_priority = 0
    ci._mx_wallet = threading.Lock()
    ci._wallet_filename = "fake"
    ci.outputs = None
    ci.locked = []
    ci.split_calls = []
    ci.split_fails = False

    def lockOutput(txid_hex: str, vout: int, bid_id=None, cursor=None) -> None:
        ci.locked.append((txid_hex, vout))

    def splitOutputs(values):
        if ci.split_fails:
            raise ValueError("Insufficient funds")
        ci.split_calls.append(list(values))
        return [
            {"txid": b"split".hex() + f"{i:02x}", "vout": i, "value": v}
            for i, v in enumerate(values)
        ]

    def rpc(method, params=None):
        if method == "get_fee_estimate":
            per_kb = (
                ci.make_int(fee_rate) if redeem_fee_rate is None else redeem_fee_rate
            )
            return {"fees": [per_kb // 1000] * 4, "quantization_mask": 0}
        raise RuntimeError(f"unexpected daemon rpc {method}")

    def rpc_wallet(method, params=None):
        if method == "incoming_transfers":
            values = [o["value"] for o in ci.outputs] if ci.outputs else [balance]
            return {"transfers": [{"amount": v, "unlocked": True} for v in values]}
        if method == "estimate_tx_size_and_weight":
            return {"weight": XMR_TX_WEIGHTS[params["n_inputs"]]}
        raise RuntimeError(f"unexpected wallet rpc {method}")

    ci.get_fee_rate = lambda conf_target=2: (fee_rate, "fake")
    ci.getSpendableOutputs = lambda: ci.outputs
    ci.getSpendableBalance = lambda: balance
    ci.lockOutput = lockOutput
    ci.splitOutputs = splitOutputs
    ci.openWallet = lambda name: None
    ci.isChainSynced = lambda: True
    ci.rpc = rpc
    ci.rpc_wallet = rpc_wallet
    return ci


# Fixed EVM gas costs, in ETH units; the real ones come from the node's gas price
EVM_CLAIM_FEE = 100_000
EVM_LOCK_FEE = 100_000
EVM_READY_FEE = 50_000
EVM_DRIP = 150_000
EVM_SWAP_FEE = EVM_LOCK_FEE + EVM_READY_FEE + EVM_DRIP
EVM_REFUND_RESERVE = 200_000


def make_evm_ci(balance: int):
    ci = ETHInterface.__new__(ETHInterface)
    ci.estClaimFee = lambda: EVM_CLAIM_FEE
    ci._rpc = SimpleNamespace(gas_price=lambda: 1)
    ci.estSwapFee = lambda lock=True, ready=True, drip=True, gas_price=None: (
        lock * EVM_LOCK_FEE + ready * EVM_READY_FEE + drip * EVM_DRIP
    )
    ci.refundReserve = lambda gas_price=None: EVM_REFUND_RESERVE
    ci.getSpendableBalance = lambda: balance
    return ci


def xmr_redeem_fee(swap_client) -> int:
    ci = swap_client.ci(Coins.XMR)
    return ci.feeForVSize(ci.getRedeemFeeRate(), ci.xmr_swap_b_lock_spend_tx_vsize())


class FakeOffer:
    """An offer amount is scaled by coin_from, but its rate is scaled by coin_to."""

    def __init__(
        self,
        offer_id: bytes,
        amount_from: float,
        rate: float,
        coin_from=Coins.XMR,
        coin_to=Coins.LTC,
        amount_negotiable: bool = True,
        min_bid_amount: float = 0.0,
        auto_accept_type: int = AUTO_ACCEPT_ANY,
        swap_type=SwapTypes.XMR_SWAP,
        a_fee_rate: int = 0,
        b_fee_rate: int = 0,
        lock_value: int = 24 * 60 * 60,
    ):
        self.offer_id = offer_id
        self.lock_type = TxLockTypes.SEQUENCE_LOCK_TIME
        self.lock_value = lock_value
        self.addr_from = "maker"
        self.coin_from = coin_from
        self.coin_to = coin_to
        self.amount_from = units(amount_from, coin_from)
        self.public_max_amount = self.amount_from
        self.rate = units(rate, coin_to)
        self.amount_negotiable = amount_negotiable
        self.min_bid_amount = units(min_bid_amount, coin_from)
        self.auto_accept_type = auto_accept_type
        self.swap_type = swap_type
        self.a_fee_rate = a_fee_rate
        self.b_fee_rate = b_fee_rate
        self.active_ind = 1
        self.was_sent = False
        self.expire_at = 2_000_000_000


class FakeSwapClient:
    evm_contract_coins = (Coins.ETH, Coins.STABLE)

    def __init__(
        self,
        offers=(),
        market_rate=None,
        balance: int = 10**12,
        fee_rate=0.0,
        redeem_fee_rate=None,
    ):
        self.offers = list(offers)
        self.market_rate = market_rate
        self.swaps_in_progress = {}
        self.evm_swaps = {}
        self.log = logging.getLogger("fake")
        self.list_filters = None
        self.posted = []
        self.post_options = []
        self.bid_plans = {}
        self.kv = {}
        self.fail_offers = set()
        self.xmr_based_coins = (Coins.XMR,)
        self._cis = {
            Coins.XMR: make_ci(
                XMRInterface,
                balance=balance,
                fee_rate=fee_rate,
                redeem_fee_rate=redeem_fee_rate,
            ),
            Coins.LTC: make_ci(LTCInterface, balance=balance, fee_rate=fee_rate),
            Coins.BTC: make_ci(BTCInterface, balance=balance, fee_rate=fee_rate),
            Coins.ETH: make_evm_ci(balance),
        }

    def getXmrOffer(self, offer_id: bytes, cursor=None):
        offer = self.getOffer(offer_id)
        if not offer:
            return None, None
        xmr_offer = (
            SimpleNamespace(a_fee_rate=offer.a_fee_rate, b_fee_rate=offer.b_fee_rate)
            if offer.swap_type == SwapTypes.XMR_SWAP
            else None
        )
        return offer, xmr_offer

    def openDB(self, cursor=None):
        return cursor

    def closeDB(self, cursor, commit=True):
        pass

    def queryOne(self, table, cursor, constraints):
        return self.evm_swaps.get(constraints["bid_id"])

    def is_reverse_ads_bid(self, coin_from, coin_to) -> bool:
        # Monero is the scriptless coin, so buying it is a reverse bid.
        if {Coins(int(coin_from)), Coins(int(coin_to))} & set(self.evm_contract_coins):
            return False
        return Coins(int(coin_from)) == Coins.XMR

    def ci(self, coin_type):
        return self._cis[Coins(int(coin_type))]

    def getTime(self) -> int:
        return 1000

    def getOwnStanding(self, offer_addr):
        return 0.0

    def getIdentity(self, address: str):
        return None

    def getOwnUnits(self, offer_addr):
        return 0.0, 0.0

    def getLiveMinLock(self, coin_from, coin_to) -> int:
        return 5 * 60 * 60

    def listOffers(self, sent: bool = False, filters={}):
        self.list_filters = filters
        return [
            o
            for o in self.offers
            if int(o.coin_from) == filters["coin_from"]
            and int(o.coin_to) == filters["coin_to"]
        ]

    def lookupRates(self, coin_from, coin_to, max_age=None, wait=False):
        if self.market_rate is None:
            raise ValueError("oracle unavailable")
        return {
            "oracle": {
                "rate_inferred": format_amount(self.market_rate, EXP[Coins(coin_to)])
            }
        }

    def getBidAddressForMaker(self, offer_addr: str):
        return None

    def getOffer(self, offer_id: bytes):
        for o in self.offers:
            if o.offer_id == offer_id:
                return o
        return None

    def validateBidAmount(self, offer, bid_amount: int, bid_rate: int) -> None:
        if bid_amount < offer.min_bid_amount:
            raise ValueError("Bid amount below minimum")
        if bid_amount > offer.amount_from:
            raise ValueError("Bid amount above offer amount")
        if not offer.amount_negotiable and bid_amount != offer.amount_from:
            raise ValueError("Bid amount must match offer amount.")

    def setBidPlan(self, bid_id: bytes, plan_id: bytes) -> None:
        self.bid_plans[bid_id] = plan_id

    def setStringKV(self, key: str, value: str) -> None:
        self.kv[key] = value

    def getStringKV(self, key: str):
        return self.kv.get(key)

    def postBid(self, offer_id, amount, addr_send_from=None, extra_options={}):
        self.post_options.append(extra_options)
        return self._post("postBid", offer_id, amount)

    def postXmrBid(self, offer_id, amount, addr_send_from=None, extra_options={}):
        self.post_options.append(extra_options)
        return self._post("postXmrBid", offer_id, amount)

    def _post(self, method: str, offer_id: bytes, amount: int) -> bytes:
        if offer_id in self.fail_offers:
            raise ValueError("Offer no longer available")
        self.posted.append((method, offer_id, amount))
        return bytes((len(self.posted),)) * 28


class TestPlanMultiBid(unittest.TestCase):

    def book(self):
        return [
            FakeOffer(b"A", 4, 0.42, min_bid_amount=0.1),
            FakeOffer(b"B", 9, 0.43, amount_negotiable=False),
            FakeOffer(b"C", 5, 0.45, min_bid_amount=0.1),
        ]

    def test_plans_against_the_requested_pair_only(self):
        swap_client = FakeSwapClient(self.book(), market_rate=ltc(0.43))
        plan, market_rate, limit_rate = planMultiBid(
            swap_client, Coins.XMR, Coins.LTC, FILL_RECEIVE, xmr(10)
        )

        self.assertEqual(
            swap_client.list_filters,
            {
                "coin_from": int(Coins.XMR),
                "coin_to": int(Coins.LTC),
                "include_sent": False,
            },
        )
        self.assertEqual(market_rate, ltc(0.43))
        self.assertEqual(plan.total_receive, xmr(10))
        self.assertEqual(
            [(leg.offer_id, leg.amount) for leg in plan.legs],
            [(b"A", xmr(1)), (b"B", xmr(9))],
        )

    def test_skips_offers_too_small_for_the_redeem_fee(self):
        # floor = 20 * 5e8 * 1604 / 1000 = 0.01604 XMR; DUST is below it.
        book = [
            FakeOffer(b"BIG", 4, 0.42, min_bid_amount=0.1, a_fee_rate=500_000_000),
            FakeOffer(b"DUST", 0.0001, 0.42, a_fee_rate=500_000_000),
        ]
        swap_client = FakeSwapClient(
            book, market_rate=ltc(0.43), redeem_fee_rate=500_000_000
        )

        plan, _, _ = planMultiBid(
            swap_client, Coins.XMR, Coins.LTC, FILL_RECEIVE, xmr(4)
        )

        self.assertIn((b"DUST", REASON_FEE_TOO_HIGH), exclusions(plan))
        self.assertEqual([leg.offer_id for leg in plan.legs], [b"BIG"])

    def test_a_big_offer_is_not_bid_below_its_redeem_floor(self):
        # BIG could fill 1, but the target is under its 0.01604 redeem floor, so
        # taking that sliver would be mostly fee - leave it unused, unfilled.
        book = [FakeOffer(b"BIG", 1, 0.42, a_fee_rate=500_000_000)]
        swap_client = FakeSwapClient(
            book, market_rate=ltc(0.43), redeem_fee_rate=500_000_000
        )

        plan, _, _ = planMultiBid(
            swap_client, Coins.XMR, Coins.LTC, FILL_RECEIVE, xmr(0.0005)
        )

        self.assertEqual(plan.legs, [])
        self.assertEqual(plan.unfilled, xmr(0.0005))

    def test_secret_hash_offers_use_the_live_redeem_fee(self):
        # No stored rate, so the floor comes from the live fee rate: 20 * 5e4 *
        # 100 // 1000 = 0.001 BTC; the dust HTLC offer is below it.
        common = dict(
            coin_from=Coins.BTC,
            coin_to=Coins.LTC,
            swap_type=SwapTypes.SELLER_FIRST,
        )
        book = [
            FakeOffer(b"BIG", 4, 0.42, min_bid_amount=0.1, **common),
            FakeOffer(b"DUST", 0.0001, 0.42, **common),
        ]
        swap_client = FakeSwapClient(book, market_rate=ltc(0.43), fee_rate=0.0005)

        plan, _, _ = planMultiBid(
            swap_client, Coins.BTC, Coins.LTC, FILL_RECEIVE, units(4, Coins.BTC)
        )

        self.assertIn((b"DUST", REASON_FEE_TOO_HIGH), exclusions(plan))
        self.assertEqual([leg.offer_id for leg in plan.legs], [b"BIG"])

    def test_normal_bid_uses_the_stored_leader_fee(self):
        # Buying a scripted coin redeems the coin A lock, sized by the same
        # a_fee_rate, so a leg too small to clear it is skipped.
        common = dict(coin_from=Coins.LTC, coin_to=Coins.XMR)
        book = [
            FakeOffer(
                b"BIG", 4, 2.0, min_bid_amount=0.1, a_fee_rate=5_000_000, **common
            ),
            FakeOffer(b"DUST", 0.0001, 2.0, a_fee_rate=5_000_000, **common),
        ]
        swap_client = FakeSwapClient(book, market_rate=xmr(2.0))

        plan, _, _ = planMultiBid(
            swap_client, Coins.LTC, Coins.XMR, FILL_RECEIVE, ltc(4)
        )

        self.assertIn((b"DUST", REASON_FEE_TOO_HIGH), exclusions(plan))
        self.assertEqual([leg.offer_id for leg in plan.legs], [b"BIG"])

    def test_reverse_bid_uses_the_coin_from_fee(self):
        # The coin B lock-spend is paid in coin_from at its wallet's rate, not
        # at either rate the offer carries.
        book = [
            FakeOffer(
                b"A",
                4,
                0.42,
                min_bid_amount=0.1,
                a_fee_rate=100_000_000,
                b_fee_rate=1_000,
            )
        ]
        swap_client = FakeSwapClient(
            book, market_rate=ltc(0.43), redeem_fee_rate=10_000_000
        )

        plan, _, _ = planMultiBid(
            swap_client, Coins.XMR, Coins.LTC, FILL_RECEIVE, xmr(1)
        )

        ci = swap_client.ci(Coins.XMR)
        self.assertEqual(plan.fees, xmr_redeem_fee(swap_client))
        for offer_rate in (100_000_000, 1_000):
            self.assertNotEqual(
                plan.fees,
                ci.feeForVSize(offer_rate, ci.xmr_swap_b_lock_spend_tx_vsize()),
            )

    def test_the_wallet_redeem_rate_overrides_the_offer_rate(self):
        # Monero sweeps at its own priority, so that rate sizes the redeem
        # instead of the one the offer committed to.
        book = [FakeOffer(b"A", 4, 0.42, min_bid_amount=0.1, a_fee_rate=1_000)]
        swap_client = FakeSwapClient(
            book, market_rate=ltc(0.43), redeem_fee_rate=100_000_000
        )

        plan, _, _ = planMultiBid(
            swap_client, Coins.XMR, Coins.LTC, FILL_RECEIVE, xmr(1)
        )

        self.assertEqual(plan.fees, xmr_redeem_fee(swap_client))

    def test_does_not_split_across_equal_rate_offers(self):
        # Three offers at one rate, the first big enough for the whole buy;
        # splitting would only add redeem fees, so expect a single leg.
        book = [
            FakeOffer(o, 5, 0.42, min_bid_amount=0.1, a_fee_rate=100_000_000)
            for o in (b"A", b"B", b"C")
        ]
        swap_client = FakeSwapClient(
            book, market_rate=ltc(0.43), redeem_fee_rate=100_000_000
        )

        plan, _, _ = planMultiBid(
            swap_client, Coins.XMR, Coins.LTC, FILL_RECEIVE, xmr(3)
        )

        self.assertEqual(len(plan.legs), 1)
        self.assertEqual(plan.total_receive - plan.fees, xmr(3))

    def test_receive_mode_grosses_up_for_the_redeem_fee(self):
        # fee = 1e8 * 1604 / 1000 per leg, deducted when the leg is
        # redeemed, so buy that much extra to net the requested target.
        book = [FakeOffer(b"A", 4, 0.42, min_bid_amount=0.1, a_fee_rate=100_000_000)]
        swap_client = FakeSwapClient(
            book, market_rate=ltc(0.43), redeem_fee_rate=100_000_000
        )

        plan, _, _ = planMultiBid(
            swap_client, Coins.XMR, Coins.LTC, FILL_RECEIVE, xmr(1)
        )

        fee = xmr_redeem_fee(swap_client)
        self.assertEqual(plan.fees, fee)
        self.assertEqual(plan.legs[0].amount, xmr(1) + fee)
        self.assertEqual(plan.total_receive, xmr(1) + fee)

    def test_receive_mode_grosses_up_across_every_leg(self):
        # Two legs are needed to fill, so the gross-up covers both redeem fees.
        book = [
            FakeOffer(b"A", 1, 0.42, amount_negotiable=False, a_fee_rate=100_000_000),
            FakeOffer(b"B", 4, 0.43, min_bid_amount=0.1, a_fee_rate=100_000_000),
        ]
        swap_client = FakeSwapClient(
            book, market_rate=ltc(0.43), redeem_fee_rate=100_000_000
        )

        plan, _, _ = planMultiBid(
            swap_client, Coins.XMR, Coins.LTC, FILL_RECEIVE, xmr(3)
        )

        self.assertEqual(len(plan.legs), 2)
        fee = xmr_redeem_fee(swap_client)
        self.assertEqual(plan.fees, 2 * fee)
        self.assertEqual(plan.total_receive, xmr(3) + 2 * fee)

    def test_spend_mode_takes_the_redeem_fee_out_of_what_is_received(self):
        # Spending a fixed budget, the redeem fee is not added to the target but
        # still comes out of the received amount, so it is reported net.
        book = [FakeOffer(b"A", 4, 0.42, min_bid_amount=0.1, a_fee_rate=100_000_000)]
        swap_client = FakeSwapClient(
            book, market_rate=ltc(0.43), redeem_fee_rate=100_000_000
        )

        plan, _, _ = planMultiBid(
            swap_client, Coins.XMR, Coins.LTC, FILL_SPEND, ltc(0.42)
        )

        fee = xmr_redeem_fee(swap_client)
        self.assertEqual(plan.fees, fee)
        self.assertEqual(plan.total_receive - plan.fees, xmr(1) - fee)

    def test_a_picked_dust_offer_is_still_bid_on(self):
        book = [FakeOffer(b"DUST", 0.0001, 0.42, a_fee_rate=500_000_000)]
        swap_client = FakeSwapClient(book)

        plan, _, _ = planMultiBid(
            swap_client,
            Coins.XMR,
            Coins.LTC,
            FILL_RECEIVE,
            xmr(0.0001),
            manual_offers=[b"DUST"],
        )

        self.assertEqual([leg.offer_id for leg in plan.legs], [b"DUST"])

    def test_market_anchor_excludes_offers_above_the_limit(self):
        # Limit is 0.43 * 1.05 = 0.4515, so C at 0.45 stays and a 0.46 is cut.
        book = self.book() + [FakeOffer(b"D", 20, 0.46, min_bid_amount=0.1)]
        swap_client = FakeSwapClient(book, market_rate=ltc(0.43))

        plan, _, limit_rate = planMultiBid(
            swap_client,
            Coins.XMR,
            Coins.LTC,
            FILL_RECEIVE,
            xmr(30),
            anchor=ANCHOR_MARKET,
            slip_percent=5.0,
        )

        self.assertEqual(limit_rate, ltc(0.4515))
        self.assertNotIn(b"D", [leg.offer_id for leg in plan.legs])
        self.assertEqual(plan.total_receive, xmr(18))
        self.assertEqual(plan.unfilled, xmr(12))

    def test_best_anchor_slips_from_the_cheapest_offer(self):
        swap_client = FakeSwapClient(self.book(), market_rate=ltc(0.43))

        plan, _, limit_rate = planMultiBid(
            swap_client,
            Coins.XMR,
            Coins.LTC,
            FILL_RECEIVE,
            xmr(20),
            anchor=ANCHOR_BEST,
            slip_percent=5.0,
        )

        # Cheapest is A at 0.42, so the limit is 0.441 and C at 0.45 is cut.
        self.assertEqual(limit_rate, ltc(0.441))
        self.assertEqual(sorted(leg.offer_id for leg in plan.legs), [b"A", b"B"])

    def test_market_anchor_refuses_to_plan_without_a_market_rate(self):
        swap_client = FakeSwapClient(self.book(), market_rate=None)

        with self.assertRaises(ValueError) as e:
            planMultiBid(
                swap_client,
                Coins.XMR,
                Coins.LTC,
                FILL_RECEIVE,
                xmr(10),
                anchor=ANCHOR_MARKET,
            )
        self.assertIn("Market rate unavailable", str(e.exception))

    def test_best_anchor_still_works_without_a_market_rate(self):
        swap_client = FakeSwapClient(self.book(), market_rate=None)

        plan, market_rate, limit_rate = planMultiBid(
            swap_client,
            Coins.XMR,
            Coins.LTC,
            FILL_RECEIVE,
            xmr(10),
            anchor=ANCHOR_BEST,
        )

        self.assertIsNone(market_rate)
        self.assertEqual(plan.total_receive, xmr(10))

    def test_skips_offers_without_auto_accept(self):
        book = [
            FakeOffer(b"cheap", 10, 0.40, auto_accept_type=AUTO_ACCEPT_NONE),
            FakeOffer(b"auto", 10, 0.50, min_bid_amount=0.1),
        ]
        swap_client = FakeSwapClient(book, market_rate=ltc(0.50))

        plan, _, _ = planMultiBid(
            swap_client, Coins.XMR, Coins.LTC, FILL_RECEIVE, xmr(5)
        )

        self.assertEqual([leg.offer_id for leg in plan.legs], [b"auto"])

    def test_rejects_a_same_coin_pair(self):
        with self.assertRaises(ValueError):
            planMultiBid(FakeSwapClient(), Coins.XMR, Coins.XMR, FILL_RECEIVE, xmr(1))

    def own_book(self):
        mine = FakeOffer(b"mine", 10, 0.40, min_bid_amount=0.1)
        mine.was_sent = True
        return [mine] + self.book()

    def test_own_offers_are_skipped(self):
        swap_client = FakeSwapClient(self.own_book(), market_rate=ltc(0.43))

        plan, _, _ = planMultiBid(
            swap_client, Coins.XMR, Coins.LTC, FILL_RECEIVE, xmr(4)
        )

        self.assertFalse(swap_client.list_filters["include_sent"])
        self.assertNotIn(b"mine", [leg.offer_id for leg in plan.legs])
        self.assertIn((b"mine", REASON_OWN), exclusions(plan))

    def test_offers_locked_too_briefly_are_skipped(self):
        short = FakeOffer(b"short", 10, 0.42, lock_value=4 * 60 * 60)
        swap_client = FakeSwapClient([short], market_rate=ltc(0.43))

        plan, _, _ = planMultiBid(
            swap_client, Coins.XMR, Coins.LTC, FILL_RECEIVE, xmr(4)
        )

        self.assertEqual(plan.legs, [])
        self.assertIn((b"short", REASON_LOCK_TOO_SHORT), exclusions(plan))

    def test_own_offers_can_be_bid_on(self):
        swap_client = FakeSwapClient(self.own_book(), market_rate=ltc(0.43))

        plan, _, _ = planMultiBid(
            swap_client,
            Coins.XMR,
            Coins.LTC,
            FILL_RECEIVE,
            xmr(4),
            allow_self_bids=True,
        )

        self.assertTrue(swap_client.list_filters["include_sent"])
        # The cheapest of the book, so the whole fill comes from it.
        self.assertEqual(
            [(leg.offer_id, leg.amount) for leg in plan.legs], [(b"mine", xmr(4))]
        )
        self.assertNotIn(b"mine", [offer_id for offer_id, _ in exclusions(plan)])

    def test_a_picked_offer_is_bid_on_whatever_its_rate(self):
        dear = FakeOffer(b"dear", 20, 0.46, min_bid_amount=0.1)
        dear.was_sent = True
        swap_client = FakeSwapClient(self.book() + [dear], market_rate=ltc(0.43))

        plan, _, limit_rate = planMultiBid(
            swap_client,
            Coins.XMR,
            Coins.LTC,
            FILL_RECEIVE,
            xmr(4),
            manual_offers=[b"dear"],
        )

        self.assertTrue(swap_client.list_filters["include_sent"])
        self.assertIsNone(limit_rate)
        self.assertEqual(
            [(leg.offer_id, leg.amount) for leg in plan.legs], [(b"dear", xmr(4))]
        )
        self.assertEqual(
            exclusions(plan),
            [
                (b"A", REASON_NOT_PICKED),
                (b"B", REASON_NOT_PICKED),
                (b"C", REASON_NOT_PICKED),
            ],
        )

    def test_reports_why_each_offer_was_passed_over(self):
        book = self.book() + [
            FakeOffer(b"dear", 20, 0.46, min_bid_amount=0.1),
            FakeOffer(b"manual", 20, 0.42, auto_accept_type=AUTO_ACCEPT_NONE),
        ]
        swap_client = FakeSwapClient(book, market_rate=ltc(0.43))

        # A takes the whole 4, leaving C unused; B is fixed at 9, above the request.
        plan, _, _ = planMultiBid(
            swap_client, Coins.XMR, Coins.LTC, FILL_RECEIVE, xmr(4)
        )

        self.assertEqual([leg.offer_id for leg in plan.legs], [b"A"])
        self.assertEqual(
            exclusions(plan),
            [
                (b"manual", REASON_NO_AUTO_ACCEPT),
                (b"B", REASON_MIN_TOO_HIGH),
                (b"C", REASON_NOT_NEEDED),
                (b"dear", REASON_OVER_LIMIT),
            ],
        )

    def test_reports_a_minimum_above_the_requested_amount(self):
        book = self.book() + [FakeOffer(b"chunky", 20, 0.40, min_bid_amount=10)]
        swap_client = FakeSwapClient(book, market_rate=ltc(0.43))

        plan, _, _ = planMultiBid(
            swap_client, Coins.XMR, Coins.LTC, FILL_RECEIVE, xmr(4)
        )

        self.assertEqual([leg.offer_id for leg in plan.legs], [b"A"])
        self.assertIn((b"chunky", REASON_MIN_TOO_HIGH), exclusions(plan))

    def test_reports_a_minimum_above_what_the_spend_buys(self):
        book = self.book() + [FakeOffer(b"chunky", 20, 0.40, min_bid_amount=10)]
        swap_client = FakeSwapClient(book, market_rate=ltc(0.43))

        plan, _, _ = planMultiBid(swap_client, Coins.XMR, Coins.LTC, FILL_SPEND, ltc(1))

        self.assertIn((b"chunky", REASON_MIN_TOO_HIGH), exclusions(plan))


class TestEvmPairs(unittest.TestCase):
    def test_buying_eth_with_xmr(self):
        book = [
            FakeOffer(
                b"E1", 2, 0.5, Coins.ETH, Coins.XMR, swap_type=SwapTypes.EVM_XMR_SWAP
            ),
            FakeOffer(
                b"E2", 2, 0.52, Coins.ETH, Coins.XMR, swap_type=SwapTypes.EVM_XMR_SWAP
            ),
        ]
        swap_client = FakeSwapClient(book, market_rate=xmr(0.5), balance=xmr(5))
        plan, _, _ = planMultiBid(
            swap_client, Coins.ETH, Coins.XMR, FILL_RECEIVE, units(3, Coins.ETH)
        )
        # Receive mode grosses up by each leg's claim fee
        self.assertEqual([leg.offer_id for leg in plan.legs], [b"E1", b"E2"])
        self.assertEqual(plan.fees, 2 * EVM_CLAIM_FEE)
        self.assertEqual(plan.total_receive, units(3, Coins.ETH) + 2 * EVM_CLAIM_FEE)

        placeMultiBid(
            swap_client,
            [{"offer_id": leg.offer_id, "amount": leg.amount} for leg in plan.legs],
        )
        self.assertEqual([p[0] for p in swap_client.posted], ["postBid", "postBid"])
        self.assertTrue(
            all("reserved_prevouts" not in o for o in swap_client.post_options)
        )

    def test_buying_xmr_with_eth(self):
        book = [
            FakeOffer(
                b"X1", 1, 2.0, Coins.XMR, Coins.ETH, swap_type=SwapTypes.EVM_XMR_SWAP
            ),
            FakeOffer(
                b"X2", 1, 2.0, Coins.XMR, Coins.ETH, swap_type=SwapTypes.EVM_XMR_SWAP
            ),
        ]
        balance: int = units(3, Coins.ETH)
        swap_client = FakeSwapClient(
            book, market_rate=units(2.0, Coins.ETH), fee_rate=0.0001
        )
        swap_client._cis[Coins.ETH] = make_evm_ci(balance)
        ci_xmr = swap_client.ci(Coins.XMR)
        sweep_fee: int = ci_xmr.feeForVSize(
            ci_xmr.make_int(0.0001, r=1), ci_xmr.xmr_swap_b_lock_spend_tx_vsize()
        )

        plan, _, _ = planMultiBid(
            swap_client, Coins.XMR, Coins.ETH, FILL_SPEND, None, spend_max=True
        )
        self.assertEqual(plan.num_bids, 2)
        # Spend max leaves each leg's escrow gas and refund reserve in the account
        self.assertEqual(
            plan.total_spend, balance - 2 * (EVM_SWAP_FEE + EVM_REFUND_RESERVE)
        )
        self.assertEqual(plan.fees, 2 * sweep_fee)

        legs = [{"offer_id": leg.offer_id, "amount": leg.amount} for leg in plan.legs]
        swap_client._cis[Coins.ETH] = make_evm_ci(balance - 1)
        with self.assertRaisesRegex(ValueError, "Insufficient"):
            placeMultiBid(swap_client, legs)
        swap_client._cis[Coins.ETH] = make_evm_ci(balance)
        placed, failed, _ = placeMultiBid(swap_client, legs)
        self.assertEqual((len(placed), failed), (2, []))
        self.assertTrue(
            all("reserved_prevouts" not in o for o in swap_client.post_options)
        )

    def test_open_evm_swap_is_held_back(self):
        book = [
            FakeOffer(
                b"X1", 1, 2.0, Coins.XMR, Coins.ETH, swap_type=SwapTypes.EVM_XMR_SWAP
            ),
            FakeOffer(
                b"X2", 1, 2.0, Coins.XMR, Coins.ETH, swap_type=SwapTypes.EVM_XMR_SWAP
            ),
        ]
        balance: int = units(3, Coins.ETH)
        swap_client = FakeSwapClient(
            book, market_rate=units(2.0, Coins.ETH), fee_rate=0.0001
        )
        swap_client._cis[Coins.ETH] = make_evm_ci(balance)
        # Our bid on an XMR->ETH offer, accepted, its escrow not yet sent
        escrow: int = units(0.5, Coins.ETH)
        swap_client.swaps_in_progress[b"open"] = (
            SimpleNamespace(
                state=BidStates.BID_ACCEPTED,
                was_received=False,
                amount=units(0.25, Coins.XMR),
                amount_to=escrow,
            ),
            book[0],
        )
        plan, _, _ = planMultiBid(
            swap_client, Coins.XMR, Coins.ETH, FILL_SPEND, None, spend_max=True
        )
        needs: int = EVM_SWAP_FEE + EVM_REFUND_RESERVE
        self.assertEqual(plan.total_spend, balance - escrow - needs - 2 * needs)

        # Once locked, its escrow and lock gas are spent; after the drip, only
        # setReady and the reserve remain
        bid = swap_client.swaps_in_progress[b"open"][0]
        bid.state = BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED
        swap_client.evm_swaps[b"open"] = SimpleNamespace(
            gas_request=1, gas_drip_txid=b"sent"
        )
        swap_client._cis[Coins.ETH] = make_evm_ci(balance - escrow - EVM_LOCK_FEE)
        plan, _, _ = planMultiBid(
            swap_client, Coins.XMR, Coins.ETH, FILL_SPEND, None, spend_max=True
        )
        self.assertEqual(
            plan.total_spend,
            balance
            - escrow
            - EVM_LOCK_FEE
            - (EVM_READY_FEE + EVM_REFUND_RESERVE)
            - 2 * needs,
        )


class TestRateScale(unittest.TestCase):
    """A rate is scaled by coin_to, so a pair whose coins differ in exponent
    (Monero has 12 places, Litecoin 8) catches a rate built to the wrong scale."""

    def test_plans_the_reverse_direction(self):
        # Buying Litecoin and paying Monero: coin_to now carries the larger
        # exponent. A market rate built against coin_from lands 10^4 too low
        # here, putting the limit under every offer and emptying the book.
        book = [FakeOffer(b"A", 10, 3.0, coin_from=Coins.LTC, coin_to=Coins.XMR)]
        swap_client = FakeSwapClient(book, market_rate=xmr(3.0))

        plan, market_rate, limit_rate = planMultiBid(
            swap_client, Coins.LTC, Coins.XMR, FILL_RECEIVE, ltc(2)
        )

        self.assertEqual(market_rate, xmr(3.0))
        self.assertEqual(limit_rate, xmr(3.15))
        # The receive grosses up by the lock spend fee, the buffer at a zero rate
        total_receive: int = ltc(2) + ADAPTOR_SIG_LOCK_SPEND_FEE_BUFFER
        self.assertEqual(plan.num_bids, 1)
        self.assertEqual(plan.total_receive, total_receive)
        self.assertEqual(plan.total_spend, total_receive * 3 * 10**4)
        self.assertEqual(plan.unfilled, 0)

    def test_reports_the_rate_against_market_at_par(self):
        book = [FakeOffer(b"A", 10, 3.0, coin_from=Coins.LTC, coin_to=Coins.XMR)]
        swap_client = FakeSwapClient(book, market_rate=xmr(3.0))

        plan, market_rate, limit_rate = planMultiBid(
            swap_client, Coins.LTC, Coins.XMR, FILL_RECEIVE, ltc(2)
        )
        described = describePlan(
            swap_client,
            Coins.LTC,
            Coins.XMR,
            FILL_RECEIVE,
            plan,
            market_rate,
            limit_rate,
        )

        self.assertEqual(described["pct_vs_market"], 0.0)
        self.assertEqual(described["avg_rate"], "3.000000000000")
        self.assertEqual(described["market_rate"], "3.000000000000")
        self.assertEqual(described["total_receive"], "2.00000012")
        self.assertEqual(described["total_spend"], "6.000000360000")


def outs(*values):
    return [
        {"txid": bytes((i,)).hex() * 32, "vout": 0, "value": v}
        for i, v in enumerate(values)
    ]


class TestAssignPrevouts(unittest.TestCase):
    def values(self, outputs, assigned):
        by_txid = {o["txid"]: o["value"] for o in outputs}
        return [sorted(by_txid[p["txid"]] for p in leg) for leg in assigned]

    def test_gives_each_leg_the_smallest_output_that_covers_it(self):
        outputs = outs(10, 5, 3)
        assigned = assign_prevouts(outputs, [3, 5, 10])
        self.assertEqual(self.values(outputs, assigned), [[3], [5], [10]])

    def test_no_two_legs_share_an_output(self):
        outputs = outs(10, 10, 10)
        assigned = assign_prevouts(outputs, [1, 1, 1])
        spent = [p["txid"] for leg in assigned for p in leg]
        self.assertEqual(len(set(spent)), 3)

    def test_combines_outputs_when_none_covers_a_leg_alone(self):
        outputs = outs(4, 3, 2)
        assigned = assign_prevouts(outputs, [6, 2])
        self.assertEqual(self.values(outputs, assigned), [[3, 4], [2]])

    def test_charges_a_combining_leg_for_its_extra_inputs(self):
        # 4 + 3 covers a need of 6, but not once the second input costs 2.
        self.assertIsNone(assign_prevouts(outs(4, 3), [6], extra_input_costs=[2]))
        self.assertIsNotNone(assign_prevouts(outs(4, 3), [6], extra_input_costs=[1]))

    def test_takes_no_more_outputs_than_a_leg_needs(self):
        # 4 + 3 covers a need of 6 plus the second input, so the 2 is left for
        # the other leg rather than swallowed by the first.
        outputs = outs(4, 3, 2)
        assigned = assign_prevouts(outputs, [6, 2], extra_input_costs=[1, 1])
        self.assertEqual(self.values(outputs, assigned), [[3, 4], [2]])

    def test_rejects_a_wallet_that_cannot_cover_every_leg(self):
        # 5 5 5 1 1 against legs of 1 2 3 4 5: the three fives go to the three
        # largest legs and 1 + 1 cannot cover the leg needing 2.
        self.assertIsNone(assign_prevouts(outs(5, 5, 5, 1, 1), [1, 2, 3, 4, 5]))

    def test_rejects_one_output_shared_by_two_legs(self):
        self.assertIsNone(assign_prevouts(outs(100), [1, 1]))

    def test_covers_legs_from_a_single_output_each(self):
        self.assertIsNotNone(assign_prevouts(outs(100, 100), [1, 1]))


class TestPlaceMultiBid(unittest.TestCase):

    def legs(self, swap_client):
        return [
            {"offer_id": b"A", "amount": xmr(1)},
            {"offer_id": b"B", "amount": xmr(9)},
        ]

    def book(self):
        return [
            FakeOffer(b"A", 4, 0.42, min_bid_amount=0.1),
            FakeOffer(b"B", 9, 0.43, amount_negotiable=False),
        ]

    def leader_client(self, *values):
        # coin_from XMR makes these reverse bids, so the bidder leads.
        swap_client = FakeSwapClient(self.book())
        swap_client.ci(Coins.LTC).outputs = outs(*values)
        return swap_client

    def test_gives_each_led_leg_its_own_inputs(self):
        swap_client = self.leader_client(ltc(10), ltc(10))

        placed, failed, _ = placeMultiBid(swap_client, self.legs(swap_client))

        self.assertEqual(len(placed), 2)
        self.assertEqual(failed, [])
        stored = [
            json.loads(swap_client.kv[f"bid_prevouts:{p['bid_id']}"]) for p in placed
        ]
        spent = [(o["txid"], o["vout"]) for leg in stored for o in leg]
        self.assertEqual(len(set(spent)), 2)

    def test_passes_each_led_leg_its_reserved_inputs(self):
        swap_client = self.leader_client(ltc(10), ltc(10))

        placed, _, _ = placeMultiBid(swap_client, self.legs(swap_client))

        self.assertEqual(
            [options["reserved_prevouts"] for options in swap_client.post_options],
            [json.loads(swap_client.kv[f"bid_prevouts:{p['bid_id']}"]) for p in placed],
        )

    def test_reserves_the_inputs_it_assigns(self):
        swap_client = self.leader_client(ltc(10), ltc(10))

        placeMultiBid(swap_client, self.legs(swap_client))

        self.assertEqual(len(swap_client.ci(Coins.LTC).locked), 2)

    def test_leaves_each_led_leg_room_for_change(self):
        book = [
            FakeOffer(b"A", 4, 0.42, min_bid_amount=0.1, b_fee_rate=100_000),
            FakeOffer(b"B", 9, 0.43, amount_negotiable=False, b_fee_rate=100_000),
        ]
        swap_client = FakeSwapClient(book)
        ci = swap_client.ci(Coins.LTC)
        lock_fee = ci.feeForVSize(100_000, ci.est_lock_tx_vsize())
        input_fee = ci.feeForVSize(100_000, ci.est_tx_input_vsize())
        lock_only = [ltc(0.42) + lock_fee, ltc(3.87) + lock_fee]
        swap_client.ci(Coins.LTC).outputs = outs(*lock_only)

        placeMultiBid(swap_client, self.legs(swap_client))

        self.assertEqual(
            swap_client.ci(Coins.LTC).split_calls,
            [[value + input_fee for value in lock_only]],
        )

    def test_splits_one_output_the_legs_cannot_share(self):
        swap_client = self.leader_client(ltc(100))

        placed, failed, _ = placeMultiBid(swap_client, self.legs(swap_client))

        self.assertEqual(len(placed), 2)
        self.assertEqual(failed, [])
        self.assertEqual(len(swap_client.ci(Coins.LTC).split_calls), 1)
        stored = [
            json.loads(swap_client.kv[f"bid_prevouts:{p['bid_id']}"]) for p in placed
        ]
        spent = [(o["txid"], o["vout"]) for leg in stored for o in leg]
        self.assertEqual(len(set(spent)), 2)

    def test_refuses_to_lead_legs_it_cannot_split_for(self):
        swap_client = self.leader_client(ltc(100))
        swap_client.ci(Coins.LTC).split_fails = True

        with self.assertRaises(ValueError) as e:
            placeMultiBid(swap_client, self.legs(swap_client))

        self.assertIn("splitting it failed", str(e.exception))
        self.assertEqual(swap_client.posted, [])

    def test_does_not_split_when_the_outputs_already_fit(self):
        swap_client = self.leader_client(ltc(10), ltc(10))

        placeMultiBid(swap_client, self.legs(swap_client))

        self.assertEqual(swap_client.ci(Coins.LTC).split_calls, [])

    def test_does_not_preselect_when_the_bidder_follows(self):
        swap_client = FakeSwapClient(
            [
                FakeOffer(b"A", 4, 0.42, coin_from=Coins.BTC, coin_to=Coins.XMR),
                FakeOffer(b"B", 9, 0.43, coin_from=Coins.BTC, coin_to=Coins.XMR),
            ],
            balance=xmr(100),
        )
        swap_client.ci(Coins.XMR).outputs = outs(xmr(100))

        placed, failed, _ = placeMultiBid(
            swap_client,
            [
                {"offer_id": b"A", "amount": units(1, Coins.BTC)},
                {"offer_id": b"B", "amount": units(9, Coins.BTC)},
            ],
        )

        self.assertEqual(len(placed), 2)
        self.assertEqual(swap_client.ci(Coins.XMR).locked, [])
        self.assertFalse(
            any("reserved_prevouts" in options for options in swap_client.post_options)
        )

    def test_places_every_leg(self):
        swap_client = FakeSwapClient(self.book())

        placed, failed, _ = placeMultiBid(swap_client, self.legs(swap_client))

        self.assertEqual(len(placed), 2)
        self.assertEqual(failed, [])
        self.assertEqual(
            [(m, o) for m, o, _ in swap_client.posted],
            [("postXmrBid", b"A"), ("postXmrBid", b"B")],
        )

    def test_marks_every_placed_bid_with_the_one_plan(self):
        swap_client = FakeSwapClient(self.book())

        placed, _, plan_id = placeMultiBid(swap_client, self.legs(swap_client))

        self.assertEqual(len(plan_id), PLAN_ID_LENGTH)
        self.assertEqual(
            swap_client.bid_plans,
            {bytes.fromhex(bid["bid_id"]): plan_id for bid in placed},
        )

    def test_a_failed_leg_is_not_marked(self):
        swap_client = FakeSwapClient(self.book())
        swap_client.fail_offers.add(b"B")

        placed, failed, plan_id = placeMultiBid(swap_client, self.legs(swap_client))

        self.assertEqual(len(placed), 1)
        self.assertEqual(len(failed), 1)
        self.assertEqual(
            list(swap_client.bid_plans.values()),
            [plan_id],
        )

    def test_a_plan_is_not_shared_between_buys(self):
        swap_client = FakeSwapClient(self.book())

        _, _, first = placeMultiBid(swap_client, self.legs(swap_client))
        _, _, second = placeMultiBid(swap_client, self.legs(swap_client))

        self.assertNotEqual(first, second)

    def test_a_retry_reuses_the_given_plan(self):
        swap_client = FakeSwapClient(self.book())
        original = b"\x11" * PLAN_ID_LENGTH

        placed, _, plan_id = placeMultiBid(
            swap_client, self.legs(swap_client), plan_id=original
        )

        self.assertEqual(plan_id, original)
        self.assertEqual(
            swap_client.bid_plans,
            {bytes.fromhex(bid["bid_id"]): original for bid in placed},
        )

    def test_a_new_plan_stores_its_requested_target(self):
        swap_client = FakeSwapClient(self.book())

        _, _, plan_id = placeMultiBid(swap_client, self.legs(swap_client))

        self.assertEqual(
            swap_client.kv[f"plan_target:{plan_id.hex()}"],
            str(xmr(1) + xmr(9)),
        )

    def test_a_retry_does_not_overwrite_the_target(self):
        swap_client = FakeSwapClient(self.book())
        original = b"\x22" * PLAN_ID_LENGTH
        swap_client.kv[f"plan_target:{original.hex()}"] = str(xmr(10))

        placeMultiBid(swap_client, self.legs(swap_client), plan_id=original)

        self.assertEqual(
            swap_client.kv[f"plan_target:{original.hex()}"],
            str(xmr(10)),
        )

    def test_rejects_more_bids_than_the_spend_coin_can_batch(self):
        # Paying XMR caps a plan at 15 bids: one Monero tx holds 16 outputs.
        offers = [
            FakeOffer(bytes((i,)) * 28, 1, 0.5, coin_from=Coins.LTC, coin_to=Coins.XMR)
            for i in range(16)
        ]
        legs = [{"offer_id": o.offer_id, "amount": ltc(0.1)} for o in offers]
        swap_client = FakeSwapClient(offers)

        with self.assertRaises(ValueError) as e:
            placeMultiBid(swap_client, legs)
        self.assertIn("at most 15", str(e.exception))
        self.assertEqual(swap_client.posted, [])

    def test_allows_many_bids_when_the_spend_coin_is_unbounded(self):
        # Paying LTC has no per-tx output cap, so a large plan is fine.
        offers = [
            FakeOffer(bytes((i,)) * 28, 1, 0.5, coin_from=Coins.XMR, coin_to=Coins.LTC)
            for i in range(16)
        ]
        legs = [{"offer_id": o.offer_id, "amount": xmr(0.1)} for o in offers]
        swap_client = FakeSwapClient(offers)

        placed, failed, _ = placeMultiBid(swap_client, legs)
        self.assertEqual(len(placed), 16)
        self.assertEqual(failed, [])

    def test_routes_non_xmr_offers_to_postbid(self):
        book = [
            FakeOffer(
                b"A", 4, 0.42, min_bid_amount=0.1, swap_type=SwapTypes.SELLER_FIRST
            )
        ]
        swap_client = FakeSwapClient(book)

        placeMultiBid(swap_client, [{"offer_id": b"A", "amount": xmr(1)}])

        self.assertEqual(swap_client.posted[0][0], "postBid")

    def test_blocks_the_whole_plan_when_the_balance_is_short(self):
        # 1 @ 0.42 + 9 @ 0.43 = 4.29 LTC needed.
        swap_client = FakeSwapClient(self.book(), balance=ltc(4.28))

        with self.assertRaises(ValueError) as e:
            placeMultiBid(swap_client, self.legs(swap_client))

        self.assertIn("Insufficient Litecoin balance", str(e.exception))
        self.assertEqual(swap_client.posted, [])

    def test_rejects_a_plan_that_spends_the_whole_balance(self):
        # 4.29 LTC needed; a balance of exactly that leaves nothing for the lock fee.
        swap_client = FakeSwapClient(self.book(), balance=ltc(4.29), fee_rate=0.0001)

        with self.assertRaises(ValueError) as e:
            placeMultiBid(swap_client, self.legs(swap_client))

        self.assertIn("including fees", str(e.exception))
        self.assertEqual(swap_client.posted, [])

    def test_places_when_the_balance_covers_the_spend_and_the_reserve(self):
        swap_client = FakeSwapClient(self.book(), balance=ltc(4.30), fee_rate=0.0001)

        placed, failed, _ = placeMultiBid(swap_client, self.legs(swap_client))

        self.assertEqual(len(placed), 2)
        self.assertEqual(failed, [])

    def test_a_spend_max_plan_places(self):
        swap_client = FakeSwapClient(
            self.book(), market_rate=ltc(0.43), balance=ltc(4.30), fee_rate=0.0001
        )
        plan, _, _ = planMultiBid(
            swap_client, Coins.XMR, Coins.LTC, FILL_SPEND, None, spend_max=True
        )

        placed, failed, _ = placeMultiBid(
            swap_client,
            [{"offer_id": leg.offer_id, "amount": leg.amount} for leg in plan.legs],
        )

        self.assertEqual(plan.unfilled, 0)
        self.assertEqual(len(placed), 2)
        self.assertEqual(failed, [])

    def test_a_spend_max_plan_paying_xmr_places(self):
        book = [
            FakeOffer(
                b"X",
                0.004,
                160,
                coin_from=Coins.BTC,
                coin_to=Coins.XMR,
                min_bid_amount=0.0001,
            ),
            FakeOffer(
                b"Y",
                0.01,
                161,
                coin_from=Coins.BTC,
                coin_to=Coins.XMR,
                min_bid_amount=0.0001,
            ),
        ]
        swap_client = FakeSwapClient(
            book, market_rate=xmr(160), balance=xmr(1), fee_rate=0.0001
        )
        plan, _, _ = planMultiBid(
            swap_client, Coins.BTC, Coins.XMR, FILL_SPEND, None, spend_max=True
        )

        placed, failed, _ = placeMultiBid(
            swap_client,
            [{"offer_id": leg.offer_id, "amount": leg.amount} for leg in plan.legs],
        )

        self.assertEqual(plan.unfilled, 0)
        self.assertEqual(len(placed), 2)
        self.assertEqual(failed, [])

    def test_a_failed_leg_does_not_stop_the_others(self):
        swap_client = FakeSwapClient(self.book())
        swap_client.fail_offers.add(b"A")

        placed, failed, _ = placeMultiBid(swap_client, self.legs(swap_client))

        self.assertEqual([p["offer_id"] for p in placed], [b"B".hex()])
        self.assertEqual([f["offer_id"] for f in failed], [b"A".hex()])
        self.assertIn("no longer available", failed[0]["error"])

    def test_an_invalid_leg_places_nothing(self):
        swap_client = FakeSwapClient(self.book())
        # B is not negotiable, so a partial bid on it can never be accepted.
        legs = [{"offer_id": b"B", "amount": xmr(5)}]

        with self.assertRaises(ValueError):
            placeMultiBid(swap_client, legs)

        self.assertEqual(swap_client.posted, [])

    def test_rejects_duplicate_offers(self):
        swap_client = FakeSwapClient(self.book())
        legs = [
            {"offer_id": b"A", "amount": xmr(1)},
            {"offer_id": b"A", "amount": xmr(1)},
        ]

        with self.assertRaises(ValueError):
            placeMultiBid(swap_client, legs)

    def test_rejects_legs_that_do_not_share_a_coin_to(self):
        book = self.book() + [FakeOffer(b"X", 4, 0.42, coin_to=Coins.BTC)]
        swap_client = FakeSwapClient(book)
        legs = [
            {"offer_id": b"A", "amount": xmr(1)},
            {"offer_id": b"X", "amount": xmr(1)},
        ]

        with self.assertRaises(ValueError):
            placeMultiBid(swap_client, legs)

    def test_rejects_legs_that_do_not_share_a_coin_from(self):
        # Same pay coin, different coin bought: not one plan, and the leg
        # amounts would not share a precision.
        book = self.book() + [FakeOffer(b"X", 4, 0.42, coin_from=Coins.BTC)]
        swap_client = FakeSwapClient(book)
        legs = [
            {"offer_id": b"A", "amount": xmr(1)},
            {"offer_id": b"X", "amount": xmr(1)},
        ]

        with self.assertRaises(ValueError):
            placeMultiBid(swap_client, legs)

    def test_rejects_an_unknown_offer(self):
        swap_client = FakeSwapClient(self.book())

        with self.assertRaises(ValueError):
            placeMultiBid(swap_client, [{"offer_id": b"Z", "amount": xmr(1)}])


class TestJsBidsBulk(unittest.TestCase):
    """The legs arrive as decoded JSON, not as form entries."""

    def setUp(self):
        self.offer_id = bytes(range(28))
        self.swap_client = FakeSwapClient(
            [FakeOffer(self.offer_id, 4, 0.42, min_bid_amount=0.1)]
        )
        self.handler = SimpleNamespace(
            server=SimpleNamespace(swap_client=self.swap_client)
        )

    def call(self, body):
        return json.loads(js_bids_bulk(self.handler, json.dumps(body), True))

    def test_places_a_leg_posted_as_json(self):
        rv = self.call({"legs": [{"offer_id": self.offer_id.hex(), "amount": "1.0"}]})

        self.assertEqual(rv["failed"], [])
        self.assertEqual(
            [(method, offer_id) for method, offer_id, _ in self.swap_client.posted],
            [("postXmrBid", self.offer_id)],
        )
        self.assertEqual(rv["placed"][0]["offer_id"], self.offer_id.hex())
        self.assertEqual(rv["placed"][0]["amount"], "1.000000000000")

        bid_id = bytes.fromhex(rv["placed"][0]["bid_id"])
        self.assertEqual(
            self.swap_client.bid_plans[bid_id], bytes.fromhex(rv["plan_id"])
        )

    def test_rejects_a_leg_missing_its_amount(self):
        with self.assertRaises(ValueError):
            self.call({"legs": [{"offer_id": self.offer_id.hex()}]})


class TestDescribePlan(unittest.TestCase):

    def test_reports_the_discount_against_market(self):
        book = [FakeOffer(b"A", 10, 0.40, min_bid_amount=0.1)]
        swap_client = FakeSwapClient(book, market_rate=ltc(0.50))

        plan, market_rate, limit_rate = planMultiBid(
            swap_client, Coins.XMR, Coins.LTC, FILL_RECEIVE, xmr(10)
        )
        described = describePlan(
            swap_client,
            Coins.XMR,
            Coins.LTC,
            FILL_RECEIVE,
            plan,
            market_rate,
            limit_rate,
        )

        self.assertEqual(described["coin_from"], "Monero")
        self.assertEqual(described["coin_to"], "Litecoin")
        self.assertEqual(described["total_receive"], "10.000000000000")
        self.assertEqual(described["total_spend"], "4.00000000")
        self.assertEqual(described["avg_rate"], "0.40000000")
        self.assertEqual(described["legs"][0]["rate"], "0.40000000")
        self.assertEqual(described["pct_vs_market"], -20.0)
        self.assertEqual(described["num_bids"], 1)
        self.assertEqual(described["unfilled"], "0.000000000000")

    def test_reports_the_fees_and_the_net_received(self):
        book = [FakeOffer(b"A", 4, 0.40, min_bid_amount=0.1, a_fee_rate=100_000_000)]
        swap_client = FakeSwapClient(
            book, market_rate=ltc(0.40), redeem_fee_rate=100_000_000
        )

        plan, market_rate, limit_rate = planMultiBid(
            swap_client, Coins.XMR, Coins.LTC, FILL_RECEIVE, xmr(1)
        )
        described = describePlan(
            swap_client,
            Coins.XMR,
            Coins.LTC,
            FILL_RECEIVE,
            plan,
            market_rate,
            limit_rate,
        )

        ci = swap_client.ci(Coins.XMR)
        fee = xmr_redeem_fee(swap_client)
        self.assertEqual(described["fees"], ci.format_amount(fee))
        self.assertEqual(described["net_receive"], "1.000000000000")
        self.assertEqual(described["total_receive"], ci.format_amount(xmr(1) + fee))

    def test_describes_a_skipped_offer_at_its_own_size(self):
        book = [
            FakeOffer(b"A", 10, 0.40, min_bid_amount=0.1),
            FakeOffer(b"dear", 20, 0.60, min_bid_amount=0.1),
        ]
        swap_client = FakeSwapClient(book, market_rate=ltc(0.40))

        plan, market_rate, limit_rate = planMultiBid(
            swap_client, Coins.XMR, Coins.LTC, FILL_RECEIVE, xmr(10)
        )
        described = describePlan(
            swap_client,
            Coins.XMR,
            Coins.LTC,
            FILL_RECEIVE,
            plan,
            market_rate,
            limit_rate,
        )

        # Cost is the whole offer at its rate, as none of it is being taken.
        self.assertEqual(
            described["excluded"],
            [
                {
                    "offer_id": b"dear".hex(),
                    "amount": "20.000000000000",
                    "rate": "0.60000000",
                    "cost": "12.00000000",
                    "reason": REASON_OVER_LIMIT,
                    "own": False,
                }
            ],
        )

    def test_marks_which_offers_are_your_own(self):
        mine = FakeOffer(b"mine", 10, 0.42, min_bid_amount=0.1)
        mine.was_sent = True
        swap_client = FakeSwapClient(
            [FakeOffer(b"A", 10, 0.40, min_bid_amount=0.1), mine],
            market_rate=ltc(0.43),
        )

        plan, market_rate, limit_rate = planMultiBid(
            swap_client,
            Coins.XMR,
            Coins.LTC,
            FILL_RECEIVE,
            xmr(15),
            allow_self_bids=True,
        )
        described = describePlan(
            swap_client,
            Coins.XMR,
            Coins.LTC,
            FILL_RECEIVE,
            plan,
            market_rate,
            limit_rate,
        )

        self.assertEqual(
            {leg["offer_id"]: leg["own"] for leg in described["legs"]},
            {b"A".hex(): False, b"mine".hex(): True},
        )


if __name__ == "__main__":
    unittest.main()
