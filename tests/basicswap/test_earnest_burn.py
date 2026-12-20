# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import sqlite3
import unittest
from types import SimpleNamespace

import basicswap.earnest_burn as earnest_burn
from basicswap.basicswap import BasicSwap
from basicswap.basicswap_util import (
    AutomationOverrideOptions,
    BidStates,
    TxStates,
    TxTypes,
)
from basicswap.chainparams import Coins
from basicswap.contrib.test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOutPart,
)
from basicswap.db import SwapTx
from basicswap.interface.btc.btc import BTCInterface
from basicswap.interface.part.part import PARTInterface
from basicswap.messages_npb import (
    OfferMessage,
    XmrBidAcceptMessage,
    XmrBidLockTxSigsMessage,
)
from basicswap.util.logging import BSXLogger
from tests.basicswap.util.common import REQUIRED_SETTINGS

BID_ID = bytes(range(28))
OTHER_BID_ID = bytes(range(1, 29))
KBVF = bytes(range(100, 132))
OTHER_KBVF = bytes(range(101, 133))
TXID = bytes(range(32))
# Particl's MAX_OP_RETURN_RELAY (policy/policy.h)
MAX_OP_RETURN_RELAY = 83


def make_ci(cls):
    coin_settings = {"rpcport": 0, "rpcauth": "none"}
    coin_settings.update(REQUIRED_SETTINGS)
    ci = cls(coin_settings, "regtest")
    ci._log = BSXLogger("test")
    return ci


class OfferMessageBefore(OfferMessage):
    _map = {k: v for k, v in OfferMessage._map.items() if k != 23}


def offer_message(**kwargs) -> OfferMessage:
    msg = OfferMessage()
    msg.protocol_version = 9
    msg.coin_from = int(Coins.PART)
    msg.coin_to = int(Coins.XMR)
    msg.amount_from = 100000000
    msg.amount_to = 200000000
    msg.swap_type = 2
    msg.fee_rate_from = 20000
    for k, v in kwargs.items():
        setattr(msg, k, v)
    return msg


class TestMessages(unittest.TestCase):
    def test_an_offer_without_a_burn_decodes_with_the_decoder_before_it(self):
        old = OfferMessageBefore(init_all=False)
        old.from_bytes(offer_message().to_bytes())
        self.assertEqual(old.amount_from, 100000000)

    def test_an_offer_with_a_burn_is_refused_by_the_decoder_before_it(self):
        b = offer_message(protocol_version=11, earnest_burn_amount=12345).to_bytes()
        with self.assertRaises(Exception):
            OfferMessageBefore(init_all=False).from_bytes(b)
        msg = OfferMessage(init_all=False)
        msg.from_bytes(b)
        self.assertEqual(msg.earnest_burn_amount, 12345)

    def test_the_accept_flag_and_the_burn_txid_round_trip(self):
        accept = XmrBidAcceptMessage(init_all=False)
        accept.from_bytes(
            XmrBidAcceptMessage(bid_msg_id=BID_ID, earnest_burn=True).to_bytes()
        )
        self.assertTrue(accept.earnest_burn)
        accept = XmrBidAcceptMessage(init_all=False)
        accept.from_bytes(XmrBidAcceptMessage(bid_msg_id=BID_ID).to_bytes())
        self.assertFalse(getattr(accept, "earnest_burn", False))

        sigs = XmrBidLockTxSigsMessage(init_all=False)
        sigs.from_bytes(
            XmrBidLockTxSigsMessage(
                bid_msg_id=BID_ID, earnest_burn_txid=TXID
            ).to_bytes()
        )
        self.assertEqual(sigs.earnest_burn_txid, TXID)


class TestBurnTx(unittest.TestCase):
    def setUp(self):
        self.ci_part = make_ci(PARTInterface)

    def burn_tx(self, outputs) -> bytes:
        tx = CTransaction()
        tx.nVersion = self.ci_part.txVersion()
        tx.vin.append(CTxIn(COutPoint(1, 0)))
        for value, script in outputs:
            tx.vout.append(CTxOutPart(value, script))
        return tx.serialize()

    def test_the_burn_script_is_a_relayed_op_return_without_the_bid_id(self):
        script = self.ci_part.getEarnestBurnScript(earnest_burn.burnHash(BID_ID, KBVF))
        self.assertEqual(script[0], 0x6A)
        self.assertLessEqual(len(script), MAX_OP_RETURN_RELAY)
        self.assertNotIn(BID_ID, script)
        self.assertNotIn(earnest_burn.EARNEST_BURN_TAG, script)

    def test_only_outputs_burning_for_the_bid_count(self):
        change = self.ci_part.getScriptForPubkeyHash(bytes(20))
        tx = self.burn_tx(
            [
                (
                    5000,
                    self.ci_part.getEarnestBurnScript(
                        earnest_burn.burnHash(BID_ID, KBVF)
                    ),
                ),
                (900000, change),
            ]
        )
        for bid_id, kbvf, burned in (
            (BID_ID, KBVF, 5000),
            (OTHER_BID_ID, KBVF, 0),
            (BID_ID, OTHER_KBVF, 0),
        ):
            self.assertEqual(
                self.ci_part.earnestBurnValue(tx, earnest_burn.burnHash(bid_id, kbvf)),
                burned,
            )


class TestWaiver(unittest.TestCase):
    def identity(self, **kwargs):
        values = {
            "automation_override": AutomationOverrideOptions.DEFAULT,
            "num_sent_bids_successful": None,
            "num_sent_bids_failed": None,
        }
        values.update(kwargs)
        return SimpleNamespace(**values)

    def test_a_burn_is_waived_for_always_accept_or_more_successes_than_failures(self):
        self.assertFalse(earnest_burn.isWaived(None))
        self.assertFalse(earnest_burn.isWaived(self.identity()))
        self.assertTrue(
            earnest_burn.isWaived(
                self.identity(
                    automation_override=AutomationOverrideOptions.ALWAYS_ACCEPT
                )
            )
        )
        self.assertTrue(
            earnest_burn.isWaived(
                self.identity(num_sent_bids_successful=2, num_sent_bids_failed=1)
            )
        )
        self.assertFalse(
            earnest_burn.isWaived(
                self.identity(num_sent_bids_successful=1, num_sent_bids_failed=1)
            )
        )
        self.assertFalse(
            earnest_burn.isWaived(
                self.identity(
                    automation_override=AutomationOverrideOptions.NEVER_ACCEPT
                )
            )
        )


class TestUnpaidBurnIdentity(unittest.TestCase):
    def test_an_unpaid_burn_fails_only_the_bidder_and_a_timeout_counts_for_neither(
        self,
    ):
        rows: dict = {}
        sc = SimpleNamespace(
            getTime=lambda: 1,
            getOffer=lambda offer_id, cursor: SimpleNamespace(addr_from="offerer"),
            queryOne=lambda table, cursor, query: rows.get(query["address"]),
            add=lambda row, cursor, upsert: rows.update({row.address: row}),
        )
        bid = SimpleNamespace(
            offer_id=b"", bid_addr="bidder", state=BidStates.SWAP_TIMEDOUT
        )
        BasicSwap.updateIdentityBidState(sc, None, bid)
        bidder, offerer = rows["bidder"], rows["offerer"]
        self.assertIsNone(bidder.num_sent_bids_failed)
        self.assertIsNone(offerer.num_recv_bids_failed)

        bid.state = BidStates.XMR_SWAP_FAILED_EARNEST_BURN_UNPAID
        BasicSwap.updateIdentityBidState(sc, None, bid)
        self.assertEqual(bidder.num_sent_bids_failed, 1)
        self.assertIsNone(offerer.num_recv_bids_failed)


class TestUnpaidBurnTimeout(unittest.TestCase):
    def test_an_offerer_bid_owing_a_burn_fails_unpaid_and_others_time_out(self):
        db = sqlite3.connect(":memory:")
        for table in (
            "bids (bid_id, active_ind, state, state_time, was_received)",
            "bidstates (state_id, can_timeout)",
            "eventlog (event_id, linked_type, linked_id, event_type)",
            "evm_signed_txs (record_id, bid_id, kind, state)",
            "xmr_swaps (bid_id, earnest_burn)",
        ):
            db.execute(f"CREATE TABLE {table}")
        db.executemany(
            "INSERT INTO bidstates VALUES (?, 1)",
            [
                (int(BidStates.BID_ACCEPTED),),
                (int(BidStates.XMR_SWAP_EARNEST_BURN_WAIT),),
            ],
        )
        bids = {
            b"burn wait": (BidStates.XMR_SWAP_EARNEST_BURN_WAIT, 1, True),
            b"owes burn": (BidStates.BID_ACCEPTED, 1, True),
            b"owes none": (BidStates.BID_ACCEPTED, 1, False),
            b"bidder's": (BidStates.BID_ACCEPTED, 0, True),
        }
        for bid_id, (state, was_received, owes_burn) in bids.items():
            db.execute(
                "INSERT INTO bids VALUES (?, 1, ?, 0, ?)",
                (bid_id, int(state), was_received),
            )
            db.execute("INSERT INTO xmr_swaps VALUES (?, ?)", (bid_id, owes_burn))

        ended = {}
        sc = SimpleNamespace(
            _is_locked=False,
            _sc_lock_tx_timeout=60,
            _sc_lock_tx_mempool_timeout=60,
            log=StubLog(),
            getTime=lambda: 10**6,
            openDB=lambda: db.cursor(),
            closeDB=lambda cursor: None,
            timeoutBid=lambda bid_id, cursor: ended.update(
                {bid_id: BidStates.SWAP_TIMEDOUT}
            ),
            deactivateBidForReason=lambda bid_id, state, cursor: ended.update(
                {bid_id: state}
            ),
        )
        BasicSwap.checkAcceptedBids(sc)
        self.assertEqual(
            ended,
            {
                b"burn wait": BidStates.XMR_SWAP_FAILED_EARNEST_BURN_UNPAID,
                b"owes burn": BidStates.XMR_SWAP_FAILED_EARNEST_BURN_UNPAID,
                b"owes none": BidStates.SWAP_TIMEDOUT,
                b"bidder's": BidStates.SWAP_TIMEDOUT,
            },
        )


class TestBurnAmount(unittest.TestCase):
    FEE_RATE = 10000

    def setUp(self):
        self.ci_btc = make_ci(BTCInterface)
        self.ci_part = make_ci(PARTInterface)
        self.prices = {int(Coins.BTC): 45509.0, int(Coins.PART): 0.1009}
        self.refreshes = []
        self.sc = SimpleNamespace(
            settings={},
            lookupFiatRates=self.lookupFiatRates,
            ci=lambda coin: self.ci_part if coin == Coins.PART else self.ci_btc,
        )
        self.sc._price_fetch_running = True

    def lookupFiatRates(self, coins, refresh: bool = True) -> dict:
        self.refreshes.append(refresh)
        return {c: self.prices[c] for c in coins if c in self.prices}

    def fees_usd(self) -> float:
        fees = sum(
            self.ci_btc.feeForVSize(self.FEE_RATE, vsize)
            for vsize in (
                self.ci_btc.est_lock_tx_vsize(),
                self.ci_btc.xmr_swap_a_lock_refund_tx_vsize(),
                self.ci_btc.xmr_swap_a_lock_spend_tx_vsize(),
            )
        )
        return fees / self.ci_btc.COIN() * self.prices[int(Coins.BTC)]

    def allowed(self, part_price: float, multiple: float = 2.0) -> int:
        return int(self.fees_usd() / part_price * multiple * self.ci_part.COIN())

    def max_burn(self) -> int:
        return earnest_burn.maxBurn(self.sc, self.ci_btc, self.FEE_RATE)

    def test_the_three_fees_are_priced_in_part_at_the_market(self):
        self.assertEqual(self.max_burn(), self.allowed(0.1009))

    def test_part_below_the_floor_or_unpriced_is_priced_at_the_floor(self):
        self.prices[int(Coins.PART)] = 0.05
        self.assertEqual(self.max_burn(), self.allowed(0.1))
        del self.prices[int(Coins.PART)]
        self.assertEqual(self.max_burn(), self.allowed(0.1))
        self.sc.settings["earnest_burn_part_floor_usd"] = 0.2
        self.assertEqual(self.max_burn(), self.allowed(0.2))

    def test_the_multiple_is_a_setting(self):
        self.sc.settings["earnest_burn_max_multiple"] = 3
        self.assertEqual(self.max_burn(), self.allowed(0.1009, 3.0))

    def test_no_coin_a_price_refuses(self):
        del self.prices[int(Coins.BTC)]
        with self.assertRaisesRegex(ValueError, "No recent .*BTC price"):
            self.max_burn()
        self.sc._price_fetch_running = False
        with self.assertRaisesRegex(ValueError, "No recent .*BTC price"):
            self.max_burn()

    def test_with_fetching_off_cached_prices_are_read_without_a_refresh(self):
        self.sc._price_fetch_running = False
        self.assertEqual(self.max_burn(), self.allowed(0.1009))
        self.assertEqual(self.refreshes, [False])
        self.sc._price_fetch_running = True
        self.max_burn()
        self.assertEqual(self.refreshes, [False, True])

    def test_a_part_offer_needs_no_price(self):
        self.prices.clear()
        fees = sum(
            self.ci_part.feeForVSize(self.FEE_RATE, vsize)
            for vsize in (
                self.ci_part.est_lock_tx_vsize(),
                self.ci_part.xmr_swap_a_lock_refund_tx_vsize(),
                self.ci_part.xmr_swap_a_lock_spend_tx_vsize(),
            )
        )
        self.assertEqual(
            earnest_burn.maxBurn(self.sc, self.ci_part, self.FEE_RATE), fees * 2
        )

    def test_a_burn_above_the_limit_is_refused(self):
        limit: int = self.max_burn()
        earnest_burn.checkBurnAmount(
            self.sc,
            SimpleNamespace(earnest_burn_amount=limit),
            self.ci_btc,
            self.FEE_RATE,
        )
        with self.assertRaisesRegex(ValueError, "more than"):
            earnest_burn.checkBurnAmount(
                self.sc,
                SimpleNamespace(earnest_burn_amount=limit + 1),
                self.ci_btc,
                self.FEE_RATE,
            )


class StubLog:
    def id(self, v, prefix=""):
        return prefix + (v.hex() if isinstance(v, bytes) else str(v))

    def info(self, *args, **kwargs):
        pass

    def warning(self, *args, **kwargs):
        raise AssertionError(args)


class TestOffererSearch(unittest.TestCase):
    AMOUNT = 5000

    def setUp(self):
        self.ci_part = make_ci(PARTInterface)
        self.ci_part.blocks_confirmed = 2
        self.tip = 105
        self.blocks = {}
        self.ci_part.getChainHeight = lambda: self.tip
        self.ci_part.getBlockHeaderFromHeight = lambda height: {
            "hash": f"{height:064x}",
            "time": 1000 + height,
        }
        self.ci_part.rpc = self.rpc
        self.sc = BasicSwap.__new__(BasicSwap)
        self.sc.fp = None
        self.sc.log = StubLog()
        self.sc.ci = lambda coin: self.ci_part
        self.burn = SwapTx(
            bid_id=BID_ID, tx_type=TxTypes.EARNEST_BURN, txid=TXID, scan_height=100
        )
        self.burn.setState(TxStates.TX_NONE)
        self.bid = SimpleNamespace(
            bid_id=BID_ID, txns={TxTypes.EARNEST_BURN: self.burn}
        )
        self.offer = SimpleNamespace(earnest_burn_amount=self.AMOUNT)
        self.xmr_swap = SimpleNamespace(vkbvf=KBVF)

    def rpc(self, method, params):
        if method == "getblockhash":
            return f"{params[0]:064x}"
        if method == "getrawtransaction":
            tx = self.blocks.get(params[2])
            if tx is None:
                raise ValueError("No such transaction found in the provided block")
            return tx.hex()
        raise ValueError(f"Unexpected {method}")

    def burn_tx(self, value: int) -> bytes:
        tx = CTransaction()
        tx.nVersion = self.ci_part.txVersion()
        tx.vin.append(CTxIn(COutPoint(1, 0)))
        script = self.ci_part.getEarnestBurnScript(earnest_burn.burnHash(BID_ID, KBVF))
        tx.vout.append(CTxOutPart(value, script))
        return tx.serialize()

    def check(self) -> bool:
        return self.sc.checkEarnestBurn(self.bid, self.xmr_swap, self.offer)

    def test_lock_a_waits_for_the_burn_to_be_deep_enough(self):
        self.assertFalse(self.check())
        self.assertEqual(self.burn.scan_height, 105 - earnest_burn.RESCAN_DEPTH)
        self.assertEqual(self.burn.state, TxStates.TX_NONE)

        tx = self.burn_tx(self.AMOUNT)
        self.blocks[f"{105:064x}"] = tx
        self.assertFalse(self.check())
        self.assertEqual(self.burn.block_height, 105)
        self.assertEqual(self.burn.block_hash, bytes.fromhex(f"{105:064x}"))
        self.assertEqual(self.burn.block_time, 1105)
        self.assertEqual(self.burn.tx_data, tx)
        self.assertEqual(self.burn.state, TxStates.TX_IN_CHAIN)

        self.tip = 106
        self.assertTrue(self.check())
        self.assertEqual(self.burn.state, TxStates.TX_CONFIRMED)

    def test_a_burn_moved_by_a_reorg_is_found_again(self):
        self.blocks[f"{105:064x}"] = self.burn_tx(self.AMOUNT)
        self.assertFalse(self.check())
        del self.blocks[f"{105:064x}"]
        self.blocks[f"{106:064x}"] = self.burn_tx(self.AMOUNT)
        self.tip = 106
        self.assertFalse(self.check())
        self.assertEqual(self.burn.block_height, 106)
        self.tip = 107
        self.assertTrue(self.check())

    def test_a_burn_dropped_by_a_reorg_loses_its_block(self):
        self.blocks[f"{105:064x}"] = self.burn_tx(self.AMOUNT)
        self.assertFalse(self.check())
        del self.blocks[f"{105:064x}"]
        self.assertFalse(self.check())
        self.assertIsNone(self.burn.block_height)
        self.assertIsNone(self.burn.block_hash)
        self.assertEqual(self.burn.state, TxStates.TX_NONE)

    def test_a_burn_too_small_fails_the_bid(self):
        self.blocks[f"{103:064x}"] = self.burn_tx(self.AMOUNT - 1)
        with self.assertRaises(earnest_burn.BurnTooSmall):
            self.check()

    def test_other_rpc_errors_are_not_taken_as_no_burn(self):
        def rpc(method, params):
            if method == "getrawtransaction":
                raise ValueError("Connection refused")
            return self.rpc(method, params)

        self.ci_part.rpc = rpc
        with self.assertRaisesRegex(ValueError, "Connection refused"):
            self.check()


if __name__ == "__main__":
    unittest.main()
