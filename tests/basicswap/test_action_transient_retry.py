# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""
Unit tests for queued action retries: transient daemon/RPC/Electrum failures
must retry the action instead of erroring the bid and deleting the action row.
"""

import sqlite3
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from basicswap.basicswap import BasicSwap
from basicswap.basicswap_util import ActionTypes, BidStates
from basicswap.chainparams import Coins

BID_ID = b"b" * 28
ACTION_ID = 7


class StubLog:
    def id(self, v):
        return str(v)

    def info(self, *args, **kwargs):
        pass

    def warning(self, *args, **kwargs):
        pass

    def debug(self, *args, **kwargs):
        pass

    def error(self, *args, **kwargs):
        pass


class StubCI:
    def is_transient_error(self, ex) -> bool:
        return "daemon is busy" in str(ex).lower()


class FakeResult:
    def __init__(self, rows):
        self._rows = rows

    def fetchall(self):
        return self._rows

    def fetchone(self):
        return self._rows[0] if self._rows else None


class FakeCursor:
    def __init__(self, action_rows):
        self.action_rows = action_rows
        self.executed = []

    def execute(self, query, params=None):
        self.executed.append((query, params))
        if query.startswith("SELECT action_id"):
            return FakeResult(self.action_rows)
        if query.startswith("SELECT COUNT(*) FROM actions"):
            return FakeResult([(0,)])
        if query.startswith("SELECT 1 FROM actions WHERE action_id"):
            return FakeResult([(1,)])
        return FakeResult([])


def make_swap_client(action_rows):
    sc = BasicSwap.__new__(BasicSwap)
    sc.fp = None
    sc.log = StubLog()
    sc.debug = False
    sc.debug_logs = False
    sc.delay_event = SimpleNamespace(is_set=lambda: False)
    sc.errored_bids = []
    sc.events = []
    sc._activate_retry = set()
    sc._activate_failed = set()
    sc.glue_server = None

    cursor = FakeCursor(action_rows)
    sc._test_cursor = cursor

    offer = SimpleNamespace(
        offer_id=b"offer",
        coin_from=int(Coins.BTC),
        coin_to=int(Coins.PART),
        bid_reversed=False,
    )
    bid = SimpleNamespace(
        bid_id=BID_ID,
        offer_id=b"offer",
        state=BidStates.SWAP_INITIATED,
        states=b"",
        setState=lambda s: sc.errored_bids.append(s),
    )

    sc.isSystemUnlocked = lambda: True
    sc.getTime = lambda: 1000
    sc.openDB = lambda cursor=None: cursor or sc._test_cursor
    sc.closeDB = lambda cursor, commit=True: None
    sc.logException = lambda msg: None
    sc.logEvent = lambda concept, linked_id, event, msg, cursor: sc.events.append(event)
    sc.getBidAndOffer = lambda bid_id, cursor=None: (bid, offer)
    sc.getBid = lambda bid_id, cursor=None: bid
    sc.saveBidInSession = lambda bid_id, bid, cursor, xmr_swap=None: None
    sc.ci = lambda coin: StubCI()
    sc.handleSessionErrors = lambda ex, cursor, tag: (_ for _ in ()).throw(
        AssertionError(f"handleSessionErrors reached: {ex}")
    )
    return sc


def run_actions_with_error(error, action_type=ActionTypes.REDEEM_ITX):
    action_rows = [(ACTION_ID, int(action_type), BID_ID)]
    sc = make_swap_client(action_rows)

    def failing_action(*args):
        raise error

    with (
        patch(
            "basicswap.basicswap.atomic_swap_1.redeemITx", side_effect=failing_action
        ),
        patch.object(sc, "sendPlanParticipateTx", side_effect=failing_action),
    ):
        sc.checkQueuedActions()
    return sc


def retried_action_ids(sc):
    """The selected actions checkQueuedActions kept for its next pass."""
    deleted = {
        params["action_id"]
        for query, params in sc._test_cursor.executed
        if query == "DELETE FROM actions WHERE action_id = :action_id"
    }
    return [row[0] for row in sc._test_cursor.action_rows if row[0] not in deleted]


class TestTransientErrorMatching(unittest.TestCase):
    def make_client(self):
        sc = BasicSwap.__new__(BasicSwap)
        sc.fp = None
        return sc

    def test_connection_class_errors_are_transient(self):
        sc = self.make_client()
        for msg in (
            "RPC server error: [Errno 111] Connection refused, method: getblockcount",
            "RPC server error: [Errno 104] Connection reset by peer",
            "RPC server error: [Errno 32] Broken pipe",
            "RPC server error: Remote end closed connection without response",
            "Read timed out",
        ):
            self.assertTrue(sc.is_transient_error(ValueError(msg)), msg)

    def test_core_warmup_errors_are_transient(self):
        sc = self.make_client()
        for msg in (
            "RPC error {'code': -28, 'message': 'Loading block index…'}",
            "RPC error {'code': -28, 'message': 'Verifying blocks…'}",
            "RPC error {'code': -28, 'message': 'Rewinding blocks…'}",
            "RPC error {'code': -28, 'message': 'Activating best chain…'}",
            "RPC error {'code': -28, 'message': 'Loading wallet…'}",
        ):
            self.assertTrue(sc.is_transient_error(ValueError(msg)), msg)

    def test_electrum_rate_limit_is_transient(self):
        sc = self.make_client()
        self.assertTrue(
            sc.is_transient_error(Exception("Electrum error: excessive resource usage"))
        )

    def test_genuine_errors_are_not_transient(self):
        sc = self.make_client()
        for msg in (
            "bad-txns-inputs-missingorspent",
            "Invalid signature",
            "mandatory-script-verify-flag-failed",
            "Swap output index not found in txn",
        ):
            self.assertFalse(sc.is_transient_error(ValueError(msg)), msg)


class TestQueuedActionRetry(unittest.TestCase):
    def test_transient_error_retries_action(self):
        sc = run_actions_with_error(
            ValueError("RPC server error: [Errno 111] Connection refused")
        )

        self.assertEqual(retried_action_ids(sc), [ACTION_ID])
        self.assertEqual(sc.errored_bids, [])

    def test_coin_interface_transient_error_retries_action(self):
        # Matched only by the coin interface matcher, not the base one.
        sc = run_actions_with_error(ValueError("daemon is busy"))

        self.assertEqual(retried_action_ids(sc), [ACTION_ID])
        self.assertEqual(sc.errored_bids, [])

    def test_permanent_error_still_errors_bid(self):
        sc = run_actions_with_error(
            ValueError("bad-txns-inputs-missingorspent"),
            ActionTypes.SEND_PARTICIPATE_TX,
        )

        self.assertEqual(retried_action_ids(sc), [])
        self.assertEqual(sc.errored_bids, [BidStates.BID_ERROR])

    def test_permanent_error_keeps_initiate_redeem_bid(self):
        # checkBidState queues the redeem again while the initiate txn is unspent
        sc = run_actions_with_error(ValueError("Amount out <= 0"))

        self.assertEqual(retried_action_ids(sc), [])
        self.assertEqual(sc.errored_bids, [])

    def test_each_action_commits_alone_and_the_glue_runs_between(self):
        action_rows = [
            (ACTION_ID, int(ActionTypes.REDEEM_ITX), BID_ID),
            (ACTION_ID + 1, int(ActionTypes.REDEEM_ITX), BID_ID),
        ]
        sc = make_swap_client(action_rows)
        steps = []
        sc.closeDB = lambda cursor, commit=True: steps.append(("close", commit))
        sc.glue_server = SimpleNamespace(betweenSwapWork=lambda: steps.append("glue"))

        with patch(
            "basicswap.basicswap.atomic_swap_1.redeemITx",
            side_effect=lambda swap_client, bid_id, cursor: steps.append("redeem"),
        ):
            sc.checkQueuedActions()
        deleted = [
            params["action_id"]
            for query, params in sc._test_cursor.executed
            if query == "DELETE FROM actions WHERE action_id = :action_id"
        ]
        self.assertEqual(deleted, [ACTION_ID, ACTION_ID + 1])
        self.assertEqual(
            steps, [("close", False)] + ["redeem", ("close", True), "glue"] * 2
        )

    def test_an_action_queued_between_actions_is_left_for_the_next_pass(self):
        db = sqlite3.connect(":memory:")
        db.execute(
            "CREATE TABLE actions (action_id INTEGER PRIMARY KEY, active_ind INTEGER,"
            " action_type INTEGER, trigger_at INTEGER, linked_id BLOB)"
        )
        db.execute(
            "INSERT INTO actions VALUES (?, 1, ?, 1000, ?)",
            (ACTION_ID, int(ActionTypes.REDEEM_ITX), BID_ID),
        )
        sc = make_swap_client([])
        sc.openDB = lambda cursor=None: db.cursor()
        queued = ACTION_ID + 1

        def release_received():
            db.execute(
                "INSERT OR IGNORE INTO actions VALUES (?, 1, ?, 1000, ?)",
                (queued, int(ActionTypes.REDEEM_ITX), BID_ID),
            )

        sc.glue_server = SimpleNamespace(betweenSwapWork=release_received)
        with patch(
            "basicswap.basicswap.atomic_swap_1.redeemITx",
            side_effect=lambda swap_client, bid_id, cursor: None,
        ):
            sc.checkQueuedActions()
        left = [row[0] for row in db.execute("SELECT action_id FROM actions")]
        self.assertEqual(left, [queued])

    def test_an_action_removed_between_actions_does_not_run(self):
        db = sqlite3.connect(":memory:")
        db.execute(
            "CREATE TABLE actions (action_id INTEGER PRIMARY KEY, active_ind INTEGER,"
            " action_type INTEGER, trigger_at INTEGER, linked_id BLOB)"
        )
        removed = ACTION_ID + 1
        for action_id in (ACTION_ID, removed):
            db.execute(
                "INSERT INTO actions VALUES (?, 1, ?, 1000, ?)",
                (action_id, int(ActionTypes.REDEEM_ITX), BID_ID),
            )
        sc = make_swap_client([])
        sc.openDB = lambda cursor=None: db.cursor()

        def swap_abandoned():
            db.execute("DELETE FROM actions WHERE action_id = ?", (removed,))

        sc.glue_server = SimpleNamespace(betweenSwapWork=swap_abandoned)
        redeemed = []
        with patch(
            "basicswap.basicswap.atomic_swap_1.redeemITx",
            side_effect=lambda swap_client, bid_id, cursor: redeemed.append(bid_id),
        ):
            sc.checkQueuedActions()
        self.assertEqual(redeemed, [BID_ID])


class TestInitiateRedeemRequeue(unittest.TestCase):
    def check(self, queued: int = 0, spend_txid=None, secret=b"s" * 32) -> list:
        from basicswap.basicswap_util import DebugTypes, SwapTypes, TxStates

        sc = BasicSwap.__new__(BasicSwap)
        sc.fp = None
        sc.log = StubLog()
        sc.min_delay_event = 10
        sc.max_delay_event = 20
        created = []
        sc.ci = lambda coin: StubCI()
        sc.openDB = lambda cursor=None: None
        sc.closeDB = lambda cursor, commit=True: None
        sc.countQueuedActions = lambda cursor, bid_id, action_type: queued
        sc.createActionInSession = (
            lambda delay, action_type, linked_id, cursor: created.append(action_type)
        )
        sc.checkRedeemTxns = lambda bid, offer: False
        sc.saveBid = lambda bid_id, bid: None
        bid = SimpleNamespace(
            state=BidStates.SWAP_PARTICIPATING,
            was_sent=True,
            recovered_secret=secret,
            initiate_tx=SimpleNamespace(spend_txid=spend_txid),
            debug_ind=DebugTypes.NONE,
            initiate_txn_refund=None,
            participate_txn_refund=None,
            getITxState=lambda: TxStates.TX_CONFIRMED,
            getPTxState=lambda: TxStates.TX_REDEEMED,
        )
        offer = SimpleNamespace(
            swap_type=SwapTypes.SELLER_FIRST,
            coin_from=int(Coins.BTC),
            coin_to=int(Coins.PART),
        )
        sc.checkBidState(BID_ID, bid, offer)
        return created

    def test_dropped_initiate_redeem_is_queued_again(self):
        self.assertEqual(self.check(), [ActionTypes.REDEEM_ITX])

    def test_confirm_after_spend_keeps_redeemed(self):
        from basicswap.basicswap_util import DebugTypes, TxStates

        sc = BasicSwap.__new__(BasicSwap)
        sc.fp = None
        sc.log = StubLog()
        for ptx_state, expect in (
            (TxStates.TX_SENT, TxStates.TX_CONFIRMED),
            (TxStates.TX_REDEEMED, TxStates.TX_REDEEMED),
            (TxStates.TX_REFUNDED, TxStates.TX_REFUNDED),
        ):
            states = {"ptx": ptx_state}
            bid = SimpleNamespace(
                was_received=False,
                debug_ind=DebugTypes.NONE,
                setState=lambda s: None,
                getPTxState=lambda: states["ptx"],
                setPTxState=lambda s: states.update(ptx=s),
            )
            sc.participateTxnConfirmed(BID_ID, bid, SimpleNamespace())
            self.assertEqual(states["ptx"], expect)

    def test_no_second_redeem(self):
        self.assertEqual(self.check(queued=1), [])
        self.assertEqual(self.check(spend_txid=b"t" * 32), [])
        self.assertEqual(self.check(secret=None), [])


if __name__ == "__main__":
    unittest.main()


def make_activation_client():
    from basicswap.basicswap_util import SwapTypes
    from basicswap.db import Bid, Offer, XmrSwap
    from basicswap.interface.btc.btc import BTCInterface
    from basicswap.util.logging import BSXLogger
    from tests.basicswap.util.common import REQUIRED_SETTINGS

    coin_settings = {"rpcport": 0, "rpcauth": "none"}
    coin_settings.update(REQUIRED_SETTINGS)
    ci = BTCInterface(coin_settings, "regtest")
    ci._log = BSXLogger("test")
    ci._connection_type = "electrum"
    backend = SimpleNamespace()
    ci._backend = backend
    ci.getBackend = lambda: backend

    offer = Offer(
        offer_id=b"offer",
        coin_from=int(Coins.BTC),
        coin_to=int(Coins.BTC),
        swap_type=int(SwapTypes.XMR_SWAP),
    )
    bid = Bid(
        bid_id=BID_ID,
        offer_id=b"offer",
        state=int(BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED),
        in_progress=1,
        chain_a_height_start=100,
        was_sent=False,
        was_received=True,
    )
    bid.txns = {}
    bid.xmr_a_lock_tx = None
    bid.xmr_b_lock_tx = None
    xmr_swap = XmrSwap()

    sc = BasicSwap.__new__(BasicSwap)
    sc.fp = None
    sc.log = BSXLogger("test")
    sc.swaps_in_progress = {}
    sc._activate_retry = set()
    sc._activate_failed = set()
    sc.coin_clients = {
        Coins.BTC: {
            "watched_outputs": [],
            "watched_transactions": [],
            "watched_scripts": [],
            "last_height_checked": 0,
        }
    }
    sc.ci = lambda coin_type: ci
    sc.activeCoins = lambda: [Coins.BTC]
    sc.is_reverse_ads_bid = lambda coin_from, coin_to: False
    sc.isSystemUnlocked = lambda: True
    sc.openDB = lambda cursor=None: FakeCursor([])
    sc.getNewDBCursor = lambda: "bid_cursor"
    sc.closeDB = lambda cursor, commit=True: None
    sc.closeDBCursor = lambda cursor: None
    sc.query = lambda cls, cursor, *args, **kwargs: [bid]
    sc.queryOne = lambda cls, cursor, filters: {
        Bid: bid,
        XmrSwap: xmr_swap,
        Offer: offer,
    }[cls]
    sc.getOffer = lambda offer_id, cursor=None: offer
    sc.loadBidTxns = lambda bid, cursor: None
    sc.buildNotificationsCache = lambda cursor: None
    sc.setIntKV = lambda *args, **kwargs: None
    sc.kv = {}
    sc.getStringKV = lambda key, cursor=None: sc.kv.get(key)
    sc.events = []
    sc.logEvent = lambda concept, linked_id, event, msg, cursor: sc.events.append(event)
    sc.logException = lambda msg: None
    return sc, ci


class TestBidActivationRetry(unittest.TestCase):
    def test_recorded_lock_tx_inputs_locked_again(self):
        import json

        from basicswap.contrib.test_framework.messages import (
            COutPoint,
            CTransaction,
            CTxIn,
            CTxOut,
        )

        sc, ci = make_activation_client()
        tx = CTransaction()
        tx.vin.append(CTxIn(COutPoint(5, 1)))
        tx.vin.append(CTxIn(COutPoint(6, 2)))
        tx.vout.append(CTxOut(1000, b"\x51"))
        sc.kv[f"b_lock_tx:{BID_ID.hex()}"] = json.dumps(
            {"tx": tx.serialize().hex(), "vout": 0, "bids": [BID_ID.hex()]}
        )
        locked = []

        def lock_utxo(coin_type, txid, vout, bid_id=None, expires_in=0, cursor=None):
            locked.append((txid, vout, bid_id, expires_in))

        ci.getWalletManager = lambda: SimpleNamespace(lockUTXO=lock_utxo)

        sc.loadFromDB()
        self.assertIn(BID_ID, sc.swaps_in_progress)
        self.assertEqual(
            locked,
            [
                (f"{5:064x}", 1, BID_ID, 86400),
                (f"{6:064x}", 2, BID_ID, 86400),
            ],
        )

    def test_transient_failure_is_retried(self):
        from basicswap.basicswap_util import EventLogTypes

        sc, ci = make_activation_client()
        loadBidTxns = sc.loadBidTxns

        def timed_out(bid, cursor):
            raise TimeoutError("timed out")

        sc.loadBidTxns = timed_out
        sc.loadFromDB()
        self.assertEqual(sc._activate_retry, {BID_ID})
        self.assertNotIn(BID_ID, sc.swaps_in_progress)
        self.assertNotIn(EventLogTypes.ERROR, sc.events)

        sc.loadBidTxns = loadBidTxns
        sc.retryBidActivation()
        self.assertEqual(sc._activate_retry, set())
        self.assertIn(BID_ID, sc.swaps_in_progress)

    def test_permanent_failure_leaves_bid_as_it_was(self):
        from basicswap.basicswap_util import EventLogTypes

        sc, ci = make_activation_client()
        bid = sc.query(None, None)[0]
        state_before = bid.state

        def bad_row(bid, cursor):
            raise ValueError("bad row")

        sc.loadBidTxns = bad_row
        sc.loadFromDB()
        self.assertEqual(sc._activate_retry, set())
        self.assertNotIn(BID_ID, sc.swaps_in_progress)
        self.assertEqual(bid.state, state_before)
        self.assertIn(EventLogTypes.ERROR, sc.events)
