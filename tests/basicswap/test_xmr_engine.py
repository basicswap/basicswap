# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""
Unit tests for findTxB and the coin B lock spend through the mbsx engine, and the engine's
password handling.
"""

import http.server
import sys
import threading
import types
import unittest
from types import SimpleNamespace
from unittest import mock

from basicswap.basicswap import BasicSwap
from basicswap.basicswap_util import TxTypes
from basicswap.chainparams import Coins
from basicswap.interface.xmr.xmr import XMRInterface
from basicswap.rpc_xmr import make_xmr_rpc2_func
from basicswap.util import ChainNotSyncedError, TemporaryError

KBV = b"\x03" * 32
PKBS = b"\x04" * 32
KBS = b"\x05" * 32
ADDRESS_TO = "address to"
KBV_PUB = b"\x02" * 32
SWAP_VALUE = 1000
RESTORE_HEIGHT = 50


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


class FakeEngineError(Exception):
    pass


class FakeEngine:
    def __init__(self, config, password=""):
        self.config = config
        self.password = password
        self.watches = []
        self.rekeys = []
        self.closed = False
        self.outputs = []
        self.scanned_height = 100
        self.chain_height = 100
        self.error = None
        self.known = True
        self.spend_keys = []
        self.spends = []
        self.sweeps = []
        self.sweep = {"state": "none"}
        self.dropped = 0
        self.tip_refreshes = 0

    def refreshTip(self):
        self.tip_refreshes += 1

    def addLockWatch(self, key, view_key, spend_pubkey, start_height):
        if self.error is not None:
            raise self.error
        self.watches.append((key, view_key, spend_pubkey, start_height))

    def watchOutputs(self, key):
        if not self.known:
            raise FakeEngineError("Unknown watch")
        return {
            "scanned_height": self.scanned_height,
            "outputs": self.outputs,
            "spend_key_set": len(self.spend_keys) > 0,
            "spends": self.spends,
        }

    def setLockSpendKey(self, key, spend_key):
        self.spend_keys.append((key, spend_key))

    def startLockSweep(self, key, address, priority=0):
        self.sweeps.append((key, address, priority))

    def lockSweep(self, key):
        return self.sweep

    def dropSweep(self, key):
        self.dropped += 1

    def status(self):
        return {"chain_height": self.chain_height}

    def rekey(self, password):
        self.rekeys.append(password)

    def close(self):
        self.closed = True


def output(amount, unlock_time=0, txid="aa"):
    return {
        "txid": txid,
        "index": 0,
        "height": 90,
        "amount": amount,
        "unlock_time": unlock_time,
    }


def make_xmr_interface(password=None, encrypted=False, wallet_refuses=False):
    ci = XMRInterface.__new__(XMRInterface)
    ci._log = StubLog()
    ci._network = "regtest"
    ci._mx_wallet = threading.Lock()
    ci._wallet_filename = "swap_wallet"
    ci._cached_main_wallet_address = None
    ci._wallet_password = password
    ci._engine = None
    ci._engine_config = {"network": "regtest"}
    ci._fee_priority = 0
    ci._sc = SimpleNamespace(
        getLockedState=lambda: (encrypted, encrypted), delay_event=threading.Event()
    )
    ci.getPubkey = lambda k: PKBS if k == KBS else KBV_PUB
    ci.isChainSynced = lambda: True
    ci.getChainHeight = lambda: 101
    ci.openWallet = lambda name: None

    def rpc_wallet(method, params=None):
        if method == "change_wallet_password" and wallet_refuses:
            raise ValueError("wallet refused")
        return {}

    ci.rpc_wallet = rpc_wallet
    return ci


def find(ci, check_amount=True):
    return ci.findTxB(KBV, PKBS, SWAP_VALUE, 1, RESTORE_HEIGHT, False, check_amount)


def spend(ci, spend_actual_balance=False):
    return ci.createBLockSpendTx(
        b"", ADDRESS_TO, KBV, KBS, SWAP_VALUE, 0, RESTORE_HEIGHT, spend_actual_balance
    )


def publish_spend(ci):
    return ci.spendBLockTx(b"", ADDRESS_TO, KBV, KBS, SWAP_VALUE, 0, RESTORE_HEIGHT)


def refused(flag):
    return {"status": "Failed", "reason": "", "not_relayed": False, flag: True}


class NotJson(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = b"<html>502 Bad Gateway</html>"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def built(amount, fee=10):
    return {
        "state": "built",
        "txid": "bb" * 32,
        "tx": "cc" * 8,
        "fee": fee,
        "amount": amount - fee,
        "error": "",
    }


class XmrEngineTest(unittest.TestCase):
    def setUp(self):
        fake = types.ModuleType("mbsx_engine")
        fake.EngineError = FakeEngineError
        fake.EngineProcess = FakeEngine
        patcher = mock.patch.dict(sys.modules, {"mbsx_engine": fake})
        patcher.start()
        self.addCleanup(patcher.stop)
        no_wait = mock.patch("basicswap.interface.xmr.xmr.ENGINE_SYNC_WAIT_SECONDS", 0)
        no_wait.start()
        self.addCleanup(no_wait.stop)

    def not_json_rpc(self):
        server = http.server.HTTPServer(("127.0.0.1", 0), NotJson)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return make_xmr_rpc2_func(server.server_port, None)

    def test_a_payment_is_reported_only_once_the_engine_has_scanned_to_the_daemons_tip(
        self,
    ):
        ci = make_xmr_interface()
        engine = ci.xmrEngine()
        engine.outputs = [output(SWAP_VALUE)]
        ci.getChainHeight = lambda: 102
        with self.assertRaises(ChainNotSyncedError):
            find(ci)
        ci.getChainHeight = lambda: 101
        self.assertEqual(find(ci)["amount"], SWAP_VALUE)
        self.assertEqual(engine.tip_refreshes, 2)

    def test_a_payment_of_the_swap_value_is_found(self):
        ci = make_xmr_interface()
        engine = ci.xmrEngine()
        engine.outputs = [output(SWAP_VALUE)]
        self.assertEqual(find(ci), {"txid": "aa", "amount": SWAP_VALUE, "height": 90})
        self.assertEqual(engine.watches, [(KBV_PUB + PKBS, KBV, PKBS, RESTORE_HEIGHT)])

    def test_a_wrong_amount_or_an_unlock_time_is_refused_and_a_valid_payment_wins(
        self,
    ):
        ci = make_xmr_interface()
        engine = ci.xmrEngine()
        engine.outputs = [output(SWAP_VALUE - 1), output(SWAP_VALUE, unlock_time=95)]
        self.assertEqual(find(ci), -1)
        engine.outputs.append(output(SWAP_VALUE, txid="bb"))
        self.assertEqual(find(ci)["txid"], "bb")

    def test_a_lock_watched_ahead_is_the_one_findtxb_reads(self):
        ci = make_xmr_interface()
        ci.watchLockTxB(KBV, PKBS, RESTORE_HEIGHT)
        engine = ci._engine
        self.assertEqual(engine.watches, [(KBV_PUB + PKBS, KBV, PKBS, RESTORE_HEIGHT)])
        engine.outputs = [output(SWAP_VALUE)]
        self.assertEqual(find(ci)["amount"], SWAP_VALUE)

        ci = make_xmr_interface()
        ci._engine_config = None
        ci.watchLockTxB(KBV, PKBS, RESTORE_HEIGHT)
        self.assertIsNone(ci._engine)

    def test_without_the_amount_check_any_payment_is_taken(self):
        ci = make_xmr_interface()
        ci.xmrEngine().outputs = [output(SWAP_VALUE - 1)]
        self.assertEqual(find(ci, check_amount=False)["amount"], SWAP_VALUE - 1)

    def test_no_payment_is_reported_only_once_the_engine_has_scanned_to_the_tip(self):
        ci = make_xmr_interface()
        engine = ci.xmrEngine()
        for scanned, chain in ((99, 100), (-1, -1)):
            engine.scanned_height, engine.chain_height = scanned, chain
            with self.assertRaises(ChainNotSyncedError):
                find(ci)
        engine.scanned_height, engine.chain_height = 100, 100
        ci.getChainHeight = lambda: 102
        with self.assertRaises(ChainNotSyncedError):
            find(ci)
        ci.getChainHeight = lambda: 101
        ci.isChainSynced = lambda: False
        with self.assertRaises(ChainNotSyncedError):
            find(ci)
        ci.isChainSynced = lambda: True
        self.assertIsNone(find(ci))

    def test_an_engine_failure_is_temporary(self):
        ci = make_xmr_interface()
        ci.xmrEngine().error = FakeEngineError("the engine process ended")
        with self.assertRaises(TemporaryError):
            find(ci)

    def test_the_engine_opens_with_the_wallet_password_and_not_while_locked(self):
        with self.assertRaises(TemporaryError):
            make_xmr_interface(encrypted=True).xmrEngine()
        self.assertEqual(make_xmr_interface().xmrEngine().password, "")
        ci = make_xmr_interface(password="pw", encrypted=True)
        engine = ci.xmrEngine()
        self.assertEqual(engine.password, "pw")
        ci.lockWallet()
        self.assertTrue(engine.closed)
        self.assertIsNone(ci._engine)

    def test_a_password_change_rekeys_the_engine_and_reverts_when_the_wallet_refuses(
        self,
    ):
        ci = make_xmr_interface(password="old", encrypted=True)
        ci.changeWalletPassword("old", "new")
        self.assertEqual(ci._engine.rekeys, ["new"])
        self.assertEqual(ci._engine.password, "old")

        ci = make_xmr_interface(password="old", encrypted=True, wallet_refuses=True)
        with self.assertRaises(ValueError):
            ci.changeWalletPassword("old", "new")
        self.assertEqual(ci._engine.rekeys, ["new", "old"])

        ci = make_xmr_interface()
        ci.changeWalletPassword("", "first")
        self.assertIsNone(ci._engine)

    def test_the_lock_spend_is_the_engines_sweep_with_the_spend_key(self):
        ci = make_xmr_interface()
        ci._fee_priority = 2
        engine = ci.xmrEngine()
        engine.outputs = [output(SWAP_VALUE)]
        engine.sweep = built(SWAP_VALUE)
        self.assertEqual(spend(ci), (b"\xbb" * 32, b"\xcc" * 8))
        key = KBV_PUB + PKBS
        self.assertEqual(engine.watches, [(key, KBV, PKBS, RESTORE_HEIGHT)])
        self.assertEqual(engine.spend_keys, [(key, KBS)])
        self.assertEqual(engine.sweeps, [(key, ADDRESS_TO, 2)])

    def test_a_spend_the_engine_saw_is_returned_without_a_tx(self):
        ci = make_xmr_interface()
        engine = ci.xmrEngine()
        engine.outputs = [output(SWAP_VALUE)]
        engine.spends = [{"txid": "dd" * 32, "height": 95, "key_image": "ee" * 32}]
        self.assertEqual(spend(ci), (b"\xdd" * 32, None))
        self.assertEqual(engine.sweeps, [])

    def test_nothing_is_decided_until_the_keyed_watch_reaches_the_tip(self):
        ci = make_xmr_interface()
        engine = ci.xmrEngine()
        engine.outputs = [output(SWAP_VALUE)]
        engine.spends = [{"txid": "dd" * 32, "height": 95, "key_image": "ee" * 32}]
        for scanned, chain in ((99, 100), (-1, -1)):
            engine.scanned_height, engine.chain_height = scanned, chain
            with self.assertRaises(TemporaryError):
                spend(ci)
        engine.scanned_height, engine.chain_height = 100, 100
        ci.getChainHeight = lambda: 102
        with self.assertRaises(TemporaryError):
            spend(ci)
        self.assertEqual(engine.sweeps, [])

    def test_a_short_balance_is_refused_unless_the_actual_balance_is_spent(self):
        ci = make_xmr_interface()
        engine = ci.xmrEngine()
        engine.outputs = [output(SWAP_VALUE - 1)]
        engine.sweep = built(SWAP_VALUE - 1)
        with self.assertRaisesRegex(TemporaryError, "Invalid balance"):
            spend(ci)
        self.assertEqual(engine.sweeps, [])
        self.assertEqual(spend(ci, spend_actual_balance=True)[1], b"\xcc" * 8)

    def test_a_sweep_short_of_the_balance_is_dropped(self):
        ci = make_xmr_interface()
        engine = ci.xmrEngine()
        engine.outputs = [output(SWAP_VALUE - 400), output(400, txid="bb")]
        engine.sweep = built(SWAP_VALUE - 400)
        with self.assertRaisesRegex(TemporaryError, "Invalid unlocked_balance"):
            spend(ci)
        self.assertEqual(engine.dropped, 1)

    def test_a_failed_sweep_is_dropped_and_one_still_building_is_kept(self):
        ci = make_xmr_interface()
        engine = ci.xmrEngine()
        engine.outputs = [output(SWAP_VALUE)]
        engine.sweep = {"state": "failed", "error": "no decoys"}
        with self.assertRaisesRegex(TemporaryError, "no decoys"):
            spend(ci)
        self.assertEqual(engine.dropped, 1)

        engine.sweep = {"state": "building"}
        with mock.patch("basicswap.interface.xmr.xmr.LOCK_SWEEP_WAIT_SECONDS", 0):
            with self.assertRaisesRegex(TemporaryError, "still building"):
                spend(ci)
        self.assertEqual(engine.dropped, 1)

    def test_a_failed_height_read_is_temporary(self):
        ci = make_xmr_interface()
        del ci.getChainHeight
        ci._num_chaininfo_retries = 1
        ci._rpctimeout = 5
        ci.rpc2 = self.not_json_rpc()
        engine = ci.xmrEngine()
        engine.outputs = [output(SWAP_VALUE)]
        with self.assertRaisesRegex(TemporaryError, "daemon height"):
            spend(ci)
        self.assertEqual(engine.sweeps, [])

    def test_a_publish_with_no_usable_reply_is_temporary_and_keeps_the_sweep(self):
        ci = make_xmr_interface()
        engine = ci.xmrEngine()
        engine.outputs = [output(SWAP_VALUE)]
        engine.sweep = built(SWAP_VALUE)
        ci.rpc2 = self.not_json_rpc()
        with self.assertRaisesRegex(TemporaryError, "send_raw_transaction"):
            publish_spend(ci)
        self.assertEqual(engine.dropped, 0)

    def test_a_height_reply_without_a_height_is_temporary(self):
        ci = make_xmr_interface()
        del ci.getChainHeight
        ci._num_chaininfo_retries = 1
        ci._rpctimeout = 5
        ci.rpc2 = lambda method, params=None, timeout=None: {"status": "OK"}
        engine = ci.xmrEngine()
        engine.outputs = [output(SWAP_VALUE)]
        with self.assertRaisesRegex(TemporaryError, "daemon height"):
            spend(ci)
        self.assertEqual(engine.sweeps, [])

    def test_a_publish_reply_without_a_status_is_temporary_and_keeps_the_sweep(self):
        ci = make_xmr_interface()
        engine = ci.xmrEngine()
        engine.outputs = [output(SWAP_VALUE)]
        engine.sweep = built(SWAP_VALUE)
        ci.rpc2 = lambda method, params=None: {"reason": ""}
        with self.assertRaisesRegex(TemporaryError, "send_raw_transaction"):
            publish_spend(ci)
        self.assertEqual(engine.dropped, 0)

    def test_a_refused_spend_is_rebuilt_and_a_double_spend_kept(self):
        ci = make_xmr_interface()
        engine = ci.xmrEngine()
        engine.outputs = [output(SWAP_VALUE)]
        engine.sweep = built(SWAP_VALUE)
        for flag, dropped in (("fee_too_low", 1), ("double_spend", 1)):
            ci.rpc2 = lambda method, params=None, flag=flag: refused(flag)
            with self.assertRaisesRegex(TemporaryError, flag.replace("_", " ")):
                publish_spend(ci)
            self.assertEqual(engine.dropped, dropped)
        ci.rpc2 = lambda method, params=None: {"status": "OK", "reason": ""}
        self.assertEqual(publish_spend(ci), b"\xbb" * 32)

    def test_basicswap_rebuilds_a_refused_lock_spend_and_keeps_a_double_spend(self):
        ci = make_xmr_interface()
        ci.getTxDepth = lambda txid: None
        engine = ci.xmrEngine()
        engine.outputs = [output(SWAP_VALUE)]
        engine.sweep = built(SWAP_VALUE)
        node = SimpleNamespace(
            xmr_based_coins=(Coins.XMR,),
            add=lambda *args, **kwargs: None,
            commitDB=lambda: None,
            is_transient_error=lambda e: isinstance(e, TemporaryError),
        )
        bid = SimpleNamespace(bid_id=b"\x01" * 28, txns={})
        cursor = SimpleNamespace(execute=lambda *args: None)

        def send():
            return BasicSwap.sendBLockSpendTx(
                node,
                ci,
                bid,
                TxTypes.XMR_SWAP_B_LOCK_SPEND,
                cursor,
                b"",
                ADDRESS_TO,
                KBV,
                KBS,
                SWAP_VALUE,
                0,
                RESTORE_HEIGHT,
            )

        ci.rpc2 = lambda method, params=None: refused("double_spend")
        with self.assertRaisesRegex(ValueError, "double spend"):
            send()
        self.assertEqual(engine.dropped, 0)
        self.assertIn(TxTypes.XMR_SWAP_B_LOCK_SPEND, bid.txns)

        ci.rpc2 = lambda method, params=None: refused("fee_too_low")
        with self.assertRaisesRegex(TemporaryError, "rebuilding"):
            send()
        self.assertEqual(engine.dropped, 1)
        self.assertEqual(bid.txns, {})

    def test_lock_transfers_show_the_engines_watch_and_never_add_one(self):
        ci = make_xmr_interface()
        engine = ci.xmrEngine()
        engine.outputs = [output(SWAP_VALUE)]
        shown = ci.showLockTransfers(KBV, PKBS, RESTORE_HEIGHT)
        self.assertEqual(shown["outputs"], [output(SWAP_VALUE)])
        engine.known = False
        self.assertEqual(
            ci.showLockTransfers(KBV, PKBS, RESTORE_HEIGHT), {"error": "Unknown watch"}
        )
        self.assertEqual(engine.watches, [])


if __name__ == "__main__":
    unittest.main()
