# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""
Unit tests for adaptor-sig swap message replay handling:
a replayed XMR_BID_TXN_SIGS message must not error the bid, and the
coin A lock tx must only be sent from the expected bid state.
"""

import unittest
from types import SimpleNamespace
from unittest import mock

from coincurve.keys import PrivateKey

from basicswap.basicswap import BasicSwap, PROTOCOL_VERSION_ADAPTOR_SIG
from basicswap.basicswap_util import (
    BidStates,
    MessageTypes,
    SwapTypes,
    TxLockTypes,
)
from basicswap.chainparams import Coins
from basicswap.interface.part.part import PARTInterface
from basicswap.messages_npb import XmrBidLockTxSigsMessage
from basicswap.util import TemporaryError
from basicswap.util.smsg import SMSG_VERSION_HEADER_SIGNED, smsgDecrypt, smsgEncrypt
from tests.basicswap.util.common import REQUIRED_SETTINGS

BID_ID = b"b" * 28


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


def base_swap_client():
    sc = BasicSwap.__new__(BasicSwap)
    sc.fp = None
    sc.log = StubLog()
    sc.event_log = []  # (event_type, msg)
    sc.saved = []
    sc.bid_errors = []

    sc.openDB = lambda cursor=None: object()
    sc.closeDB = lambda cursor, commit=True: None
    sc.commitDB = lambda: None
    sc.logBidEvent = lambda bid_id, event, msg, cursor: sc.event_log.append(
        (event, msg)
    )
    sc.setBidError = lambda bid, msg, save_bid=True, xmr_swap=None, cursor=None: sc.bid_errors.append(
        msg
    )
    sc.saveBidInSession = lambda bid_id, bid, cursor, xmr_swap=None, save_in_progress=None: sc.saved.append(
        bid.state
    )
    sc.is_reverse_ads_bid = lambda cf, ct: False
    sc.isBchXmrSwap = lambda offer: False
    sc.logIDM = lambda t: str(t)
    return sc


def make_offer():
    return SimpleNamespace(
        coin_from=int(Coins.BTC),
        coin_to=int(Coins.PART),
        offer_id=b"offer",
        swap_type=SwapTypes.XMR_SWAP,
        protocol_version=PROTOCOL_VERSION_ADAPTOR_SIG,
    )


class TestAdsRecoveryReplayedSigs(unittest.TestCase):
    def make_sigs_msg_client(self, bid):
        sc = base_swap_client()
        xmr_swap = SimpleNamespace()
        offer = make_offer()
        offer.was_sent = False
        xmr_offer = SimpleNamespace()

        settings = {"rpcport": 0, "rpcauth": "none"}
        settings.update(REQUIRED_SETTINGS)
        ci_part = PARTInterface(settings, "regtest")
        k_bidder = PrivateKey()
        k_offerer = PrivateKey()
        bid.bid_addr = ci_part.pubkey_to_address(k_bidder.public_key.format())
        offer.addr_from = ci_part.pubkey_to_address(k_offerer.public_key.format())

        msg_buf = XmrBidLockTxSigsMessage(
            bid_msg_id=BID_ID,
            af_lock_refund_spend_tx_esig=b"\x01" * 32,
            af_lock_refund_tx_sig=b"\x02" * 32,
        )
        smsg = smsgEncrypt(
            k_bidder.secret,
            k_offerer.public_key.format(),
            bytes((MessageTypes.XMR_BID_TXN_SIGS_FL,)) + msg_buf.to_bytes(),
            smsg_version=SMSG_VERSION_HEADER_SIGNED,
        )
        # As decryptSimplexMsg hands it on
        msg = smsgDecrypt(k_offerer.secret, smsg, output_dict=True)
        msg["from"] = ci_part.pubkey_to_address(bytes.fromhex(msg["pubkey_from"]))
        msg["to"] = offer.addr_from
        msg["msg_net"] = "simplex"
        sc.getXmrBid = lambda bid_id: (bid, xmr_swap)
        sc.getXmrOffer = lambda offer_id: (offer, xmr_offer)
        sc.ci = lambda coin: SimpleNamespace(curve_type=lambda: None)
        return sc, msg

    def test_replayed_message_does_not_error_bid(self):
        # Bid has already progressed past BID_ACCEPTED.
        bid = SimpleNamespace(
            bid_id=BID_ID,
            offer_id=b"offer",
            state=BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_TX_SIGS,
            was_sent=False,
            was_received=True,
            protocol_version=PROTOCOL_VERSION_ADAPTOR_SIG,
        )
        sc, msg = self.make_sigs_msg_client(bid)

        with self.assertRaisesRegex(ValueError, "Invalid state for bid"):
            sc.processXmrBidCoinALockSigs(msg)

        # The state guard must reject the replay without erroring the bid.
        self.assertEqual(len(sc.bid_errors), 0)
        self.assertEqual(bid.state, BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_TX_SIGS)


class TestAdsRecoveryCoinALockGate(unittest.TestCase):
    def test_errored_bid_does_not_publish_coin_a(self):
        sc = base_swap_client()
        bid = SimpleNamespace(
            bid_id=BID_ID,
            offer_id=b"offer",
            state=BidStates.BID_ERROR,
        )
        xmr_swap = SimpleNamespace()
        sc.getXmrBidFromSession = lambda cursor, bid_id: (bid, xmr_swap)

        def fail_offer_lookup(cursor, offer_id):
            raise AssertionError("Should have returned before the offer lookup")

        sc.getXmrOfferFromSession = fail_offer_lookup

        sc.sendXmrBidCoinALockTx(BID_ID, object())
        self.assertEqual(len(sc.bid_errors), 0)

    def test_expected_state_proceeds(self):
        sc = base_swap_client()
        bid = SimpleNamespace(
            bid_id=BID_ID,
            offer_id=b"offer",
            state=BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_TX_SIGS,
        )
        xmr_swap = SimpleNamespace()
        sc.getXmrBidFromSession = lambda cursor, bid_id: (bid, xmr_swap)

        sentinel = RuntimeError("reached offer lookup")

        def offer_lookup(cursor, offer_id):
            raise sentinel

        sc.getXmrOfferFromSession = offer_lookup

        with self.assertRaises(RuntimeError):
            sc.sendXmrBidCoinALockTx(BID_ID, object())

    def send_coin_a_lock(
        self,
        lag: int = 3600,
        in_wallet: bool = False,
        funds_proof: bool = False,
        proof_error=None,
    ):
        sc = base_swap_client()
        now: int = 1800000000
        txid = bytes(32)
        ci = mock.MagicMock(blocks_confirmed=1)
        ci.chainparams.return_value = {"blocks_target": 600}
        ci.getChainMedianTime.return_value = now - lag
        ci.getTxid.return_value = txid
        ci.publishTx.return_value = txid.hex()
        ci.isWalletTransaction.return_value = in_wallet
        bid = mock.MagicMock(
            state=BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_TX_SIGS,
            protocol_version=PROTOCOL_VERSION_ADAPTOR_SIG,
            xmr_a_lock_tx=None,
        )
        xmr_swap = mock.MagicMock(a_lock_tx_id=txid)
        offer = make_offer()
        offer.lock_type = TxLockTypes.SEQUENCE_LOCK_TIME
        offer.lock_value = 4 * 60 * 60
        offer.funds_proof = funds_proof
        sc.followerFundsProofError = mock.MagicMock(side_effect=[proof_error])
        sc._sc_lock_release_min_margin = sc._sc_lock_spend_min_margin = 3600
        sc.ci = lambda coin: ci
        sc.getTime = lambda: now
        sc.getXmrBidFromSession = lambda cursor, bid_id: (bid, xmr_swap)
        sc.getXmrOfferFromSession = lambda cursor, offer_id: (offer, mock.MagicMock())
        sc.getPathKey = lambda *args: bytes(32)
        sc.logIDT = lambda t: str(t)
        sc.get_short_delay_event_seconds = lambda: 1
        sc.watchXmrSwap = sc.createActionInSession = mock.MagicMock()
        sc.deactivateBidForReason = mock.MagicMock()
        try:
            sc.sendXmrBidCoinALockTx(BID_ID, object())
        except TemporaryError:
            self.assertFalse(ci.publishTx.called)
            return None
        return ci.publishTx.called, sc.deactivateBidForReason.called

    def test_coin_a_is_not_locked_when_the_refund_would_unlock_early(self):
        self.assertEqual(self.send_coin_a_lock(), (True, False))
        self.assertEqual(self.send_coin_a_lock(3 * 3600), (False, True))
        # A lock the node already has must stay watched
        self.assertEqual(self.send_coin_a_lock(3 * 3600, in_wallet=True), (True, False))

    def test_coin_a_is_not_locked_when_the_followers_funds_proof_fails(self):
        spent = {"proof_error": "invalid funds proof"}
        self.assertEqual(self.send_coin_a_lock(**spent), (True, False))
        self.assertEqual(self.send_coin_a_lock(funds_proof=True), (True, False))
        self.assertEqual(
            self.send_coin_a_lock(funds_proof=True, **spent), (False, True)
        )
        self.assertEqual(
            self.send_coin_a_lock(funds_proof=True, in_wallet=True, **spent),
            (True, False),
        )
        # Tried again once the node answers
        self.assertIsNone(
            self.send_coin_a_lock(
                funds_proof=True, proof_error=TemporaryError("no answer")
            )
        )


if __name__ == "__main__":
    unittest.main()
