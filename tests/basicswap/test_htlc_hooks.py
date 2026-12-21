# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""
Tests of the coin interface's part in secret hash swaps, no node is needed.

htlc_default_vectors.json holds contract scripts and spends built before the
interface methods existed, with a stand-in for the signer. The default methods
must give the same bytes.

WideInterface is a coin that replaces the defaults: 32 byte key hashes, its
own contract script and its own signer. It takes the place of LTC.
"""

import collections
import contextlib
import hashlib
import json
import os
import unittest

from types import SimpleNamespace
from unittest import mock

from basicswap import chainparams
from basicswap.basicswap import (
    BasicSwap,
    InactiveCoin,
    MINPROTO_VERSION_SECRET_HASH,
    PROTOCOL_VERSION_ADAPTOR_SIG,
)
from basicswap.basicswap_util import (
    ActionTypes,
    BidStates,
    OfferStates,
    SwapTypes,
    TxLockTypes,
    TxStates,
    TxTypes,
)
from basicswap.chainparams import Coins
from basicswap.contrib.test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    tx_from_hex,
)
from basicswap.db import Bid, SwapTx
from basicswap.interface.btc.btc import BTCInterface
from basicswap.interface.dash.dash import DASHInterface
from basicswap.interface.dcr.dcr import DCRInterface
from basicswap.interface.dcr.messages import CTransaction as DCRTransaction
from basicswap.interface.ltc.ltc import LTCInterface
from basicswap.interface.part.part import PARTInterface
from basicswap.interface.pivx.pivx import PIVXInterface
from basicswap.messages_npb import BidAcceptMessage, BidMessage, XmrBidMessage
from basicswap.protocols import atomic_swap_1
from basicswap.rpc import RPCError
from basicswap.script import OpCodes
from basicswap.types import WatchedOutput
from basicswap.util.logging import BSXLogger
from tests.basicswap.util.common import REQUIRED_SETTINGS

COIN = 10**8
NOW = 1_797_800_000
LOCK = 4 * 3600
BID_ID = bytes((7,)) * 28
OFFER_ID = bytes((5,)) * 28
SECRET = hashlib.sha256(b"hook tests secret").digest()
SECRET_HASH = hashlib.sha256(SECRET).digest()
KEY = hashlib.sha256(b"hook tests contract key").digest()
KH20_A, KH20_B = bytes((0x2A,)) * 20, bytes((0x2B,)) * 20
KH32_A, KH32_B = bytes((0x3A,)) * 32, bytes((0x3B,)) * 32
WIDE = Coins.LTC
COINS = (
    (Coins.BTC, BTCInterface),
    (Coins.LTC, LTCInterface),
    (Coins.PART, PARTInterface),
    (Coins.DASH, DASHInterface),
    (Coins.PIVX, PIVXInterface),
)
DEFAULT_VECTORS_PATH = os.path.join(
    os.path.dirname(__file__), "htlc_default_vectors.json"
)
DEFAULT_VECTORS_SHA256 = (
    "1fca4e635b7038e5d92c03e5adbfb3447e60f1969b40569b879ce8e6d8d69129"
)


def format_amount(value: int) -> str:
    return f"{value // COIN}.{value % COIN:08d}"


def as_tx(tx) -> CTransaction:
    tx = tx_from_hex(tx if isinstance(tx, str) else bytes(tx).hex())
    tx.rehash()
    return tx


def witness_of(tx_hex: str) -> list:
    return list(as_tx(tx_hex).wit.vtxinwit[0].scriptWitness.stack)


def make_spend(prevout: dict, locktime: int) -> bytes:
    tx = CTransaction()
    tx.nVersion = 2
    tx.nLockTime = locktime
    outpoint = COutPoint(int(prevout["txid"], 16), prevout["vout"])
    tx.vin = [CTxIn(outpoint, b"", 0xFFFFFFFE)]
    tx.vout = [CTxOut(COIN, b"\x51")]
    return tx.serialize_without_witness()


class StubNode:
    """In place of the coin's node: keeps the calls and answers none."""

    def __init__(self):
        self.calls = []

    def __call__(self, method, params=None, **kwargs):
        self.calls.append(method)
        raise RPCError({"code": -32601, "message": "Method not found"})


class WideInterface(LTCInterface):
    waiting = None
    depth_reached = False

    def buildHTLCScript(
        self,
        lock_value,
        secret_hash,
        pkh_redeem,
        pkh_refund,
        op_lock=OpCodes.OP_CHECKSEQUENCEVERIFY,
    ):
        return wide_script(lock_value, pkh_redeem, pkh_refund, secret_hash, op_lock)

    def verifyHTLCScript(self, script, lock_type):
        op_lock = (
            OpCodes.OP_CHECKSEQUENCEVERIFY
            if lock_type < TxLockTypes.ABS_LOCK_BLOCKS
            else OpCodes.OP_CHECKLOCKTIMEVERIFY
        )
        valid = len(script) == 105 and script[0] == op_lock
        return (
            valid,
            script[9:41],
            script[41:73],
            int.from_bytes(script[1:9], "big"),
            script[73:],
        )

    def extractHTLCSecretHash(self, script):
        return script[9:41]

    def extractHTLCLockValue(self, script):
        return int.from_bytes(script[1:9], "big")

    def maxHTLCScriptLength(self):
        return 105

    def keyHashLength(self):
        return 32

    def getContractKeyHash(self, privkey):
        return hashlib.sha256(self.getPubkey(privkey)).digest()

    def getHTLCPrevout(self, tx_hex, script):
        tx = as_tx(tx_hex)
        return {"txid": tx.hash, "vout": 0, "amount": format_amount(tx.vout[0].nValue)}

    def signHTLCSpend(self, tx_bytes, prevout, privkey, secret=None):
        return b"redeem" if secret else b"refund"

    def verifyHTLCSpend(self, tx_bytes, prevout):
        self.verified = bytes(tx_bytes).hex()
        return True

    def findWaitingSecret(self, txid, vout, secret_hash):
        return self.waiting

    def waitForRefundDepth(self):
        return True

    def findConfirmedTxnByHash(self, txid_hex):
        return {"txid": txid_hex} if self.depth_reached else None

    def decodeRawTransaction(self, tx_hex):
        return decoded(tx_hex)

    def minRate(self):
        return 1000


def decoded(tx, stack: list = None) -> dict:
    tx = as_tx(tx)
    vin = [
        {"txid": f"{txi.prevout.hash:064x}", "vout": txi.prevout.n} for txi in tx.vin
    ]
    if stack is not None:
        vin[0]["txinwitness"] = [item.hex() for item in stack]
    return {"txid": tx.hash, "vin": vin}


def wide_script(
    lock_value: int,
    kh_payee=KH32_A,
    kh_payer=KH32_B,
    secret_hash=SECRET_HASH,
    op_lock=OpCodes.OP_CHECKLOCKTIMEVERIFY,
) -> bytes:
    return (
        bytes((op_lock,))
        + lock_value.to_bytes(8, "big")
        + bytes(secret_hash)
        + bytes(kh_payee)
        + bytes(kh_payer)
    )


class Reached(Exception):
    """A stand-in was reached: the step before it let the input through."""


def make_core(chain: str = "mainnet", **settings) -> BasicSwap:
    """The core with stand-ins for all it would reach outside the function under test."""
    sc = BasicSwap.__new__(BasicSwap)
    sc.fp = None
    sc.log = BSXLogger("test_htlc_hooks")
    sc.chain = chain
    sc.debug = False
    sc.settings = dict(settings)
    sc.balance_only_coins = (Coins.LTC_MWEB,)
    sc.scriptless_coins = chainparams.scriptless_coins
    sc.adaptor_swap_only_coins = sc.scriptless_coins + (Coins.PART_BLIND, Coins.BCH)
    sc.coins_without_segwit = chainparams.coins_without_segwit
    sc.xmr_based_coins = chainparams.xmr_based_coins
    sc.evm_contract_coins = chainparams.evm_contract_coins
    sc.secret_hash_only_coins = chainparams.secret_hash_only_coins
    sc.swaps_in_progress = {}
    sc.coin_clients = {}
    sc.coin_settings = {}
    sc.interfaces = {}
    sc._unread_ptx_spends = collections.deque([], maxlen=1000)
    sc._bid_expired_leeway = 0
    sc.time_now = NOW
    sc.saved, sc.events, sc.actions, sc.particl_calls = [], [], [], []
    sc.getTime = lambda: sc.time_now
    sc.ci = lambda coin: sc.interfaces[Coins(coin)]
    sc.getChainClientSettings = lambda coin: sc.coin_settings.get(Coins(coin), {})
    sc.openDB = lambda cursor=None: "cursor"
    sc.closeDB = lambda cursor, commit=True: None
    sc.saveBid = lambda bid_id, bid: sc.saved.append(bid)
    sc.saveBidInSession = lambda bid_id, bid, cursor: sc.saved.append(bid)
    sc.logEvent = lambda *args: sc.events.append(args[2])
    sc.logBidEvent = lambda *args: sc.events.append(args[1])
    sc.notify = lambda *args: None
    sc.logD = lambda *args: None
    sc.createAction = lambda delay, action, linked_id: sc.actions.append(action)
    sc.createActionInSession = lambda delay, action, linked_id, cursor: (
        sc.actions.append(action)
    )
    sc.countQueuedActions = lambda cursor, bid_id, action: sc.actions.count(action)
    sc.get_short_delay_event_seconds = lambda: 0
    sc.get_delay_event_seconds = lambda: 0
    sc.checkRedeemTxns = lambda bid, offer: False
    sc.ensureHeaderSigned = lambda msg, offer, version: None
    sc.getSmsgMsgBytes = lambda msg: msg["bytes"]
    sc.validateMessageNets = lambda nets: None
    sc.replyMessageNets = lambda msg, nets: ""
    sc.getBid = lambda bid_id: None
    sc.addRecvBidNetworkLink = lambda *args: None
    sc.addReceivedOnLink = lambda *args: None
    sc.shouldAutoAcceptBid = lambda offer, bid: False
    sc.countMessageLinks = lambda *args: 0
    sc.addMessageLink = lambda *args: None
    sc.getContractPrivkey = lambda date, contract_count: KEY
    sc.getContractSecret = lambda date, contract_count: SECRET
    sc.getFeeRateForCoin = lambda coin, conf_target=2: (0.0001, "test")
    sc.callcoinrpc = lambda coin, method, params=[], wallet=None: fake_particl(
        sc, coin, method, params
    )
    return sc


def fake_particl(sc, coin, method: str, params: list):
    """In place of the Particl node the core signs and verifies through."""
    sc.particl_calls.append((Coins(coin), method))
    if method == "createsignaturewithkey":
        tx_hex, prevout, wif = params[0], params[1], params[2]
        seed = (tx_hex + json.dumps(prevout, sort_keys=True) + wif).encode()
        digest = hashlib.sha256(seed).digest()
        return (b"\x30\x44" + digest + digest + b"\x00\x00\x00\x00\x01").hex()
    if method == "verifyrawtransaction":
        return {"inputs_valid": True, "validscripts": 1}
    if method == "decoderawtransaction":
        tx = as_tx(params[0])
        vout = []
        for n, out in enumerate(tx.vout):
            script = bytes(out.scriptPubKey)
            entry = {
                "value": format_amount(out.nValue),
                "n": n,
                "scriptPubKey": {"hex": script.hex()},
            }
            if len(script) == 23 and script[:2] == b"\xa9\x14":
                address = sc.ci(Coins.PART).sh_to_address(script[2:22])
                entry["scriptPubKey"]["address"] = address
                entry["scriptPubKey"]["addresses"] = [address]
            vout.append(entry)
        return {"txid": tx.hash, "vout": vout}
    raise RPCError({"code": -32601, "message": "Method not found"})


def add_coin(sc, coin, cls, node=None, **settings):
    coin_settings = dict(REQUIRED_SETTINGS)
    coin_settings.update({"rpcport": 0, "rpcauth": "none"})
    coin_settings["use_segwit"] = coin not in sc.coins_without_segwit
    coin_settings.update(settings)
    sc.coin_settings[coin] = coin_settings
    ci = cls(coin_settings, "regtest", sc)
    node = StubNode() if node is None else node
    ci.rpc = ci.rpc_wallet = ci.rpc_wallet_watch = node
    ci.node = node
    sc.interfaces[coin] = ci
    sc.coin_clients[coin] = {
        "connection_type": "rpc",
        "use_segwit": coin not in sc.coins_without_segwit,
        "watched_outputs": [],
        "watched_transactions": [],
        "watched_scripts": [],
    }
    return ci


def default_script(lock_value: int, kh_payee=KH20_A, kh_payer=KH20_B, **kwargs):
    """A contract script of a coin with 20-byte key hashes, as the core builds it."""
    op_lock = kwargs.pop("op_lock", OpCodes.OP_CHECKLOCKTIMEVERIFY)
    secret_hash = kwargs.pop("secret_hash", SECRET_HASH)
    return bytes(
        atomic_swap_1.buildContractScript(
            lock_value, secret_hash, kh_payee, kh_payer, op_lock
        )
    )


def make_offer(coin_from, coin_to, **changes):
    amount_from = changes.pop("amount_from", 1000 * COIN)
    rate = changes.pop("rate", 1000)
    fields = {
        "offer_id": OFFER_ID,
        "was_sent": True,
        "state": OfferStates.OFFER_RECEIVED,
        "addr_from": "offer address",
        "expire_at": NOW + 3600,
        "active_ind": 1,
        "swap_type": SwapTypes.SELLER_FIRST,
        "coin_from": int(coin_from),
        "coin_to": int(coin_to),
        "lock_type": TxLockTypes.ABS_LOCK_TIME,
        "lock_value": LOCK,
        "amount_from": amount_from,
        "amount_to": amount_from * rate // COIN,
        "min_bid_amount": amount_from,
        "rate": rate,
        "amount_negotiable": False,
        "rate_negotiable": False,
        "protocol_version": MINPROTO_VERSION_SECRET_HASH,
        "message_nets": "",
    }
    fields.update(changes)
    return SimpleNamespace(**fields)


def lock_tx_paying(script_pub_key: bytes, value: int) -> str:
    tx = CTransaction()
    tx.nVersion = 2
    tx.vin = [CTxIn(COutPoint(0xBEEF, 0), b"", 0xFFFFFFFE)]
    tx.vout = [CTxOut(value, script_pub_key)]
    return tx.serialize_without_witness().hex()


class HookTest(unittest.TestCase):
    maxDiff = None

    @contextlib.contextmanager
    def labelled(self, **label):
        try:
            yield
        except self.failureException as e:
            raise self.failureException(f"{label}: {e}") from None

    def refused(self, match: str, fn, *args):
        with self.assertRaisesRegex(ValueError, match):
            fn(*args)

    def core_with(self, *coins, wide: bool = False):
        sc = make_core("regtest")
        for coin, cls in COINS:
            if coin in coins:
                add_coin(sc, coin, cls, blocks_confirmed=1)
        if wide:
            sc.secret_hash_only_coins = (WIDE,)
            add_coin(sc, WIDE, WideInterface, blocks_confirmed=30)
        return sc

    def disable_coin(self, sc, disabled):
        def ci(coin):
            if Coins(coin) == disabled:
                raise InactiveCoin(int(coin))
            return sc.interfaces[Coins(coin)]

        sc.ci = ci

    # -- a bid received by the party that made the offer --
    def receive_bid(self, sc, offer, amount, amount_to, pkhash_buyer, pkhash_buyer_to):
        data = BidMessage(init_all=False)
        data.protocol_version = MINPROTO_VERSION_SECRET_HASH
        data.offer_msg_id = offer.offer_id
        data.time_valid = 600
        data.amount = amount
        data.amount_to = amount_to
        data.pkhash_buyer = pkhash_buyer
        data.proof_address = "proof address"
        data.proof_signature = "proof"
        if pkhash_buyer_to:
            data.pkhash_buyer_to = pkhash_buyer_to
        msg = {
            "msgid": BID_ID.hex(),
            "to": offer.addr_from,
            "from": "bid address",
            "sent": sc.time_now,
            "bytes": data.to_bytes(),
        }
        for coin in (offer.coin_from, offer.coin_to):
            ci = sc.ci(coin)
            ci.verifyProofOfFunds = lambda *args: 10**20
            ci.getChainHeight = lambda: 1000
        sc.saved.clear()
        sc.getOffer = lambda offer_id: offer
        with mock.patch(
            "basicswap.basicswap.getMsgPubkey", lambda sc, msg: bytes((2,)) * 33
        ):
            BasicSwap.processBid(sc, msg)
        return sc.saved[-1]

    # -- an accept received by the party that sent the bid --
    def sent_bid(self, offer, pkhash_buyer, pkhash_buyer_to=None):
        bid = Bid(
            bid_id=BID_ID,
            offer_id=offer.offer_id,
            protocol_version=MINPROTO_VERSION_SECRET_HASH,
            amount=offer.amount_from,
            amount_to=offer.amount_to,
            pkhash_buyer=pkhash_buyer,
            pkhash_buyer_to=pkhash_buyer_to,
            created_at=NOW,
            contract_count=1,
            expire_at=NOW + 600,
            bid_addr="bid address",
            was_sent=True,
        )
        bid.setState(BidStates.BID_SENT)
        return bid

    def receive_accept(self, sc, offer, bid, script: bytes, pkhash_seller: bytes):
        data = BidAcceptMessage(init_all=False)
        data.bid_msg_id = bid.bid_id
        data.initiate_txid = bytes((0x11,)) * 32
        data.contract_script = script
        if pkhash_seller:
            data.pkhash_seller = pkhash_seller
        msg = {
            "msgid": (bytes((9,)) * 28).hex(),
            "to": bid.bid_addr,
            "from": offer.addr_from,
            "sent": sc.time_now,
            "bytes": data.to_bytes(),
        }
        sc.getBidAndOffer = lambda bid_id, cursor=None, with_txns=True: (bid, offer)
        BasicSwap.processBidAccept(sc, msg)
        self.assertEqual(bid.state, BidStates.BID_ACCEPTED)
        self.assertEqual(bytes(bid.initiate_tx.script), script)
        return bid

    def second_lock(self, sc, offer, buyer, buyer_to, seller, itx_script=None):
        bid = self.sent_bid(offer, buyer, buyer_to)
        bid.pkhash_seller = seller
        script = default_script(NOW + LOCK) if itx_script is None else itx_script
        bid.initiate_tx = SwapTx(
            bid_id=BID_ID, tx_type=TxTypes.ITX, script=script, chain_height=900
        )
        sc.ci(offer.coin_from).getBlockHeaderFromHeight = lambda height: {
            "hash": "00" * 32,
            "time": NOW,
        }
        return bytes(BasicSwap.deriveParticipateScript(sc, BID_ID, bid, offer))


class SwapTypeTest(HookTest):
    def test_no_coin_is_secret_hash_only(self):
        self.assertEqual(chainparams.secret_hash_only_coins, ())
        sc = make_core("mainnet")
        sc.validateSwapType(Coins.PIVX, Coins.DASH, SwapTypes.SELLER_FIRST)
        for pair in (
            (Coins.BTC, Coins.LTC),
            (Coins.LTC, Coins.BTC),
            (Coins.PART, Coins.BTC),
            (Coins.BTC, Coins.PIVX),
            (Coins.DASH, Coins.BTC),
        ):
            with self.labelled(pair=pair):
                self.refused(
                    "should use adaptor sig swap type",
                    sc.validateSwapType,
                    *(*pair, SwapTypes.SELLER_FIRST),
                )
        for pair in ((Coins.BTC, Coins.XMR), (Coins.DOGE, Coins.BTC)):
            self.refused(
                "Invalid swap type", sc.validateSwapType, *pair, SwapTypes.SELLER_FIRST
            )
        for pair in ((Coins.BTC, Coins.XMR), (Coins.BTC, Coins.LTC)):
            sc.validateSwapType(*pair, SwapTypes.XMR_SWAP)

    def test_secret_hash_only_coin(self):
        sc = make_core("mainnet")
        sc.secret_hash_only_coins = (WIDE,)
        for other in (Coins.BTC, Coins.PART, Coins.PIVX):
            for pair in ((WIDE, other), (other, WIDE)):
                with self.labelled(pair=pair):
                    sc.validateSwapType(*pair, SwapTypes.SELLER_FIRST)
                    for swap_type in (SwapTypes.XMR_SWAP, SwapTypes.XMR_BCH_SWAP):
                        self.refused(
                            "Invalid swap type", sc.validateSwapType, *pair, swap_type
                        )
        # No other pair is let through
        self.refused(
            "should use adaptor sig swap type",
            sc.validateSwapType,
            *(Coins.PART, Coins.BTC, SwapTypes.SELLER_FIRST),
        )
        # nor a coin that only swaps by adaptor signature
        for other in (Coins.XMR, Coins.WOW, Coins.FIRO, Coins.DOGE, Coins.BCH):
            for pair in ((WIDE, other), (other, WIDE)):
                with self.labelled(pair=pair):
                    self.refused(
                        "Invalid swap type",
                        sc.validateSwapType,
                        *(*pair, SwapTypes.SELLER_FIRST),
                    )

    def adaptor_offer(self, coin_from, coin_to):
        return make_offer(
            coin_from,
            coin_to,
            swap_type=SwapTypes.XMR_SWAP,
            protocol_version=PROTOCOL_VERSION_ADAPTOR_SIG,
        )

    def send_adaptor_bid(self, sc, offer) -> str:
        def reached(*args):
            raise Reached()

        sc.getXmrOffer = lambda offer_id, cursor=None: (offer, SimpleNamespace())
        sc.checkCoinsReady = reached
        try:
            BasicSwap.postXmrBid(sc, offer.offer_id, offer.amount_from)
        except Reached:
            return "passed on"
        except ValueError as e:
            return f"refused: {e}"
        except Exception as e:  # noqa: B902
            self.fail(f"The bid was not refused at its type: {type(e).__name__}: {e}")
        self.fail("The bid was sent")

    def receive_adaptor_bid(self, sc, offer) -> str:
        def reached(*args):
            raise Reached()

        data = XmrBidMessage(init_all=False)
        data.protocol_version = PROTOCOL_VERSION_ADAPTOR_SIG
        data.offer_msg_id = offer.offer_id
        msg = {
            "msgid": BID_ID.hex(),
            "to": offer.addr_from,
            "from": "bid address",
            "sent": sc.time_now,
            "bytes": data.to_bytes(),
        }
        sc.getXmrOffer = lambda offer_id, cursor=None: (offer, SimpleNamespace())
        sc.validateIncomingBid = reached
        try:
            BasicSwap.processXmrBid(sc, msg)
        except Reached:
            return "passed on"
        except ValueError as e:
            return f"refused: {e}"
        except Exception as e:  # noqa: B902
            self.fail(f"The bid was not refused at its type: {type(e).__name__}: {e}")
        self.fail("The bid was taken")

    def test_adaptor_sig_bid_with_secret_hash_only_coin(self):
        sc = make_core("mainnet")
        for coin in Coins:
            sc.interfaces[coin] = SimpleNamespace()
        pairs = ((WIDE, Coins.BTC), (Coins.BTC, WIDE), (WIDE, Coins.XMR))
        for pair in pairs:
            offer = self.adaptor_offer(*pair)
            self.assertEqual(self.send_adaptor_bid(sc, offer), "passed on")
            self.assertEqual(self.receive_adaptor_bid(sc, offer), "passed on")
        sc.secret_hash_only_coins = (WIDE,)
        for pair in pairs:
            with self.labelled(pair=pair):
                offer = self.adaptor_offer(*pair)
                refusal = "^refused: Invalid swap type"
                self.assertRegex(self.send_adaptor_bid(sc, offer), refusal)
                self.assertRegex(self.receive_adaptor_bid(sc, offer), refusal)
        offer = self.adaptor_offer(Coins.BTC, Coins.XMR)
        self.assertEqual(self.send_adaptor_bid(sc, offer), "passed on")
        self.assertEqual(self.receive_adaptor_bid(sc, offer), "passed on")


class BidAndAcceptTest(HookTest):
    def bid(self, sc, offer, buyer, buyer_to):
        return self.receive_bid(
            *(sc, offer, offer.amount_from, offer.amount_to, buyer, buyer_to)
        )

    def test_script_length(self):
        lock = NOW + LOCK
        sc = self.core_with(Coins.BTC, wide=True)
        script, long_script = default_script(lock), wide_script(lock)
        self.assertLess(len(script), 100)
        self.assertEqual(len(long_script), 105)

        offer = make_offer(Coins.BTC, WIDE)
        bid = self.sent_bid(offer, KH20_A, KH32_A)
        self.receive_accept(sc, offer, bid, script, KH32_B)
        for changed in (long_script, script + bytes(100 - len(script))):
            bid = self.sent_bid(offer, KH20_A, KH32_A)
            self.refused(
                "Bad contract_script length",
                self.receive_accept,
                *(sc, offer, bid, changed, KH32_B),
            )
            self.assertEqual(bid.state, BidStates.BID_SENT)

        offer = make_offer(WIDE, Coins.BTC)
        bid = self.sent_bid(offer, KH32_A, KH20_A)
        self.receive_accept(sc, offer, bid, long_script, KH20_B)
        for changed, match in (
            (long_script + b"\x51", "Bad contract_script length"),
            (long_script[:-1], "Bad script"),
            (script, "Bad script"),
        ):
            bid = self.sent_bid(offer, KH32_A, KH20_A)
            self.refused(match, self.receive_accept, sc, offer, bid, changed, KH20_B)

    def test_script_length_with_unknown_bid(self):
        sc = make_core("regtest")
        offer = make_offer(Coins.BTC, Coins.LTC)
        bid = self.sent_bid(offer, KH20_A)
        real = BasicSwap.processBidAccept

        def unknown(sc, msg):
            sc.getBidAndOffer = lambda bid_id, cursor=None, with_txns=True: (None, None)
            return real(sc, msg)

        with mock.patch.object(BasicSwap, "processBidAccept", unknown):
            for script, match in (
                (bytes(100), "Bad contract_script length"),
                (bytes(99), "Unknown bid_id"),
            ):
                self.refused(match, self.receive_accept, sc, offer, bid, script, b"")

    def test_key_hash_length(self):
        sc = self.core_with(Coins.BTC, Coins.LTC)
        offer = make_offer(Coins.BTC, Coins.LTC, amount_from=COIN // 100, rate=COIN)
        self.assertEqual(self.bid(sc, offer, KH20_A, b"").pkhash_buyer, KH20_A)
        for wrong in (KH32_A, KH20_A[:19], b""):
            self.refused("Bad pkhash_buyer length", self.bid, sc, offer, wrong, b"")

        sc = self.core_with(Coins.BTC, wide=True)
        sells = make_offer(WIDE, Coins.BTC)
        buys = make_offer(Coins.BTC, WIDE, amount_from=COIN // 100, rate=10**13)
        for offer, buyer, buyer_to in (
            (sells, KH32_A, KH20_A),
            (buys, KH20_A, KH32_A),
        ):
            with self.labelled(coin_from=Coins(offer.coin_from).name):
                bid = self.bid(sc, offer, buyer, buyer_to)
                self.assertEqual(bid.pkhash_buyer, buyer)
                self.assertEqual(bid.pkhash_buyer_to, buyer_to)
                for wrong in (buyer_to, buyer[:-1], buyer + b"\x00", b""):
                    self.refused(
                        "Bad pkhash_buyer length", self.bid, sc, offer, wrong, buyer_to
                    )
                for wrong in (buyer, buyer_to[:-1], buyer_to + b"\x00", b""):
                    self.refused(
                        "Bad pkhash_buyer_to length", self.bid, sc, offer, buyer, wrong
                    )

    def test_seller_key_hash(self):
        lock = NOW + LOCK
        # The refund key hash of the ITX stands in where the lengths are the same
        sc = self.core_with(Coins.BTC, Coins.LTC)
        offer = make_offer(Coins.BTC, Coins.LTC)
        script = default_script(lock, KH20_A, KH20_B)
        for sent, used in ((b"", KH20_B), (KH32_A, KH20_B), (KH20_A, KH20_A)):
            bid = self.sent_bid(offer, KH20_A)
            self.receive_accept(sc, offer, bid, script, sent)
            self.assertEqual(bid.pkhash_seller, used)

        sc = self.core_with(Coins.BTC, wide=True)
        for offer, itx_script, buyer, buyer_to, seller in (
            (make_offer(Coins.BTC, WIDE), script, KH20_A, KH32_A, KH32_B),
            (make_offer(WIDE, Coins.BTC), wide_script(lock), KH32_A, KH20_A, KH20_B),
        ):
            with self.labelled(coin_from=Coins(offer.coin_from).name):
                bid = self.sent_bid(offer, buyer, buyer_to)
                self.receive_accept(sc, offer, bid, itx_script, seller)
                self.assertEqual(bid.pkhash_seller, seller)
                for wrong in (b"", buyer, seller[:-1]):
                    bid = self.sent_bid(offer, buyer, buyer_to)
                    linked = []
                    sc.addMessageLink = lambda *args: linked.append(args)
                    self.refused(
                        "Bad pkhash_seller length",
                        self.receive_accept,
                        *(sc, offer, bid, itx_script, wrong),
                    )
                    self.assertEqual(linked, [])
                    self.assertEqual(bid.state, BidStates.BID_SENT)


class LockValueTest(HookTest):
    def bid_with(self, offer, itx_script: bytes, ptx_script: bytes):
        bid = self.sent_bid(offer, b"", None)
        bid.initiate_tx = SwapTx(bid_id=BID_ID, tx_type=TxTypes.ITX, script=itx_script)
        bid.participate_tx = SwapTx(
            bid_id=BID_ID, tx_type=TxTypes.PTX, script=ptx_script
        )
        return bid

    def margins(self, sc, offer, itx_script, ptx_script):
        bid = self.bid_with(offer, itx_script, ptx_script)
        return (
            BasicSwap.getPTxLockMargin(sc, bid, offer, ptx_script),
            BasicSwap.getPTxRefundRemaining(sc, bid, offer),
        )

    def test_accept_with_the_other_coin_disabled(self):
        script = default_script(NOW + LOCK)
        for sent, expect in ((KH20_B, KH20_B), (b"", KH20_B), (KH32_A, KH20_B)):
            sc = self.core_with(Coins.BTC, Coins.LTC)
            self.disable_coin(sc, Coins.LTC)
            offer = make_offer(Coins.BTC, Coins.LTC)
            bid = self.sent_bid(offer, KH20_A)
            self.receive_accept(sc, offer, bid, script, sent)
            self.assertEqual(bid.pkhash_seller, expect)

        # The default key hash length doesn't fit a coin with its own
        sc = self.core_with(Coins.BTC, wide=True)
        self.disable_coin(sc, WIDE)
        offer = make_offer(Coins.BTC, WIDE)
        bid = self.sent_bid(offer, KH20_A, KH32_A)
        with self.assertRaises(InactiveCoin):
            self.receive_accept(sc, offer, bid, script, KH32_B)
        self.assertEqual(bid.state, BidStates.BID_SENT)

    def test_lock_value_and_second_script(self):
        t_itx, t_ptx = NOW + LOCK, NOW + LOCK // 2
        wide_from, wide_to = make_offer(WIDE, Coins.BTC), make_offer(Coins.BTC, WIDE)
        for wide, offer, itx, ptx, kh_from, kh_to in (
            (False, wide_to, default_script, default_script, KH20_A, KH20_B),
            (True, wide_from, wide_script, default_script, KH32_A, KH20_B),
            (True, wide_to, default_script, wide_script, KH20_A, KH32_B),
        ):
            with self.labelled(wide=wide, coin_from=Coins(offer.coin_from).name):
                sc = self.core_with(Coins.BTC, Coins.LTC, wide=wide)
                self.assertEqual(
                    self.margins(sc, offer, itx(t_itx), ptx(t_ptx)),
                    (t_itx - t_ptx, t_ptx - NOW),
                )
                built = self.second_lock(sc, offer, kh_from, kh_to, kh_to, itx(t_itx))
                self.assertEqual(built, ptx(t_ptx, kh_to, kh_to))


class SpendTest(HookTest):
    def test_spends_of_wide_coin(self):
        sc = self.core_with(Coins.PART, wide=True)
        ci = sc.ci(WIDE)
        lock_value = NOW + LOCK
        script = wide_script(lock_value)
        amount = 3 * COIN
        lock_tx = lock_tx_paying(bytes(ci.getScriptDest(script)), amount)
        bid = SimpleNamespace(
            bid_id=BID_ID,
            created_at=NOW,
            contract_count=1,
            recovered_secret=None,
            amount_to=amount,
            participate_tx=SimpleNamespace(
                txid=bytes.fromhex(as_tx(lock_tx).hash), vout=0, script=script
            ),
        )
        address = ci.encodeSegwitAddress(KH20_B)
        redeem = sc.createRedeemTxn(
            WIDE,
            bid,
            for_txn_type="participate",
            addr_redeem_out=address,
            fee_rate=0.0001,
        )
        self.assertEqual(ci.verified, redeem)
        pubkey = ci.getPubkey(KEY)
        self.assertEqual(
            witness_of(redeem), [b"redeem", pubkey, SECRET, b"\x01", script]
        )
        offer = make_offer(Coins.BTC, WIDE)
        refund = sc.createRefundTxn(
            WIDE, lock_tx, offer, bid, script, address, TxTypes.PTX_REFUND
        )
        self.assertEqual(ci.verified, refund)
        self.assertEqual(witness_of(refund), [b"refund", pubkey, b"", script])
        self.assertEqual(as_tx(refund).nLockTime, lock_value)
        self.assertEqual(sc.particl_calls, [])

    def test_verify_result(self):
        ci = add_coin(make_core("regtest"), Coins.BTC, BTCInterface)
        self.assertIs(
            ci.isHTLCSpendValid({"inputs_valid": True, "validscripts": 1}), True
        )
        for ro, match in (
            ({"inputs_valid": False, "validscripts": 1}, "inputs_valid is false"),
            ({"inputs_valid": True, "validscripts": 0}, "validscripts != 1"),
        ):
            self.refused(match, ci.isHTLCSpendValid, ro)


class ParticipateSpendTest(HookTest):
    def participating(self, sc, coin_to, ptx_script, prevout: dict, refund: bytes):
        """A bid whose second lock this node sent and which is confirmed."""
        offer = make_offer(Coins.BTC, coin_to)
        bid = self.sent_bid(offer, KH20_A, None)
        bid.setState(BidStates.SWAP_PARTICIPATING)
        secret_hash = SECRET_HASH
        bid.initiate_tx = SwapTx(
            bid_id=BID_ID,
            tx_type=TxTypes.ITX,
            txid=bytes((0x11,)) * 32,
            vout=0,
            script=default_script(NOW + LOCK, secret_hash=secret_hash),
        )
        bid.setITxState(TxStates.TX_CONFIRMED)
        bid.participate_tx = SwapTx(
            bid_id=BID_ID,
            tx_type=TxTypes.PTX,
            txid=bytes.fromhex(prevout["txid"]),
            vout=prevout["vout"],
            script=ptx_script,
            block_height=960,
            block_time=NOW - 3600,
        )
        bid.setPTxState(TxStates.TX_CONFIRMED)
        bid.participate_txn_refund = refund
        sc.swaps_in_progress[BID_ID] = (bid, offer)
        sc.coin_clients[coin_to]["watched_outputs"].append(
            WatchedOutput(
                BID_ID, prevout["txid"], prevout["vout"], TxTypes.PTX, offer.swap_type
            )
        )
        ci = sc.ci(coin_to)
        ci.published = []

        def publish(tx):
            ci.published.append(bytes(tx))
            return ci.getTxid(tx).hex()

        ci.publishTx = publish
        return bid, offer

    def one_pass(self, sc, bid, offer):
        return sc.checkBidState(BID_ID, bid, offer)

    def watched(self, sc, coin) -> list:
        return [(w.txid_hex, w.vout) for w in sc.coin_clients[coin]["watched_outputs"]]

    def start(self, coin, wide: bool):
        prevout = {"txid": "22" * 32, "vout": 1}
        refund = make_spend(prevout, NOW + LOCK // 2)
        redeem = make_spend(prevout, 0)
        sc = self.core_with(Coins.BTC, coin, wide=wide)
        script = (wide_script if wide else default_script)(NOW + LOCK // 2)
        ci = sc.ci(coin)
        ci.isAbsLockTimeMature = lambda *args, **kwargs: True
        bid, offer = self.participating(sc, coin, script, prevout, refund)
        return sc, ci, bid, offer, refund, redeem

    def assert_waiting(self, sc, bid, coin):
        self.assertEqual(bid.getPTxState(), TxStates.TX_CONFIRMED)
        self.assertEqual(bid.state, BidStates.SWAP_PARTICIPATING)
        self.assertIsNone(bid.recovered_secret)
        self.assertIsNone(bid.participate_tx.spend_txid)
        self.assertEqual(sc.actions, [])
        self.assertEqual(self.watched(sc, coin), [("22" * 32, 1)])

    def test_default_reads_nothing_and_changes_nothing(self):
        for coin, _ in COINS:
            with self.labelled(coin=coin.name):
                sc, ci, bid, offer, refund, _ = self.start(coin, False)
                for _ in range(2):
                    self.assertFalse(self.one_pass(sc, bid, offer))
                self.assertEqual(ci.node.calls, [])
                self.assert_waiting(sc, bid, coin)
                # The refund is tried at each pass
                self.assertEqual(ci.published, [refund] * 2)
                # and is final once seen in a block
                refund_txid = ci.getTxid(refund).hex()
                sc.participateTxnSpent(BID_ID, refund_txid, 0, decoded(refund))
                self.assertEqual(bid.getPTxState(), TxStates.TX_REFUNDED)
                self.assertEqual(self.watched(sc, coin), [])

    def test_unconfirmed_redeem(self):
        sc, ci, bid, offer, refund, redeem = self.start(WIDE, True)
        wrong = hashlib.sha256(b"not the secret").digest()
        for waiting in (
            decoded(refund, [b"refund", b"", b""]),
            decoded(redeem, [b"redeem", b"", wrong, b"\x01"]),
            decoded(
                make_spend({"txid": "44" * 32, "vout": 1}, 0),
                [b"redeem", b"", SECRET, b"\x01"],
            ),
        ):
            ci.waiting = waiting
            self.assertFalse(self.one_pass(sc, bid, offer))
            self.assert_waiting(sc, bid, WIDE)
        self.assertEqual(ci.published, [refund] * 3)

        ci.waiting = decoded(redeem, [b"redeem", b"", SECRET, b"\x01"])
        for _ in range(2):
            self.assertFalse(self.one_pass(sc, bid, offer))
            self.assertEqual(bid.recovered_secret, SECRET)
            self.assertEqual(bid.getPTxState(), TxStates.TX_REDEEMED)
            self.assertEqual(sc.actions, [ActionTypes.REDEEM_ITX])
        # No refund is published once the secret is known
        self.assertEqual(len(ci.published), 3)

    def test_redeem_seen_with_the_other_coin_disabled(self):
        sc, ci, bid, offer, _, redeem = self.start(Coins.LTC, False)
        self.disable_coin(sc, Coins.BTC)
        spend = decoded(redeem, [b"redeem", b"", SECRET, b"\x01"])
        sc.participateTxnSpent(BID_ID, spend["txid"], 0, spend)
        self.assertEqual(bid.recovered_secret, SECRET)
        self.assertEqual(bid.getPTxState(), TxStates.TX_REDEEMED)
        self.assertEqual(sc.actions, [ActionTypes.REDEEM_ITX])
        self.assertEqual(self.watched(sc, Coins.LTC), [])

    def test_failed_lookup_does_not_stop_the_refund(self):
        sc, ci, bid, offer, refund, _ = self.start(WIDE, True)

        def failed(*args):
            raise RPCError({"code": -28, "message": "Loading"})

        ci.findWaitingSecret = failed
        self.assertFalse(self.one_pass(sc, bid, offer))
        self.assert_waiting(sc, bid, WIDE)
        self.assertEqual(ci.published, [refund])

    def test_refund_below_depth_stays_watched(self):
        for redeemed in (False, True):
            with self.labelled(redeemed=redeemed):
                sc, ci, bid, offer, refund, redeem = self.start(WIDE, True)
                refund_txid = ci.getTxid(refund).hex()
                sc.participateTxnSpent(BID_ID, refund_txid, 0, decoded(refund))
                self.assert_waiting(sc, bid, WIDE)
                self.assertFalse(self.one_pass(sc, bid, offer))
                self.assert_waiting(sc, bid, WIDE)
                if redeemed:
                    # The refund left the chain and a redeem took its place
                    ci.waiting = decoded(redeem, [b"redeem", b"", SECRET, b"\x01"])
                    self.one_pass(sc, bid, offer)
                    self.assertEqual(bid.recovered_secret, SECRET)
                    self.assertEqual(bid.getPTxState(), TxStates.TX_REDEEMED)
                    continue
                ci.depth_reached = True
                self.one_pass(sc, bid, offer)
                self.assertEqual(bid.getPTxState(), TxStates.TX_REFUNDED)
                self.assertEqual(bid.participate_tx.spend_txid.hex(), refund_txid)
                self.assertEqual(self.watched(sc, WIDE), [])
                self.assertIsNone(bid.recovered_secret)


class MinRateTest(HookTest):
    def send_bid(self, sc, offer, amount_to: int) -> str:
        def reached(*args):
            raise Reached()

        sc.getOffer = lambda offer_id: offer
        sc.checkCoinsReady = reached
        try:
            BasicSwap.postBid(
                sc,
                offer.offer_id,
                offer.amount_from,
                extra_options={"amount_to": amount_to},
            )
        except Reached:
            return "passed on"
        except ValueError as e:
            return f"refused: {e}"
        except Exception as e:  # noqa: B902
            self.fail(f"The bid was not refused at its rate: {type(e).__name__}: {e}")
        self.fail("The bid was sent")

    def test_min_rate(self):
        for wide in (False, True):
            sc = self.core_with(Coins.BTC, Coins.LTC, wide=wide)
            for pair, least in (
                ((WIDE, Coins.BTC), 1000 if wide else 1),
                ((Coins.BTC, WIDE), 1),
            ):
                with self.labelled(pair=pair, wide=wide):
                    offer = make_offer(*pair, rate=least)
                    amount = offer.amount_from
                    sc.validateBidAmount(offer, amount, least)
                    self.refused(
                        "Bid rate must be greater than zero|Bid rate below minimum",
                        *(sc.validateBidAmount, offer, amount, least - 1),
                    )
        # Sent and received
        offer = make_offer(WIDE, Coins.BTC, rate=1000)
        self.assertEqual(self.send_bid(sc, offer, 1_000_000), "passed on")
        self.assertEqual(
            self.send_bid(sc, offer, 999_000), "refused: Bid rate below minimum"
        )
        key_hashes = (KH32_A, KH20_A)
        bid = self.receive_bid(sc, offer, offer.amount_from, 1_000_000, *key_hashes)
        self.assertEqual(bid.rate, 1000)
        self.refused(
            "Bid rate below minimum",
            self.receive_bid,
            *(sc, offer, offer.amount_from, 999_000, *key_hashes),
        )


def default_vectors() -> dict:
    with open(DEFAULT_VECTORS_PATH, "rb") as fp:
        data = fp.read()
    if hashlib.sha256(data).hexdigest() != DEFAULT_VECTORS_SHA256:
        raise AssertionError("htlc_default_vectors.json is not the recorded fixture")
    return json.loads(data)


LOCK_FORMS = {
    "time": (TxLockTypes.ABS_LOCK_TIME, NOW + LOCK, OpCodes.OP_CHECKLOCKTIMEVERIFY),
    "height": (TxLockTypes.ABS_LOCK_BLOCKS, 1200, OpCodes.OP_CHECKLOCKTIMEVERIFY),
    "sequence": (
        TxLockTypes.SEQUENCE_LOCK_BLOCKS,
        20,
        OpCodes.OP_CHECKSEQUENCEVERIFY,
    ),
}


def core_bytes(coin, cls, form: str) -> dict:
    """The script, the claim and the refund the core builds for one coin."""
    lock_type, lock_value, op_lock = LOCK_FORMS[form]
    sc = make_core("regtest")
    if coin != Coins.PART:
        add_coin(sc, Coins.PART, PARTInterface, blocks_confirmed=1)
    ci = add_coin(sc, coin, cls, blocks_confirmed=1)
    amount = 3 * COIN
    script = default_script(lock_value, op_lock=op_lock)
    if ci.using_segwit():
        dest = bytes(ci.getScriptDest(script))
        address = ci.encodeSegwitAddress(KH20_B)
    else:
        dest = bytes(ci.get_p2sh_script_pubkey(script))
        address = ci.pkh_to_address(KH20_B)
    lock_tx = lock_tx_paying(dest, amount)
    offer = make_offer(Coins.BTC, coin, lock_type=lock_type, lock_value=lock_value)
    bid = SimpleNamespace(
        bid_id=BID_ID,
        created_at=NOW,
        contract_count=1,
        recovered_secret=None,
        amount_to=amount,
        participate_tx=SimpleNamespace(
            txid=bytes.fromhex(as_tx(lock_tx).hash), vout=0, script=script
        ),
    )
    claim = sc.createRedeemTxn(
        coin, bid, for_txn_type="participate", addr_redeem_out=address, fee_rate=0.0001
    )
    refund = sc.createRefundTxn(
        coin, lock_tx, offer, bid, script, address, TxTypes.PTX_REFUND
    )
    return {
        "coin": coin.name,
        "form": form,
        "lock_value": lock_value,
        "script": script.hex(),
        "lock_tx": lock_tx,
        "address": address,
        "claim": claim,
        "refund": refund,
        "segwit": bool(ci.using_segwit()),
    }


class DefaultHooksTest(HookTest):
    def test_default_hooks_reproduce_bytes(self):
        stored = default_vectors()
        classes = dict(COINS)
        self.assertEqual(len(stored["cases"]), 15)
        for entry in stored["cases"]:
            coin = Coins[entry["coin"]]
            lock_type, lock_value, op_lock = LOCK_FORMS[entry["form"]]
            script = bytes.fromhex(entry["script"])
            with self.labelled(coin=entry["coin"], form=entry["form"]):
                self.assertEqual(core_bytes(coin, classes[coin], entry["form"]), entry)

                ci = add_coin(make_core("regtest"), coin, classes[coin])
                self.assertEqual(
                    ci.buildHTLCScript(
                        lock_value, SECRET_HASH, KH20_A, KH20_B, op_lock
                    ),
                    script,
                )
                self.assertEqual(
                    ci.verifyHTLCScript(script, lock_type),
                    (True, SECRET_HASH, KH20_A, lock_value, KH20_B),
                )
                self.assertEqual(ci.extractHTLCSecretHash(script), SECRET_HASH)
                self.assertEqual(ci.extractHTLCLockValue(script), lock_value)
                self.assertEqual(ci.maxHTLCScriptLength(), 99)
                self.assertEqual(ci.keyHashLength(), 20)
                pubkey = ci.getPubkey(KEY)
                self.assertEqual(ci.getContractKeyHash(KEY), ci.pkh(pubkey))
                self.assertEqual(ci.minRate(), 1)
                self.assertIsNone(ci.findWaitingSecret(bytes(32), 0, SECRET_HASH))
                self.assertIs(ci.waitForRefundDepth(), False)
                self.assertEqual(ci.node.calls, [])

    def test_decred_secret_hash_opcode(self):
        dcr = DCRInterface.__new__(DCRInterface)
        btc = BTCInterface.__new__(BTCInterface)
        lock_type, lock_value, op_lock = LOCK_FORMS["time"]
        args = (lock_value, SECRET_HASH, KH20_A, KH20_B, op_lock)
        script = dcr.buildHTLCScript(*args)
        self.assertEqual(
            script,
            atomic_swap_1.buildContractScript(*args, op_hash=OpCodes.OP_SHA256_DECRED),
        )
        self.assertNotEqual(script, btc.buildHTLCScript(*args))
        self.assertTrue(dcr.verifyHTLCScript(script, lock_type)[0])
        self.assertFalse(btc.verifyHTLCScript(script, lock_type)[0])
        self.assertFalse(dcr.verifyHTLCScript(btc.buildHTLCScript(*args), lock_type)[0])

    def test_decred_spends_reproduce_bytes(self):
        # SHA256 of the spends built before the interface methods existed
        expect = {
            (
                "blocks",
                "refund",
            ): "283d73696aed4512b257055249ce8fdc11433f4256974e9f82dd163788b56309",
            (
                "blocks",
                "redeem",
            ): "7cb34b82a136ae1f8211a04051c683afa977d8136c0cca6c8b3187ebc50a92f3",
            (
                "time",
                "refund",
            ): "5c13aee285cbf531bf71ceff848f218b818780231d52f2caf5c24804a59cdc35",
            (
                "time",
                "redeem",
            ): "4a114607a0d1ccc98edde299e1d4f06fc6143f402f9234e48f424e47f1f154cc",
        }
        forms = {
            "blocks": (
                TxLockTypes.SEQUENCE_LOCK_BLOCKS,
                20,
                OpCodes.OP_CHECKSEQUENCEVERIFY,
            ),
            "time": (TxLockTypes.ABS_LOCK_TIME, NOW, OpCodes.OP_CHECKLOCKTIMEVERIFY),
        }
        sc = make_core("regtest")
        add_coin(sc, Coins.PART, PARTInterface)
        ci = add_coin(sc, Coins.DCR, DCRInterface)
        key_hash = ci.pkh(ci.getPubkey(KEY))
        address = ci.pkh_to_address(key_hash)
        for form, (lock_type, lock_value, op_lock) in forms.items():
            script = atomic_swap_1.buildContractScript(
                lock_value,
                SECRET_HASH,
                key_hash,
                key_hash,
                op_lock,
                op_hash=OpCodes.OP_SHA256_DECRED,
            )
            script_pubkey = ci.getScriptDest(script)
            lock_tx = DCRTransaction()
            lock_tx.version = 1
            lock_tx.vout.append(ci.txoType()(COIN, script_pubkey))
            txid = ci.getTxid(lock_tx.serialize())
            output = {
                "n": 0,
                "value": "1.00000000",
                "version": 0,
                "scriptPubKey": {"hex": script_pubkey.hex()},
            }

            def node(method, params=None, **kwargs):
                if method == "decoderawtransaction":
                    return {"txid": txid.hex(), "vout": [output]}
                raise RPCError({"code": -32601, "message": "Method not found"})

            ci.rpc = node
            bid = Bid(
                bid_id=BID_ID,
                created_at=NOW,
                contract_count=1,
                amount=COIN,
                amount_to=COIN,
            )
            bid.participate_tx = SwapTx(txid=txid, vout=0, script=script)
            spends = {
                "refund": sc.createRefundTxn(
                    Coins.DCR,
                    lock_tx.serialize().hex(),
                    SimpleNamespace(lock_type=lock_type),
                    bid,
                    script,
                    address,
                ),
                "redeem": sc.createRedeemTxn(Coins.DCR, bid, "participate", address),
            }
            for name, spend in spends.items():
                with self.labelled(form=form, spend=name):
                    self.assertEqual(
                        hashlib.sha256(bytes.fromhex(spend)).hexdigest(),
                        expect[(form, name)],
                    )


if __name__ == "__main__":
    unittest.main()
