#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""The glue's handlers against crafted messages, with no chain and no daemons.

The glue suites start a network and daemons and stay the acceptance tests.
This class drives the handlers directly, so a counterparty that sends what the
module never would costs milliseconds to try.

Real: the wire codec, the coin interfaces' cryptography, and the database.
Mocked: the node, the wallet's keys and addresses, the clock, and the socket.
What the server would have sent is captured encrypted and decrypted here with
the client's key, so the wire is checked end to end.

Run:
    pytest -v tests/basicswap/glue/test_handlers.py
    GLUE_FUZZ_ITERS=5000 pytest tests/basicswap/glue/test_handlers.py -k fuzz
"""

import atexit
import functools
import hashlib
import json
import types
import logging
import os
import random
import shutil
import sqlite3
import tempfile
import threading
import unittest
from unittest import mock
from collections import OrderedDict, deque
from types import SimpleNamespace

from coincurve import PrivateKey, PublicKey

from basicswap.basicswap_util import (
    ActionTypes,
    BidStates,
    DebugTypes,
    EventLogTypes,
    KeyTypes,
    MessageNetworkLinkTypes,
    MessageNetworks,
    SwapTypes,
    TxLockTypes,
    TxStates,
    TxTypes,
)
from basicswap.chainparams import (
    Coins,
    chainparams,
    coins_without_segwit,
    scriptless_coins,
    xmr_based_coins,
)
from basicswap.contrib.test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxInWitness,
    ser_compact_size,
)
from basicswap.contrib.test_framework.script import (
    SIGHASH_ALL,
    CScript,
    LegacySignatureHash,
    OP_0,
    OP_CHECKSIG,
    OP_DUP,
    OP_EQUALVERIFY,
    OP_HASH160,
    SegwitV0SignatureHash,
)
from basicswap.basicswap import BasicSwap
from basicswap.db_upgrades import addBidState
from basicswap.db import (
    Bid,
    Concepts,
    DBMethods,
    MessageLink,
    MessageNetworkLink,
    Offer,
    PooledAddress,
    SwapTx,
    XmrOffer,
    create_db_,
)
from basicswap.network.bsx_network import BSXNetwork
from basicswap.glue.db import (
    GlueCachedMessage,
    GlueClient,
    GlueOffer,
    GlueSwapBridge,
    GlueSwapHistory,
    GlueSwapOffer,
    GlueSwapOutcomes,
    GlueSwapRequest,
    OfferKinds,
    SwapHistoryKinds,
)
from basicswap.glue.messages_npb import (
    Ack,
    BridgeAccept,
    BridgedOffer,
    BridgedOfferRevoke,
    Handshake,
    KeepAlive,
    MAX_CLIENT_NAME_BYTES,
    MessageTypes,
    OffersEstimate,
    OffersEstimateRequest,
    PrivateAccept,
    PrivateOffer,
    RequestRevoke,
    SwapEnded,
    SwapRecovery,
    SwapRecoveryRequest,
    SwapRequest,
    SwapRelease,
    SwapSetup,
    SwapSign,
    payloadId,
)
from basicswap.contrib.test_framework import segwit_addr
from basicswap.glue.fees import FeeConfigError, parseFeeRules
from basicswap.glue.messages_npb import (
    SETTINGS_VERSION_FEE_TX,
    FeeLock,
    FeeOutput,
    FeeParty,
    ServerSettings,
    packFeeOutputs,
    unpackFeeOutputs,
)
from basicswap.glue.server import (
    CHAIN_TYPES,
    HOST_ANCHOR_DEPTH,
    MAX_CLIENT_MISBEHAVING,
    MAX_ESTIMATE_WAIT_SECONDS,
    MBSX_MIN_PROTOCOL_VERSION,
    MBSX_PROTOCOL_VERSION,
    OFFERS_ESTIMATE_INTERVAL,
    GlueServer,
    GlueServerModes,
    LiteClient,
    LiteClientStates,
    SwapBridgeStates,
    SwapRequestStates,
    accept_inputs_taken,
    accept_refusal,
    build_lock_a,
    coin_handshake_data,
    countFor,
    lock_spend_refusal,
    parse_request_utxos,
    process_new_liteclient,
    process_swap_ended,
    release_accept,
    request_outpoints,
)
from basicswap.glue.util import AckCodes, RejectCodes
from basicswap.interface.base import Curves
from basicswap.interface.btc.btc import BTCInterface
from basicswap.interface.firo.firo import FIROInterface
from basicswap.interface.part.part import PARTInterface
from basicswap.interface.ltc.ltc import LTCInterface
from basicswap.interface.xmr.xmr import XMRInterface, XMRTxOut
from basicswap.protocols import xmr_swap_1
from basicswap.util import TemporaryError, i2h
from basicswap.util.crypto import hash160
from basicswap.util.integer import decode_varint, encode_varint
from basicswap.util_xmr import xmr_b58encode
from basicswap.util.logging import BSXLogger
from basicswap.util.smsg import (
    SMSG_VERSION_BOUND,
    SMSG_VERSION_LEGACY,
    boundHash,
    smsgDecrypt,
    smsgEncrypt,
    smsgGetID,
    smsgGetTTL,
)
from tests.basicswap.glue.test_fees import (
    fakeCi,
    feeVector,
    vectorOutputs,
    vectorRules,
)
from tests.basicswap.util.common import REQUIRED_SETTINGS

NOW = 1_800_000_000


def coinFeeRules(ticker: str, address: str, bps: int, payer=("lock_builder",)) -> list:
    return parseFeeRules(
        {
            "pairs": [
                {
                    "pair": [ticker, "*"],
                    "priority": 0,
                    "payer": list(payer),
                    "fees": [{"charge_on": ticker, "bps": bps, "address": address}],
                }
            ]
        },
        fakeCi(),
    )


SERVER_KEY = hashlib.sha256(b"glue server key").digest()
SERVER_PUBKEY = PublicKey.from_secret(SERVER_KEY).format()
ED25519_ORDER = 2**252 + 27742317777372353535851937790883648493
PROOF_KBSL = "proof kbsl owned for swap"
PROOF_KBSF = "proof kbsf owned for swap"
FUZZ_ITERS = int(os.getenv("GLUE_FUZZ_ITERS", "100"))
# Shared with test_wallet.cpp: the module's spend-all price of this lock a
SPEND_ALL_LOCK_FEE = 2440
# Shared with test_coins_interface.cpp: the glue rebuilds the module's proof tx
OWNERSHIP_PROOF_TX_HEX = (
    "02000000025151515151515151515151515151515151515151515151515151515151515151010000"
    "0000feffffff52525252525252525252525252525252525252525252525252525252525252520200"
    "000000feffffff020000000000000000226a20777777777777777777777777777777777777777777"
    "777777777777777777777700c2eb0b000000001600148320611ff032223c1f4bb1fbbd2291fd2b3f"
    "43d9ff64cd1d"
)
# Shared with test_coins_interface.cpp: built and signed by the module
OWNERSHIP_PROOF_COIN_HEX = {
    Coins.PART: (
        "a000ff64cd1d0251515151515151515151515151515151515151515151515151515151515151"
        "510100000000feffffff52525252525252525252525252525252525252525252525252525252"
        "525252520200000000feffffff02010000000000000000226a20777777777777777777777777"
        "77777777777777777777777777777777777777770100c2eb0b000000001976a9148320611ff0"
        "32223c1f4bb1fbbd2291fd2b3f43d988ac",
        "a000ff64cd1d0251515151515151515151515151515151515151515151515151515151515151"
        "510100000000feffffff52525252525252525252525252525252525252525252525252525252"
        "525252520200000000feffffff02010000000000000000226a20777777777777777777777777"
        "77777777777777777777777777777777777777770100c2eb0b000000001976a9148320611ff0"
        "32223c1f4bb1fbbd2291fd2b3f43d988ac0247304402202c4a3bd84c93d82ef859aff2a3cba8"
        "4fc8cdf5ec509d11583aa277b3ae33c43802206fd21920db6bced5bd4e916a1f79d6612cdf80"
        "445640386ad0e5cc6e0c798ea00121036930f46dd0b16d866d59d1054aa63298b357499cd186"
        "2ef16f3f55f1cafceb820247304402203a092deb19e73eac72c58b197d47ef6c75ff84eead89"
        "ed4b3a27e2dfc87887840220768d8e88a4bb0506eda00cc9a87a9a38bbe5767bac531cc2d415"
        "f8061c5be75a01210290999dbbf43034bffb1dd53eac1eb4c33a4ea1c4f48ba585cfde383084"
        "0f0555",
    ),
    Coins.FIRO: (
        "0200000002515151515151515151515151515151515151515151515151515151515151515101"
        "00000000feffffff525252525252525252525252525252525252525252525252525252525252"
        "52520200000000feffffff020000000000000000226a20777777777777777777777777777777"
        "777777777777777777777777777777777700c2eb0b000000001976a9148320611ff032223c1f"
        "4bb1fbbd2291fd2b3f43d988acff64cd1d",
        "0200000002515151515151515151515151515151515151515151515151515151515151515101"
        "0000006a47304402206564a8c8a82360badcc2c665be2c105f49771be6c739de59bff8e1ac66"
        "a01e78022051bd1f243f0141b2c3c27b5f30462096dbedebfc0645a0fbc4ebc9f366de084301"
        "21036930f46dd0b16d866d59d1054aa63298b357499cd1862ef16f3f55f1cafceb82feffffff"
        "5252525252525252525252525252525252525252525252525252525252525252020000006a47"
        "304402200617fd1ce982388be6073429b1ad0f99bf9ad15ae41cbdf60f01bde182840a4b0220"
        "6e31b7641b27098358476ea843156e5d081cd0dc0d1b4a5bee5f6da25a027e2101210290999d"
        "bbf43034bffb1dd53eac1eb4c33a4ea1c4f48ba585cfde3830840f0555feffffff0200000000"
        "00000000226a2077777777777777777777777777777777777777777777777777777777777777"
        "7700c2eb0b000000001976a9148320611ff032223c1f4bb1fbbd2291fd2b3f43d988acff64cd"
        "1d",
    ),
}
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
REGTEST_SECRET_KEY_PREFIX = 239


def p2pkh(pkh: bytes) -> CScript:
    return CScript([OP_DUP, OP_HASH160, pkh, OP_EQUALVERIFY, OP_CHECKSIG])


def node_down(*args, **kwargs):
    raise ValueError("RPC server error: connection refused, method: gettxout")


def bad_reply(*args, **kwargs):
    raise json.JSONDecodeError("Expecting value", "<html>502 Bad Gateway</html>", 0)


def decodeWif(wif: str) -> bytes:
    n = 0
    for c in wif:
        n = n * 58 + BASE58_ALPHABET.index(c)
    raw = bytes(len(wif) - len(wif.lstrip("1"))) + n.to_bytes(
        (n.bit_length() + 7) // 8, "big"
    )
    payload, checksum = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != checksum:
        raise ValueError("Invalid WIF checksum")
    if (
        len(payload) != 34
        or payload[0] != REGTEST_SECRET_KEY_PREFIX
        or payload[33] != 1
    ):
        raise ValueError("Not a compressed regtest WIF")
    return payload[1:33]


@functools.cache
def templateDb() -> str:
    datadir = tempfile.mkdtemp(prefix="glue_template_db_")
    atexit.register(shutil.rmtree, datadir, True)
    path = os.path.join(datadir, "db.sqlite")
    con = sqlite3.connect(path)
    try:
        con.execute("PRAGMA synchronous = OFF")
        create_db_(con, BSXLogger("test"))
        con.commit()
    finally:
        con.close()
    return path


class FakeSwapClient(DBMethods):
    """BasicSwap's surface as the glue handlers use it, over a real sqlite file."""

    selectMessageNetString = BSXNetwork.selectMessageNetString
    selectMessageNetStringForConcept = BSXNetwork.selectMessageNetStringForConcept
    expandMessageNets = BSXNetwork.expandMessageNets

    def __init__(self, datadir: str):
        self.log = BSXLogger("test")
        self.active_networks = [{"type": "smsg"}]
        self.debug = True
        self.sqlite_file = os.path.join(datadir, "db.sqlite")
        shutil.copyfile(templateDb(), self.sqlite_file)
        self.mxDB = threading.RLock()
        # Set, so a server's header merkle build thread exits before touching a test's caches
        self.delay_event = threading.Event()
        self.delay_event.set()
        self._db_lock_depth = 0
        self._db_con = None
        self._force_db_upgrade = False
        self._enabled_log_categories = set()
        self.xmr_based_coins = xmr_based_coins
        self.glue_db_version = 0
        self.chain = "regtest"
        self.settings = {
            "chainclients": {},
            "glue_server": {"server_key": SERVER_KEY.hex()},
        }
        self.now = NOW
        self.contract_count = 0
        self.utxos = {}
        self.chain_txs = {}
        self.tip_height = 500
        self.watched = set()
        self.watched_outputs = []
        self.wallet_locked = set()
        self.published = []
        self.actions = []
        self.swaps_in_progress = {}
        self.events = []
        self.sign_changes_txid = False
        self._mercy_watch_timeout_blocks = 100
        self.protocolInterfaces = {SwapTypes.XMR_SWAP: xmr_swap_1.XmrSwapInterface()}
        self.coin_interfaces = {
            Coins.LTC: self.makeInterface(LTCInterface, Coins.LTC),
            Coins.BTC: self.makeInterface(BTCInterface, Coins.BTC),
        }
        self.xmr_bids = []
        self.xmr_bid_options = []
        self.on_xmr_bid = None

    def openDB(self, cursor=None):
        opening = cursor is None and not self._db_lock_held()
        cursor = super().openDB(cursor)
        if opening:
            self._db_con.execute("PRAGMA synchronous = OFF")
        return cursor

    def postXmrBid(self, offer_id, amount, addr_send_from=None, extra_options={}):
        if self.on_xmr_bid is not None:
            self.on_xmr_bid()
        self.xmr_bids.append((offer_id, amount))
        self.xmr_bid_options.append(extra_options)
        return hashlib.sha256(b"bid %d" % len(self.xmr_bids) + offer_id).digest()[:28]

    def makeInterface(self, cls, coin):
        settings = {"rpcport": 0, "rpcauth": "none"}
        settings.update(REQUIRED_SETTINGS)
        settings["use_segwit"] = chainparams[coin].get("has_segwit", True)
        ci = cls(settings, "regtest")
        ci._log = self.log
        ci.rpc = lambda method, params=[], coin=coin: self.rpc(coin, method, params)
        ci.rpc_wallet = ci.rpc
        ci.rpc_wallet_watch = ci.rpc
        ci.get_fee_rate = lambda conf_target=2: (0.0001, "test")
        return ci

    def rpc(self, coin, method, params):
        if method == "getblockcount":
            return self.tip_height
        if method == "gettxout":
            return self.utxos.get((coin, params[0], params[1]))
        if method == "fundrawtransaction":
            return {"hex": self.walletFund(coin, bytes.fromhex(params[0])).hex()}
        if method == "lockunspent" and params[0] is True:
            for txo in params[1]:
                self.wallet_locked.discard((coin, txo["txid"], txo["vout"]))
            return True
        if method == "signrawtransactionwithwallet":
            signed = self.walletSign(coin, bytes.fromhex(params[0]))
            return {"hex": signed.hex(), "complete": True}
        if method == "sendrawtransaction":
            self.published.append((coin, params[0]))
            return self.ci(coin).getTxid(bytes.fromhex(params[0])).hex()
        if method in ("getaddressinfo", "validateaddress"):
            return {"ismine": False, "iswatchonly": (coin, params[0]) in self.watched}
        if method == "importaddress":
            self.watched.add((coin, params[0]))
            return None
        if method == "rescanblockchain":
            return {}
        if method == "listunspent":
            return self.listUnspent(coin, params[2])
        if method == "gettransaction":
            return self.chainTransaction(coin, params[0])
        if method == "getrawtransaction":
            return self.chain_txs[(coin, params[0])][0].hex()
        if method == "signrawtransactionwithkey":
            return self.signWithKeys(coin, bytes.fromhex(params[0]), params[1])
        if method == "signrawtransaction":
            return self.signWithKeys(coin, bytes.fromhex(params[0]), params[2])
        if method == "getblockhash":
            return f"{params[0]:064x}"
        if method == "getbestblockhash":
            return f"{self.tip_height:064x}"
        if method == "getblock":
            return self.chainBlock(coin, int(params[0], 16)).hex()
        if method in ("invalidateblock", "reconsiderblock"):
            return None
        if method == "getblockheader":
            height = int(params[0], 16)
            return {"height": height, "hash": params[0], "time": self.blockTime(height)}
        if method == "decoderawtransaction":
            return self.decodeTx(coin, bytes.fromhex(params[0]))
        raise ValueError(f"rpc {method} has no stub")

    def addChainTx(self, coin, tx_bytes: bytes, height: int) -> str:
        txid_hex = self.ci(coin).getTxid(tx_bytes).hex()
        self.chain_txs[(coin, txid_hex)] = (tx_bytes, height)
        return txid_hex

    def listUnspent(self, coin, addresses: list) -> list:
        ci = self.ci(coin)
        rv = []
        for (tx_coin, txid_hex), (tx_bytes, _) in self.chain_txs.items():
            if tx_coin != coin:
                continue
            for n, txo in enumerate(ci.loadTx(tx_bytes).vout):
                for address in addresses:
                    if (coin, address) not in self.watched:
                        continue
                    if txo.scriptPubKey == ci.getDestForAddress(address):
                        rv.append(
                            {
                                "txid": txid_hex,
                                "vout": n,
                                "address": address,
                                "amount": ci.format_amount(txo.nValue),
                            }
                        )
        return rv

    def blockTime(self, height: int) -> int:
        return NOW - (self.tip_height - height) * 600

    def chainBlock(self, coin, height: int) -> bytes:
        txs = [
            tx_bytes
            for (tx_coin, _), (tx_bytes, tx_height) in self.chain_txs.items()
            if tx_coin == coin and tx_height == height
        ]
        return bytes(80) + ser_compact_size(len(txs)) + b"".join(txs)

    def chainTransaction(self, coin, txid_hex: str) -> dict:
        tx_bytes, height = self.chain_txs[(coin, txid_hex)]
        rv = {"hex": tx_bytes.hex(), "confirmations": 0}
        if height:
            rv["confirmations"] = self.rpc(coin, "getblockcount", []) - height + 1
            rv["blockhash"] = f"{height:064x}"
        return rv

    def signWithKeys(self, coin, tx_bytes: bytes, wifs: list) -> dict:
        ci = self.ci(coin)
        keys = {}
        for wif in wifs:
            key = decodeWif(wif)
            pubkey = PrivateKey(key).public_key.format()
            keys[bytes(CScript([OP_0, hash160(pubkey)]))] = (key, pubkey)
            keys[bytes(p2pkh(hash160(pubkey)))] = (key, pubkey)
        tx = ci.loadTx(tx_bytes)
        tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]
        complete = True
        for i, txin in enumerate(tx.vin):
            prev = self.chain_txs.get((coin, f"{txin.prevout.hash:064x}"))
            prev_outputs = [] if prev is None else ci.loadTx(prev[0]).vout
            if txin.prevout.n >= len(prev_outputs):
                complete = False
                continue
            prevout = prev_outputs[txin.prevout.n]
            if bytes(prevout.scriptPubKey) not in keys:
                complete = False
                continue
            key, pubkey = keys[bytes(prevout.scriptPubKey)]
            script_code = p2pkh(hash160(pubkey))
            if prevout.scriptPubKey == script_code:
                sighash, _ = LegacySignatureHash(script_code, tx, i, SIGHASH_ALL)
            else:
                sighash = SegwitV0SignatureHash(
                    script_code, tx, i, SIGHASH_ALL, prevout.nValue
                )
            sig = PrivateKey(key).sign(sighash, hasher=None) + bytes((SIGHASH_ALL,))
            if prevout.scriptPubKey == script_code:
                tx.vin[i].scriptSig = CScript([sig, pubkey])
            else:
                tx.wit.vtxinwit[i].scriptWitness.stack = [sig, pubkey]
        return {"hex": tx.serialize_with_witness().hex(), "complete": complete}

    def decodeTx(self, coin, tx_bytes: bytes) -> dict:
        ci = self.ci(coin)
        hrp = ci.chainparams_network()["hrp"]
        vout = []
        for n, txo in enumerate(ci.loadTx(tx_bytes).vout):
            script = bytes(txo.scriptPubKey)
            script_pubkey = {"hex": script.hex()}
            if (
                len(script) in (22, 34)
                and script[0] == 0
                and script[1] == len(script) - 2
            ):
                script_pubkey["address"] = segwit_addr.encode_segwit_address(
                    hrp, 0, script[2:]
                )
            elif len(script) == 25 and script == p2pkh(script[3:23]):
                script_pubkey["address"] = ci.pkh_to_address(script[3:23])
            vout.append(
                {
                    "n": n,
                    "value": ci.format_amount(txo.nValue),
                    "scriptPubKey": script_pubkey,
                }
            )
        return {"txid": ci.getTxid(tx_bytes).hex(), "vout": vout}

    def walletFund(self, coin, tx_bytes: bytes) -> bytes:
        """fundrawtransaction with lockUnspents: one segwit input and its change."""
        ci = self.ci(coin)
        tx = ci.loadTx(tx_bytes, allow_witness=False)
        prevout_hash = int.from_bytes(
            hashlib.sha256(b"wallet utxo %d" % len(self.wallet_locked)).digest(),
            "little",
        )
        tx.vin.append(ci.txiType()(COutPoint(prevout_hash, 0)))
        change = 50 * 10**8 - sum(txo.nValue for txo in tx.vout) - 1000
        change_pkh = hashlib.sha256(b"wallet change").digest()[:20]
        tx.vout.append(ci.txoType()(change, ci.getScriptForPubkeyHash(change_pkh)))
        self.wallet_locked.add((coin, i2h(prevout_hash), 0))
        return tx.serialize_without_witness()

    def walletSign(self, coin, tx_bytes: bytes) -> bytes:
        tx = self.ci(coin).loadTx(tx_bytes)
        if self.sign_changes_txid:
            tx.vin[0].scriptSig = CScript([bytes(71)])
            return tx.serialize_without_witness()
        tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]
        for wit in tx.wit.vtxinwit:
            wit.scriptWitness.stack = [bytes(71), bytes(33)]
        return tx.serialize_with_witness()

    def addUtxo(self, coin, txid_hex: str, n: int, value: str, script: bytes):
        self.utxos[(coin, txid_hex, n)] = {
            "value": value,
            "scriptPubKey": {"hex": script.hex()},
        }

    listOffers = BasicSwap.listOffers
    getXmrOffer = BasicSwap.getXmrOffer
    isValidSwapDest = BasicSwap.isValidSwapDest
    setTxBlockInfoFromHeight = BasicSwap.setTxBlockInfoFromHeight
    getXmrOfferFromSession = BasicSwap.getXmrOfferFromSession
    getConfirmAllowance = BasicSwap.getConfirmAllowance
    getBLockMinMargin = BasicSwap.getBLockMinMargin
    countBidEvents = BasicSwap.countBidEvents
    _sc_lock_release_min_margin: int = 3600
    _sc_lock_spend_min_margin: int = 3600

    def hostCoin(self, cls, coin) -> None:
        self.coin_interfaces[coin] = self.makeInterface(cls, coin)

    def ci(self, coin):
        return self.coin_interfaces[coin]

    def pi(self, protocol_ind):
        return self.protocolInterfaces[protocol_ind]

    def is_reverse_ads_bid(self, coin_from, coin_to) -> bool:
        return coin_from in scriptless_coins + coins_without_segwit

    def addMessageLink(
        self, linked_type, linked_id, msg_type, msg_id, msg_sequence=0, cursor=None
    ) -> None:
        link = MessageLink(
            active_ind=1,
            created_at=self.getTime(),
            linked_type=int(linked_type),
            linked_id=linked_id,
            msg_type=int(msg_type),
            msg_sequence=msg_sequence,
            msg_id=msg_id,
        )
        self.add(link, cursor)

    def getTime(self) -> int:
        return self.now

    def getNewContractId(self, cursor) -> int:
        self.contract_count += 1
        return self.contract_count

    def getPathKey(
        self,
        coin_from,
        coin_to,
        bid_created_at: int,
        contract_count: int,
        key_no: int,
        for_ed25519: bool = False,
    ) -> bytes:
        material = f"{int(coin_from)}/{int(coin_to)}/{bid_created_at}/{contract_count}/{int(key_no)}"
        key = hashlib.sha256(material.encode("utf-8")).digest()
        if for_ed25519:
            key = (int.from_bytes(key, "little") % ED25519_ORDER).to_bytes(32, "little")
        return key

    def getReceiveAddressFromPool(self, coin_type, bid_id: bytes, tx_type, cursor=None):
        ci = self.ci(coin_type)
        key = hashlib.sha256(b"pool address " + bid_id).digest()
        address = ci.pubkey_to_address(ci.getPubkey(key))
        use_cursor = self.openDB(cursor)
        try:
            self.add(
                PooledAddress(
                    addr=address,
                    coin_type=int(coin_type),
                    bid_id=bid_id,
                    tx_type=int(tx_type),
                ),
                use_cursor,
            )
        finally:
            if cursor is None:
                self.closeDB(use_cursor)
        return address

    def logIDT(self, txid: bytes) -> str:
        return txid.hex()

    def setLastHeightCheckedStart(self, coin_type, height: int, cursor=None) -> None:
        pass

    def addWatchedOutput(self, *args) -> None:
        self.watched_outputs.append(args)

    def addWatchedTransaction(self, *args) -> None:
        pass

    def removeWatchedOutput(self, *args) -> None:
        pass

    def removeWatchedTransaction(self, *args) -> None:
        pass

    def createActionInSession(self, delay, action_type, linked_id, cursor) -> None:
        self.actions.append((action_type, linked_id))

    def logEvent(self, linked_type, linked_id, event_type, event_msg, cursor) -> None:
        self.events.append((event_type, linked_id))

    def logBidEvent(self, bid_id, event_type, event_msg, cursor) -> None:
        self.events.append((event_type, bid_id))

    def countEvents(self, linked_type, linked_id, event_type, cursor) -> int:
        return self.events.count((event_type, linked_id))

    def get_delay_retry_seconds(self) -> int:
        return 1

    def get_delay_event_seconds(self) -> int:
        return 1

    def is_transient_error(self, ex) -> bool:
        return False


class StubHandler:
    """The websocket handler's send side, with everything kept."""

    def __init__(self):
        self.sent = []
        self.closed = None
        self.keep_alive = True
        self.headers = {}

    def send_bytes(self, data: bytes) -> None:
        self.sent.append(bytes(data))

    def send_message(self, data) -> None:
        self.sent.append(data)

    def send_close(self, reason=b"") -> None:
        self.closed = reason


class Leader:
    """A client that builds requests the way the module does, from keys it holds."""

    def __init__(self, sc: FakeSwapClient, seed: bytes, coin_from=Coins.LTC):
        self.sc = sc
        self.seed = seed
        self.coin_from = coin_from
        self.ci_from = sc.ci(coin_from)
        self.ci_to = sc.ci(Coins.BTC)
        self.client_key = hashlib.sha256(seed + b"client").digest()
        self.client_pubkey = self.ci_from.getPubkey(self.client_key)
        self.client_pkh = hash160(self.client_pubkey)
        self.ka = hashlib.sha256(seed + b"ka").digest()
        self.kbs = hashlib.sha256(seed + b"kbs").digest()
        self.change_key = hashlib.sha256(seed + b"change").digest()
        self.dest_pkh = hashlib.sha256(seed + b"dest").digest()[:20]
        self.utxo_key = hashlib.sha256(seed + b"utxo").digest()
        self.txid_hex = hashlib.sha256(seed + b"txid").hexdigest()
        self.utxos = bytes.fromhex(self.txid_hex)[::-1] + (0).to_bytes(4, "little")
        utxo_script = self.ci_from.getScriptForPubkeyHash(
            self.ci_from.getPubkeyHash(self.ci_from.getPubkey(self.utxo_key))
        )
        sc.addUtxo(coin_from, self.txid_hex, 0, "2.00000000", utxo_script)

    def request(
        self,
        amount_from: int = 10**8,
        min_amount_to: int = 5 * 10**7,
        spend_all: bool = False,
        fee_rate_from: int = 0,
    ):
        msg = SwapRequest(init_all=False)
        msg.protocol_version = 1
        msg.coin_type_from = int(self.coin_from)
        msg.coin_type_to = int(Coins.BTC)
        msg.amount_from = amount_from
        msg.min_amount_to = min_amount_to
        msg.utxos = self.utxos
        msg.expire_at = self.sc.now + 3600
        msg.spend_all = int(spend_all)
        msg.fee_rate_from = fee_rate_from
        self.prove(msg)
        return msg

    def accept(
        self,
        offer_id: bytes,
        bridged: bool = False,
        leads: bool = True,
        bsx_offer_id: bytes = b"",
    ):
        """The accept acceptOffer sends: keys and the one dleag for the role."""
        ci_a, ci_b = (self.ci_from, self.ci_to) if leads else (self.ci_to, self.ci_from)
        msg = BridgeAccept() if bridged else PrivateAccept()
        msg.protocol_version = 1
        if bridged:
            msg.bridged_offer_id = offer_id
        else:
            msg.private_offer_id = offer_id
        msg.pubkey_a = ci_a.getPubkey(self.ka)
        msg.pubkey_b = ci_b.getPubkey(self.kbs)
        if not (bridged and leads):
            msg.kbs_dleag = ci_b.signKeyProof(
                self.kbs,
                PROOF_KBSL if leads else PROOF_KBSF,
                bsx_offer_id if bridged else offer_id,
            )
        msg.utxos = self.utxos
        msg.change_script = self.ci_from.getPubkeyHash(
            self.ci_from.getPubkey(self.change_key)
        )
        msg.coin_to_dest = self.dest_pkh
        return msg

    def sign(self, swap) -> SwapSign:
        """The SwapSign signSwapSetup sends when leading: sig_l on the refund."""
        msg = SwapSign()
        msg.swap_id = swap.bid_id
        msg.lock_tx_a_refund_sig_l = self.ci_from.signTx(
            self.ka, swap.a_lock_refund_tx, 0, swap.a_lock_tx_script, swap.amount_from
        )
        return msg

    def followSign(self, swap) -> SwapSign:
        """The SwapSign signSwapSetup sends when following: sig_f and otves_f."""
        msg = SwapSign()
        msg.swap_id = swap.bid_id
        msg.lock_tx_a_refund_sig_f = self.ci_to.signTx(
            self.ka, swap.a_lock_refund_tx, 0, swap.a_lock_tx_script, swap.amount_from
        )
        msg.lock_tx_a_refund_spend_otves_f = self.ci_to.signTxOtVES(
            self.ka,
            swap.pkasl,
            swap.a_lock_refund_spend_tx,
            0,
            swap.a_lock_refund_tx_script,
            swap.a_swap_refund_value,
        )
        return msg

    def prove(
        self,
        msg,
        server_pubkey: bytes = SERVER_PUBKEY,
        key: bytes | None = None,
        locktime: int | None = None,
    ) -> None:
        """Sign the ownership proof over the leader's one utxo, as the module builds it."""
        key = key or self.utxo_key
        utxo = self.sc.utxos[(self.coin_from, self.txid_hex, 0)]
        script = bytes.fromhex(utxo["scriptPubKey"]["hex"])
        value = self.ci_from.make_int(utxo["value"])
        tx = self.ci_from.getOwnershipProofTx(
            parse_request_utxos(self.ci_from, msg.utxos),
            script,
            value,
            msg.ownershipCommitment(server_pubkey),
        )
        if locktime is not None:
            tx.nLockTime = locktime
        pubkey = self.ci_from.getPubkey(key)
        script_code = p2pkh(self.ci_from.getPubkeyHash(pubkey))
        if script == script_code:
            sighash, _ = LegacySignatureHash(script_code, tx, 0, SIGHASH_ALL)
            sig = PrivateKey(key).sign(sighash, hasher=None) + bytes((SIGHASH_ALL,))
            tx.vin[0].scriptSig = CScript([sig, pubkey])
            msg.ownership_proof = tx.serialize_without_witness()
            return
        sig = self.ci_from.signTx(
            key, tx.serialize_without_witness(), 0, script_code, value
        )
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [sig, pubkey]
        msg.ownership_proof = tx.serialize_with_witness()

    def decrypt(self, data: bytes):
        decoded = smsgDecrypt(self.client_key, data, True)
        payload = bytes.fromhex(decoded["hex"])
        return payload[0], payload[1:]


def estimateRequest(**fields) -> OffersEstimateRequest:
    """The leader's default request, as an estimate made ten minutes ahead."""
    msg = OffersEstimateRequest(init_all=False)
    msg.coin_type_from = int(Coins.LTC)
    msg.coin_type_to = int(Coins.BTC)
    msg.amount_from = 10**8
    msg.min_amount_to = 5 * 10**7
    msg.spend_all = 0
    msg.wait_seconds = 600
    for name, value in fields.items():
        setattr(msg, name, value)
    return msg


class HandlerTest(unittest.TestCase):
    def setUp(self):
        self.datadir = tempfile.mkdtemp(prefix="glue_handlers_")
        self.sc = FakeSwapClient(self.datadir)
        self.server = GlueServer("127.0.0.1", 0, self.sc)
        self.server._mode = GlueServerModes.TEST
        self.leader = Leader(self.sc, b"leader one")
        self.client = self.connect(self.leader)
        self.request_id = hashlib.sha256(b"request").digest()[:28]

    def tearDown(self):
        self.server.server_close()
        shutil.rmtree(self.datadir, ignore_errors=True)

    def connect(self, leader: Leader) -> dict:
        liteclient = LiteClient(1, leader.client_pubkey, 1)
        liteclient.coins = [int(coin) for coin in Coins]
        liteclient.state = LiteClientStates.INITIALISED
        self.server.recordClient(leader.client_pubkey, 1, None)
        client = {
            "id": 1,
            "handler": StubHandler(),
            "address": ("127.0.0.1", 1),
            "remote_addr": "127.0.0.1",
            "liteclient": liteclient,
        }
        self.server.clients.append(client)
        return client

    def switchClient(self, seed: bytes) -> None:
        self.leader = Leader(self.sc, seed, self.leader.coin_from)
        self.client = self.connect(self.leader)
        self.request_id = hashlib.sha256(seed + b"request").digest()[:28]

    def clientMisbehaving(self) -> int:
        cursor = self.sc.openDB()
        try:
            row = self.sc.queryOne(
                GlueClient, cursor, {"client_pubkey": self.leader.client_pubkey}
            )
            return row.misbehaving
        finally:
            self.sc.closeDB(cursor)

    def clientRequests(self) -> int:
        cursor = self.sc.openDB()
        try:
            row = self.sc.queryOne(
                GlueClient, cursor, {"client_pubkey": self.leader.client_pubkey}
            )
            return row.num_requests
        finally:
            self.sc.closeDB(cursor)

    def deliver(self, msg, msg_type=MessageTypes.GLUE_SWAP_REQUEST, msg_id=None):
        """The socket thread's half: queued as received, then drained."""
        liteclient = self.client["liteclient"]
        liteclient.message_queue.append(
            (msg_type, msg_id or self.request_id, msg, None)
        )
        self.server.drainClientQueue(self.client)

    def sent(self) -> list:
        return self.client["handler"].sent

    def setupMessageId(self, swap_id: bytes) -> bytes:
        cursor = self.sc.openDB()
        try:
            link = self.sc.queryOne(
                MessageLink,
                cursor,
                {
                    "linked_type": int(Concepts.BID),
                    "linked_id": swap_id,
                    "msg_type": int(MessageTypes.GLUE_SWAP_SETUP),
                },
            )
            return link.msg_id
        finally:
            self.sc.closeDB(cursor)

    def offers(self) -> list:
        cursor = self.sc.openDB()
        try:
            return list(self.sc.query(GlueSwapOffer, cursor, {}))
        finally:
            self.sc.closeDB(cursor)

    def requests(self) -> list:
        cursor = self.sc.openDB()
        try:
            return list(self.sc.query(GlueSwapRequest, cursor, {}))
        finally:
            self.sc.closeDB(cursor)

    def glueOffers(self, request_id: bytes | None = None) -> list:
        cursor = self.sc.openDB()
        try:
            return list(
                self.sc.query(
                    GlueOffer, cursor, {"request_id": request_id or self.request_id}
                )
            )
        finally:
            self.sc.closeDB(cursor)

    def offered(self) -> bytes:
        """Deliver an honest request and return its private offer's id."""
        self.deliver(self.leader.request())
        return self.glueOffers()[0].offer_id

    def askEstimate(self, **fields) -> OffersEstimate | None:
        """Send an estimate request over the socket path and return the answer."""
        self.client["liteclient"].coins = [int(Coins.LTC), int(Coins.BTC)]
        msg = estimateRequest(**fields)
        smsg = smsgEncrypt(
            self.leader.client_key,
            SERVER_PUBKEY,
            bytes((MessageTypes.GLUE_OFFERS_ESTIMATE_REQUEST,)) + msg.to_bytes(),
            smsg_timestamp=self.sc.now,
            difficulty_target=0x2100FFFF,
            smsg_version=SMSG_VERSION_BOUND,
        )
        sent_before = len(self.sent())
        self.server.binaryMessageReceived(self.client, None, smsg)
        self.server.drainClientQueue(self.client)
        for data in self.sent()[sent_before:]:
            msg_type, payload = self.leader.decrypt(data)
            if msg_type == MessageTypes.GLUE_OFFERS_ESTIMATE:
                estimate = OffersEstimate()
                estimate.from_bytes(payload)
                self.assertEqual(estimate.message_id, smsgGetID(smsg))
                return estimate
        return None

    def sendSigned(self, msg, msg_type: int, sent_at: int | None = None) -> bytes:
        """Send msg over the socket path as the leader's smsg, drain it and return the smsg."""
        payload = bytes((msg_type,)) + msg.to_bytes()
        smsg = smsgEncrypt(
            self.leader.client_key,
            SERVER_PUBKEY,
            payload,
            smsg_timestamp=self.sc.now if sent_at is None else sent_at,
            difficulty_target=0x2100FFFF,
            smsg_version=SMSG_VERSION_BOUND,
        )
        if msg_type == MessageTypes.GLUE_SWAP_REQUEST:
            self.request_id = payloadId(msg_type, smsgGetID(smsg), payload[1:])
        self.server.binaryMessageReceived(self.client, None, smsg)
        self.server.drainClientQueue(self.client)
        return smsg

    def assertOwnMessage(self, received: bytes, msg_type: int, msg, sent_at=None):
        """received is msg as the leader sent it: the module recovers its own key from it."""
        self.assertEqual(received[73:], bytes((msg_type,)) + msg.to_bytes())
        received_at: int = int.from_bytes(received[:8], "big")
        self.assertEqual(received_at, self.sc.now if sent_at is None else sent_at)
        signature = received[8:73]
        recid = (signature[0] - 27) & 3
        signer = PublicKey.from_signature_and_message(
            signature[1:] + bytes((recid,)),
            boundHash(received_at, SERVER_PUBKEY, received[73:]),
            hasher=None,
        ).format()
        self.assertEqual(signer, self.leader.client_pubkey)

    def twoPrivateOffers(self) -> tuple[bytes, bytes]:
        first = self.offered()
        offer = self.glueOffers()[0]
        second = self.server.sendPrivateOffer(
            self.client, self.requests()[0], offer.amount_from, offer.amount_to
        )
        return first, second

    def twoBridgedOffers(self) -> tuple[bytes, bytes]:
        self.server._mode = GlueServerModes.BRIDGE
        self.networkOffer(b"0.60", 6 * 10**8, 10**9)
        self.networkOffer(b"0.55", 55 * 10**7, 10**9)
        self.deliver(self.leader.request())
        bridged = [
            o.offer_id for o in self.glueOffers() if o.kind == OfferKinds.BRIDGED
        ]
        self.assertEqual(len(bridged), 2)
        return bridged[0], bridged[1]

    def bridgedAccept(self, offer_id: bytes) -> BridgeAccept:
        [offer] = [o for o in self.glueOffers() if o.offer_id == offer_id]
        return self.leader.accept(
            offer_id, bridged=True, leads=False, bsx_offer_id=offer.bsx_offer_id
        )

    def deliverOn(self, client, msg, msg_type) -> None:
        msg_id = (
            self.sc.now.to_bytes(8, "big")
            + hashlib.sha256(msg.to_bytes()).digest()[:20]
        )
        client["liteclient"].message_queue.append((msg_type, msg_id, msg, None))
        self.server.drainClientQueue(client)

    def ackOn(self, client) -> tuple | None:
        for data in reversed(client["handler"].sent):
            msg_type, payload = self.leader.decrypt(data)
            if msg_type == MessageTypes.GLUE_ACK:
                ack = Ack(init_all=False)
                ack.from_bytes(payload)
                return ack.message_id, ack.code, ack.error_code
        return None

    def sendAccept(self, accept, msg_type=MessageTypes.GLUE_PRIVATE_ACCEPT):
        """Deliver an accept and return the ack it got, or None."""
        sent_before = len(self.sent())
        msg_id: bytes = (
            self.sc.now.to_bytes(8, "big")
            + hashlib.sha256(accept.to_bytes()).digest()[:20]
        )
        self.deliver(accept, msg_type, msg_id)
        for data in reversed(self.sent()[sent_before:]):
            msg_type, payload = self.leader.decrypt(data)
            if msg_type == MessageTypes.GLUE_ACK:
                ack = Ack(init_all=False)
                ack.from_bytes(payload)
                return ack
        return None

    def assertAcceptRefused(self, accept, misbehaving: int) -> None:
        ack = self.sendAccept(accept)
        self.assertEqual(ack.code, AckCodes.REJECTED)
        self.assertEqual(self.offers(), [])
        self.assertEqual(self.clientMisbehaving(), misbehaving)

    def serverKbsf(self) -> bytes:
        """The follower's chain-B key for the next request, as the fake derives it."""
        return self.sc.getPathKey(
            Coins.LTC, Coins.BTC, self.sc.now, self.sc.contract_count + 1, KeyTypes.KBSF
        )

    def test_honest_request_is_offered(self):
        msg = self.leader.request()
        self.deliver(msg)

        self.assertEqual(len(self.sent()), 1)
        msg_type, payload = self.leader.decrypt(self.sent()[0])
        self.assertEqual(msg_type, MessageTypes.GLUE_PRIVATE_OFFER)
        offer_msg = PrivateOffer(init_all=False)
        offer_msg.from_bytes(payload)
        self.assertEqual(offer_msg.swap_request_id, self.request_id)
        self.assertEqual(offer_msg.amount_from, msg.amount_from)
        self.assertEqual(offer_msg.amount_to, msg.min_amount_to)

        rows = self.glueOffers()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].kind, OfferKinds.PRIVATE)
        self.assertEqual(rows[0].amount_to, offer_msg.amount_to)
        self.assertEqual(rows[0].lock_time_1, offer_msg.lock_time_1)
        self.assertIsNone(rows[0].accepted_at)
        self.assertEqual(self.offers(), [])
        self.assertEqual(self.clientMisbehaving(), 0)

    def test_accepted_private_offer_is_set_up(self):
        offer_id = self.offered()
        accept = self.leader.accept(offer_id)

        ack = self.sendAccept(accept)
        self.assertEqual(ack.message_id, offer_id)
        self.assertEqual(ack.code, AckCodes.RECEIVED)
        msg_type, payload = self.leader.decrypt(self.sent()[-2])
        self.assertEqual(msg_type, MessageTypes.GLUE_SWAP_SETUP)
        setup = SwapSetup(init_all=False)
        setup.from_bytes(payload)
        self.assertEqual(setup.offer_id, offer_id)
        self.assertEqual(setup.coin_type_from, Coins.LTC)
        self.assertEqual(setup.coin_type_to, Coins.BTC)

        row = self.glueOffers()[0]
        self.assertEqual(setup.amount_to, row.amount_to)
        self.assertEqual(setup.lock_time_2, row.lock_time_2)
        self.assertEqual(setup.fee_rate_from, row.fee_rate_from)
        self.assertEqual(row.pubkey_b, accept.pubkey_b)
        self.assertEqual(row.utxos, accept.utxos)

        swaps = self.offers()
        self.assertEqual(len(swaps), 1)
        ci_to = self.sc.ci(Coins.BTC)
        self.assertEqual(swaps[0].pkal, accept.pubkey_a)
        self.assertEqual(swaps[0].pkbsl, accept.pubkey_b)
        self.assertEqual(setup.pubkey_b, swaps[0].pkbsf)
        self.assertEqual(
            swaps[0].pkbs, ci_to.sumPubkeys(accept.pubkey_b, swaps[0].pkbsf)
        )
        self.assertEqual(self.clientMisbehaving(), 0)

        self.assertEqual(self.sendAccept(accept).code, AckCodes.RECEIVED)
        self.assertEqual(len(self.offers()), 1)

    def test_a_fee_address_lite_clients_decode_differently_is_refused(self):
        ci = self.sc.ci(Coins.LTC)
        pubkey = ci.getPubkey(hashlib.sha256(b"fee").digest())
        hrp = ci.chainparams_network()["hrp"]
        glue_settings = self.sc.settings["glue_server"]

        def fees(address):
            return {
                "pairs": [
                    {
                        "pair": ["LTC", "*"],
                        "priority": 0,
                        "payer": ["app"],
                        "fees": [{"charge_on": "LTC", "bps": 50, "address": address}],
                    }
                ]
            }

        glue_settings["swap_fees"] = fees(
            segwit_addr.encode_segwit_address(hrp, 1, bytes(32))
        )
        with self.assertRaises(FeeConfigError):
            GlueServer("127.0.0.1", 0, self.sc).server_close()
        for name, address in (
            ("p2wpkh", ci.pubkey_to_segwit_address(pubkey)),
            ("legacy", ci.pubkey_to_address(pubkey)),
            ("p2sh", ci.sh_to_address(hash160(pubkey))),
        ):
            with self.subTest(name):
                glue_settings["swap_fees"] = fees(address)
                GlueServer("127.0.0.1", 0, self.sc).server_close()

    def test_a_collapsed_fee_takes_its_turn_when_committed(self):
        vector = feeVector("outputs", "a private offer's collapsed fee, turn 0")
        self.deliver(self.leader.request())
        ci = self.sc.ci(Coins.LTC)
        self.server.fee_rules = vectorRules(vector)
        turn_key = self.server.feeTurnKey(Coins.LTC, Coins.BTC)
        offer_id = self.server.sendPrivateOffer(
            self.client, self.requests()[0], vector["amount_from"], vector["amount_to"]
        )
        self.assertEqual(self.sc.getIntKV(turn_key, default_val=0), 0)

        accept = self.leader.accept(offer_id)
        self.assertEqual(self.sendAccept(accept).code, AckCodes.RECEIVED)
        self.assertEqual(self.sc.getIntKV(turn_key), 1)
        lock_tx = ci.loadTx(self.offers()[0].a_lock_tx)
        lock_outputs = [(txo.nValue, txo.scriptPubKey) for txo in lock_tx.vout]
        for fee in vectorOutputs(vector):
            self.assertIn((fee.amount, ci.getDestForAddress(fee.address)), lock_outputs)

    def networkOffer(self, seed: bytes, amount_from: int, amount_to: int, **fields):
        offer = Offer(
            offer_id=hashlib.sha256(seed).digest()[:28],
            active_ind=1,
            addr_from="offerer",
            coin_from=int(Coins.BTC),
            coin_to=int(Coins.LTC),
            amount_from=amount_from,
            amount_to=amount_to,
            amount_negotiable=True,
            min_bid_amount=0,
            swap_type=int(SwapTypes.XMR_SWAP),
            lock_type=int(TxLockTypes.SEQUENCE_LOCK_TIME),
            lock_value=48 * 60 * 60,
            created_at=self.sc.now,
            expire_at=self.sc.now + 600,
            was_sent=False,
        )
        for name, value in fields.items():
            setattr(offer, name, value)
        xmr_offer = XmrOffer(
            offer_id=offer.offer_id, a_fee_rate=10000, b_fee_rate=10000
        )
        cursor = self.sc.openDB()
        try:
            self.sc.add(offer, cursor)
            self.sc.add(xmr_offer, cursor)
        finally:
            self.sc.closeDB(cursor)
        return offer.offer_id

    def bridgedOffersSent(self) -> list:
        sent = []
        for data in self.sent():
            msg_type, payload = self.leader.decrypt(data)
            if msg_type == MessageTypes.GLUE_BRIDGED_OFFER:
                msg = BridgedOffer(init_all=False)
                msg.from_bytes(payload)
                sent.append(msg.bsx_offer_id)
        return sent

    def bridgedOfferNets(self) -> list:
        nets = []
        for data in self.sent():
            msg_type, payload = self.leader.decrypt(data)
            if msg_type == MessageTypes.GLUE_BRIDGED_OFFER:
                msg = BridgedOffer(init_all=False)
                msg.from_bytes(payload)
                nets.append(msg.message_net)
        return nets

    def test_a_bridged_offer_names_its_network_to_a_new_app_only(self):
        self.server._mode = GlueServerModes.BRIDGE
        self.sc.active_networks = [{"type": "smsg"}, {"type": "nostr"}]
        offer_id = self.networkOffer(
            b"0.60", 6 * 10**8, 10**9, message_nets="nostr,smsg"
        )
        cursor = self.sc.openDB()
        try:
            self.sc.add(
                MessageNetworkLink(
                    active_ind=1,
                    linked_type=int(Concepts.OFFER),
                    linked_id=offer_id,
                    network_id=int(MessageNetworks.NOSTR),
                    link_type=int(MessageNetworkLinkTypes.RECEIVED_ON),
                    created_at=self.sc.now,
                ),
                cursor,
            )
        finally:
            self.sc.closeDB(cursor)
        self.client["liteclient"].client_protocol_version = MBSX_PROTOCOL_VERSION
        self.deliver(self.leader.request())
        self.assertEqual(self.bridgedOfferNets(), [MessageNetworks.NOSTR])

        self.client["handler"].sent.clear()
        self.client["liteclient"].client_protocol_version = MBSX_PROTOCOL_VERSION - 1
        cursor = self.sc.openDB()
        try:
            offer, xmr_offer = self.sc.getXmrOffer(offer_id, cursor)
        finally:
            self.sc.closeDB(cursor, commit=False)
        self.server.sendBridgedOffer(
            self.client,
            self.requests()[0],
            offer,
            xmr_offer,
            int(MessageNetworks.NOSTR),
        )
        self.assertEqual(self.bridgedOfferNets(), [0])

    def test_a_bridge_mode_request_gets_the_best_network_offers_that_fit(self):
        self.server._mode = GlueServerModes.BRIDGE
        best = self.networkOffer(b"0.60", 6 * 10**8, 10**9)
        second = self.networkOffer(b"0.55", 55 * 10**7, 10**9)
        third = self.networkOffer(b"0.48", 48 * 10**7, 10**9)
        self.networkOffer(b"0.45, past the cap", 45 * 10**7, 10**9)
        self.networkOffer(
            b"a fixed amount", 3 * 10**7, 5 * 10**7, amount_negotiable=False
        )
        self.networkOffer(
            b"over its min bid", 7 * 10**8, 10**9, min_bid_amount=8 * 10**7
        )
        self.networkOffer(b"past the band", 39 * 10**7, 10**9)
        self.networkOffer(
            b"not adaptor-sig", 8 * 10**8, 10**9, swap_type=SwapTypes.SELLER_FIRST
        )
        self.networkOffer(
            b"the other direction",
            10**9,
            6 * 10**8,
            coin_from=int(Coins.LTC),
            coin_to=int(Coins.BTC),
        )
        self.networkOffer(b"expired", 8 * 10**8, 10**9, expire_at=self.sc.now)
        self.deliver(self.leader.request())
        self.assertEqual(self.bridgedOffersSent(), [best, second, third])

    def test_a_bridge_mode_request_gets_offers_down_to_the_modules_floor(self):
        for min_amount_to, floor in ((1_000_000, 800_000), (1_000_001, 800_001)):
            with self.subTest(min_amount_to):
                cursor = self.sc.openDB()
                try:
                    cursor.execute("DELETE FROM offers")
                finally:
                    self.sc.closeDB(cursor)
                at = self.networkOffer(b"at", floor, 10**8)
                self.networkOffer(b"below", floor - 1, 10**8)
                swap_request = types.SimpleNamespace(
                    coin_from=int(Coins.LTC),
                    coin_to=int(Coins.BTC),
                    amount_from=10**8,
                    min_amount_to=min_amount_to,
                )
                self.assertEqual(
                    [o.offer_id for o in self.server.networkOffersFor(swap_request)],
                    [at],
                )

    def test_a_bridge_mode_estimate_counts_the_offers_a_request_would_get(self):
        self.server._mode = GlueServerModes.BRIDGE
        self.networkOffer(b"0.60", 6 * 10**8, 10**9)
        self.networkOffer(b"0.48", 48 * 10**7, 10**9)
        self.networkOffer(b"past the band", 39 * 10**7, 10**9)
        estimate = self.askEstimate()
        self.assertEqual(
            (estimate.num_private, estimate.num_bridged, estimate.num_below_minimum),
            (0, 2, 1),
        )

    def test_a_bridged_offers_fees_follow_the_request_not_the_network_offer(self):
        self.deliver(self.leader.request())
        ci = self.sc.ci(Coins.LTC)
        fee_address = ci.pubkey_to_address(
            ci.getPubkey(hashlib.sha256(b"fee").digest())
        )
        self.server.fee_rules = coinFeeRules("LTC", fee_address, 100)
        offer = types.SimpleNamespace(
            offer_id=bytes(28),
            addr_from="offerer",
            coin_from=int(Coins.BTC),
            coin_to=int(Coins.LTC),
            amount_from=10**8,
            amount_to=2 * 10**8,
            lock_type=TxLockTypes.SEQUENCE_LOCK_TIME,
            lock_value=48 * 60 * 60,
            expire_at=self.sc.getTime() + 600,
        )
        xmr_offer = types.SimpleNamespace(a_fee_rate=10000, b_fee_rate=10000)
        offer_id = self.server.sendBridgedOffer(
            self.client, self.requests()[0], offer, xmr_offer
        )
        cursor = self.sc.openDB()
        try:
            row = self.sc.queryOne(GlueOffer, cursor, {"offer_id": offer_id})
        finally:
            self.sc.closeDB(cursor, commit=False)
        (fee,) = unpackFeeOutputs(row.fee_outputs)
        self.assertEqual((fee.lock, fee.amount), (FeeLock.LOCK_B, 10**6))

    def test_no_private_offer_when_its_fees_would_be_dust(self):
        self.deliver(self.leader.request())
        ci = self.sc.ci(Coins.LTC)
        fee_address = ci.pubkey_to_address(
            ci.getPubkey(hashlib.sha256(b"fee").digest())
        )
        self.server.fee_rules = coinFeeRules("LTC", fee_address, 1)
        self.client["handler"].sent.clear()
        self.assertIsNone(
            self.server.sendPrivateOffer(
                self.client, self.requests()[0], 5 * 10**6, 4 * 10**6
            )
        )
        self.assertEqual(self.client["handler"].sent, [])

    def test_settings_carry_the_rules_for_the_clients_coins(self):
        ci = self.sc.ci(Coins.LTC)
        fee_address = ci.pubkey_to_address(
            ci.getPubkey(hashlib.sha256(b"fee").digest())
        )
        self.server.fee_rules = coinFeeRules("LTC", fee_address, 100) + coinFeeRules(
            "PART", "part fee", 100
        )
        coins = [int(Coins.LTC), int(Coins.BTC)]
        settings = self.server.buildServerSettings(coins, "")
        self.assertEqual(settings.version, SETTINGS_VERSION_FEE_TX)
        (rule,) = ServerSettings.unpackFeeRules(settings.fee_rules, settings.version)
        self.assertEqual(rule.fees[0].address, fee_address)

    def test_a_clients_name_picks_the_fees_it_is_sent_and_charged(self):
        ci = self.sc.ci(Coins.LTC)
        nexus_fee, bsx_fee = (
            ci.pubkey_to_address(ci.getPubkey(hashlib.sha256(name).digest()))
            for name in (b"nexus fee", b"bsx fee")
        )
        self.server.fee_rules = parseFeeRules(
            {
                "pairs": [
                    {
                        "pair": ["LTC", "*"],
                        "priority": 0,
                        "payer": ["app"],
                        "fees": [
                            {
                                "charge_on": "LTC",
                                "bps": 50,
                                "address": nexus_fee,
                                "clients": ["nexus"],
                            },
                            {"charge_on": "LTC", "bps": 50, "address": bsx_fee},
                        ],
                    }
                ]
            },
            fakeCi(),
        )
        coins = bytes((Coins.BTC, Coins.LTC))
        web = self.handshakeWith(coins, 4, self.handshakeFrame(coins, 4, client="web"))
        self.assertEqual(web["liteclient"].client, "web")

        for client, addresses in (("nexus", {nexus_fee, bsx_fee}), ("web", {bsx_fee})):
            with self.subTest(client=client):
                settings = self.server.buildServerSettings(
                    [int(Coins.LTC), int(Coins.BTC)], client
                )
                (rule,) = ServerSettings.unpackFeeRules(
                    settings.fee_rules, settings.version
                )
                self.assertEqual({fee.address for fee in rule.fees}, addresses)

                self.switchClient(client.encode())
                self.client["liteclient"].client = client
                self.deliver(self.leader.request())
                (swap_request,) = [
                    r for r in self.requests() if r.request_id == self.request_id
                ]
                self.assertEqual(swap_request.client, client)
                (offer,) = self.glueOffers(self.request_id)
                self.assertEqual(
                    {fee.address for fee in unpackFeeOutputs(offer.fee_outputs)},
                    addresses,
                )

    def test_setup_locks_the_offers_amount_from(self):
        vector = feeVector("outputs", "a fee on the offer's amount_from")
        (fee,) = vectorOutputs(vector)
        self.deliver(self.leader.request())
        ci = self.sc.ci(Coins.LTC)
        self.server.fee_rules = vectorRules(vector)
        offer_id = self.server.sendPrivateOffer(
            self.client, self.requests()[0], vector["amount_from"], vector["amount_to"]
        )
        accept = self.leader.accept(offer_id)
        self.assertEqual(self.sendAccept(accept).code, AckCodes.RECEIVED)

        swap = self.offers()[0]
        values = {
            txo.scriptPubKey: txo.nValue for txo in ci.loadTx(swap.a_lock_tx).vout
        }
        self.assertEqual(len(values), 3)
        self.assertEqual(
            values[ci.getScriptDest(swap.a_lock_tx_script)], vector["amount_from"]
        )
        self.assertEqual(values[ci.getDestForAddress(fee.address)], fee.amount)
        change = values[ci.getScriptForPubkeyHash(accept.change_script)]
        miner_fee = 2 * 10**8 - vector["amount_from"] - fee.amount - change
        self.assertGreater(miner_fee, 0)
        self.assertLess(miner_fee, 10**5)

    def test_spend_all_lock_a_has_no_change(self):
        self.deliver(
            self.leader.request(
                amount_from=2 * 10**8 - SPEND_ALL_LOCK_FEE,
                spend_all=True,
                fee_rate_from=20000,
            )
        )
        accept = self.leader.accept(self.glueOffers()[0].offer_id)
        self.assertEqual(self.sendAccept(accept).code, AckCodes.RECEIVED)

        ci = self.sc.ci(Coins.LTC)
        swap = self.offers()[0]
        lock_tx = ci.loadTx(swap.a_lock_tx)
        self.assertEqual(len(lock_tx.vout), 1)
        self.assertEqual(lock_tx.vout[0].nValue, 2 * 10**8 - SPEND_ALL_LOCK_FEE)

    def test_lock_a_can_pay_another_rate_than_its_refunds(self):
        self.deliver(
            self.leader.request(
                amount_from=2 * 10**8 - SPEND_ALL_LOCK_FEE,
                spend_all=True,
                fee_rate_from=20000,
            )
        )
        accept = self.leader.accept(self.glueOffers()[0].offer_id)
        self.assertEqual(self.sendAccept(accept).code, AckCodes.RECEIVED)
        ci = self.sc.ci(Coins.LTC)
        swap = self.offers()[0]

        def build(
            fee_rate: int,
            lock_fee_rate: int | None = None,
            amount: int = 2 * 10**8 - 20000,
        ):
            build_lock_a(
                self.sc,
                self.server,
                swap,
                ci,
                amount,
                accept.utxos,
                accept.change_script,
                fee_rate,
                ci.getExpectedSequence(swap.lock_type, swap.lock_time_1),
                ci.getExpectedSequence(swap.lock_type, swap.lock_time_2),
                lock_fee_rate=lock_fee_rate,
            )
            lock_tx = ci.loadTx(swap.a_lock_tx)
            refund_tx = ci.loadTx(swap.a_lock_refund_tx)
            return sorted(out.nValue for out in lock_tx.vout), refund_tx.vout[0].nValue

        split_lock, split_refund = build(10000, lock_fee_rate=20000)
        lock_at_20000, refund_at_20000 = build(20000)
        lock_at_10000, refund_at_10000 = build(10000)
        self.assertEqual(split_lock, lock_at_20000)
        self.assertNotEqual(split_lock, lock_at_10000)
        self.assertEqual(split_refund, refund_at_10000)
        self.assertGreater(split_refund, refund_at_20000)

        spent_all, _ = build(
            10000, lock_fee_rate=20000, amount=2 * 10**8 - SPEND_ALL_LOCK_FEE
        )
        self.assertEqual(spent_all, [2 * 10**8 - SPEND_ALL_LOCK_FEE])

    def test_lock_a_spend_pays_its_fees_after_the_payout(self):
        self.deliver(
            self.leader.request(
                amount_from=2 * 10**8 - SPEND_ALL_LOCK_FEE,
                spend_all=True,
                fee_rate_from=20000,
            )
        )
        accept = self.leader.accept(self.glueOffers()[0].offer_id)
        self.assertEqual(self.sendAccept(accept).code, AckCodes.RECEIVED)
        ci = self.sc.ci(Coins.LTC)
        swap = self.offers()[0]

        def build(spend_fee_outputs=()):
            payout: bytes = build_lock_a(
                self.sc,
                self.server,
                swap,
                ci,
                2 * 10**8 - 20000,
                accept.utxos,
                accept.change_script,
                10000,
                ci.getExpectedSequence(swap.lock_type, swap.lock_time_1),
                ci.getExpectedSequence(swap.lock_type, swap.lock_time_2),
                spend_fee_outputs=spend_fee_outputs,
            )
            return payout, ci.loadTx(swap.a_lock_spend_tx)

        fees = [
            ci.txoType()(1500, bytes.fromhex("0014" + "11" * 20)),
            ci.txoType()(2500, bytes.fromhex("0014" + "22" * 20)),
        ]
        _, plain = build()
        payout, spend = build(fees)
        self.assertEqual(payout, spend.vout[0].serialize())
        added_vsize: int = ci.getTxVSize(spend) - ci.getTxVSize(plain)
        self.assertEqual(
            spend.vout[0].nValue,
            plain.vout[0].nValue - 4000 - ci.feeForVSize(10000, added_vsize),
        )
        self.assertEqual(
            [(o.nValue, o.scriptPubKey) for o in spend.vout[1:]],
            [(o.nValue, o.scriptPubKey) for o in fees],
        )

    def test_lock_a_short_of_its_fee_is_refused(self):
        cases = {
            "spend-all": (2 * 10**8 - SPEND_ALL_LOCK_FEE + 1, 20000),
        }
        for name, (amount_from, fee_rate_from) in cases.items():
            with self.subTest(name):
                self.switchClient(name.encode())
                self.deliver(
                    self.leader.request(
                        amount_from=amount_from,
                        spend_all=True,
                        fee_rate_from=fee_rate_from,
                    )
                )
                accept = self.leader.accept(self.glueOffers()[0].offer_id)
                self.assertEqual(self.sendAccept(accept).code, AckCodes.REJECTED)
                self.assertEqual(self.offers(), [])

    def test_lock_a_drops_change_that_would_be_dust(self):
        cases = {
            "dust after its fee": (2 * 10**8 - 3800, 20000),
            "short of its fee": (2 * 10**8 - 14000, 100000),
        }
        ci = self.sc.ci(Coins.LTC)
        for name, (amount_from, fee_rate_from) in cases.items():
            with self.subTest(name):
                self.switchClient(name.encode())
                self.deliver(
                    self.leader.request(
                        amount_from=amount_from,
                        spend_all=True,
                        fee_rate_from=fee_rate_from,
                    )
                )
                before = {swap.bid_id for swap in self.offers()}
                accept = self.leader.accept(self.glueOffers()[0].offer_id)
                self.assertEqual(self.sendAccept(accept).code, AckCodes.RECEIVED)
                (swap,) = [s for s in self.offers() if s.bid_id not in before]
                lock_tx = ci.loadTx(swap.a_lock_tx)
                self.assertEqual([txo.nValue for txo in lock_tx.vout], [amount_from])

    def test_accept_names_this_clients_offer_of_its_kind(self):
        offer_id = self.offered()
        self.assertIsNone(
            self.sendAccept(
                self.leader.accept(offer_id, bridged=True),
                MessageTypes.GLUE_BRIDGE_ACCEPT,
            )
        )

        other = Leader(self.sc, b"leader two")
        self.client = self.connect(other)
        self.leader = other
        self.assertIsNone(self.sendAccept(other.accept(offer_id)))
        self.assertEqual(self.offers(), [])

    def test_accept_on_a_revoked_request_is_refused(self):
        offer_id = self.offered()
        revoke = RequestRevoke(init_all=False)
        revoke.request_id = self.request_id
        self.deliver(revoke, MessageTypes.GLUE_REQUEST_REVOKE, bytes(28))
        self.assertAcceptRefused(self.leader.accept(offer_id), 0)

    def test_accept_of_an_expired_offer_is_refused(self):
        offer_id = self.offered()
        self.assertLessEqual(
            self.glueOffers()[0].expire_at, self.requests()[0].expire_at
        )
        self.sc.now += self.server.pushed_offer_valid_seconds
        self.assertAcceptRefused(self.leader.accept(offer_id), 0)

    def test_accept_utxos_are_the_requests(self):
        offer_id = self.offered()
        accept = self.leader.accept(offer_id)
        accept.utxos = Leader(self.sc, b"leader two").utxos
        self.assertAcceptRefused(accept, 10)

        accept.utxos = self.leader.utxos * 2
        self.assertAcceptRefused(accept, 20)

    def test_accept_dleag_is_the_roles(self):
        offer_id = self.offered()
        self.assertAcceptRefused(self.leader.accept(offer_id, leads=False), 10)

        accept = self.leader.accept(offer_id)
        other = hashlib.sha256(b"a second key the leader holds").digest()
        accept.pubkey_b = self.sc.ci(Coins.BTC).getPubkey(other)
        self.assertAcceptRefused(accept, 20)
        self.assertEqual(self.client["liteclient"].message_queue, deque())

    def test_accept_kbv_is_empty_on_unblinded_coins(self):
        accept = self.leader.accept(self.offered())
        accept.kbv = bytes([1]) * 32
        self.assertAcceptRefused(accept, 10)

    def test_a_second_accept_of_the_requests_inputs_is_refused(self):
        first, second = self.twoPrivateOffers()
        self.assertEqual(
            self.sendAccept(self.leader.accept(first)).code, AckCodes.RECEIVED
        )
        ack = self.sendAccept(self.leader.accept(second))
        self.assertEqual(
            (ack.code, ack.error_code), (AckCodes.REJECTED, RejectCodes.INPUTS_IN_USE)
        )
        self.assertEqual(len(self.offers()), 1)

    def test_an_accept_overtaken_in_its_setup_is_refused_at_its_write(self):
        first, second = self.twoPrivateOffers()
        other = self.connect(self.leader)
        setup = self.server.pushPrivateSetup

        def second_lands_first(swap_request, offer, accept, client):
            self.server.pushPrivateSetup = setup
            self.deliverOn(
                other, self.leader.accept(second), MessageTypes.GLUE_PRIVATE_ACCEPT
            )
            self.assertEqual(self.ackOn(other), (second, AckCodes.RECEIVED, 0))
            return setup(swap_request, offer, accept, client)

        self.server.pushPrivateSetup = second_lands_first
        ack = self.sendAccept(self.leader.accept(first))
        self.assertEqual(
            (ack.code, ack.error_code), (AckCodes.REJECTED, RejectCodes.INPUTS_IN_USE)
        )
        self.assertEqual(
            [o.offer_id for o in self.glueOffers() if o.accepted_at], [second]
        )
        self.assertEqual(len(self.offers()), 1)

    def test_a_bridged_accept_holds_its_session_across_the_bid(self):
        first, second = self.twoBridgedOffers()
        accept = self.bridgedAccept
        other = self.connect(self.leader)
        racer = []

        def post():
            self.assertTrue(self.sc._db_lock_held())
            if racer:
                return
            racer.append(
                threading.Thread(
                    target=self.deliverOn,
                    args=(other, accept(second), MessageTypes.GLUE_BRIDGE_ACCEPT),
                )
            )
            racer[0].start()
            racer[0].join(0.2)
            self.assertTrue(racer[0].is_alive())

        self.sc.on_xmr_bid = post
        ack = self.sendAccept(accept(first), MessageTypes.GLUE_BRIDGE_ACCEPT)
        self.assertEqual((ack.code, ack.error_code), (AckCodes.RECEIVED, 0))
        racer[0].join(10)
        self.assertEqual(
            self.ackOn(other), (second, AckCodes.REJECTED, RejectCodes.INPUTS_IN_USE)
        )
        self.assertEqual(len(self.sc.xmr_bids), 1)
        self.assertEqual(
            [o.offer_id for o in self.glueOffers() if o.accepted_at], [first]
        )

    def test_a_bridged_bid_says_its_peer_funds_the_lock(self):
        first, _ = self.twoBridgedOffers()
        ack = self.sendAccept(
            self.bridgedAccept(first), MessageTypes.GLUE_BRIDGE_ACCEPT
        )
        self.assertEqual((ack.code, ack.error_code), (AckCodes.RECEIVED, 0))
        self.assertEqual(
            [o.get("lock_funded_by_peer") for o in self.sc.xmr_bid_options], [True]
        )

    def test_a_bridged_accept_overtaken_before_its_bid_is_refused(self):
        first, second = self.twoBridgedOffers()
        other = self.connect(self.leader)
        bridge = self.server.bridgeOffer

        def first_lands_first(bridged_offer, accept):
            self.server.bridgeOffer = bridge
            self.deliverOn(
                other, self.bridgedAccept(first), MessageTypes.GLUE_BRIDGE_ACCEPT
            )
            self.assertEqual(self.ackOn(other), (first, AckCodes.RECEIVED, 0))
            return bridge(bridged_offer, accept)

        self.server.bridgeOffer = first_lands_first
        ack = self.sendAccept(
            self.bridgedAccept(second), MessageTypes.GLUE_BRIDGE_ACCEPT
        )
        self.assertEqual(
            (ack.code, ack.error_code), (AckCodes.REJECTED, RejectCodes.INPUTS_IN_USE)
        )
        self.assertEqual(len(self.sc.xmr_bids), 1)
        self.assertEqual(
            [o.offer_id for o in self.glueOffers() if o.accepted_at], [first]
        )

    def test_inputs_taken_compares_the_inputs_each_accept_names(self):
        first, second = self.twoPrivateOffers()
        self.assertEqual(
            self.sendAccept(self.leader.accept(first)).code, AckCodes.RECEIVED
        )
        accept = self.leader.accept(second)
        cursor = self.sc.openDB()
        try:
            request = self.sc.queryOne(
                GlueSwapRequest, cursor, {"request_id": self.request_id}
            )
            offer = self.sc.queryOne(GlueOffer, cursor, {"offer_id": second})
            self.assertTrue(
                accept_inputs_taken(self.sc, cursor, request, offer, accept)
            )
            accept.utxos = hashlib.sha256(b"another output").digest() + bytes(4)
            self.assertFalse(
                accept_inputs_taken(self.sc, cursor, request, offer, accept)
            )
            self.hostXmr()
            request.coin_from = int(Coins.XMR)
            accept.utxos = b""
            cursor.execute(
                "UPDATE glue_offers SET utxos = :none WHERE offer_id = :offer_id",
                {"none": b"", "offer_id": first},
            )
            self.assertTrue(
                accept_inputs_taken(self.sc, cursor, request, offer, accept)
            )
        finally:
            self.sc.closeDB(cursor, commit=False)

    def hostXmr(self) -> XMRInterface:
        ci_xmr = XMRInterface(
            {
                "rpcport": 0,
                "walletrpcport": 0,
                "walletrpcauth": None,
                "blocks_confirmed": 1,
            },
            "regtest",
        )
        self.sc.coin_interfaces[Coins.XMR] = ci_xmr
        return ci_xmr

    def test_an_xmr_block_header_comes_from_monerod(self):
        ci_xmr = self.hostXmr()
        calls = []

        def rpc(method, params=None, wallet=None, timeout=None):
            calls.append((method, params))
            return {
                "block_header": {"hash": "ab" * 32, "height": 2000, "timestamp": NOW},
                "status": "OK",
            }

        ci_xmr.rpc = rpc
        self.assertEqual(
            ci_xmr.getBlockHeaderFromHeight(2000),
            {"hash": "ab" * 32, "height": 2000, "time": NOW},
        )
        self.assertEqual(calls, [("get_block_header_by_height", {"height": 2000})])

    def test_a_monerod_fault_at_the_fee_check_is_no_verdict(self):
        ci_xmr = self.hostXmr()
        txid = hashlib.sha256(b"lock tx b").digest()
        fees = [(XMRTxOut(10**6, b""), "00" * 32)]

        def down(method, params=None, wallet=None, timeout=None):
            raise ValueError("RPC Server Error: HTTP Error 500: Internal Server Error")

        ci_xmr.rpc2 = down
        with self.assertRaises(TemporaryError):
            ci_xmr.txFeeOutputsError(txid, fees)

        ci_xmr.rpc2 = lambda method, params=None, wallet=None, timeout=None: {
            "txs": [],
            "status": "OK",
        }
        self.assertEqual(
            ci_xmr.txFeeOutputsError(txid, fees), f"Could not fetch tx {txid.hex()}"
        )
        ci_xmr.rpc2 = lambda method, params=None, wallet=None, timeout=None: {
            "txs": [{"as_json": "{}"}],
            "status": "OK",
        }
        self.assertEqual(
            ci_xmr.txFeeOutputsError(txid, fees),
            "Fee output 0 has no address and view key",
        )

    def test_accept_on_an_ed25519_chain_b(self):
        ci_xmr = self.hostXmr()
        offer_id = self.offered()
        offer = self.glueOffers()[0]
        offer.coin_to = int(Coins.XMR)
        cursor = self.sc.openDB()
        try:
            swap_request = self.sc.queryOne(
                GlueSwapRequest, cursor, {"request_id": offer.request_id}
            )
        finally:
            self.sc.closeDB(cursor)

        kbs = ci_xmr.getNewRandomKey()
        accept = self.leader.accept(offer_id)
        accept.kbv = ci_xmr.getNewRandomKey()
        accept.pubkey_b = ci_xmr.getPubkey(kbs)

        def bound(proof: bytes) -> bytes:
            return hashlib.sha256(proof + offer.offer_id).digest()

        accept.kbs_dleag = ci_xmr.proveDLEAG(kbs, bound(b"proof kbsl owned for swap"))
        self.assertIsNone(accept_refusal(self.sc, swap_request, offer, accept))

        def refusal(**fields) -> str | None:
            changed = PrivateAccept()
            changed.from_bytes(accept.to_bytes())
            for name, value in fields.items():
                setattr(changed, name, value)
            return accept_refusal(self.sc, swap_request, offer, changed)

        self.assertEqual(refusal(kbv=b""), "Accept kbv invalid")
        self.assertEqual(refusal(kbv=bytes(32)), "Accept kbv invalid")
        self.assertEqual(
            refusal(pubkey_b=bytes(32)), "Accept pubkey_b is not a chain b point"
        )
        self.assertEqual(
            refusal(kbs_dleag=accept.kbs_dleag[:-1]), "Accept dleag invalid"
        )
        tampered = bytearray(accept.kbs_dleag)
        tampered[100] ^= 1
        self.assertEqual(refusal(kbs_dleag=bytes(tampered)), "Accept dleag invalid")
        other = ci_xmr.getPubkey(ci_xmr.getNewRandomKey())
        self.assertEqual(
            refusal(pubkey_b=other), "Accept dleag is not the chain b key's"
        )
        # Bound to the leader's role and the offer; a bridged offer's to nothing, as bsx's are
        unbound = ci_xmr.proveDLEAG(kbs)
        self.assertEqual(refusal(kbs_dleag=unbound), "Accept dleag invalid")
        as_follower = ci_xmr.proveDLEAG(kbs, bound(b"proof kbsf owned for swap"))
        self.assertEqual(refusal(kbs_dleag=as_follower), "Accept dleag invalid")
        offer.offer_id = bytes(len(offer.offer_id))
        self.assertEqual(refusal(), "Accept dleag invalid")
        offer.kind = OfferKinds.BRIDGED
        self.assertEqual(refusal(), "Accept dleag invalid")
        self.assertIsNone(refusal(kbs_dleag=unbound))

    def test_an_xmr_request_needs_a_reserve_proof(self):
        self.hostXmr()
        self.server.setDebugCase(DebugTypes.DONT_ANSWER_SWAP_REQUESTS)

        def deliver_xmr(n: int, **fields) -> None:
            msg = self.leader.request()
            msg.coin_type_from = int(Coins.XMR)
            msg.utxos = b""
            msg.ownership_proof = b""
            for name, value in fields.items():
                setattr(msg, name, value)
            self.deliver(msg, msg_id=hashlib.sha256(bytes([n])).digest()[:28])

        deliver_xmr(1, utxos=self.leader.utxos)
        self.assertEqual((self.requests(), self.clientMisbehaving()), ([], 0))
        deliver_xmr(2)
        self.assertEqual((self.requests(), self.clientMisbehaving()), ([], 10))
        deliver_xmr(3, ownership_proof=b"ReserveProofV2")
        self.assertEqual((self.requests(), self.clientMisbehaving()), ([], 20))
        deliver_xmr(4, address_from=b"4AddressWithoutAProof")
        self.assertEqual((self.requests(), self.clientMisbehaving()), ([], 30))

        self.server.reserve_proof = False
        deliver_xmr(5)
        self.assertEqual([r.coin_from for r in self.requests()], [int(Coins.XMR)])
        self.assertEqual(self.clientMisbehaving(), 30)

    def test_an_xmr_deposit_backs_one_open_request(self):
        ci_xmr = self.hostXmr()
        self.server.setDebugCase(DebugTypes.DONT_ANSWER_SWAP_REQUESTS)

        def proof(*key_images: bytes) -> bytes:
            data = encode_varint(len(key_images))
            for index, key_image in enumerate(key_images):
                data += encode_varint(0) + hashlib.sha256(key_image).digest()
                data += encode_varint(index) + bytes(32) + key_image + bytes(128)
            data += encode_varint(1) + encode_varint(2) + bytes(96)
            return ("ReserveProofV2" + xmr_b58encode(data.hex())).encode()

        def deliver_xmr(n: int, signature: bytes) -> bytes:
            msg = self.leader.request()
            msg.coin_type_from = int(Coins.XMR)
            msg.utxos = b""
            msg.ownership_proof = signature
            msg.address_from = b"4Address"
            msg_id = hashlib.sha256(bytes([n])).digest()[:28]
            self.deliver(msg, msg_id=msg_id)
            return msg_id

        k1, k2 = (hashlib.sha256(bytes([n])).digest() for n in (1, 2))
        checked = {"good": True, "spent": 0, "total": 10**12}
        with (
            mock.patch.object(ci_xmr, "rpc_wallet", lambda method, params: checked),
            mock.patch.object(ci_xmr, "openWallet"),
        ):
            deliver_xmr(1, proof(k1))
            self.assertEqual(len(self.requests()), 1)
            deliver_xmr(5, proof(k1))
            self.assertEqual(
                sorted(r.state for r in self.requests()),
                [SwapRequestStates.RECEIVED, SwapRequestStates.REVOKED],
            )

            refused_id = deliver_xmr(2, proof(k2, k1))
            self.assertEqual(len(self.requests()), 2)
            msg_type, payload = self.leader.decrypt(self.sent()[-1])
            self.assertEqual(msg_type, MessageTypes.GLUE_ACK)
            ack = Ack(init_all=False)
            ack.from_bytes(payload)
            self.assertEqual(
                (ack.message_id, ack.code, ack.error_code),
                (refused_id, AckCodes.REJECTED, RejectCodes.INPUTS_IN_USE),
            )
            self.assertEqual(self.clientMisbehaving(), 5)

            deliver_xmr(3, proof(k2))
            self.assertEqual(len(self.requests()), 3)

            self.server.expireRequests(max(r.expire_at for r in self.requests()))
            deliver_xmr(4, proof(k1))
            self.assertEqual(len(self.requests()), 4)

    def test_an_xmr_funds_proof_is_a_reserve_proof(self):
        ci = self.hostXmr()
        commitment = bytes(range(32))
        txids = [hashlib.sha256(bytes([i])).digest() for i in range(2)]
        data = encode_varint(2)
        for txid, index in zip(txids, (0, 300)):
            data += encode_varint(0) + txid + encode_varint(index) + bytes(192)
        data += encode_varint(1) + encode_varint(2) + bytes(96)
        signature = "ReserveProofV2" + xmr_b58encode(data.hex())
        calls = {}
        checked = {"good": True, "spent": 0, "total": 500}

        def rpc_wallet(method, params=None):
            calls[method] = params
            return {
                "get_address": {"address": "4Address"},
                "incoming_transfers": {
                    "transfers": [
                        {"key_image": "00" * 32, "unlocked": True, "frozen": False}
                    ]
                },
                "get_reserve_proof": {"signature": signature},
                "check_reserve_proof": checked,
            }[method]

        with (
            mock.patch.object(ci, "rpc_wallet", rpc_wallet),
            mock.patch.object(ci, "openWallet"),
        ):
            proof = ci.getWalletOwnershipProof(500, commitment)
            self.assertEqual(proof, f"4Address:{signature}".encode())
            self.assertEqual(
                calls["get_reserve_proof"],
                {
                    "all": False,
                    "account_index": 0,
                    "amount": 500,
                    "message": commitment.hex(),
                },
            )
            outpoints = ci.getOwnershipProofOutpoints(proof)
            self.assertEqual(
                [(o.hash.to_bytes(32, "big"), o.n) for o in outpoints],
                [(txids[0], 0), (txids[1], 300)],
            )
            self.assertIsNone(ci.fundsProofError(proof, outpoints, 500, commitment))
            self.assertEqual(
                calls["check_reserve_proof"],
                {
                    "address": "4Address",
                    "message": commitment.hex(),
                    "signature": signature,
                },
            )
            for name, value, amount in (
                ("good", False, 500),
                ("spent", 1, 500),
                ("total", 499, 500),
            ):
                with mock.patch.dict(checked, {name: value}):
                    self.assertEqual(
                        ci.fundsProofError(proof, outpoints, amount, commitment),
                        "invalid funds proof",
                        name,
                    )
        cut = "ReserveProofV2" + xmr_b58encode(data[:40].hex())
        for bad in (b"4Address", b"4Address:ReserveProofV1", f"4A:{cut}".encode()):
            with self.assertRaises(Exception, msg=bad):
                ci.getOwnershipProofOutpoints(bad)

    def test_an_xmr_funds_proof_is_made_again_without_what_it_cant_name(self):
        ci = self.hostXmr()
        txid_a, txid_b, txid_c = (
            hashlib.sha256(s).digest() for s in (b"a", b"b", b"c")
        )
        held_key, same_tx_key, locked_key, free_key, left_key = (
            hashlib.sha256(bytes([i])).digest() for i in range(5)
        )

        def entry(txid: bytes, index: int, key_image: bytes) -> bytes:
            return (
                encode_varint(0)
                + txid
                + encode_varint(index)
                + bytes(32)
                + key_image
                + bytes(128)
            )

        def proof(*entries) -> str:
            data = encode_varint(len(entries)) + b"".join(entries)
            data += encode_varint(1) + encode_varint(2) + bytes(96)
            return "ReserveProofV2" + xmr_b58encode(data.hex())

        proofs = [
            proof(
                entry(txid_a, 1, held_key),
                entry(txid_a, 0, same_tx_key),
                entry(txid_b, 0, locked_key),
            ),
            proof(entry(txid_a, 0, same_tx_key), entry(txid_c, 0, free_key)),
        ]
        transfers = [
            {"key_image": k.hex(), "unlocked": unlocked, "frozen": frozen}
            for k, unlocked, frozen in (
                (held_key, True, False),
                (same_tx_key, True, False),
                (locked_key, False, False),
                (free_key, True, False),
                (left_key, True, True),
            )
        ]
        sequence = []
        short = []

        def rpc_wallet(method, params=None):
            sequence.append((method, (params or {}).get("key_image")))
            if method == "get_reserve_proof":
                made = sum(1 for m, _ in sequence if m == method)
                if short and made > 1:
                    raise ValueError("Not enough balance")
                return {"signature": proofs[made - 1]}
            return {
                "get_address": {"address": "4Address"},
                "incoming_transfers": {"transfers": transfers},
                "freeze": {},
                "thaw": {},
            }[method]

        with (
            mock.patch.object(ci, "rpc_wallet", rpc_wallet),
            mock.patch.object(ci, "openWallet"),
        ):
            made = ci.getWalletOwnershipProof(500, bytes(32), {(txid_a, 1)})
        self.assertEqual(made, f"4Address:{proofs[1]}".encode())
        second = [i for i, (m, _) in enumerate(sequence) if m == "get_reserve_proof"][1]
        self.assertEqual(
            {k for m, k in sequence[:second] if m == "freeze"},
            {held_key.hex(), locked_key.hex()},
        )
        self.assertEqual(
            {k for m, k in sequence[second:] if m == "thaw"},
            {held_key.hex(), locked_key.hex(), left_key.hex()},
        )
        self.assertEqual([m for m, _ in sequence if m == "freeze"], ["freeze"] * 2)

        sequence.clear()
        short.append(True)
        with (
            mock.patch.object(ci, "rpc_wallet", rpc_wallet),
            mock.patch.object(ci, "openWallet"),
        ):
            with self.assertRaises(ValueError):
                ci.getWalletOwnershipProof(500, bytes(32), {(txid_a, 1)})
        self.assertEqual(
            {k for m, k in sequence if m == "thaw"},
            {held_key.hex(), locked_key.hex(), left_key.hex()},
        )

    def test_zero_amounts_are_refused(self):
        for amount_from, min_amount_to in ((0, 5 * 10**7), (10**8, 0)):
            msg = self.leader.request(amount_from, min_amount_to)
            self.deliver(msg)
        self.assertEqual(self.sent(), [])
        self.assertEqual(self.offers(), [])
        self.assertEqual(self.clientMisbehaving(), 20)

    def assertRefused(self, msg) -> None:
        self.deliver(msg)
        self.assertEqual(self.sent(), [])
        self.assertEqual(self.requests(), [])
        self.assertEqual(self.clientMisbehaving(), 10)

    def test_request_needs_a_valid_ownership_proof(self):
        other = PublicKey.from_secret(hashlib.sha256(b"another glue server").digest())

        def terms(msg):
            msg.min_amount_to -= 1

        cases = {
            "none": lambda msg: setattr(msg, "ownership_proof", b""),
            "other server": lambda msg: self.leader.prove(
                msg, server_pubkey=other.format()
            ),
            "other terms": terms,
            "not the utxo key": lambda msg: self.leader.prove(
                msg, key=hashlib.sha256(b"not the utxo key").digest()
            ),
            "final": lambda msg: self.leader.prove(msg, locktime=0),
        }
        for name, tamper in cases.items():
            with self.subTest(name):
                self.switchClient(name.encode())
                msg = self.leader.request()
                tamper(msg)
                self.assertRefused(msg)

    def test_wallet_ownership_proof_takes_p2wpkh_largest_first(self):
        ci = self.sc.ci(Coins.BTC)

        def p2wpkh(seed: bytes) -> bytes:
            key = hashlib.sha256(seed).digest()
            return ci.getScriptForPubkeyHash(ci.getPubkeyHash(ci.getPubkey(key)))

        p2pkh = bytes.fromhex("76a914" + "11" * 20 + "88ac")
        utxos = [
            ("aa" * 32, 0, p2pkh, "5.0", True),
            ("bb" * 32, 1, p2wpkh(b"a"), "0.3", True),
            ("cc" * 32, 2, p2wpkh(b"b"), "0.5", True),
            ("dd" * 32, 3, p2wpkh(b"c"), "2.0", False),
        ]
        ci.listUtxos = lambda: [
            {
                "txid": txid,
                "vout": n,
                "scriptPubKey": script.hex(),
                "amount": amount,
                "spendable": spendable,
            }
            for txid, n, script, amount, spendable in utxos
        ]
        ci.signTxWithWallet = lambda tx: tx
        commitment = bytes(range(32))

        tx = ci.loadTx(ci.getWalletOwnershipProof(ci.make_int("0.6"), commitment))
        self.assertEqual(
            [(txin.prevout.hash, txin.prevout.n) for txin in tx.vin],
            [(int("cc" * 32, 16), 2), (int("bb" * 32, 16), 1)],
        )
        self.assertEqual(tx.vout[1].nValue, ci.make_int("0.8"))
        self.assertEqual(tx.vout[1].scriptPubKey, p2wpkh(b"b"))
        self.assertEqual(tx.nLockTime, 499999999)
        with self.assertRaises(ValueError):
            ci.getWalletOwnershipProof(ci.make_int("1.0"), commitment)

        held = {(bytes.fromhex("cc" * 32), 2)}
        tx = ci.loadTx(ci.getWalletOwnershipProof(ci.make_int("0.3"), commitment, held))
        self.assertEqual(
            [(txin.prevout.hash, txin.prevout.n) for txin in tx.vin],
            [(int("bb" * 32, 16), 1)],
        )
        with self.assertRaises(ValueError):
            ci.getWalletOwnershipProof(ci.make_int("0.6"), commitment, held)

    def test_wallet_ownership_proof_takes_p2pkh_on_part_and_firo(self):
        for coin, cls in ((Coins.PART, PARTInterface), (Coins.FIRO, FIROInterface)):
            with self.subTest(coin=coin.name):
                ci = self.sc.makeInterface(cls, coin)

                def p2pkh(seed: bytes) -> bytes:
                    key = hashlib.sha256(seed).digest()
                    return ci.getScriptForPubkeyHash(
                        ci.getPubkeyHash(ci.getPubkey(key))
                    )

                p2wpkh = bytes.fromhex("0014" + "11" * 20)
                utxos = [
                    ("aa" * 32, 0, p2wpkh, "5.0"),
                    ("bb" * 32, 1, p2pkh(b"a"), "0.3"),
                    ("cc" * 32, 2, p2pkh(b"b"), "0.5"),
                ]
                ci.listUtxos = lambda: [
                    {
                        "txid": txid,
                        "vout": n,
                        "scriptPubKey": script.hex(),
                        "amount": amount,
                        "spendable": True,
                    }
                    for txid, n, script, amount in utxos
                ]
                ci.signTxWithWallet = lambda tx: tx

                proof = ci.getWalletOwnershipProof(ci.make_int("0.6"), bytes(range(32)))
                tx = ci.loadTx(proof)
                self.assertEqual(proof, tx.serialize())
                self.assertEqual(
                    [(txin.prevout.hash, txin.prevout.n) for txin in tx.vin],
                    [(int("cc" * 32, 16), 2), (int("bb" * 32, 16), 1)],
                )
                self.assertEqual(tx.vout[1].scriptPubKey, p2pkh(b"b"))
                with self.assertRaises(ValueError):
                    ci.getWalletOwnershipProof(ci.make_int("1.0"), bytes(range(32)))

    def test_ownership_proof_tx_matches_the_module(self):
        ci = self.sc.ci(Coins.LTC)
        pkh = ci.getPubkeyHash(ci.getPubkey(bytes([0x31]) * 32))
        utxos = b"".join(
            bytes([0x51 + i]) * 32 + (i + 1).to_bytes(4, "little") for i in range(2)
        )
        tx = ci.getOwnershipProofTx(
            parse_request_utxos(ci, utxos),
            ci.getScriptForPubkeyHash(pkh),
            200000000,
            bytes([0x77]) * 32,
        )
        self.assertEqual(tx.serialize_without_witness().hex(), OWNERSHIP_PROOF_TX_HEX)

    def test_module_signed_ownership_proofs_verify(self):
        for coin, cls in ((Coins.PART, PARTInterface), (Coins.FIRO, FIROInterface)):
            with self.subTest(coin=coin.name):
                ci = self.sc.makeInterface(cls, coin)
                unsigned_hex, signed_hex = OWNERSHIP_PROOF_COIN_HEX[coin]
                values = (150000000, 50000000)
                outpoints, utxos = [], {}
                for i in range(2):
                    key = bytes((0x31 + i,)) * 32
                    script = ci.getScriptForPubkeyHash(
                        ci.getPubkeyHash(ci.getPubkey(key))
                    )
                    outpoint = COutPoint(
                        int.from_bytes(bytes((0x51 + i,)) * 32, "little"), i + 1
                    )
                    outpoints.append(outpoint)
                    utxos[outpoint] = ci.txoType()(values[i], script)
                commitment = bytes((0x77,)) * 32

                expect = ci.getOwnershipProofTx(
                    outpoints, utxos[outpoints[0]].scriptPubKey, sum(values), commitment
                )
                self.assertEqual(expect.serialize_without_witness().hex(), unsigned_hex)
                proof = bytes.fromhex(signed_hex)
                self.assertTrue(
                    ci.verifyOwnershipProof(proof, outpoints, utxos, commitment)
                )
                self.assertFalse(
                    ci.verifyOwnershipProof(
                        proof, outpoints, utxos, bytes((0x78,)) * 32
                    )
                )
                tampered = bytearray(proof)
                sig_at = proof.index(bytes.fromhex("3044"))
                tampered[sig_at + 10] ^= 1
                self.assertFalse(
                    ci.verifyOwnershipProof(
                        bytes(tampered), outpoints, utxos, commitment
                    )
                )

                foreign = bytes((0x41,)) * 32
                foreign_pubkey = ci.getPubkey(foreign)
                forged = ci.loadTx(proof)
                for i, outpoint in enumerate(outpoints):
                    if coin == Coins.FIRO:
                        sighash, _ = LegacySignatureHash(
                            CScript(utxos[outpoint].scriptPubKey),
                            forged,
                            i,
                            SIGHASH_ALL,
                        )
                        sig = PrivateKey(foreign).sign(sighash, hasher=None)
                        forged.vin[i].scriptSig = CScript(
                            [sig + bytes((SIGHASH_ALL,)), foreign_pubkey]
                        )
                    else:
                        sig = ci.signTx(
                            foreign,
                            expect.serialize_without_witness(),
                            i,
                            ci.getScriptForPubkeyHash(ci.getPubkeyHash(foreign_pubkey)),
                            values[i],
                        )
                        forged.wit.vtxinwit[i].scriptWitness.stack = [
                            sig,
                            foreign_pubkey,
                        ]
                self.assertFalse(
                    ci.verifyOwnershipProof(
                        forged.serialize(), outpoints, utxos, commitment
                    )
                )

    def test_request_utxos_are_whole_distinct_outpoints(self):
        utxos = self.leader.request().utxos
        for blob in (b"", utxos[:-1], utxos + utxos[:1], utxos * 2):
            with self.assertRaises(ValueError):
                parse_request_utxos(self.sc.ci(Coins.LTC), blob)

    def test_lock_spend_is_held_back_near_the_refund(self):
        ci = self.sc.ci(Coins.LTC)
        self.sc._sc_lock_spend_min_margin = 3600
        swap = SimpleNamespace(
            a_lock_tx_id=bytes(32),
            a_lock_tx_vout=0,
            a_lock_refund_tx_id=bytes([1]) * 32,
            lock_type=TxLockTypes.SEQUENCE_LOCK_TIME,
            lock_time_1=48 * 60 * 60,
        )
        lock_value = ci.decodeSequence(
            ci.getExpectedSequence(swap.lock_type, swap.lock_time_1)
        )
        outputs = {swap.a_lock_tx_id: {"block_height": 400, "block_time": NOW}}
        with_mempool = []

        def tx_out_info(txid, n, include_mempool=False):
            if txid == swap.a_lock_tx_id:
                with_mempool.append(include_mempool)
            return outputs.get(txid)

        ci.getTxOutInfo = tx_out_info
        ci.getMedianTimePastAtHeight = lambda height: NOW if height == 399 else None
        ci.getChainMedianTime = lambda: NOW + lock_value - 3600
        self.assertIsNone(lock_spend_refusal(self.sc, ci, swap))
        ci.getChainMedianTime = lambda: NOW + lock_value - 3599
        self.assertIn("too close", lock_spend_refusal(self.sc, ci, swap))
        self.assertEqual(with_mempool, [True, True])

        ci.getChainMedianTime = lambda: None
        with self.assertRaises(TemporaryError):
            lock_spend_refusal(self.sc, ci, swap)

        swap.lock_type = TxLockTypes.SEQUENCE_LOCK_BLOCKS
        self.assertIsNone(lock_spend_refusal(self.sc, ci, swap))

        del outputs[swap.a_lock_tx_id]
        with self.assertRaises(TemporaryError):
            lock_spend_refusal(self.sc, ci, swap)

        outputs[swap.a_lock_refund_tx_id] = {"block_height": 500, "block_time": NOW}
        self.assertIn("already exists", lock_spend_refusal(self.sc, ci, swap))

        ci.getTxOutInfo = node_down
        with self.assertRaises(TemporaryError):
            lock_spend_refusal(self.sc, ci, swap)
        ci.getTxOutInfo = lambda txid, n, include_mempool=False: (
            node_down() if txid == swap.a_lock_tx_id else None
        )
        with self.assertRaises(TemporaryError):
            lock_spend_refusal(self.sc, ci, swap)

    def test_inputs_of_an_open_request_are_refused(self):
        self.deliver(self.leader.request())
        self.assertEqual(len(self.requests()), 1)

        replacing_id = hashlib.sha256(b"replacing").digest()[:28]
        self.deliver(self.leader.request(), msg_id=replacing_id)
        requests = {r.request_id: r for r in self.requests()}
        self.assertEqual(requests[self.request_id].state, SwapRequestStates.REVOKED)
        self.assertEqual(requests[replacing_id].state, SwapRequestStates.RECEIVED)
        self.assertTrue(requests[replacing_id].replacement)
        self.assertFalse(requests[self.request_id].replacement)
        self.assertEqual(self.clientMisbehaving(), 0)

        second_id = hashlib.sha256(b"second").digest()[:28]
        self.deliver(self.leader.request(), msg_id=second_id)
        self.assertEqual(len(self.requests()), 2)
        self.assertEqual(self.clientMisbehaving(), 5)
        msg_type, payload = self.leader.decrypt(self.sent()[-1])
        self.assertEqual(msg_type, MessageTypes.GLUE_ACK)
        ack = Ack(init_all=False)
        ack.from_bytes(payload)
        self.assertEqual(ack.message_id, second_id)
        self.assertEqual(ack.code, AckCodes.REJECTED)

        self.sc.now += 3601
        self.deliver(
            self.leader.request(), msg_id=hashlib.sha256(b"third").digest()[:28]
        )
        self.assertEqual(len(self.requests()), 3)
        self.assertEqual(self.clientRequests(), 3)

    def test_another_clients_open_request_is_not_replaced(self):
        self.deliver(self.leader.request())
        first = self.leader
        self.switchClient(b"leader two")
        self.leader.utxo_key = first.utxo_key
        self.leader.txid_hex = first.txid_hex
        self.leader.utxos = first.utxos

        refused_id = hashlib.sha256(b"refused").digest()[:28]
        self.deliver(self.leader.request(), msg_id=refused_id)
        self.assertEqual(
            [(r.client_pkh, r.state) for r in self.requests()],
            [(first.client_pkh, SwapRequestStates.RECEIVED)],
        )
        self.assertEqual(self.clientMisbehaving(), 5)
        msg_type, payload = self.leader.decrypt(self.sent()[-1])
        self.assertEqual(msg_type, MessageTypes.GLUE_ACK)
        ack = Ack(init_all=False)
        ack.from_bytes(payload)
        self.assertEqual(
            (ack.message_id, ack.code, ack.error_code),
            (refused_id, AckCodes.REJECTED, RejectCodes.INPUTS_IN_USE),
        )

    def test_inputs_of_an_accepted_request_are_refused_until_its_swap_ends(self):
        self.sendAccept(self.leader.accept(self.offered()))
        swap = self.offers()[0]
        self.deliver(self.leader.sign(swap), MessageTypes.GLUE_SWAP_SIGN, swap.bid_id)
        revoke = RequestRevoke(init_all=False)
        revoke.request_id = self.request_id
        self.deliver(revoke, MessageTypes.GLUE_REQUEST_REVOKE, bytes(28))
        self.assertEqual(self.requests()[0].state, SwapRequestStates.REVOKED)

        self.sc.now += 3601
        second_id = hashlib.sha256(b"second").digest()[:28]
        self.deliver(self.leader.request(), msg_id=second_id)
        self.assertEqual(len(self.requests()), 1)
        msg_type, payload = self.leader.decrypt(self.sent()[-1])
        self.assertEqual(msg_type, MessageTypes.GLUE_ACK)
        ack = Ack(init_all=False)
        ack.from_bytes(payload)
        self.assertEqual(
            (ack.message_id, ack.code, ack.error_code),
            (second_id, AckCodes.REJECTED, RejectCodes.INPUTS_IN_USE),
        )

        self.deactivate(self.offers()[0], "num_failed_refunded")
        self.deliver(
            self.leader.request(), msg_id=hashlib.sha256(b"third").digest()[:28]
        )
        self.assertEqual(len(self.requests()), 2)

    def appEnds(self, swap) -> None:
        self.client["liteclient"].client_protocol_version = MBSX_PROTOCOL_VERSION
        ended = SwapEnded(init_all=False)
        ended.swap_id = swap.bid_id
        ended.state = 1
        process_swap_ended(self.sc, self.server, bytes(28), ended, self.client)

    def test_the_apps_end_abandons_a_signed_swap_that_locked_nothing(self):
        self.sendAccept(self.leader.accept(self.offered()))
        swap = self.offers()[0]
        self.deliver(self.leader.sign(swap), MessageTypes.GLUE_SWAP_SIGN, swap.bid_id)
        revoke = RequestRevoke(init_all=False)
        revoke.request_id = self.request_id
        self.deliver(revoke, MessageTypes.GLUE_REQUEST_REVOKE, bytes(28))
        self.sc.now += 3601
        ci = self.sc.ci(swap.coin_from)
        read = ci.getTxOut
        lock_a = (swap.a_lock_tx_id, swap.a_lock_tx_vout)
        outputs = {lock_a: object()}
        ci.getTxOut = lambda txid, n: (
            outputs.get(lock_a) if (txid, n) == lock_a else read(txid, n)
        )

        self.appEnds(swap)
        self.assertEqual(self.offers()[0].in_progress, 1)
        outputs.clear()
        self.appEnds(swap)
        [ended] = self.offers()
        self.assertEqual((ended.in_progress, ended.state), (0, BidStates.BID_ABANDONED))
        cursor = self.sc.openDB()
        try:
            client = self.sc.queryOne(
                GlueClient, cursor, {"client_pubkey": self.leader.client_pubkey}
            )
        finally:
            self.sc.closeDB(cursor)
        self.assertEqual(
            [
                getattr(client, column)
                for column in sorted(self.server._VALID_CLIENT_COUNTERS)
                if column.startswith("num_failed_")
            ],
            [0] * 5,
        )
        self.deliver(
            self.leader.request(), msg_id=hashlib.sha256(b"second").digest()[:28]
        )
        self.assertEqual(len(self.requests()), 2)

    def test_a_block_spending_a_lock_a_input_elsewhere_abandons_the_swap(self):
        self.sendAccept(self.leader.accept(self.offered()))
        swap = self.offers()[0]
        self.deliver(self.leader.sign(swap), MessageTypes.GLUE_SWAP_SIGN, swap.bid_id)
        ci = self.sc.ci(swap.coin_from)
        inputs = [
            (txin.prevout.hash.to_bytes(32, "big").hex(), txin.prevout.n)
            for txin in ci.loadTx(swap.a_lock_tx).vin
        ]
        self.assertGreater(len(inputs), 0)
        self.assertEqual(
            [
                (args[2], args[3])
                for args in self.sc.watched_outputs
                if args[1] == swap.bid_id and args[4] == TxTypes.XMR_SWAP_A_LOCK_INPUT
            ],
            inputs,
        )

        def spent_by(txid_hex: str) -> None:
            watched = SimpleNamespace(
                bid_id=swap.bid_id,
                txid_hex=inputs[0][0],
                vout=inputs[0][1],
                tx_type=TxTypes.XMR_SWAP_A_LOCK_INPUT,
                swap_type=SwapTypes.GLUE_SWAP,
            )
            self.server.processSpentOutput(
                swap.coin_from, watched, txid_hex, 0, {}, self.sc.tip_height
            )

        def set_column(column: str, value) -> None:
            cursor = self.sc.openDB()
            try:
                if column == "state":
                    cursor.execute(
                        "UPDATE transactions SET state = :value WHERE txid = :txid",
                        {"value": value, "txid": swap.a_lock_tx_id},
                    )
                else:
                    cursor.execute(
                        "UPDATE glue_swap_offers SET was_received = :value WHERE bid_id = :bid_id",
                        {"value": value, "bid_id": swap.bid_id},
                    )
            finally:
                self.sc.closeDB(cursor)

        spent_by(swap.a_lock_tx_id.hex())
        self.assertEqual(self.offers()[0].in_progress, 1)
        set_column("state", int(TxStates.TX_IN_MEMPOOL))
        spent_by("ee" * 32)
        self.assertEqual(self.offers()[0].in_progress, 1)
        set_column("state", None)
        set_column("was_received", True)
        spent_by("ee" * 32)
        self.assertEqual(self.offers()[0].in_progress, 1)
        set_column("was_received", False)
        spent_by("ee" * 32)
        [ended] = self.offers()
        self.assertEqual((ended.in_progress, ended.state), (0, BidStates.BID_ABANDONED))

    def test_inputs_of_a_bridged_accept_are_refused_while_its_bid_is_open(self):
        self.deliver(self.leader.request())
        bid_id = hashlib.sha256(b"bridged bid").digest()[:28]
        bid = Bid(bid_id=bid_id, state=int(BidStates.BID_SENT), expire_at=NOW + 7200)
        cursor = self.sc.openDB()
        try:
            self.sc.add(
                GlueOffer(
                    offer_id=hashlib.sha256(b"bridged offer").digest()[:28],
                    request_id=self.request_id,
                    kind=OfferKinds.BRIDGED,
                    bid_id=bid_id,
                    accepted_at=NOW,
                ),
                cursor,
            )
            self.sc.add(bid, cursor)
        finally:
            self.sc.closeDB(cursor)

        def set_bid_state(state):
            bid.state = int(state)
            cursor = self.sc.openDB()
            try:
                self.sc.updateDB(bid, cursor, ["bid_id"], ["state"])
            finally:
                self.sc.closeDB(cursor)

        self.sc.now += 3601
        self.deliver(self.leader.request(), msg_id=hashlib.sha256(b"2").digest()[:28])
        self.assertEqual(len(self.requests()), 1)

        set_bid_state(BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED)
        self.sc.swaps_in_progress[bid_id] = (bid, None)
        self.deliver(self.leader.request(), msg_id=hashlib.sha256(b"3").digest()[:28])
        self.assertEqual(len(self.requests()), 1)

        set_bid_state(BidStates.SWAP_COMPLETED)
        del self.sc.swaps_in_progress[bid_id]
        self.deliver(self.leader.request(), msg_id=hashlib.sha256(b"4").digest()[:28])
        self.assertEqual(len(self.requests()), 2)

    def test_a_signed_bridge_keeps_its_accept(self):
        swap_id = hashlib.sha256(b"bridged swap").digest()[:28]
        offer_id = hashlib.sha256(b"bridged offer").digest()[:28]

        def accepted_at(cursor):
            return self.sc.queryOne(
                GlueOffer, cursor, {"offer_id": offer_id}
            ).accepted_at

        cursor = self.sc.openDB()
        try:
            self.sc.add(
                GlueOffer(
                    offer_id=offer_id,
                    request_id=self.request_id,
                    kind=OfferKinds.BRIDGED,
                    swap_id=swap_id,
                    accepted_at=NOW,
                ),
                cursor,
            )
            self.sc.add(
                GlueSwapBridge(
                    swap_id=swap_id, bid_id=swap_id, state=SwapBridgeStates.SIGNED
                ),
                cursor,
            )
            self.assertFalse(release_accept(self.sc, self.server, cursor, swap_id))
            self.assertEqual(accepted_at(cursor), NOW)

            bridge = self.sc.queryOne(GlueSwapBridge, cursor, {"swap_id": swap_id})
            bridge.state = SwapBridgeStates.SENT_BID
            self.sc.updateDB(bridge, cursor, ["bid_id"], ["state"])
            self.assertTrue(release_accept(self.sc, self.server, cursor, swap_id))
            self.assertIsNone(accepted_at(cursor))
        finally:
            self.sc.closeDB(cursor)

    def test_core_does_not_time_out_a_bridged_bid(self):
        self.deliver(self.leader.request())
        state = BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_SPEND_TX
        bridged_id = hashlib.sha256(b"bid bridged").digest()[:28]
        plain_id = hashlib.sha256(b"bid plain").digest()[:28]
        cursor = self.sc.openDB()
        try:
            addBidState(self.sc, state, self.sc.now, cursor)
            for bid_id in (bridged_id, plain_id):
                bid = Bid(bid_id=bid_id, active_ind=1)
                bid.setState(state, self.sc.now - 25 * 60)
                self.sc.add(bid, cursor)
            swap_bridge = GlueSwapBridge(request_id=self.request_id, bid_id=bridged_id)
            swap_bridge.setState(SwapBridgeStates.SENT_BID, self.sc.now)
            self.sc.add(swap_bridge, cursor)
        finally:
            self.sc.closeDB(cursor)
        timed_out = []
        self.sc._is_locked = False
        self.sc._sc_lock_tx_timeout = 1200
        self.sc._sc_lock_tx_mempool_timeout = 12 * 3600
        self.sc.timeoutBid = lambda bid_id, cursor: timed_out.append(bytes(bid_id))
        BasicSwap.checkAcceptedBids(self.sc)
        self.assertEqual(timed_out, [plain_id])

    def test_a_dead_bridged_bid_releases_its_accept_and_tells_the_app(self):
        self.deliver(self.leader.request())

        def accept_bridged(name: bytes, state, expire_at: int) -> tuple:
            offer_id = hashlib.sha256(b"offer " + name).digest()[:28]
            bid_id = hashlib.sha256(b"bid " + name).digest()[:28]
            swap_bridge = GlueSwapBridge(request_id=self.request_id, bid_id=bid_id)
            swap_bridge.setState(SwapBridgeStates.SENT_BID, self.sc.now)
            cursor = self.sc.openDB()
            try:
                self.sc.add(
                    GlueOffer(
                        offer_id=offer_id,
                        request_id=self.request_id,
                        client_pkh=self.leader.client_pkh,
                        kind=OfferKinds.BRIDGED,
                        bid_id=bid_id,
                        accepted_at=self.sc.now,
                    ),
                    cursor,
                )
                self.sc.add(
                    Bid(bid_id=bid_id, state=int(state), expire_at=expire_at), cursor
                )
                self.sc.add(swap_bridge, cursor)
            finally:
                self.sc.closeDB(cursor)
            return offer_id, bid_id

        def accepted(offer_id: bytes) -> bool:
            cursor = self.sc.openDB()
            try:
                row = self.sc.queryOne(GlueOffer, cursor, {"offer_id": offer_id})
            finally:
                self.sc.closeDB(cursor, commit=False)
            return row.accepted_at is not None

        def bridge(bid_id: bytes) -> GlueSwapBridge:
            return next(r for r in self.rows(GlueSwapBridge) if r.bid_id == bid_id)

        def assert_released(offer_id: bytes, bid_id: bytes, at: int) -> None:
            self.assertFalse(accepted(offer_id))
            self.assertEqual(
                (bridge(bid_id).state, bridge(bid_id).state_time),
                (SwapBridgeStates.OFFER_REJECTED, at),
            )
            msg_type, payload = self.leader.decrypt(self.sent()[-1])
            self.assertEqual(msg_type, MessageTypes.GLUE_ACK)
            ack = Ack(init_all=False)
            ack.from_bytes(payload)
            self.assertEqual(
                (ack.message_id, ack.code, ack.error_code),
                (offer_id, AckCodes.REJECTED, RejectCodes.BRIDGED_BID_FAILED),
            )

        unanswered, unanswered_bid = accept_bridged(
            b"unanswered", BidStates.BID_SENT, NOW + 600
        )
        num_sent = len(self.sent())
        self.server.releaseDeadBridges(NOW + 599)
        self.assertTrue(accepted(unanswered))
        self.assertEqual(len(self.sent()), num_sent)
        self.server.releaseDeadBridges(NOW + 600)
        assert_released(unanswered, unanswered_bid, NOW + 600)

        self.sc.now = NOW + 700
        rejected, rejected_bid = accept_bridged(
            b"rejected", BidStates.BID_REJECTED, NOW + 1300
        )
        self.server.releaseDeadBridges(NOW + 701)
        assert_released(rejected, rejected_bid, NOW + 701)

        taken, taken_bid = accept_bridged(b"taken", BidStates.BID_ACCEPTED, NOW + 1300)
        num_sent = len(self.sent())
        self.server.releaseDeadBridges(NOW + 1300)
        self.assertTrue(accepted(taken))
        self.assertEqual(bridge(taken_bid).state, SwapBridgeStates.SENT_BID)
        self.assertEqual(len(self.sent()), num_sent)

        expired, expired_bid = accept_bridged(
            b"expired", BidStates.BID_EXPIRED, NOW + 5000
        )
        self.server.releaseDeadBridges(NOW + 1301)
        assert_released(expired, expired_bid, NOW + 1301)

        asked, asked_bid = accept_bridged(
            b"asked", BidStates.BID_REQUEST_SENT, NOW + 1400
        )
        num_sent = len(self.sent())
        self.server.releaseDeadBridges(NOW + 1399)
        self.assertTrue(accepted(asked))
        self.assertEqual(len(self.sent()), num_sent)
        self.server.releaseDeadBridges(NOW + 1400)
        assert_released(asked, asked_bid, NOW + 1400)
        self.assertTrue(accepted(taken))

    def countTxOutLookups(self, fail: bool = False) -> list:
        calls = []
        rpc = self.sc.rpc

        def counted(coin, method, params):
            if method == "gettxout":
                calls.append(params)
                if fail:
                    raise ValueError("RPC server error: connection refused")
            return rpc(coin, method, params)

        self.sc.rpc = counted
        return calls

    def addressScore(self) -> int:
        return self.server._address_misbehaviour_scores.get("127.0.0.1", (0, 0))[0]

    def test_a_missing_utxo_scores_the_client_and_its_address(self):
        msg = self.leader.request()
        msg.utxos = bytes(32) + (0).to_bytes(4, "little")
        self.deliver(msg)
        self.assertEqual(self.requests(), [])
        self.assertEqual((self.clientMisbehaving(), self.addressScore()), (5, 5))

    def test_a_failing_node_scores_no_one(self):
        calls = self.countTxOutLookups(fail=True)
        self.deliver(self.leader.request())
        self.assertEqual(len(calls), 1)
        self.assertEqual(self.requests(), [])
        self.assertEqual((self.clientMisbehaving(), self.addressScore()), (0, 0))

    def test_a_duplicate_request_is_refused_before_any_lookup(self):
        self.deliver(self.leader.request())
        calls = self.countTxOutLookups()
        self.deliver(self.leader.request())
        self.assertEqual(calls, [])
        self.assertEqual(len(self.requests()), 1)
        self.assertEqual(self.clientMisbehaving(), 5)

    def test_a_revoke_for_another_clients_request_is_scored(self):
        self.deliver(self.leader.request())
        theirs = self.request_id
        self.switchClient(b"other leader")
        revoke = RequestRevoke(init_all=False)
        revoke.request_id = theirs
        self.deliver(revoke, MessageTypes.GLUE_REQUEST_REVOKE, bytes(28))
        self.assertEqual(self.clientMisbehaving(), 10)
        self.assertEqual(self.requests()[0].state, SwapRequestStates.RECEIVED)

    def test_an_accept_of_another_clients_offer_is_scored(self):
        offer_id = self.offered()
        theirs = self.request_id
        self.switchClient(b"other leader")
        self.assertIsNone(self.sendAccept(self.leader.accept(offer_id)))
        self.assertIsNone(self.glueOffers(theirs)[0].accepted_at)
        self.assertEqual(self.clientMisbehaving(), 10)

    def test_a_new_key_from_a_banned_address_is_refused(self):
        self.server.misbehaving(self.client, MAX_CLIENT_MISBEHAVING, "test")
        client = {
            "id": 2,
            "handler": StubHandler(),
            "address": ("127.0.0.1", 2),
        }
        self.server.newClient(client, None)
        self.assertEqual(client["handler"].closed, b"ban")
        self.assertFalse(client["handler"].keep_alive)

        self.switchClient(b"fresh key")
        self.server.misbehaving(self.client, 1, "test")
        self.assertEqual(self.clientMisbehaving(), 1)
        self.assertEqual(self.client["handler"].closed, b"misb")

    def test_an_ipv6_ban_covers_the_addresss_prefix(self):
        banned = {
            "id": 60,
            "handler": StubHandler(),
            "address": ("2001:db8:1:2::5", 1),
            "remote_addr": "2001:db8:1:2::5",
        }
        self.server.misbehaving(banned, MAX_CLIENT_MISBEHAVING, "test")
        self.assertEqual(banned["handler"].closed, b"misb")
        listed = SimpleNamespace(clients=[])
        for n, address, closed in (
            (61, "2001:db8:1:2:ffff:ffff:ffff:9", b"ban"),
            (62, "2001:db8:1:3::5", None),
            (63, "127.0.0.63", None),
        ):
            client = {"id": n, "handler": StubHandler(), "address": (address, 1)}
            listed.clients.append(client)
            self.server.newClient(client, listed)
            self.assertEqual(client["handler"].closed, closed, address)

    def test_one_ipv6_prefix_shares_the_connection_cap(self):
        self.server.max_connections_per_address = 2
        listed = SimpleNamespace(clients=[])
        for n, address, closed in (
            (71, "2001:db8:1:2::1", None),
            (72, "2001:db8:1:2::2", None),
            (73, "2001:db8:1:2:abcd::3", b"busy"),
            (74, "2001:db8:1:3::1", None),
        ):
            client = {"id": n, "handler": StubHandler(), "address": (address, 1)}
            listed.clients.append(client)
            self.server.newClient(client, listed)
            self.assertEqual(client["handler"].closed, closed, address)

    def test_another_clients_sign_or_release_is_refused(self):
        self.sendAccept(self.leader.accept(self.offered()))
        swap = self.offers()[0]
        sign = self.leader.sign(swap)
        self.switchClient(b"leader two")
        self.deliver(sign, MessageTypes.GLUE_SWAP_SIGN, swap.bid_id)
        self.assertEqual(self.clientMisbehaving(), 10)
        self.assertFalse(self.offers()[0].in_progress)
        release = SwapRelease(init_all=False)
        release.swap_id = swap.bid_id
        self.deliver(
            release,
            MessageTypes.GLUE_SWAP_RELEASE,
            hashlib.sha256(b"release").digest()[:28],
        )
        self.assertEqual(self.clientMisbehaving(), 20)
        self.assertEqual(self.sent(), [])

    def test_an_undecodable_message_is_scored(self):
        client = {
            "id": 50,
            "handler": StubHandler(),
            "address": ("127.0.0.50", 1),
            "remote_addr": "127.0.0.50",
        }
        self.server.binaryMessageReceived(client, None, bytes(200))
        self.assertEqual(self.server._address_misbehaviour_scores["127.0.0.50"][0], 10)

    def test_a_request_for_coins_the_client_did_not_name_is_refused(self):
        queue = self.client["liteclient"].message_queue
        queue.clear()
        self.client["liteclient"].coins = [int(Coins.LTC), int(Coins.BTC)]
        for coin_from, coin_to in (
            (Coins.LTC, Coins.LTC),
            (Coins.LTC, Coins.PART),
            (Coins.PART, Coins.BTC),
        ):
            request = self.leader.request()
            request.coin_type_from = int(coin_from)
            request.coin_type_to = int(coin_to)
            self.server.processSwapRequest(
                self.client,
                {
                    "msgid": "11" * 28,
                    "hex": bytes((MessageTypes.GLUE_SWAP_REQUEST,)).hex()
                    + request.to_bytes().hex(),
                },
            )
        self.assertEqual(len(queue), 0)
        self.assertEqual(self.clientMisbehaving(), 30)

    def test_client_counts_keep_the_newest(self):
        counts = OrderedDict()
        with mock.patch("basicswap.glue.server.MAX_COUNTED_CLIENTS", 2):
            for key in (b"a", b"b", b"a", b"c"):
                countFor(counts, key)
        self.assertEqual(list(counts.items()), [(b"a", 2), (b"c", 1)])

    def test_a_failing_new_client_does_not_hold_up_the_others(self):
        clients = []
        for n in (1, 2):
            liteclient = LiteClient(10 + n, self.leader.client_pubkey, 1)
            clients.append(
                {"id": 10 + n, "handler": StubHandler(), "liteclient": liteclient}
            )
        self.server.clients = clients
        with (
            mock.patch.object(self.server, "checkWatchedTransactions"),
            mock.patch(
                "basicswap.glue.server.process_new_liteclient",
                side_effect=[ValueError("first"), None],
            ) as setup,
        ):
            self.server.update(self.sc, self.sc.now)
        self.assertEqual(setup.call_count, 2)

    def test_the_fee_lock_check_runs_every_five_minutes(self):
        with (
            mock.patch.object(self.server, "checkWatchedTransactions"),
            mock.patch.object(self.server, "recordBridgedFeeLocks") as check,
        ):
            for after in (0, 60, 299, 300):
                self.server.update(self.sc, self.sc.now + after)
        self.assertEqual(check.call_count, 2)

    def test_an_oversized_or_reordered_request_is_refused(self):
        queue = self.client["liteclient"].message_queue
        queue.clear()

        def send(body: bytes) -> None:
            self.server.processSwapRequest(
                self.client,
                {
                    "msgid": "11" * 28,
                    "hex": bytes((MessageTypes.GLUE_SWAP_REQUEST,)).hex() + body.hex(),
                },
            )

        body = self.leader.request().to_bytes()
        self.assertEqual((body[0], body[2]), (0x08, 0x10))
        oversized = self.leader.request()
        oversized.utxos = bytes(36 * 2 * self.server.max_request_utxos * 8)
        for refused in (oversized.to_bytes(), body[2:4] + body[0:2] + body[4:]):
            send(refused)
        self.assertEqual(len(queue), 0)
        self.assertEqual(self.clientMisbehaving(), 20)

        send(body)
        self.assertEqual(len(queue), 1)
        self.assertEqual(self.clientMisbehaving(), 20)

    def handshakeFrame(
        self,
        coins: bytes,
        n: int,
        smsg_version: bytes = SMSG_VERSION_BOUND,
        client: str | bytes = "",
        version: int = MBSX_PROTOCOL_VERSION,
        min_version: int = 0,
    ) -> bytes:
        msg = Handshake(init_all=False)
        msg.version = version
        if min_version:
            msg.min_version = min_version
        msg.chain = CHAIN_TYPES["regtest"]
        msg.coins = coins
        if client:
            msg.client = client
        return smsgEncrypt(
            hashlib.sha256(b"handshake key %d" % n).digest(),
            SERVER_PUBKEY,
            bytes((MessageTypes.GLUE_HANDSHAKE,)) + msg.to_bytes(),
            smsg_timestamp=self.sc.now,
            difficulty_target=0x2100FFFF,
            smsg_version=smsg_version,
        )

    def handshakeWith(self, coins: bytes, n: int, frame: bytes | None = None) -> dict:
        client = {
            "id": 100 + n,
            "handler": StubHandler(),
            "address": (f"127.0.0.{n}", 1),
            "remote_addr": f"127.0.0.{n}",
        }
        self.server.binaryMessageReceived(
            client, None, frame if frame is not None else self.handshakeFrame(coins, n)
        )
        return client

    def test_a_second_connection_with_the_same_key_closes_the_first(self):
        coins = bytes((Coins.BTC, Coins.LTC))
        clients = []
        for n, key in ((5, 5), (6, 6), (7, 5)):
            client = {
                "id": 100 + n,
                "handler": StubHandler(),
                "address": (f"127.0.0.{n}", 1),
                "remote_addr": f"127.0.0.{n}",
            }
            self.server.clients.append(client)
            self.server.binaryMessageReceived(
                client, None, self.handshakeFrame(coins, key)
            )
            clients.append(client)
        first, other, second = clients
        self.assertNotIn("liteclient", first)
        self.assertEqual(first["handler"].closed, b"dup")
        self.assertFalse(first["handler"].keep_alive)
        for kept in (other, second):
            self.assertIn("liteclient", kept)
            self.assertIsNone(kept["handler"].closed)
        pkh = second["liteclient"].client_pkh
        process_new_liteclient(self.server, self.sc, second)
        self.assertIs(self.server.getClientByPkh(pkh), second)

    def test_only_smsg_2_2_is_read_and_sent(self):
        coins = bytes((Coins.BTC, Coins.LTC))
        legacy = self.handshakeWith(
            coins, 2, self.handshakeFrame(coins, 2, SMSG_VERSION_LEGACY)
        )
        self.assertNotIn("liteclient", legacy)
        self.assertEqual(legacy["handler"].sent, [])

        client = self.handshakeWith(coins, 3)
        client["liteclient"].coins = []
        process_new_liteclient(self.server, self.sc, client)
        client["handler"].sent.append(
            self.server.encryptToClient(client["liteclient"].client_pkh, bytes((1,)))
        )
        self.assertEqual(len(client["handler"].sent), 2)
        for data in client["handler"].sent:
            self.assertEqual(data[8:10], SMSG_VERSION_BOUND)

    def test_an_accept_keeps_its_smsg_time(self):
        accept = self.leader.accept(self.offered())
        sent_at: int = NOW - 5
        self.sendSigned(accept, MessageTypes.GLUE_PRIVATE_ACCEPT, sent_at)
        rows = self.glueOffers()
        self.assertEqual(len(rows), 1)
        self.assertIsNotNone(rows[0].accepted_at)
        self.assertOwnMessage(
            rows[0].accept_received, MessageTypes.GLUE_PRIVATE_ACCEPT, accept, sent_at
        )
        # The kept offer smsg derives the offer id again, as the app does
        msg_type, payload = self.leader.decrypt(rows[0].offer_smsg)
        self.assertEqual(msg_type, MessageTypes.GLUE_PRIVATE_OFFER)
        self.assertEqual(
            payloadId(msg_type, smsgGetID(rows[0].offer_smsg), payload),
            rows[0].offer_id,
        )

    def recoverSwaps(self) -> list:
        sent_before = len(self.sent())
        request = SwapRecoveryRequest(init_all=False)
        request.protocol_version = MBSX_PROTOCOL_VERSION
        self.deliver(request, MessageTypes.GLUE_SWAP_RECOVERY_REQUEST, bytes(28))
        entries = []
        for data in self.sent()[sent_before:]:
            msg_type, payload = self.leader.decrypt(data)
            if msg_type == MessageTypes.GLUE_SWAP_RECOVERY:
                entry = SwapRecovery()
                entry.from_bytes(payload)
                entries.append(entry)
        return entries

    def recoveredSmsgs(self, entry) -> list[bytes]:
        smsgs, o = [], 0
        while o < len(entry.smsgs):
            length, n = decode_varint(entry.smsgs, o)
            smsgs.append(entry.smsgs[o + n : o + n + length])
            o += n + length
        return smsgs

    def test_swap_recovery_without_swaps_says_none(self):
        self.client["liteclient"].client_protocol_version = MBSX_PROTOCOL_VERSION
        self.offered()
        [entry] = self.recoverSwaps()
        self.assertEqual(entry.protocol_version, MBSX_PROTOCOL_VERSION)
        self.assertEqual((entry.index, entry.count), (0, 0))
        self.assertEqual((entry.request, entry.offer, entry.smsgs), (b"", b"", b""))

    def test_swap_recovery_returns_a_leading_apps_swap_as_sent(self):
        self.client["liteclient"].client_protocol_version = MBSX_PROTOCOL_VERSION
        request = self.leader.request()
        self.sendSigned(request, MessageTypes.GLUE_SWAP_REQUEST)
        offer_row = self.glueOffers()[0]
        accept = self.leader.accept(offer_row.offer_id)
        accept_at: int = self.sc.now - 5
        self.sendSigned(accept, MessageTypes.GLUE_PRIVATE_ACCEPT, accept_at)
        swap = self.offers()[0]
        sign = self.leader.sign(swap)
        self.sendSigned(sign, MessageTypes.GLUE_SWAP_SIGN)

        [entry] = self.recoverSwaps()
        self.assertEqual((entry.index, entry.count), (0, 1))
        self.assertOwnMessage(entry.request, MessageTypes.GLUE_SWAP_REQUEST, request)
        self.assertEqual(entry.offer, offer_row.offer_smsg)
        self.assertOwnMessage(
            entry.accept, MessageTypes.GLUE_PRIVATE_ACCEPT, accept, accept_at
        )
        self.assertOwnMessage(entry.sign, MessageTypes.GLUE_SWAP_SIGN, sign)
        self.assertEqual(entry.release, b"")
        smsgs = self.recoveredSmsgs(entry)
        self.assertEqual(len(smsgs), 1)
        self.assertEqual(smsgGetID(smsgs[0]), self.setupMessageId(swap.bid_id))
        self.assertEqual(self.leader.decrypt(smsgs[0])[0], MessageTypes.GLUE_SWAP_SETUP)

        self.sc.now += self.server.pushed_offer_valid_seconds
        self.assertEqual(self.recoverSwaps()[0].count, 1)
        cursor = self.sc.openDB()
        try:
            self.server.deactivateSwap(self.offers()[0], "num_successful_swaps", cursor)
        finally:
            self.sc.closeDB(cursor)
        self.assertEqual(self.recoverSwaps()[0].count, 0)

    def test_swap_recovery_returns_a_leading_apps_release(self):
        self.client["liteclient"].client_protocol_version = MBSX_PROTOCOL_VERSION
        swap = self.followedLockA(lock_remaining=24 * 60 * 60)
        release = SwapRelease(init_all=False)
        release.swap_id = swap.bid_id
        release.lock_tx_a_spend_otves_l = self.leader.ci_from.signTxOtVES(
            self.leader.ka,
            swap.pkasf,
            swap.a_lock_spend_tx,
            0,
            swap.a_lock_tx_script,
            swap.amount_from,
        )
        self.sendSigned(release, MessageTypes.GLUE_SWAP_RELEASE)
        self.assertEqual(self.offers()[0].state, BidStates.XMR_SWAP_LOCK_RELEASED)
        [entry] = self.recoverSwaps()
        self.assertOwnMessage(entry.release, MessageTypes.GLUE_SWAP_RELEASE, release)

    def test_swap_recovery_keeps_only_a_verified_sign(self):
        self.client["liteclient"].client_protocol_version = MBSX_PROTOCOL_VERSION
        swap, setup, accept = self.leadingSetup()
        forged = self.leader.followSign(swap)
        forged.lock_tx_a_refund_sig_f = self.sc.ci(Coins.BTC).signTx(
            self.leader.kbs,
            swap.a_lock_refund_tx,
            0,
            swap.a_lock_tx_script,
            swap.amount_from,
        )
        self.sendSigned(forged, MessageTypes.GLUE_SWAP_SIGN)
        self.assertIsNone(self.offers()[0].sign_received)

        sign = self.leader.followSign(swap)
        self.sendSigned(sign, MessageTypes.GLUE_SWAP_SIGN)
        [entry] = self.recoverSwaps()
        self.assertOwnMessage(entry.sign, MessageTypes.GLUE_SWAP_SIGN, sign)
        self.assertEqual(entry.release, b"")

    def test_cached_messages_live_as_long_as_their_cache(self):
        self.server.pushed_offer_valid_seconds = 2 * 24 * 60 * 60
        self.sendAccept(self.leader.accept(self.offered()))
        cursor = self.sc.openDB()
        try:
            cached = list(self.sc.query(GlueCachedMessage, cursor, {"active_ind": 1}))
        finally:
            self.sc.closeDB(cursor, commit=False)
        self.assertTrue(cached)
        for row in cached:
            self.assertGreaterEqual(
                smsgGetTTL(row.message_data), row.expire_at - row.created_at
            )

    def test_handshake_agrees_the_highest_shared_version(self):
        coins = bytes((Coins.BTC, Coins.LTC))
        cases = (
            (2, MBSX_PROTOCOL_VERSION, 0, MBSX_PROTOCOL_VERSION),
            (3, MBSX_PROTOCOL_VERSION, 5, MBSX_PROTOCOL_VERSION),
            (4, MBSX_PROTOCOL_VERSION + 1, 5, MBSX_PROTOCOL_VERSION),
            (5, MBSX_PROTOCOL_VERSION + 2, MBSX_PROTOCOL_VERSION + 1, None),
            (6, 4, 0, None),
            (7, MBSX_MIN_PROTOCOL_VERSION - 1, 5, None),
            (8, MBSX_PROTOCOL_VERSION + 1, 0, MBSX_PROTOCOL_VERSION),
        )
        for n, version, min_version, agreed in cases:
            frame = self.handshakeFrame(
                coins, n, version=version, min_version=min_version
            )
            client = self.handshakeWith(coins, n, frame)
            if agreed is None:
                self.assertNotIn("liteclient", client)
                self.assertEqual(client["handler"].closed, b"badv")
                continue
            self.assertEqual(client["liteclient"].client_protocol_version, agreed)
            client["liteclient"].coins = []
            process_new_liteclient(self.server, self.sc, client)
            key = hashlib.sha256(b"handshake key %d" % n).digest()
            decrypted = smsgDecrypt(key, client["handler"].sent[0], True)
            reply = Handshake(init_all=False)
            reply.from_bytes(bytes.fromhex(decrypted["hex"])[1:], init_all=False)
            self.assertEqual(reply.version, agreed)
            self.assertEqual(
                getattr(reply, "min_version", 0), MBSX_MIN_PROTOCOL_VERSION
            )

    def test_a_handshake_replayed_with_another_ttl_is_refused(self):
        coins = bytes((Coins.BTC, Coins.LTC))
        frame = self.handshakeFrame(coins, 2)
        replay = frame[:19] + bytes((frame[19] ^ 1,)) + frame[20:]
        self.assertNotEqual(smsgGetID(replay), smsgGetID(frame))
        self.assertIn("liteclient", self.handshakeWith(coins, 2, frame))
        self.assertNotIn("liteclient", self.handshakeWith(coins, 3, replay))
        self.assertEqual(self.server._address_misbehaviour_scores["127.0.0.3"][0], 10)

    def test_a_handshake_with_unknown_or_repeated_coins_is_refused(self):
        cases = (
            ("repeated", bytes((Coins.BTC, Coins.LTC, Coins.BTC))),
            ("unknown", bytes((Coins.BTC, 10))),
            ("long", bytes((Coins.PART,)) * 100000),
        )
        for n, (name, coins) in enumerate(cases, start=2):
            with self.subTest(name):
                client = self.handshakeWith(coins, n)
                self.assertNotIn("liteclient", client)
                self.assertEqual(
                    self.server._address_misbehaviour_scores[f"127.0.0.{n}"][0], 100
                )
        client = self.handshakeWith(bytes((Coins.BTC, Coins.LTC)), 9)
        self.assertEqual(client["liteclient"].coins, [Coins.BTC, Coins.LTC])

    def test_a_handshake_with_a_bad_client_name_is_refused(self):
        coins = bytes((Coins.BTC, Coins.LTC))
        cases = (
            ("newline", "nexus\n"),
            ("escape", "\x1b[31mnexus"),
            ("space", "nexus web"),
            ("non-ascii", "nex\u00fcs"),
            ("long", "a" * (MAX_CLIENT_NAME_BYTES + 1)),
            ("encoded surrogate", b"\xed\xa0\x80"),
        )
        for n, (name, client_name) in enumerate(cases, start=2):
            with self.subTest(name):
                frame = self.handshakeFrame(coins, n, client=client_name)
                client = self.handshakeWith(coins, n, frame)
                self.assertNotIn("liteclient", client)
                self.assertEqual(
                    self.server._address_misbehaviour_scores[f"127.0.0.{n}"][0], 10
                )
        for n, client_name in enumerate(
            ("mbsx-wasp_1.2", "a" * MAX_CLIENT_NAME_BYTES), start=20
        ):
            frame = self.handshakeFrame(coins, n, client=client_name)
            client = self.handshakeWith(coins, n, frame)
            self.assertEqual(client["liteclient"].client, client_name)
            self.assertNotIn(f"127.0.0.{n}", self.server._address_misbehaviour_scores)

    def test_handshake_data_is_fetched_once_per_coin_per_tick(self):
        ci = self.sc.ci(Coins.BTC)
        calls = []
        header = {
            "height": 500,
            "hash": "11" * 32,
            "chainwork": "22" * 32,
            "previousblockhash": "33" * 32,
        }

        def best():
            calls.append(True)
            return "44" * 32

        self.server.lookupCoinPrices = lambda coins: {}
        clients = []
        for n in (1, 2):
            liteclient = LiteClient(10 + n, self.leader.client_pubkey, 1)
            liteclient.coins = [Coins.BTC]
            clients.append(
                {"id": 10 + n, "handler": StubHandler(), "liteclient": liteclient}
            )
        with (
            mock.patch.object(ci, "getBestBlockHash", best),
            mock.patch.object(ci, "getBlockHeader", lambda h: header),
            mock.patch.object(ci, "getBlockHeaderFromHeight", lambda h: header),
            mock.patch.object(ci, "getRawBlockHeader", lambda h: "55" * 80),
        ):
            for client in clients:
                process_new_liteclient(self.server, self.sc, client)
        self.assertEqual(len(calls), 1)
        replies = [
            smsgDecrypt(self.leader.client_key, client["handler"].sent[0], True)["hex"]
            for client in clients
        ]
        self.assertEqual(replies[0], replies[1])
        self.assertGreater(len(self.server._coin_handshake_data[Coins.BTC]), 80)

    def test_xmr_handshake_entry_is_a_block_below_the_tip(self):
        ci_xmr = self.hostXmr()
        asked = []

        def block_hash(method, params):
            asked.append((method, params))
            return "bb" * 32

        with (
            mock.patch.object(
                ci_xmr,
                "getChainHeight",
                lambda full_output=False: {"height": 100, "hash": "aa" * 32},
            ),
            mock.patch.object(ci_xmr, "rpc", block_hash),
        ):
            entry = coin_handshake_data(self.server, self.sc, Coins.XMR)
        anchor = 99 - HOST_ANCHOR_DEPTH
        self.assertEqual(asked, [("on_get_block_hash", [anchor])])
        coin_id, o = decode_varint(entry)
        height, nb = decode_varint(entry, o)
        self.assertEqual((coin_id, height), (int(Coins.XMR), anchor))
        self.assertEqual(entry[o + nb :], bytes.fromhex("bb" * 32))

        self.server.lookupCoinPrices = lambda coins: {}
        liteclient = LiteClient(20, self.leader.client_pubkey, 1)
        liteclient.coins = [Coins.XMR]
        client = {"id": 20, "handler": StubHandler(), "liteclient": liteclient}

        def down(full_output=False):
            raise ValueError("daemon down")

        with mock.patch.object(ci_xmr, "getChainHeight", down):
            process_new_liteclient(self.server, self.sc, client)
        self.assertNotIn(Coins.XMR, self.server._coin_handshake_data)
        with (
            mock.patch.object(
                ci_xmr,
                "getChainHeight",
                lambda full_output=False: {"height": 100, "hash": "aa" * 32},
            ),
            mock.patch.object(ci_xmr, "rpc", block_hash),
        ):
            process_new_liteclient(self.server, self.sc, client)
        self.assertEqual(self.server._coin_handshake_data[Coins.XMR], entry)

    def test_seen_handshakes_are_capped_and_pruned_in_order(self):
        self.server.max_seen_handshakes = 2
        seen = self.server._seen_handshakes
        seen.clear()

        def fresh(mac: str) -> bool:
            msg = {"sent": self.sc.now, "mac": mac}
            return self.server.freshHandshake(self.client, msg)

        for mac in ("h0", "h1", "h2"):
            self.assertTrue(fresh(mac))
        self.assertEqual(list(seen), ["h1", "h2"])
        self.assertFalse(fresh("h2"))

        self.sc.now += self.server.handshake_max_age_seconds * 2
        self.assertTrue(fresh("h3"))
        self.assertEqual(list(seen), ["h3"])

    def test_a_stale_handshake_scores_except_over_nostr(self):
        sent: int = self.sc.now - self.server.handshake_max_age_seconds - 1
        self.client["nostr"] = True
        self.assertFalse(
            self.server.freshHandshake(self.client, {"sent": sent, "mac": "late"})
        )
        self.assertEqual(self.clientMisbehaving(), 0)
        self.assertIn("liteclient", self.client)
        del self.client["nostr"]
        self.assertFalse(
            self.server.freshHandshake(self.client, {"sent": sent, "mac": "stale"})
        )
        self.assertEqual(self.clientMisbehaving(), 10)
        self.assertNotIn("late", self.server._seen_handshakes)
        self.assertNotIn("stale", self.server._seen_handshakes)

    def test_a_nostr_handshake_must_name_its_author(self):
        app_key: str = "ab" * 32
        self.server._seen_handshakes.clear()

        def nostrClient(client_id: int, author: str) -> dict:
            handler = StubHandler()
            handler.pubkey = author
            client = {
                "id": client_id,
                "handler": handler,
                "address": (f"nostr:{author}", 0),
                "nostr": True,
            }
            self.server.clients.append(client)
            return client

        handshake = Handshake()
        handshake.version = MBSX_PROTOCOL_VERSION
        handshake.min_version = MBSX_MIN_PROTOCOL_VERSION
        handshake.chain = CHAIN_TYPES[self.sc.chain]
        handshake.client = "test"
        handshake.nostr_pubkey = bytes.fromhex(app_key)
        msg = {
            "hex": f"{int(MessageTypes.GLUE_HANDSHAKE):02x}"
            + handshake.to_bytes().hex(),
            "sent": self.sc.now,
            "mac": "app handshake",
            "pubkey_from": self.leader.client_pubkey.hex(),
        }

        copier = nostrClient(30, "cd" * 32)
        self.server.processHandshake(copier, msg)
        self.assertNotIn("liteclient", copier)
        self.assertEqual(copier["handler"].closed, b"misb")
        self.assertNotIn("app handshake", self.server._seen_handshakes)

        app = nostrClient(31, app_key)
        self.server.processHandshake(app, msg)
        self.assertIn("liteclient", app)
        self.assertIsNone(app["handler"].closed)

    def test_a_refused_setup_releases_the_accept(self):
        self.sendAccept(self.leader.accept(self.offered()))
        ack = Ack()
        ack.message_id = self.setupMessageId(self.offers()[0].bid_id)
        ack.code = AckCodes.ERROR
        ack.error_code = 6
        ack_id = hashlib.sha256(b"ack").digest()[:28]

        other = self.connect(Leader(self.sc, b"leader two"))
        other["liteclient"].message_queue.append(
            (MessageTypes.GLUE_ACK, ack_id, ack, None)
        )
        self.server.drainClientQueue(other)
        self.assertIsNotNone(self.glueOffers()[0].accepted_at)

        self.deliver(ack, MessageTypes.GLUE_ACK, ack_id)
        self.assertIsNone(self.glueOffers()[0].accepted_at)
        self.assertEqual(self.requests()[0].state, SwapRequestStates.RECEIVED)

        request = self.requests()[0]
        second_id = self.server.sendPrivateOffer(
            self.client, request, request.amount_from, request.min_amount_to
        )
        ack = self.sendAccept(self.leader.accept(second_id))
        self.assertEqual(ack.code, AckCodes.RECEIVED)
        self.assertEqual(len(self.offers()), 2)
        self.assertEqual(self.clientMisbehaving(), 0)

    def refuseSetup(self, swap_id: bytes, ack_id: bytes) -> None:
        ack = Ack()
        ack.message_id = self.setupMessageId(swap_id)
        ack.code = AckCodes.ERROR
        ack.error_code = 6
        self.deliver(ack, MessageTypes.GLUE_ACK, ack_id)

    def test_a_signed_swap_keeps_its_accept(self):
        self.sendAccept(self.leader.accept(self.offered()))
        swap = self.offers()[0]
        self.deliver(self.leader.sign(swap), MessageTypes.GLUE_SWAP_SIGN, swap.bid_id)
        self.assertTrue(self.offers()[0].in_progress)

        self.refuseSetup(swap.bid_id, hashlib.sha256(b"ack").digest()[:28])
        self.assertIsNotNone(self.glueOffers()[0].accepted_at)

        request = self.requests()[0]
        second_id = self.server.sendPrivateOffer(
            self.client, request, request.amount_from, request.min_amount_to
        )
        ack = self.sendAccept(self.leader.accept(second_id))
        self.assertEqual(ack.code, AckCodes.REJECTED)
        self.assertEqual(len(self.offers()), 1)
        self.assertEqual(self.clientMisbehaving(), 0)

    def test_a_released_setup_is_never_signed(self):
        self.sendAccept(self.leader.accept(self.offered()))
        swap = self.offers()[0]
        self.assertEqual(self.glueOffers()[0].swap_id, swap.bid_id)
        self.refuseSetup(swap.bid_id, hashlib.sha256(b"ack").digest()[:28])
        self.assertIsNone(self.glueOffers()[0].accepted_at)

        self.deliver(self.leader.sign(swap), MessageTypes.GLUE_SWAP_SIGN, swap.bid_id)
        self.assertFalse(self.offers()[0].in_progress)

    def appCannotLead(self) -> None:
        """Request in Firo, which can't hold lock tx a, so this server leads."""
        self.sc.hostCoin(FIROInterface, Coins.FIRO)
        self.leader = Leader(self.sc, self.leader.seed, Coins.FIRO)

    def leadingSetup(self, dest: bytes | None = None):
        self.appCannotLead()
        if dest is not None:
            self.leader.dest_pkh = dest
        accept = self.leader.accept(self.offered(), leads=False)
        self.assertEqual(self.sendAccept(accept).code, AckCodes.RECEIVED)
        msg_type, payload = self.leader.decrypt(self.sent()[-2])
        self.assertEqual(msg_type, MessageTypes.GLUE_SWAP_SETUP)
        setup = SwapSetup(init_all=False)
        setup.from_bytes(payload)
        return self.offers()[0], setup, accept

    def sendLockA(self, swap_id: bytes) -> None:
        cursor = self.sc.openDB()
        try:
            self.server.sendSwapCoinALockTx(swap_id, cursor)
        finally:
            self.sc.closeDB(cursor)

    def test_request_the_app_cannot_lead_gets_a_mirrored_offer(self):
        self.appCannotLead()
        msg = self.leader.request(spend_all=True, fee_rate_from=20000)
        self.deliver(msg)

        msg_type, payload = self.leader.decrypt(self.sent()[0])
        self.assertEqual(msg_type, MessageTypes.GLUE_PRIVATE_OFFER)
        offer_msg = PrivateOffer(init_all=False)
        offer_msg.from_bytes(payload)
        self.assertEqual(offer_msg.coin_type_from, Coins.BTC)
        self.assertEqual(offer_msg.coin_type_to, self.leader.coin_from)
        self.assertEqual(offer_msg.amount_from, msg.min_amount_to)
        self.assertEqual(offer_msg.amount_to, msg.amount_from)
        self.assertEqual(offer_msg.fee_rate_to, 20000)
        self.assertEqual(
            offer_msg.fee_rate_from, self.sc.ci(Coins.BTC).make_int(0.0001)
        )
        self.assertEqual(
            (offer_msg.lock_time_1, offer_msg.lock_time_2), (12 * 3600, 48 * 3600)
        )
        self.assertEqual(self.glueOffers()[0].coin_from, Coins.BTC)

    def heldLockA(self, amount: int, **fields) -> None:
        swap = GlueSwapOffer()
        swap.bid_id = hashlib.sha256(repr((amount, fields)).encode()).digest()[:28]
        swap.was_received = True
        swap.coin_from = Coins.BTC
        swap.amount_from = amount
        swap.expire_at = self.sc.now + 600
        for name, value in fields.items():
            setattr(swap, name, value)
        cursor = self.sc.openDB()
        try:
            self.sc.add(swap, cursor)
        finally:
            self.sc.closeDB(cursor)

    def test_an_ended_swap_reaches_the_hook_once(self):
        ended = []
        self.server.swapEnded = lambda swap, outcome, cursor: ended.append(
            (swap.bid_id, outcome)
        )
        swap = GlueSwapOffer()
        swap.bid_id = bytes(range(28))
        swap.coin_from = Coins.BTC
        self.server.swaps_in_progress[swap.bid_id] = swap
        cursor = self.sc.openDB()
        try:
            self.server.deactivateSwap(swap, "num_failed_refunded", cursor)
            self.server.deactivateSwap(swap, "num_successful_swaps", cursor)
        finally:
            self.sc.closeDB(cursor)
        self.assertEqual(ended, [(swap.bid_id, "num_failed_refunded")])
        self.assertEqual(swap.outcome, GlueSwapOutcomes.REFUNDED)

    def test_reverse_exposure_caps_are_read_in_coin_units(self):
        self.sc.settings.setdefault("glue_server", {})["max_reverse_exposure"] = {
            "btc": 0.5,
            "NOPE": 1,
        }
        server = GlueServer("127.0.0.1", 0, self.sc)
        try:
            self.assertEqual(server.max_reverse_exposure, {Coins.BTC: 50000000})
        finally:
            server.server_close()

    def test_reverse_exposure_counts_led_lock_txs_until_released(self):
        self.heldLockA(1, in_progress=1)
        self.heldLockA(2, in_progress=1, state=int(BidStates.BID_ACCEPTED))
        self.heldLockA(4)
        self.heldLockA(8, expire_at=self.sc.now)
        self.heldLockA(16, in_progress=1, state=int(BidStates.XMR_SWAP_LOCK_RELEASED))
        self.heldLockA(32, in_progress=0, state=int(BidStates.BID_ABANDONED))
        self.heldLockA(64, in_progress=1, was_received=False)
        self.heldLockA(128, in_progress=1, coin_from=Coins.LTC)
        cursor = self.sc.openDB()
        try:
            self.assertEqual(self.server.reverseExposure(Coins.BTC, cursor), 7)
        finally:
            self.sc.closeDB(cursor)

    def test_a_capped_glue_withholds_its_mirrored_offer(self):
        self.appCannotLead()
        msg = self.leader.request()
        self.heldLockA(1, in_progress=1)
        self.server.max_reverse_exposure = {Coins.BTC: msg.min_amount_to}
        self.deliver(msg)
        self.assertEqual(self.glueOffers(), [])

    def test_a_mirrored_offer_may_fill_the_cap(self):
        self.appCannotLead()
        msg = self.leader.request()
        self.heldLockA(1, in_progress=1)
        self.server.max_reverse_exposure = {Coins.BTC: msg.min_amount_to + 1}
        self.deliver(msg)
        self.assertEqual(len(self.glueOffers()), 1)

    def test_an_accept_past_the_reverse_cap_is_refused(self):
        self.appCannotLead()
        offer_id = self.offered()
        self.heldLockA(1, in_progress=1)
        self.server.max_reverse_exposure = {Coins.BTC: self.glueOffers()[0].amount_from}
        accept = self.leader.accept(offer_id, leads=False)
        self.assertEqual(self.sendAccept(accept).code, AckCodes.REJECTED)
        cursor = self.sc.openDB()
        try:
            swaps = list(
                self.sc.query(GlueSwapOffer, cursor, {"request_id": self.request_id})
            )
        finally:
            self.sc.closeDB(cursor)
        self.assertEqual(swaps, [])

    def test_leading_setup_funds_lock_a_from_the_wallet(self):
        swap, setup, accept = self.leadingSetup()
        ci_a, ci_b = self.sc.ci(Coins.BTC), self.sc.ci(self.leader.coin_from)
        self.assertTrue(swap.was_received)
        self.assertFalse(swap.was_sent)

        kal = self.sc.getPathKey(
            Coins.BTC,
            self.leader.coin_from,
            self.sc.now,
            swap.contract_count,
            KeyTypes.KAL,
        )
        self.assertEqual(setup.pubkey_a, ci_a.getPubkey(kal))
        self.assertEqual(setup.pubkey_b, swap.pkbsl)
        self.assertEqual(
            ci_b.verifyKeyProof(setup.kbs_dleag, PROOF_KBSL, accept.private_offer_id),
            swap.pkbsl,
        )
        self.assertEqual(swap.pkaf, accept.pubkey_a)
        self.assertEqual(swap.pkbsf, accept.pubkey_b)
        self.assertEqual(setup.lock_tx_a_refund_sig_f, b"")
        self.assertTrue(
            ci_a.verifyTxSig(
                setup.lock_tx_a_refund,
                setup.lock_tx_a_refund_sig_l,
                swap.pkal,
                0,
                swap.a_lock_tx_script,
                swap.amount_from,
            )
        )

        lock_tx = ci_a.loadTx(setup.lock_tx_a)
        self.assertEqual(
            {(Coins.BTC, i2h(txi.prevout.hash), txi.prevout.n) for txi in lock_tx.vin},
            self.sc.wallet_locked,
        )
        self.assertEqual(len(lock_tx.vout), 2)
        lock_out = lock_tx.vout[swap.a_lock_tx_vout]
        self.assertEqual(lock_out.nValue, swap.amount_from)
        self.assertEqual(
            lock_out.scriptPubKey, ci_a.getScriptDest(swap.a_lock_tx_script)
        )
        self.assertEqual(
            ci_a.loadTx(swap.a_lock_spend_tx).vout[0].scriptPubKey,
            ci_a.getScriptForPubkeyHash(accept.coin_to_dest),
        )
        refund_address = self.sc.getReceiveAddressFromPool(
            Coins.BTC, self.request_id, TxTypes.XMR_SWAP_A_LOCK_REFUND
        )
        self.assertEqual(
            ci_a.loadTx(swap.a_lock_refund_spend_tx).vout[0].scriptPubKey,
            ci_a.getScriptForPubkeyHash(ci_a.decodeAddress(refund_address)),
        )

    def assertLeadingSetupPays(self, dest: bytes, script: bytes) -> None:
        swap, _, _ = self.leadingSetup(dest)
        self.assertEqual(swap.dest_af, dest)
        self.assertEqual(
            bytes(
                self.sc.ci(Coins.BTC).loadTx(swap.a_lock_spend_tx).vout[0].scriptPubKey
            ),
            script,
        )

    def assertLeadingSetupRefuses(self, dest: bytes) -> None:
        self.appCannotLead()
        self.leader.dest_pkh = dest
        ack = self.sendAccept(self.leader.accept(self.offered(), leads=False))
        self.assertEqual(
            (ack.code, ack.error_code), (AckCodes.REJECTED, RejectCodes.SETUP_FAILED)
        )
        self.assertEqual([o for o in self.offers() if o.a_lock_spend_tx], [])

    def test_a_leading_setup_pays_a_key_hash_payout(self):
        pkh = hashlib.sha256(b"payout").digest()[:20]
        self.assertLeadingSetupPays(pkh, bytes.fromhex("0014") + pkh)

    def test_a_leading_setup_pays_a_p2wpkh_script_payout(self):
        script = bytes.fromhex("0014") + hashlib.sha256(b"payout").digest()[:20]
        self.assertLeadingSetupPays(script, script)

    def test_a_leading_setup_pays_a_p2wsh_script_payout(self):
        script = bytes.fromhex("0020") + hashlib.sha256(b"payout").digest()
        self.assertLeadingSetupPays(script, script)

    def test_a_leading_setup_pays_a_p2pkh_script_payout(self):
        pkh = hashlib.sha256(b"payout").digest()[:20]
        script = bytes.fromhex("76a914") + pkh + bytes.fromhex("88ac")
        self.assertLeadingSetupPays(script, script)

    def test_a_leading_setup_pays_a_p2sh_script_payout(self):
        script = (
            bytes.fromhex("a914")
            + hashlib.sha256(b"payout").digest()[:20]
            + bytes.fromhex("87")
        )
        self.assertLeadingSetupPays(script, script)

    def test_a_leading_setup_pays_a_taproot_payout_only_on_a_taproot_coin(self):
        script = bytes.fromhex("5120") + hashlib.sha256(b"payout").digest()
        if self.sc.ci(Coins.BTC).supportsTaproot():
            self.assertLeadingSetupPays(script, script)
        else:
            self.assertLeadingSetupRefuses(script)

    def test_a_leading_setup_refuses_an_empty_payout(self):
        self.assertLeadingSetupRefuses(b"")

    def test_a_leading_setup_refuses_a_payout_that_is_not_a_script(self):
        self.assertLeadingSetupRefuses(hashlib.sha256(b"payout").digest()[:21])

    def test_a_leading_setup_refuses_an_op_return_payout(self):
        self.assertLeadingSetupRefuses(bytes.fromhex("6a04") + b"data")

    def test_leading_swap_sign_is_verified_then_queues_lock_a(self):
        swap, setup, accept = self.leadingSetup()

        forged = self.leader.followSign(swap)
        forged.lock_tx_a_refund_sig_f = self.sc.ci(Coins.BTC).signTx(
            self.leader.kbs,
            swap.a_lock_refund_tx,
            0,
            swap.a_lock_tx_script,
            swap.amount_from,
        )
        self.deliver(forged, MessageTypes.GLUE_SWAP_SIGN, swap.bid_id)
        leading_sig = self.leader.followSign(swap)
        leading_sig.lock_tx_a_refund_sig_l = self.leader.sign(
            swap
        ).lock_tx_a_refund_sig_l
        self.deliver(leading_sig, MessageTypes.GLUE_SWAP_SIGN, swap.bid_id)
        wrong_key = self.leader.followSign(swap)
        wrong_key.lock_tx_a_refund_spend_otves_f = self.sc.ci(Coins.BTC).signTxOtVES(
            self.leader.ka,
            swap.pkbsf,
            swap.a_lock_refund_spend_tx,
            0,
            swap.a_lock_refund_tx_script,
            swap.a_swap_refund_value,
        )
        self.deliver(wrong_key, MessageTypes.GLUE_SWAP_SIGN, swap.bid_id)
        self.assertFalse(self.offers()[0].in_progress)
        self.assertEqual(self.sc.actions, [])

        sign = self.leader.followSign(swap)
        self.deliver(sign, MessageTypes.GLUE_SWAP_SIGN, swap.bid_id)
        self.deliver(sign, MessageTypes.GLUE_SWAP_SIGN, swap.bid_id)
        acks = []
        for data in self.sent():
            msg_type, payload = self.leader.decrypt(data)
            if msg_type == MessageTypes.GLUE_ACK:
                ack = Ack(init_all=False)
                ack.from_bytes(payload)
                acks.append(ack.message_id)
        self.assertEqual(acks.count(swap.bid_id), 2)
        row = self.offers()[0]
        self.assertTrue(row.in_progress)
        self.assertEqual(row.af_lock_refund_tx_sig, sign.lock_tx_a_refund_sig_f)
        self.assertEqual(
            self.sc.actions, [(ActionTypes.SEND_GS_SWAP_LOCK_TX_A, swap.bid_id)]
        )

    def test_lock_a_is_sent_signed_by_the_wallet(self):
        swap, setup, accept = self.leadingSetup()
        self.deliver(
            self.leader.followSign(swap), MessageTypes.GLUE_SWAP_SIGN, swap.bid_id
        )
        self.sendLockA(swap.bid_id)

        self.assertEqual(len(self.sc.published), 1)
        coin, tx_hex = self.sc.published[0]
        self.assertEqual(coin, Coins.BTC)
        self.assertEqual(
            self.sc.ci(Coins.BTC).getTxid(bytes.fromhex(tx_hex)), swap.a_lock_tx_id
        )
        cursor = self.sc.openDB()
        try:
            db_tx = self.sc.queryOne(
                SwapTx,
                cursor,
                {"bid_id": swap.bid_id, "tx_type": TxTypes.XMR_SWAP_A_LOCK},
            )
        finally:
            self.sc.closeDB(cursor)
        self.assertEqual(db_tx.state, TxStates.TX_SENT)

    def test_lock_a_is_not_sent_once_the_request_inputs_are_gone(self):
        swap, setup, accept = self.leadingSetup()
        self.deliver(
            self.leader.followSign(swap), MessageTypes.GLUE_SWAP_SIGN, swap.bid_id
        )
        self.server.checkRequestUtxos = lambda swap_request: False
        self.sendLockA(swap.bid_id)

        self.assertEqual(self.sc.published, [])
        self.assertEqual(self.sc.wallet_locked, set())
        self.assertEqual(self.offers()[0].state, BidStates.BID_ERROR)
        self.assertFalse(self.offers()[0].in_progress)

    def test_lock_a_that_signs_to_another_txid_is_not_sent(self):
        swap, setup, accept = self.leadingSetup()
        self.deliver(
            self.leader.followSign(swap), MessageTypes.GLUE_SWAP_SIGN, swap.bid_id
        )
        self.sc.sign_changes_txid = True
        self.sendLockA(swap.bid_id)

        self.assertEqual(self.sc.published, [])
        self.assertEqual(self.sc.wallet_locked, set())
        self.assertEqual(self.offers()[0].state, BidStates.BID_ERROR)

    def readyToRelease(self, lock_remaining: int = 24 * 60 * 60):
        """A led swap with lock tx a confirmed and its refund lock_remaining seconds off."""
        swap, setup, accept = self.leadingSetup()
        self.deliver(
            self.leader.followSign(swap), MessageTypes.GLUE_SWAP_SIGN, swap.bid_id
        )
        self.sendLockA(swap.bid_id)
        self.sc._sc_lock_release_min_margin = 3600
        ci_a, ci_b = self.sc.ci(Coins.BTC), self.sc.ci(self.leader.coin_from)
        lock_value = ci_a.decodeSequence(
            ci_a.getExpectedSequence(swap.lock_type, swap.lock_time_1)
        )
        self.lock_outputs = {
            swap.a_lock_tx_id: {"block_height": 400, "block_time": NOW}
        }
        ci_a.getTxOutInfo = (
            lambda txid, n, include_mempool=False: self.lock_outputs.get(txid)
        )
        ci_a.getMedianTimePastAtHeight = lambda height: NOW
        ci_a.getChainMedianTime = lambda: NOW + lock_value - lock_remaining

        lock_tx_b = CTransaction()
        lock_tx_b.vin = [ci_b.txiType()(COutPoint(1, 0))]
        lock_tx_b.vout = [ci_b.txoType()(swap.amount_to, self.lockBScript(swap))]
        self.lock_tx_b = lock_tx_b
        self.lock_tx_b_id = None

        cursor = self.sc.openDB()
        try:
            self.server.txConfirmed(
                SimpleNamespace(
                    txid_hex=swap.a_lock_tx_id.hex(),
                    bid_id=swap.bid_id,
                    tx_type=TxTypes.XMR_SWAP_A_LOCK,
                ),
                cursor,
            )
        finally:
            self.sc.closeDB(cursor)
        return self.offers()[0]

    def lockBScript(self, swap) -> CScript:
        pkh = hash160(self.sc.ci(swap.coin_to).sumPubkeys(swap.pkbsl, swap.pkbsf))
        return p2pkh(pkh) if swap.coin_to == Coins.FIRO else CScript([OP_0, pkh])

    def publishLockB(self, height: int) -> None:
        if self.lock_tx_b_id is not None:
            del self.sc.chain_txs[(self.leader.coin_from, self.lock_tx_b_id)]
        self.lock_tx_b_id = self.sc.addChainTx(
            self.leader.coin_from, self.lock_tx_b.serialize(), height
        )

    def pollRelease(self, swap_id: bytes) -> None:
        self.sc.actions.clear()
        cursor = self.sc.openDB()
        try:
            self.server.sendSwapRelease(swap_id, cursor)
        finally:
            self.sc.closeDB(cursor)

    def releases(self) -> list:
        found = []
        for data in self.sent():
            msg_type, payload = self.leader.decrypt(data)
            if msg_type == MessageTypes.GLUE_SWAP_RELEASE:
                msg = SwapRelease(init_all=False)
                msg.from_bytes(payload)
                found.append(msg)
        return found

    def test_confirmed_lock_a_polls_for_the_release(self):
        swap = self.readyToRelease()
        self.assertEqual(swap.state, BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED)
        self.assertIn((ActionTypes.SEND_GS_SWAP_RELEASE, swap.bid_id), self.sc.actions)

    def test_release_waits_for_lock_b_to_confirm(self):
        swap = self.readyToRelease()
        self.pollRelease(swap.bid_id)
        self.publishLockB(0)
        self.pollRelease(swap.bid_id)
        self.assertEqual(
            self.sc.actions, [(ActionTypes.SEND_GS_SWAP_RELEASE, swap.bid_id)]
        )
        self.assertEqual(self.releases(), [])
        self.assertIsNotNone(self.offers()[0].b_lock_tx_id)

        self.sc.ci(self.leader.coin_from).blocks_confirmed = 2
        self.publishLockB(500)
        self.pollRelease(swap.bid_id)
        self.assertEqual(self.releases(), [])
        self.publishLockB(499)
        self.pollRelease(swap.bid_id)
        self.assertEqual(len(self.releases()), 1)

    def test_release_is_withheld_once_lock_b_leaves_the_chain(self):
        swap = self.readyToRelease()
        self.sc.ci(self.leader.coin_from).blocks_confirmed = 2
        self.publishLockB(500)
        self.pollRelease(swap.bid_id)
        self.assertEqual(self.releases(), [])

        del self.sc.chain_txs[(self.leader.coin_from, self.lock_tx_b_id)]
        self.lock_tx_b_id = None
        self.sc.tip_height = 510
        self.pollRelease(swap.bid_id)
        self.assertEqual(self.releases(), [])
        self.assertEqual(
            self.sc.actions, [(ActionTypes.SEND_GS_SWAP_RELEASE, swap.bid_id)]
        )

        self.publishLockB(509)
        self.pollRelease(swap.bid_id)
        self.assertEqual(len(self.releases()), 1)

    def test_a_failed_lock_b_read_keeps_the_release_poll(self):
        swap = self.readyToRelease()
        self.publishLockB(500)
        ci_b = self.sc.ci(self.leader.coin_from)
        with mock.patch.object(ci_b, "getChainHeight", side_effect=bad_reply):
            with self.assertRaises(TemporaryError):
                self.pollRelease(swap.bid_id)
        self.assertEqual(self.releases(), [])
        self.pollRelease(swap.bid_id)
        self.assertEqual(len(self.releases()), 1)

    def test_release_is_sent_once_lock_b_confirms(self):
        swap = self.readyToRelease()
        self.publishLockB(500)
        self.pollRelease(swap.bid_id)
        self.pollRelease(swap.bid_id)

        self.assertEqual(self.sc.actions, [])
        releases = self.releases()
        self.assertEqual(len(releases), 1)
        self.assertEqual(releases[0].swap_id, swap.bid_id)
        row = self.offers()[0]
        self.assertEqual(row.state, BidStates.XMR_SWAP_LOCK_RELEASED)
        ci_a = self.sc.ci(Coins.BTC)
        self.assertTrue(
            ci_a.verifyTxOtVES(
                row.a_lock_spend_tx,
                releases[0].lock_tx_a_spend_otves_l,
                row.pkal,
                row.pkasf,
                0,
                row.a_lock_tx_script,
                row.amount_from,
            )
        )
        sig_l = ci_a.decryptOtVES(self.leader.kbs, releases[0].lock_tx_a_spend_otves_l)
        self.assertTrue(
            ci_a.verifyTxSig(
                row.a_lock_spend_tx,
                sig_l,
                row.pkal,
                0,
                row.a_lock_tx_script,
                row.amount_from,
            )
        )

    def test_release_is_withheld_from_a_lock_b_paying_short(self):
        swap = self.readyToRelease()
        self.lock_tx_b.vout[0].nValue = swap.amount_to - 1
        self.publishLockB(500)
        self.pollRelease(swap.bid_id)
        self.assertEqual(self.releases(), [])
        self.assertEqual(
            self.sc.actions, [(ActionTypes.SEND_GS_SWAP_RELEASE, swap.bid_id)]
        )
        self.assertIsNone(self.offers()[0].b_lock_tx_id)

    def test_release_is_withheld_from_a_lock_b_the_app_alone_can_spend(self):
        swap = self.readyToRelease()
        self.lock_tx_b.vout[0].scriptPubKey = CScript([OP_0, hash160(swap.pkbsf)])
        self.publishLockB(500)
        self.pollRelease(swap.bid_id)
        self.assertEqual(self.releases(), [])
        self.assertEqual(
            self.sc.actions, [(ActionTypes.SEND_GS_SWAP_RELEASE, swap.bid_id)]
        )
        self.assertIsNone(self.offers()[0].b_lock_tx_id)

    def test_release_is_withheld_near_the_refund(self):
        swap = self.readyToRelease(lock_remaining=3599)
        self.publishLockB(500)
        self.pollRelease(swap.bid_id)

        self.assertEqual(self.releases(), [])
        self.assertEqual(self.sc.actions, [])
        self.assertIn(
            (EventLogTypes.LOCK_RELEASE_ABANDONED_LOCK_CLOSE, swap.bid_id),
            self.sc.events,
        )

    def test_release_is_withheld_without_the_platform_fee(self):
        vector = feeVector("outputs", "the app's fee in lock b")
        ci_b = self.sc.ci(self.leader.coin_from)
        self.server.fee_rules = vectorRules(vector)
        swap = self.readyToRelease()
        self.assertEqual(
            (swap.coin_from, swap.coin_to, swap.amount_from, swap.amount_to),
            tuple(
                vector[k] for k in ("coin_from", "coin_to", "amount_from", "amount_to")
            ),
        )
        self.publishLockB(500)
        self.pollRelease(swap.bid_id)
        self.assertEqual(self.releases(), [])
        self.assertIn((EventLogTypes.SWAP_FEES_INVALID, swap.bid_id), self.sc.events)

        self.lock_tx_b.vout += [
            ci_b.txoType()(fee.amount, ci_b.getDestForAddress(fee.address))
            for fee in vectorOutputs(vector)
        ]
        self.publishLockB(500)
        self.pollRelease(swap.bid_id)
        self.assertEqual(len(self.releases()), 1)

    def test_a_bridged_lock_b_is_found_on_chain_for_its_fee_check_and_recorded(self):
        ci = self.sc.ci(Coins.LTC)
        fee_address = ci.pubkey_to_segwit_address(
            ci.getPubkey(hashlib.sha256(b"fee").digest())
        )
        swap_id = hashlib.sha256(b"bridged swap").digest()[:28]
        fee = FeeOutput(
            FeeParty.APP, FeeLock.LOCK_B, int(Coins.LTC), fee_address, 10**6, "fee"
        )
        cursor = self.sc.openDB()
        try:
            self.sc.add(
                GlueOffer(
                    offer_id=hashlib.sha256(b"bridged offer").digest()[:28],
                    kind=OfferKinds.BRIDGED,
                    swap_id=swap_id,
                    fee_outputs=packFeeOutputs([fee]),
                ),
                cursor,
            )
        finally:
            self.sc.closeDB(cursor)
        swap = types.SimpleNamespace(coin_to=int(Coins.LTC), bid_id=swap_id)
        bid = types.SimpleNamespace(
            xmr_b_lock_tx=None, amount_to=10**8, chain_b_height_start=1
        )
        pkbs = ci.getPubkey(hashlib.sha256(b"bridged kbs").digest())
        xmr_swap = types.SimpleNamespace(vkbv=bytes(32), pkbs=pkbs)
        lock_tx_b = CTransaction()
        lock_tx_b.vin = [ci.txiType()(COutPoint(1, 0))]
        lock_tx_b.vout = [ci.txoType()(10**8, CScript([OP_0, hash160(pkbs)]))]
        txid_hex = self.sc.addChainTx(Coins.LTC, lock_tx_b.serialize(), 100)
        reports = []
        self.server.reportLockTxBFees = lambda swap, error, cursor: reports.append(
            error
        )

        def verify():
            cursor = self.sc.openDB()
            try:
                return self.server.checkLockTxB(swap, bid, xmr_swap, cursor)
            finally:
                self.sc.closeDB(cursor)

        def recorded() -> list:
            cursor = self.sc.openDB()
            try:
                return [
                    (row.txid.hex(), row.chain_height, row.block_height)
                    for row in self.sc.query(
                        SwapTx,
                        cursor,
                        {"bid_id": swap_id, "tx_type": int(TxTypes.XMR_SWAP_B_LOCK)},
                    )
                ]
            finally:
                self.sc.closeDB(cursor, commit=False)

        self.assertFalse(verify())
        self.assertEqual(reports, ["Lock tx b missing 1 fee output(s): 1000000"])
        del self.sc.chain_txs[(Coins.LTC, txid_hex)]
        lock_tx_b.vout.append(ci.txoType()(10**6, ci.getDestForAddress(fee_address)))
        txid_hex = self.sc.addChainTx(Coins.LTC, lock_tx_b.serialize(), 100)
        self.assertTrue(verify())
        self.assertEqual(recorded(), [(txid_hex, 100, 100)])

        # Not found is not evidence against the app
        del self.sc.chain_txs[(Coins.LTC, txid_hex)]
        self.assertFalse(verify())
        self.assertEqual(len(reports), 1)

        txid_hex = self.sc.addChainTx(Coins.LTC, lock_tx_b.serialize(), 100)
        bid.xmr_b_lock_tx = types.SimpleNamespace(
            txid=bytes.fromhex(txid_hex), chain_height=101
        )
        lookups = []
        rpc = self.sc.rpc
        self.sc.rpc = lambda coin, method, params: lookups.append(method) or rpc(
            coin, method, params
        )
        self.assertTrue(verify())
        self.assertNotIn("listunspent", lookups)
        self.assertEqual(recorded(), [(txid_hex, 101, 101)])

        # A daemon fault while finding lock tx b leaves the fees unchecked, and the
        # release still goes on
        def down(coin, method, params):
            raise ValueError("RPC server error: HTTP Error 500")

        self.sc.rpc = down
        bid.xmr_b_lock_tx = None
        self.assertFalse(verify())
        self.assertEqual(len(reports), 1)

    def test_a_reverse_bridged_lock_a_is_recorded_once_confirmed(self):
        ci = self.sc.ci(Coins.LTC)
        fee_address = ci.pubkey_to_segwit_address(
            ci.getPubkey(hashlib.sha256(b"fee").digest())
        )
        swap_id = hashlib.sha256(b"bridged swap").digest()[:28]
        fee = FeeOutput(
            FeeParty.APP, FeeLock.LOCK_A, int(Coins.LTC), fee_address, 10**6, "fee"
        )
        cursor = self.sc.openDB()
        try:
            self.sc.add(
                GlueOffer(
                    offer_id=hashlib.sha256(b"bridged offer").digest()[:28],
                    kind=OfferKinds.BRIDGED,
                    swap_id=swap_id,
                    fee_outputs=packFeeOutputs([fee]),
                ),
                cursor,
            )
        finally:
            self.sc.closeDB(cursor)
        swap = types.SimpleNamespace(coin_from=int(Coins.LTC), bid_id=swap_id)
        xmr_swap = types.SimpleNamespace(
            a_lock_tx_id=hashlib.sha256(b"lock tx a").digest(), a_lock_tx_vout=1
        )
        utxo = {"value": "1.0", "scriptPubKey": {"hex": ""}}
        self.sc.utxos[(Coins.LTC, xmr_swap.a_lock_tx_id.hex(), 1)] = utxo

        def record() -> list:
            cursor = self.sc.openDB()
            try:
                self.server.recordBridgedLockTxA(swap, xmr_swap, cursor)
                return [
                    (row.txid, row.vout, row.block_height)
                    for row in self.sc.query(
                        SwapTx,
                        cursor,
                        {"bid_id": swap_id, "tx_type": int(TxTypes.XMR_SWAP_A_LOCK)},
                    )
                ]
            finally:
                self.sc.closeDB(cursor)

        self.assertEqual(record(), [])
        utxo["confirmations"] = 3
        self.assertEqual(record(), [(xmr_swap.a_lock_tx_id, 1, self.sc.tip_height - 2)])

    def test_a_signed_bridged_swaps_fee_lock_is_recorded_once_it_confirms(self):
        ci = self.sc.ci(Coins.LTC)
        fee_address = ci.pubkey_to_segwit_address(
            ci.getPubkey(hashlib.sha256(b"fee").digest())
        )
        xmr_swaps = {}
        cursor = self.sc.openDB()
        try:
            for name, lock, state in (
                (b"lock a", FeeLock.LOCK_A, SwapBridgeStates.SIGNED),
                (b"lock b", FeeLock.LOCK_B, SwapBridgeStates.SIGNED),
                (b"ended", FeeLock.LOCK_A, SwapBridgeStates.ENDED),
            ):
                swap_id = hashlib.sha256(b"swap " + name).digest()[:28]
                bid_id = hashlib.sha256(b"bid " + name).digest()[:28]
                fee = FeeOutput(
                    FeeParty.APP, lock, int(Coins.LTC), fee_address, 10**6, "fee"
                )
                self.sc.add(
                    GlueOffer(
                        offer_id=hashlib.sha256(b"offer " + name).digest()[:28],
                        kind=OfferKinds.BRIDGED,
                        swap_id=swap_id,
                        fee_outputs=packFeeOutputs([fee]),
                    ),
                    cursor,
                )
                self.sc.add(
                    GlueSwapOffer(
                        bid_id=swap_id, coin_from=int(Coins.LTC), coin_to=int(Coins.LTC)
                    ),
                    cursor,
                )
                bridge = GlueSwapBridge(bid_id=bid_id, swap_id=swap_id)
                bridge.setState(state, NOW)
                self.sc.add(bridge, cursor)
                xmr_swaps[bid_id] = types.SimpleNamespace(
                    a_lock_tx_id=hashlib.sha256(b"lock tx a " + name).digest(),
                    a_lock_tx_vout=1,
                )
        finally:
            self.sc.closeDB(cursor)
        self.sc.getXmrBid = lambda bid_id, cursor=None: (
            types.SimpleNamespace(bid_id=bid_id),
            xmr_swaps[bid_id],
        )
        lock_a = xmr_swaps[hashlib.sha256(b"bid lock a").digest()[:28]]
        ended = xmr_swaps[hashlib.sha256(b"bid ended").digest()[:28]]
        utxos = {}
        for xmr_swap in (lock_a, ended):
            utxo = {"value": "1.0", "scriptPubKey": {"hex": ""}}
            utxos[xmr_swap.a_lock_tx_id] = utxo
            self.sc.utxos[(Coins.LTC, xmr_swap.a_lock_tx_id.hex(), 1)] = utxo
        lock_tx_b_id = hashlib.sha256(b"lock tx b").digest()
        found_b = [None]
        lookups_b = []
        self.server.bridgedLockTxB = lambda ci, bid, xmr_swap: (
            lookups_b.append(bid.bid_id) or found_b[0]
        )

        def recorded() -> list:
            return sorted(
                (row.tx_type, row.txid, row.block_height)
                for row in self.rows(SwapTx)
                if row.tx_type
                in (int(TxTypes.XMR_SWAP_A_LOCK), int(TxTypes.XMR_SWAP_B_LOCK))
            )

        self.server.recordBridgedFeeLocks()
        self.assertEqual(recorded(), [])
        found_b[0] = (lock_tx_b_id, None)
        utxos[lock_a.a_lock_tx_id]["confirmations"] = 3
        utxos[ended.a_lock_tx_id]["confirmations"] = 3
        self.server.recordBridgedFeeLocks()
        height = self.sc.tip_height - 2
        self.assertEqual(
            recorded(), [(int(TxTypes.XMR_SWAP_A_LOCK), lock_a.a_lock_tx_id, height)]
        )
        found_b[0] = (lock_tx_b_id, height)
        self.server.recordBridgedFeeLocks()
        self.assertEqual(
            recorded(),
            [
                (int(TxTypes.XMR_SWAP_A_LOCK), lock_a.a_lock_tx_id, height),
                (int(TxTypes.XMR_SWAP_B_LOCK), lock_tx_b_id, height),
            ],
        )
        lookups_b.clear()
        self.server.recordBridgedFeeLocks()
        self.assertEqual(lookups_b, [])

        # The app's end is the last look at a swap the timed check missed
        self.client["liteclient"].client_protocol_version = MBSX_PROTOCOL_VERSION
        swap_ended = SwapEnded(init_all=False)
        swap_ended.swap_id = hashlib.sha256(b"swap ended").digest()[:28]
        swap_ended.state = int(BidStates.XMR_SWAP_FAILED_REFUNDED)
        process_swap_ended(self.sc, self.server, bytes(28), swap_ended, self.client)
        self.assertIn(
            (int(TxTypes.XMR_SWAP_A_LOCK), ended.a_lock_tx_id, height), recorded()
        )

    def test_no_mirrored_offer_where_lock_b_needs_watched_scripts(self):
        self.appCannotLead()
        self.sc.ci(self.leader.coin_from).watch_blocks_for_scripts = lambda: True
        self.deliver(self.leader.request())
        self.assertEqual(self.sent(), [])
        self.assertEqual(self.glueOffers(), [])

    def releasedSwap(self):
        swap = self.readyToRelease()
        self.publishLockB(500)
        self.pollRelease(swap.bid_id)
        return self.offers()[0]

    def appSpendsLockA(self, swap, sig_l: bytes | None = None) -> bytes:
        """The follower's lock tx a spend, as the module signs it with the released sig."""
        ci_a = self.sc.ci(Coins.BTC)
        if sig_l is None:
            sig_l = ci_a.decryptOtVES(
                self.leader.kbs, self.releases()[-1].lock_tx_a_spend_otves_l
            )
        sig_f = ci_a.signTx(
            self.leader.ka,
            swap.a_lock_spend_tx,
            0,
            swap.a_lock_tx_script,
            swap.amount_from,
        )
        return ci_a.setTxSignature(
            swap.a_lock_spend_tx, [b"", sig_l, sig_f, swap.a_lock_tx_script]
        )

    def txRow(self, bid_id: bytes, tx_type) -> SwapTx:
        cursor = self.sc.openDB()
        try:
            return self.sc.queryOne(
                SwapTx, cursor, {"bid_id": bid_id, "tx_type": int(tx_type)}
            )
        finally:
            self.sc.closeDB(cursor)

    def test_the_apps_lock_b_spend_is_kept_with_its_block(self):
        swap = self.followedLockA(24 * 60 * 60)
        ci_b = self.sc.ci(swap.coin_to)
        lock_b = SwapTx(
            bid_id=swap.bid_id,
            tx_type=TxTypes.XMR_SWAP_B_LOCK,
            txid=hashlib.sha256(b"lock tx b").digest(),
            vout=0,
            chain_height=self.sc.tip_height - 3,
        )
        cursor = self.sc.openDB()
        try:
            self.sc.add(lock_b, cursor, upsert=True)
        finally:
            self.sc.closeDB(cursor)
        spend = CTransaction()
        spend.vin.append(
            ci_b.txiType()(COutPoint(int.from_bytes(lock_b.txid, "big"), lock_b.vout))
        )
        spend.vout.append(
            ci_b.txoType()(swap.amount_to - 1000, bytes.fromhex("0014" + "11" * 20))
        )
        spend_bytes = spend.serialize()
        spend_txid = ci_b.getTxid(spend_bytes)
        self.sc.glue_server = self.server
        BasicSwap.processSpentOutput(
            self.sc,
            swap.coin_to,
            SimpleNamespace(
                swap_type=SwapTypes.GLUE_SWAP,
                tx_type=TxTypes.XMR_SWAP_B_LOCK,
                bid_id=swap.bid_id,
                txid_hex=lock_b.txid.hex(),
            ),
            spend_txid.hex(),
            0,
            {"hex": spend_bytes.hex()},
            self.sc.tip_height - 1,
        )
        row = self.txRow(swap.bid_id, TxTypes.XMR_SWAP_B_LOCK_SPEND)
        self.assertEqual(
            (row.txid, row.tx_data, row.block_height, row.block_time),
            (
                spend_txid,
                spend_bytes,
                self.sc.tip_height - 1,
                self.sc.blockTime(self.sc.tip_height - 1),
            ),
        )
        self.assertEqual(
            self.txRow(swap.bid_id, TxTypes.XMR_SWAP_B_LOCK).spend_txid, spend_txid
        )

    def redeemLockB(self, swap_id: bytes) -> list:
        cursor = self.sc.openDB()
        try:
            self.server.redeemSwapCoinBLockTx(swap_id, cursor)
        finally:
            self.sc.closeDB(cursor)
        ci_b = self.sc.ci(self.leader.coin_from)
        return [
            ci_b.loadTx(bytes.fromhex(tx_hex))
            for coin, tx_hex in self.sc.published
            if coin == self.leader.coin_from
        ]

    def test_app_lock_a_spend_redeems_lock_b(self):
        swap = self.releasedSwap()
        spend_tx = self.appSpendsLockA(swap)
        self.sc.actions.clear()
        self.server.processLockTxASpend(
            swap.bid_id,
            self.sc.ci(Coins.BTC).getTxid(spend_tx).hex(),
            spend_tx.hex(),
            self.sc.tip_height,
        )
        self.assertEqual(
            self.sc.actions, [(ActionTypes.REDEEM_GS_SWAP_LOCK_TX_B, swap.bid_id)]
        )
        lock_b = self.txRow(swap.bid_id, TxTypes.XMR_SWAP_B_LOCK)
        self.assertEqual(
            (lock_b.block_height, lock_b.block_time),
            (lock_b.chain_height, self.sc.blockTime(lock_b.chain_height)),
        )
        spend = self.txRow(swap.bid_id, TxTypes.XMR_SWAP_A_LOCK_SPEND)
        self.assertEqual(
            (spend.block_height, spend.block_hash, spend.block_time),
            (
                self.sc.tip_height,
                bytes.fromhex(f"{self.sc.tip_height:064x}"),
                self.sc.blockTime(self.sc.tip_height),
            ),
        )

        (spend,) = self.redeemLockB(swap.bid_id)
        self.assertEqual(
            [(txin.prevout.hash, txin.prevout.n) for txin in spend.vin],
            [(int(self.lock_tx_b_id, 16), 0)],
        )
        ci_b = self.sc.ci(self.leader.coin_from)
        address_to = self.sc.getReceiveAddressFromPool(
            self.leader.coin_from, swap.bid_id, TxTypes.XMR_SWAP_B_LOCK_SPEND
        )
        self.assertEqual(
            [txo.scriptPubKey for txo in spend.vout],
            [ci_b.getDestForAddress(address_to)],
        )
        fee = swap.amount_to - spend.vout[0].nValue
        self.assertTrue(0 < fee <= swap.fee_rate_to, fee)
        self.assertTrue(spend.wit.is_null())
        sig, pubkey = CScript(spend.vin[0].scriptSig)
        self.assertEqual(p2pkh(hash160(pubkey)), self.lockBScript(swap))
        self.assertEqual(sig[-1], SIGHASH_ALL)
        sighash, _ = LegacySignatureHash(self.lockBScript(swap), spend, 0, SIGHASH_ALL)
        self.assertTrue(PublicKey(pubkey).verify(sig[:-1], sighash, hasher=None))
        row = self.offers()[0]
        self.assertEqual(row.state, BidStates.XMR_SWAP_NOSCRIPT_TX_REDEEMED)
        self.assertFalse(row.in_progress)
        self.assertIn(
            (EventLogTypes.LOCK_TX_B_SPEND_TX_PUBLISHED, swap.bid_id), self.sc.events
        )

    def test_redeem_refuses_a_keyshare_that_is_not_the_apps(self):
        swap = self.releasedSwap()
        kal = self.sc.getPathKey(
            Coins.BTC,
            self.leader.coin_from,
            self.sc.now,
            swap.contract_count,
            KeyTypes.KAL,
        )
        other_sig_l = self.sc.ci(Coins.BTC).signTx(
            kal, swap.a_lock_spend_tx, 0, swap.a_lock_tx_script, swap.amount_from
        )
        spend_tx = self.appSpendsLockA(swap, other_sig_l)
        self.server.processLockTxASpend(
            swap.bid_id,
            self.sc.ci(Coins.BTC).getTxid(spend_tx).hex(),
            spend_tx.hex(),
            self.sc.tip_height,
        )
        with self.assertRaises(ValueError):
            self.redeemLockB(swap.bid_id)
        self.assertTrue(self.offers()[0].in_progress)
        self.assertEqual(
            [tx for coin, tx in self.sc.published if coin == self.leader.coin_from], []
        )

    def test_a_failed_lock_b_read_requeues_the_redeem(self):
        swap = self.releasedSwap()
        spend_tx = self.appSpendsLockA(swap)
        self.server.processLockTxASpend(
            swap.bid_id,
            self.sc.ci(Coins.BTC).getTxid(spend_tx).hex(),
            spend_tx.hex(),
            self.sc.tip_height,
        )
        self.sc.actions.clear()
        self.sc.tip_height += 1
        ci_b = self.sc.ci(self.leader.coin_from)
        with mock.patch.object(ci_b, "depth_spendable", return_value=1):
            with mock.patch.object(ci_b, "getChainHeight", side_effect=bad_reply):
                self.assertEqual(self.redeemLockB(swap.bid_id), [])
            self.assertEqual(
                self.sc.actions, [(ActionTypes.REDEEM_GS_SWAP_LOCK_TX_B, swap.bid_id)]
            )
            self.assertTrue(self.offers()[0].in_progress)
            (spend,) = self.redeemLockB(swap.bid_id)
        self.assertEqual(
            [(txin.prevout.hash, txin.prevout.n) for txin in spend.vin],
            [(int(self.lock_tx_b_id, 16), 0)],
        )

    def test_a_followed_swaps_lock_a_spend_redeems_nothing(self):
        self.sendAccept(self.leader.accept(self.offered()))
        swap = self.offers()[0]
        self.server.processLockTxASpend(
            swap.bid_id,
            hashlib.sha256(b"spend").hexdigest(),
            swap.a_lock_spend_tx.hex(),
            self.sc.tip_height,
        )
        self.assertEqual(self.sc.actions, [])
        self.server.processLockTxASpend(
            swap.bid_id,
            swap.a_lock_refund_tx_id.hex(),
            swap.a_lock_refund_tx.hex(),
            self.sc.tip_height,
        )
        self.assertEqual(self.sc.actions, [])

    def runAction(self, method, swap_id: bytes) -> None:
        self.sc.actions.clear()
        cursor = self.sc.openDB()
        try:
            method(swap_id, cursor)
        finally:
            self.sc.closeDB(cursor)

    def publishedTx(self, txid: bytes, coin_a=Coins.BTC) -> bytes | None:
        ci_a = self.sc.ci(coin_a)
        for coin, tx_hex in self.sc.published:
            if coin == coin_a and ci_a.getTxid(bytes.fromhex(tx_hex)) == txid:
                return bytes.fromhex(tx_hex)
        return None

    def test_refund_waits_for_lock_time_1(self):
        swap = self.readyToRelease()
        self.assertIn(
            (ActionTypes.REFUND_GS_SWAP_LOCK_TX_A, swap.bid_id), self.sc.actions
        )
        self.runAction(self.server.refundSwapCoinALockTx, swap.bid_id)
        self.assertEqual(
            self.sc.actions, [(ActionTypes.REFUND_GS_SWAP_LOCK_TX_A, swap.bid_id)]
        )
        self.assertIsNone(self.publishedTx(swap.a_lock_refund_tx_id))

    def test_refund_is_sent_with_both_sigs_once_lock_time_1_matures(self):
        swap = self.readyToRelease(lock_remaining=-1)
        self.runAction(self.server.refundSwapCoinALockTx, swap.bid_id)

        refund_tx = self.publishedTx(swap.a_lock_refund_tx_id)
        self.assertIsNotNone(refund_tx)
        ci_a = self.sc.ci(Coins.BTC)
        stack = ci_a.loadTx(refund_tx).wit.vtxinwit[0].scriptWitness.stack
        self.assertEqual(stack[0], b"")
        for sig, pubkey in ((stack[1], swap.pkal), (stack[2], swap.pkaf)):
            self.assertTrue(
                ci_a.verifyTxSig(
                    refund_tx, sig, pubkey, 0, swap.a_lock_tx_script, swap.amount_from
                )
            )
        self.assertEqual(
            self.sc.actions, [(ActionTypes.SPEND_GS_SWAP_LOCK_REFUND_TX, swap.bid_id)]
        )
        self.sc.actions.clear()
        self.server.processLockTxASpend(
            swap.bid_id,
            swap.a_lock_refund_tx_id.hex(),
            refund_tx.hex(),
            self.sc.tip_height,
        )
        self.assertEqual(self.sc.actions, [])

    def test_refund_stops_once_lock_a_is_spent(self):
        swap = self.readyToRelease(lock_remaining=-1)
        del self.lock_outputs[swap.a_lock_tx_id]
        self.runAction(self.server.refundSwapCoinALockTx, swap.bid_id)
        self.assertEqual(
            self.sc.actions, [(ActionTypes.REFUND_GS_SWAP_LOCK_TX_A, swap.bid_id)]
        )
        self.server.processLockTxASpend(
            swap.bid_id,
            self.sc.ci(Coins.BTC).getTxid(swap.a_lock_spend_tx).hex(),
            swap.a_lock_spend_tx.hex(),
            self.sc.tip_height,
        )
        self.runAction(self.server.refundSwapCoinALockTx, swap.bid_id)
        self.assertIsNone(self.publishedTx(swap.a_lock_refund_tx_id))
        self.assertEqual(self.sc.actions, [])

    def test_a_refund_the_app_sends_is_spent_back(self):
        swap = self.readyToRelease(lock_remaining=-1)
        del self.lock_outputs[swap.a_lock_tx_id]
        self.lock_outputs[swap.a_lock_refund_tx_id] = {
            "block_height": 450,
            "block_time": NOW,
        }
        self.runAction(self.server.refundSwapCoinALockTx, swap.bid_id)
        self.assertEqual(
            self.sc.actions, [(ActionTypes.REFUND_GS_SWAP_LOCK_TX_A, swap.bid_id)]
        )
        self.sc.actions.clear()
        self.server.processLockTxASpend(
            swap.bid_id,
            swap.a_lock_refund_tx_id.hex(),
            swap.a_lock_refund_tx.hex(),
            self.sc.tip_height,
        )
        self.assertEqual(
            self.sc.actions, [(ActionTypes.SPEND_GS_SWAP_LOCK_REFUND_TX, swap.bid_id)]
        )
        self.runAction(self.server.refundSwapCoinALockTx, swap.bid_id)
        self.assertEqual(self.sc.actions, [])
        self.runAction(self.server.spendSwapCoinALockRefundTx, swap.bid_id)
        self.assertIsNotNone(self.publishedTx(swap.a_lock_refund_spend_tx_id))

    def test_a_failed_read_keeps_the_refund_and_its_spend_polled(self):
        swap = self.readyToRelease(lock_remaining=-1)
        ci_a = self.sc.ci(Coins.BTC)
        read = ci_a.getTxOutInfo
        ci_a.getTxOutInfo = node_down
        self.runAction(self.server.refundSwapCoinALockTx, swap.bid_id)
        self.assertIsNone(self.publishedTx(swap.a_lock_refund_tx_id))
        self.assertEqual(
            self.sc.actions, [(ActionTypes.REFUND_GS_SWAP_LOCK_TX_A, swap.bid_id)]
        )

        ci_a.getTxOutInfo = read
        self.runAction(self.server.refundSwapCoinALockTx, swap.bid_id)
        self.assertIsNotNone(self.publishedTx(swap.a_lock_refund_tx_id))
        del self.lock_outputs[swap.a_lock_tx_id]
        self.lock_outputs[swap.a_lock_refund_tx_id] = {
            "block_height": 450,
            "block_time": NOW,
        }

        # The node goes down as the spend is sent, and is still down at the next poll
        ci_a.publishTx = node_down
        self.runAction(self.server.spendSwapCoinALockRefundTx, swap.bid_id)
        self.assertIsNone(self.publishedTx(swap.a_lock_refund_spend_tx_id))
        ci_a.getTxOutInfo = node_down
        self.runAction(self.server.spendSwapCoinALockRefundTx, swap.bid_id)
        self.assertEqual(
            self.sc.actions, [(ActionTypes.SPEND_GS_SWAP_LOCK_REFUND_TX, swap.bid_id)]
        )

        del ci_a.publishTx
        ci_a.getTxOutInfo = read
        self.runAction(self.server.spendSwapCoinALockRefundTx, swap.bid_id)
        self.assertIsNotNone(self.publishedTx(swap.a_lock_refund_spend_tx_id))

    def followedLockA(
        self, lock_remaining: int, lock_a_unspent: bool = True, confirmed: bool = True
    ):
        """A followed swap with lock tx a confirmed and its refund lock_remaining seconds off."""
        self.sendAccept(self.leader.accept(self.offered()))
        swap = self.offers()[0]
        self.deliver(self.leader.sign(swap), MessageTypes.GLUE_SWAP_SIGN, swap.bid_id)
        ci_a = self.sc.ci(swap.coin_from)
        lock_value = ci_a.decodeSequence(
            ci_a.getExpectedSequence(swap.lock_type, swap.lock_time_1)
        )
        self.lock_outputs = {}
        if lock_a_unspent:
            self.lock_outputs[swap.a_lock_tx_id] = {
                "block_height": 400,
                "block_time": NOW,
            }
        ci_a.getTxOutInfo = (
            lambda txid, n, include_mempool=False: self.lock_outputs.get(txid)
        )
        ci_a.getMedianTimePastAtHeight = lambda height: NOW
        ci_a.getChainMedianTime = lambda: NOW + lock_value - lock_remaining
        self.sc.actions.clear()
        if not confirmed:
            return swap
        cursor = self.sc.openDB()
        try:
            self.server.txConfirmed(
                SimpleNamespace(
                    txid_hex=swap.a_lock_tx_id.hex(),
                    bid_id=swap.bid_id,
                    tx_type=TxTypes.XMR_SWAP_A_LOCK,
                ),
                cursor,
            )
        finally:
            self.sc.closeDB(cursor)
        return self.offers()[0]

    def test_a_follower_sends_the_refund_once_lock_time_1_matures(self):
        swap = self.followedLockA(lock_remaining=-1)
        self.assertIn(
            (ActionTypes.REFUND_GS_SWAP_LOCK_TX_A, swap.bid_id), self.sc.actions
        )
        self.runAction(self.server.refundSwapCoinALockTx, swap.bid_id)

        refund_tx = self.publishedTx(swap.a_lock_refund_tx_id, swap.coin_from)
        self.assertIsNotNone(refund_tx)
        ci_a = self.sc.ci(swap.coin_from)
        stack = ci_a.loadTx(refund_tx).wit.vtxinwit[0].scriptWitness.stack
        for sig, pubkey in ((stack[1], swap.pkal), (stack[2], swap.pkaf)):
            self.assertTrue(
                ci_a.verifyTxSig(
                    refund_tx, sig, pubkey, 0, swap.a_lock_tx_script, swap.amount_from
                )
            )
        self.assertEqual(self.sc.actions, [])

    def test_refund_spend_reveals_kbsl_to_the_app(self):
        swap = self.readyToRelease(lock_remaining=-1)
        self.runAction(self.server.refundSwapCoinALockTx, swap.bid_id)
        self.runAction(self.server.spendSwapCoinALockRefundTx, swap.bid_id)
        self.assertIsNone(self.publishedTx(swap.a_lock_refund_spend_tx_id))
        self.assertEqual(
            self.sc.actions, [(ActionTypes.SPEND_GS_SWAP_LOCK_REFUND_TX, swap.bid_id)]
        )

        self.lock_outputs[swap.a_lock_refund_tx_id] = {
            "block_height": 450,
            "block_time": NOW,
        }
        self.runAction(self.server.spendSwapCoinALockRefundTx, swap.bid_id)
        spend_tx = self.publishedTx(swap.a_lock_refund_spend_tx_id)
        self.assertIsNotNone(spend_tx)
        ci_a = self.sc.ci(Coins.BTC)
        stack = ci_a.loadTx(spend_tx).wit.vtxinwit[0].scriptWitness.stack
        self.assertEqual(stack[3], bytes((1,)))
        for sig, pubkey in ((stack[1], swap.pkal), (stack[2], swap.pkaf)):
            self.assertTrue(
                ci_a.verifyTxSig(
                    spend_tx,
                    sig,
                    pubkey,
                    0,
                    swap.a_lock_refund_tx_script,
                    swap.a_swap_refund_value,
                )
            )
        kbsl = ci_a.recoverEncKey(
            swap.af_lock_refund_spend_tx_esig, stack[2], swap.pkasl
        )
        self.assertEqual(self.sc.ci(self.leader.coin_from).getPubkey(kbsl), swap.pkbsl)
        self.assertEqual(
            self.sc.actions, [(ActionTypes.SPEND_GS_SWAP_LOCK_REFUND_TX, swap.bid_id)]
        )

        del self.lock_outputs[swap.a_lock_refund_tx_id]
        self.runAction(self.server.spendSwapCoinALockRefundTx, swap.bid_id)
        self.assertEqual(
            self.sc.actions, [(ActionTypes.SPEND_GS_SWAP_LOCK_REFUND_TX, swap.bid_id)]
        )
        self.server.processLockRefundTxASpend(
            swap.bid_id, swap.a_lock_refund_spend_tx_id.hex(), spend_tx.hex()
        )
        self.runAction(self.server.spendSwapCoinALockRefundTx, swap.bid_id)
        self.assertEqual(self.sc.actions, [])

    def test_a_led_swaps_refund_spend_ends_it_refunded(self):
        swap = self.readyToRelease()
        self.publishLockB(0)
        self.pollRelease(swap.bid_id)
        self.sc.ci(Coins.BTC).getChainMedianTime = lambda: NOW + 10**9
        self.runAction(self.server.refundSwapCoinALockTx, swap.bid_id)
        self.lock_outputs[swap.a_lock_refund_tx_id] = {
            "block_height": 450,
            "block_time": NOW,
        }
        self.runAction(self.server.spendSwapCoinALockRefundTx, swap.bid_id)
        spend_tx = self.publishedTx(swap.a_lock_refund_spend_tx_id)

        self.sc.actions.clear()
        self.server.processLockRefundTxASpend(
            swap.bid_id, swap.a_lock_refund_spend_tx_id.hex(), spend_tx.hex()
        )
        self.assertIsNotNone(self.offers()[0].b_lock_tx_id)
        self.assertEqual(self.sc.actions, [])
        self.assertFalse(self.offers()[0].in_progress)

    def clientCounter(self, column: str) -> int:
        cursor = self.sc.openDB()
        try:
            row = self.sc.queryOne(
                GlueClient, cursor, {"client_pubkey": self.leader.client_pubkey}
            )
            return getattr(row, column) or 0
        finally:
            self.sc.closeDB(cursor)

    def rescanLockA(self, swap) -> None:
        """A restart's rescan finding swap's confirmed lock tx a again."""
        cursor = self.sc.openDB()
        try:
            self.server.txConfirmed(
                SimpleNamespace(
                    txid_hex=swap.a_lock_tx_id.hex(),
                    bid_id=swap.bid_id,
                    tx_type=TxTypes.XMR_SWAP_A_LOCK,
                ),
                cursor,
            )
        finally:
            self.sc.closeDB(cursor)

    def swipedLeader(self, lock_b_found: bool = True):
        """A led swap, lock tx b found if lock_b_found, whose refund the app swiped."""
        swap = self.readyToRelease()
        if lock_b_found:
            self.publishLockB(0)
            self.pollRelease(swap.bid_id)
        swap = self.offers()[0]
        ci_a = self.sc.ci(Coins.BTC)
        self.swipe_key = hashlib.sha256(b"app swipe").digest()
        swipe = CTransaction()
        swipe.nVersion = 2
        swipe.vin = [
            ci_a.txiType()(
                COutPoint(int.from_bytes(swap.a_lock_refund_tx_id, "big"), 0)
            )
        ]
        swipe.vout = [
            ci_a.txoType()(
                swap.a_swap_refund_value - 1000,
                ci_a.getScriptForPubkeyHash(
                    ci_a.getPubkeyHash(ci_a.getPubkey(self.swipe_key))
                ),
            )
        ]
        self.swipe_tx = swipe.serialize()
        ci_a.getChainHeight = lambda: 600
        self.sc.actions.clear()
        swipe_txid = ci_a.getTxid(self.swipe_tx)
        self.server.processLockRefundTxASpend(
            swap.bid_id, swipe_txid.hex(), self.swipe_tx.hex()
        )
        return self.offers()[0], swipe_txid

    def sendMercy(self, swap, swipe_txid: bytes, keyshare: bytes) -> None:
        ci_a = self.sc.ci(Coins.BTC)
        mercy_tx = ci_a.createMercyTx(
            self.swipe_tx,
            swipe_txid,
            swap.a_lock_refund_tx_script,
            keyshare,
            1000,
            key=self.swipe_key,
        )
        spend_txn = {
            "hex": mercy_tx.hex(),
            "vout": [
                {"scriptPubKey": {"hex": txo.scriptPubKey.hex()}}
                for txo in ci_a.loadTx(mercy_tx).vout
            ],
        }
        self.sc.actions.clear()
        self.server.processSpentOutput(
            Coins.BTC,
            SimpleNamespace(
                tx_type=TxTypes.MERCY, bid_id=swap.bid_id, txid_hex=swipe_txid.hex()
            ),
            ci_a.getTxid(mercy_tx).hex(),
            0,
            spend_txn,
            self.sc.tip_height,
        )

    def test_a_swiped_leader_takes_lock_b_with_the_mercy_keyshare(self):
        swap, swipe_txid = self.swipedLeader()
        self.assertEqual(swap.state, BidStates.XMR_SWAP_FAILED_SWIPED)
        self.assertTrue(swap.in_progress)
        self.assertIn(
            (
                Coins.BTC,
                swap.bid_id,
                swipe_txid.hex(),
                0,
                TxTypes.MERCY,
                SwapTypes.GLUE_SWAP,
            ),
            self.sc.watched_outputs,
        )
        self.assertEqual(
            self.sc.actions, [(ActionTypes.WATCH_GS_MERCY_TX, swap.bid_id)]
        )

        self.sendMercy(swap, swipe_txid, self.leader.kbs)
        self.assertEqual(
            self.offers()[0].state, BidStates.XMR_SWAP_FAILED_SWIPED_USING_MERCY
        )
        self.assertEqual(
            self.sc.actions, [(ActionTypes.REDEEM_GS_SWAP_LOCK_TX_B, swap.bid_id)]
        )

        (spend,) = self.redeemLockB(swap.bid_id)
        self.assertEqual(
            [(txin.prevout.hash, txin.prevout.n) for txin in spend.vin],
            [(int(self.lock_tx_b_id, 16), 0)],
        )
        sig, pubkey = CScript(spend.vin[0].scriptSig)
        self.assertEqual(p2pkh(hash160(pubkey)), self.lockBScript(swap))
        sighash, _ = LegacySignatureHash(self.lockBScript(swap), spend, 0, SIGHASH_ALL)
        self.assertTrue(PublicKey(pubkey).verify(sig[:-1], sighash, hasher=None))
        row = self.offers()[0]
        self.assertEqual(row.state, BidStates.XMR_SWAP_FAILED_SWIPED_USED_MERCY)
        self.assertFalse(row.in_progress)
        self.assertEqual(self.clientCounter("num_failed_swiped_mercy"), 1)
        self.assertEqual(self.clientCounter("num_failed_swiped_loss"), 0)

    def test_a_rescan_leaves_a_swiped_leader_waiting_for_mercy(self):
        swap, swipe_txid = self.swipedLeader()
        self.sc.actions.clear()
        self.rescanLockA(swap)
        self.assertEqual(self.offers()[0].state, BidStates.XMR_SWAP_FAILED_SWIPED)
        self.assertEqual(self.sc.actions, [])
        self.sendMercy(swap, swipe_txid, self.leader.kbs)
        self.assertEqual(
            self.offers()[0].state, BidStates.XMR_SWAP_FAILED_SWIPED_USING_MERCY
        )

    def test_a_rescan_leaves_a_follower_as_it_is(self):
        swap = self.followedLockA(lock_remaining=24 * 60 * 60)
        b_lock_tx_id = self.offers()[0].b_lock_tx_id
        self.assertIsNotNone(b_lock_tx_id)
        self.sc.actions.clear()
        self.rescanLockA(swap)
        row = self.offers()[0]
        self.assertEqual(row.state, BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED)
        self.assertEqual(row.b_lock_tx_id, b_lock_tx_id)
        self.assertEqual(self.sc.actions, [])

    def swipeAtLockTime2(self, lock_remaining: int):
        """A followed swap whose refund is in a block and past lock_time_2."""
        swap = self.followedLockA(lock_remaining)
        del self.lock_outputs[swap.a_lock_tx_id]
        self.lock_outputs[swap.a_lock_refund_tx_id] = {
            "block_height": 450,
            "block_time": NOW,
        }
        self.sc.ci(swap.coin_from).getChainMedianTime = lambda: NOW + 10**9
        self.runAction(self.server.swipeSwapCoinALockRefundTx, swap.bid_id)
        return self.offers()[0]

    def test_a_follower_without_lock_b_swipes_by_default(self):
        self.assertFalse(self.server.swipe_only_with_lock_b)
        swap = self.swipeAtLockTime2(lock_remaining=3600)
        self.assertIsNone(swap.b_lock_tx_id)
        ci_a = self.sc.ci(swap.coin_from)
        swipe_tx = swap.a_lock_refund_swipe_tx
        self.assertEqual(
            self.publishedTx(ci_a.getTxid(swipe_tx), swap.coin_from), swipe_tx
        )

    def test_swipe_only_with_lock_b_spares_a_refund_the_glue_locked_nothing_for(self):
        self.server.swipe_only_with_lock_b = True
        swap = self.swipeAtLockTime2(lock_remaining=3600)
        self.assertIsNone(swap.b_lock_tx_id)
        self.assertIsNone(swap.a_lock_refund_swipe_tx)
        self.assertEqual(self.sc.actions, [])
        self.assertFalse(swap.in_progress)
        self.assertEqual(self.clientCounter("num_failed_refunded"), 1)

    def test_swipe_only_with_lock_b_still_swipes_with_lock_b_sent(self):
        self.server.swipe_only_with_lock_b = True
        swap = self.swipeAtLockTime2(lock_remaining=24 * 60 * 60)
        self.assertIsNotNone(swap.b_lock_tx_id)
        ci_a = self.sc.ci(swap.coin_from)
        swipe_tx = swap.a_lock_refund_swipe_tx
        self.assertEqual(
            self.publishedTx(ci_a.getTxid(swipe_tx), swap.coin_from), swipe_tx
        )

    def watchLockA(self, swap):
        wt = SimpleNamespace(
            bid_id=swap.bid_id,
            coin_type=swap.coin_from,
            txid_hex=swap.a_lock_tx_id.hex(),
            tx_type=TxTypes.XMR_SWAP_A_LOCK,
        )
        self.sc.coin_clients = {
            coin: {"connection_type": "rpc", "coin": coin, "watched_transactions": []}
            for coin in (swap.coin_from, swap.coin_to)
        }
        self.sc.coin_clients[swap.coin_from]["watched_transactions"].append(wt)
        return wt

    def test_a_follower_locks_b_once_lock_a_has_blocks_confirmed(self):
        swap = self.followedLockA(24 * 60 * 60, confirmed=False)
        ci_a = self.sc.ci(swap.coin_from)
        ci_a.blocks_confirmed = 3
        self.assertEqual(ci_a.depth_spendable(), 0)
        wt = self.watchLockA(swap)

        self.server.processFoundTransaction(wt, "aa" * 32, 100, 101)
        self.assertEqual(self.lockATxState(swap), TxStates.TX_IN_CHAIN)
        header_reads = []
        ci_a.getBlockHeader = lambda block_hash: header_reads.append(block_hash) or {
            "confirmations": 2
        }
        self.server.checkWatchedTransactions()
        self.assertIsNone(self.offers()[0].b_lock_tx_id)
        self.assertEqual(self.sc.actions, [])
        self.server.checkWatchedTransactions()
        self.assertEqual(len(header_reads), 1)

        self.sc.tip_height += 1
        self.server.processFoundTransaction(wt, "aa" * 32, 100, 102)
        self.assertEqual(self.lockATxState(swap), TxStates.TX_CONFIRMED)
        ci_a.getBlockHeader = lambda block_hash: {"confirmations": 3}
        between = []
        with mock.patch.object(
            self.server,
            "betweenSwapWork",
            lambda: between.append(self.offers()[0].b_lock_tx_id),
        ):
            self.server.checkWatchedTransactions()
        self.assertIsNotNone(self.offers()[0].b_lock_tx_id)
        self.assertEqual(between, [self.offers()[0].b_lock_tx_id])

    def test_a_refused_lock_b_check_queues_a_retry_and_the_pass_goes_on(self):
        swap = self.followedLockA(24 * 60 * 60, confirmed=False)
        ci_a = self.sc.ci(swap.coin_from)
        ci_a.blocks_confirmed = 3
        wt = self.watchLockA(swap)
        self.server.processFoundTransaction(wt, "aa" * 32, 100, 101)
        self.sc.tip_height += 1
        self.server.processFoundTransaction(wt, "aa" * 32, 100, 102)
        ci_a.getBlockHeader = lambda block_hash: {"confirmations": 3}

        def refused(*args, **kwargs):
            raise TemporaryError("not at the tip")

        self.sc.ci(swap.coin_to).findTxB = refused
        self.server.checkWatchedTransactions()
        self.assertIsNone(self.offers()[0].b_lock_tx_id)
        self.assertEqual(
            self.sc.actions.count((ActionTypes.SEND_GS_SWAP_LOCK_TX_B, swap.bid_id)), 1
        )

    def test_a_signed_swap_has_its_lock_tx_b_watched(self):
        self.sendAccept(self.leader.accept(self.offered()))
        swap = self.offers()[0]
        watched = []
        self.sc.ci(swap.coin_to).watchLockTxB = lambda *args: watched.append(args)
        self.deliver(self.leader.sign(swap), MessageTypes.GLUE_SWAP_SIGN, swap.bid_id)
        swap = self.offers()[0]
        self.assertEqual(watched, [(swap.vkbv, swap.pkbs, swap.chain_b_height_start)])

    def test_a_replaced_best_block_finds_lock_as_block_gone(self):
        swap = self.followedLockA(24 * 60 * 60, confirmed=False)
        ci_a = self.sc.ci(swap.coin_from)
        ci_a.blocks_confirmed = 3
        wt = self.watchLockA(swap)
        self.server.processFoundTransaction(wt, "aa" * 32, 100, 101)
        lock_a = self.txRow(swap.bid_id, TxTypes.XMR_SWAP_A_LOCK)
        self.assertEqual(
            (lock_a.block_height, lock_a.block_time), (100, self.sc.blockTime(100))
        )
        headers = {"aa" * 32: {"confirmations": 1, "height": 100}}
        best = ["01" * 32]
        rpc = ci_a.rpc
        ci_a.rpc = lambda method, params=[]: (
            dict(headers[params[0]])
            if method == "getblockheader"
            else best[0] if method == "getbestblockhash" else rpc(method, params)
        )
        self.server.checkWatchedTransactions()
        self.assertEqual(wt.block_hash, bytes.fromhex("aa" * 32))

        headers["aa" * 32] = {
            "confirmations": -1,
            "height": 100,
            "previousblockhash": "bb" * 32,
        }
        headers["bb" * 32] = {
            "confirmations": 2,
            "height": 99,
            "previousblockhash": "cc" * 32,
        }
        best[0] = "02" * 32
        self.server.checkWatchedTransactions()
        self.assertIsNone(wt.block_hash)
        self.assertEqual(self.lockATxState(swap), TxStates.TX_NONE)
        lock_a = self.txRow(swap.bid_id, TxTypes.XMR_SWAP_A_LOCK)
        self.assertEqual((lock_a.block_height, lock_a.block_time), (None, None))

    def lockATxState(self, swap) -> int:
        cursor = self.sc.openDB()
        try:
            return cursor.execute(
                "SELECT state FROM transactions WHERE txid = :txid",
                {"txid": swap.a_lock_tx_id},
            ).fetchone()[0]
        finally:
            self.sc.closeDB(cursor)

    def signAck(self) -> tuple:
        msg_type, payload = self.leader.decrypt(self.sent()[-1])
        self.assertEqual(msg_type, MessageTypes.GLUE_ACK)
        ack = Ack(init_all=False)
        ack.from_bytes(payload)
        return ack.message_id, ack.code, ack.error_code

    def lockARow(self, swap) -> SwapTx | None:
        cursor = self.sc.openDB()
        try:
            return self.sc.queryOne(
                SwapTx,
                cursor,
                {"bid_id": swap.bid_id, "tx_type": TxTypes.XMR_SWAP_A_LOCK},
            )
        finally:
            self.sc.closeDB(cursor)

    def test_a_sign_whose_height_read_fails_can_be_resent(self):
        self.sendAccept(self.leader.accept(self.offered()))
        swap = self.offers()[0]
        ci_b = self.sc.ci(swap.coin_to)
        with mock.patch.object(ci_b, "getChainHeight", side_effect=node_down):
            self.deliver(
                self.leader.sign(swap), MessageTypes.GLUE_SWAP_SIGN, swap.bid_id
            )
        self.assertFalse(self.offers()[0].in_progress)
        self.assertIsNone(self.lockARow(swap))

        self.deliver(self.leader.sign(swap), MessageTypes.GLUE_SWAP_SIGN, swap.bid_id)
        self.assertTrue(self.offers()[0].in_progress)
        self.assertIsNotNone(self.lockARow(swap))
        self.assertEqual(self.signAck(), (swap.bid_id, AckCodes.RECEIVED, 0))

    def test_a_sign_whose_chain_a_read_fails_leaves_nothing_and_can_be_resent(self):
        self.sendAccept(self.leader.accept(self.offered()))
        swap = self.offers()[0]
        with mock.patch.object(
            self.sc, "setLastHeightCheckedStart", side_effect=node_down
        ):
            self.deliver(
                self.leader.sign(swap), MessageTypes.GLUE_SWAP_SIGN, swap.bid_id
            )
        self.assertFalse(self.offers()[0].in_progress)
        self.assertIsNone(self.lockARow(swap))
        self.assertNotIn(swap.bid_id, self.server.swaps_in_progress)

        self.deliver(self.leader.sign(swap), MessageTypes.GLUE_SWAP_SIGN, swap.bid_id)
        self.assertTrue(self.offers()[0].in_progress)
        self.assertIsNotNone(self.lockARow(swap))
        self.assertEqual(self.signAck(), (swap.bid_id, AckCodes.RECEIVED, 0))

    def test_a_sign_for_an_abandoned_swap_is_refused(self):
        self.sendAccept(self.leader.accept(self.offered()))
        swap = self.offers()[0]
        self.deliver(self.leader.sign(swap), MessageTypes.GLUE_SWAP_SIGN, swap.bid_id)
        cursor = self.sc.openDB()
        try:
            signed = self.sc.queryOne(GlueSwapOffer, cursor, {"bid_id": swap.bid_id})
            self.server.abandonSwap(signed, cursor)
        finally:
            self.sc.closeDB(cursor)

        self.deliver(self.leader.sign(swap), MessageTypes.GLUE_SWAP_SIGN, swap.bid_id)
        [abandoned] = self.offers()
        self.assertEqual(
            (abandoned.in_progress, abandoned.state), (0, BidStates.BID_ABANDONED)
        )
        self.assertNotIn(swap.bid_id, self.server.swaps_in_progress)
        self.assertEqual(
            self.signAck(),
            (swap.bid_id, AckCodes.REJECTED, RejectCodes.OFFER_EXPIRED),
        )

    def test_an_expired_sign_is_rejected(self):
        self.sendAccept(self.leader.accept(self.offered()))
        swap = self.offers()[0]
        self.sc.now = swap.expire_at
        self.deliver(self.leader.sign(swap), MessageTypes.GLUE_SWAP_SIGN, swap.bid_id)
        self.assertFalse(self.offers()[0].in_progress)
        self.assertIsNone(self.lockARow(swap))
        self.assertEqual(
            self.signAck(),
            (swap.bid_id, AckCodes.REJECTED, RejectCodes.OFFER_EXPIRED),
        )

    def test_a_swiped_leader_refuses_a_keyshare_that_is_not_kbsf(self):
        swap, swipe_txid = self.swipedLeader()
        self.sendMercy(swap, swipe_txid, hashlib.sha256(b"not kbsf").digest())
        row = self.offers()[0]
        self.assertEqual(row.state, BidStates.XMR_SWAP_FAILED_SWIPED_MERCY_UNUSED)
        self.assertFalse(row.in_progress)
        self.assertEqual(self.sc.actions, [])
        self.assertEqual(self.clientCounter("num_failed_swiped_loss"), 1)

    def test_a_swiped_leader_stops_waiting_for_mercy(self):
        swap, _ = self.swipedLeader()
        ci_a = self.sc.ci(Coins.BTC)
        ci_a.getChainHeight = lambda: 600 + 99
        self.runAction(self.server.watchSwapMercyTx, swap.bid_id)
        self.assertEqual(
            self.sc.actions, [(ActionTypes.WATCH_GS_MERCY_TX, swap.bid_id)]
        )
        self.assertTrue(self.offers()[0].in_progress)

        ci_a.getChainHeight = lambda: 600 + 100
        self.runAction(self.server.watchSwapMercyTx, swap.bid_id)
        self.assertEqual(self.sc.actions, [])
        self.assertFalse(self.offers()[0].in_progress)
        self.assertIn((EventLogTypes.MERCY_TX_NOT_FOUND, swap.bid_id), self.sc.events)
        self.assertEqual(self.clientCounter("num_failed_swiped_loss"), 1)

    def test_a_swiped_leader_finds_lock_b_for_the_mercy_keyshare(self):
        swap, swipe_txid = self.swipedLeader(lock_b_found=False)
        self.assertIsNone(swap.b_lock_tx_id)
        self.assertEqual(swap.state, BidStates.XMR_SWAP_FAILED_SWIPED)
        self.assertTrue(swap.in_progress)
        self.assertEqual(
            self.sc.actions, [(ActionTypes.WATCH_GS_MERCY_TX, swap.bid_id)]
        )

        self.publishLockB(0)
        self.sendMercy(swap, swipe_txid, self.leader.kbs)
        (spend,) = self.redeemLockB(swap.bid_id)
        self.assertEqual(
            [(txin.prevout.hash, txin.prevout.n) for txin in spend.vin],
            [(int(self.lock_tx_b_id, 16), 0)],
        )
        row = self.offers()[0]
        self.assertEqual(row.state, BidStates.XMR_SWAP_FAILED_SWIPED_USED_MERCY)
        self.assertFalse(row.in_progress)
        self.assertEqual(self.clientCounter("num_failed_swiped_mercy"), 1)
        self.assertEqual(self.clientCounter("num_failed_swiped_loss"), 0)

    def test_a_swiped_leader_stops_waiting_for_a_mercy_lock_b(self):
        swap, swipe_txid = self.swipedLeader(lock_b_found=False)
        self.sendMercy(swap, swipe_txid, self.leader.kbs)
        self.assertEqual(
            self.offers()[0].state, BidStates.XMR_SWAP_FAILED_SWIPED_USING_MERCY
        )
        ci_a = self.sc.ci(Coins.BTC)
        ci_a.getChainHeight = lambda: 600 + 99
        self.runAction(self.server.redeemSwapCoinBLockTx, swap.bid_id)
        self.assertEqual(
            self.sc.actions, [(ActionTypes.REDEEM_GS_SWAP_LOCK_TX_B, swap.bid_id)]
        )
        self.assertTrue(self.offers()[0].in_progress)

        ci_a.getChainHeight = lambda: 600 + 100
        self.runAction(self.server.redeemSwapCoinBLockTx, swap.bid_id)
        self.assertEqual(self.sc.actions, [])
        self.assertNotIn(self.leader.coin_from, [coin for coin, _ in self.sc.published])
        row = self.offers()[0]
        self.assertEqual(row.state, BidStates.XMR_SWAP_FAILED_SWIPED_MERCY_UNUSED)
        self.assertFalse(row.in_progress)
        self.assertIn((EventLogTypes.MERCY_TX_UNUSABLE, swap.bid_id), self.sc.events)
        self.assertEqual(self.clientCounter("num_failed_swiped_loss"), 1)
        self.assertEqual(self.clientCounter("num_failed_swiped_mercy"), 0)

    def test_unsigned_led_setup_is_unlocked_at_expiry(self):
        swap, setup, accept = self.leadingSetup()
        self.server.expireUnsignedSetups(swap.expire_at - 1)
        self.assertNotEqual(self.sc.wallet_locked, set())

        self.server.expireUnsignedSetups(swap.expire_at)
        self.assertEqual(self.sc.wallet_locked, set())
        self.assertEqual(self.offers()[0].state, BidStates.BID_ABANDONED)
        self.server.expireUnsignedSetups(swap.expire_at + 1)

    def test_signed_or_followed_setups_are_not_unlocked_at_expiry(self):
        swap, setup, accept = self.leadingSetup()
        self.deliver(
            self.leader.followSign(swap), MessageTypes.GLUE_SWAP_SIGN, swap.bid_id
        )
        self.server.expireUnsignedSetups(swap.expire_at)
        self.assertNotEqual(self.sc.wallet_locked, set())
        self.assertIsNone(self.offers()[0].state)

        self.sc.is_reverse_ads_bid = lambda coin_from, coin_to: False
        other = Leader(self.sc, b"leader two")
        client = self.connect(other)
        other_request = other.request()
        other_request_id = hashlib.sha256(b"request two").digest()[:28]
        client["liteclient"].message_queue.append(
            (MessageTypes.GLUE_SWAP_REQUEST, other_request_id, other_request, None)
        )
        self.server.drainClientQueue(client)
        other_offer_id = self.glueOffers(other_request_id)[0].offer_id
        accept_msg = other.accept(other_offer_id)
        client["liteclient"].message_queue.append(
            (
                MessageTypes.GLUE_PRIVATE_ACCEPT,
                hashlib.sha256(accept_msg.to_bytes()).digest()[:28],
                accept_msg,
                None,
            )
        )
        self.server.drainClientQueue(client)
        followed = [row for row in self.offers() if row.was_sent]
        self.assertEqual(len(followed), 1)
        self.server.expireUnsignedSetups(followed[0].expire_at)
        self.assertIsNone([row for row in self.offers() if row.was_sent][0].state)

    def test_a_refused_leading_setup_unlocks_lock_a(self):
        swap, setup, accept = self.leadingSetup()
        self.assertNotEqual(self.sc.wallet_locked, set())
        self.refuseSetup(swap.bid_id, hashlib.sha256(b"ack").digest()[:28])
        self.assertIsNone(self.glueOffers()[0].accepted_at)
        self.assertEqual(self.sc.wallet_locked, set())
        self.assertEqual(self.offers()[0].state, BidStates.BID_ABANDONED)
        self.server.expireUnsignedSetups(swap.expire_at)
        self.assertEqual(self.offers()[0].state, BidStates.BID_ABANDONED)

    def poolBids(self, tx_type) -> list:
        cursor = self.sc.openDB()
        try:
            return [
                row[0]
                for row in cursor.execute(
                    "SELECT bid_id FROM addresspool WHERE tx_type = :tx_type"
                    " ORDER BY addr_id",
                    {"tx_type": int(tx_type)},
                )
            ]
        finally:
            self.sc.closeDB(cursor, commit=False)

    def deactivate(self, swap, outcome: str) -> None:
        cursor = self.sc.openDB()
        try:
            self.server.deactivateSwap(swap, outcome, cursor)
        finally:
            self.sc.closeDB(cursor)

    def test_unsigned_followed_setups_return_their_addresses_at_expiry(self):
        self.sendAccept(self.leader.accept(self.offered()))
        first = self.offers()[0]
        self.refuseSetup(first.bid_id, hashlib.sha256(b"ack").digest()[:28])
        self.sc.now += 10
        self.sendAccept(self.leader.accept(self.glueOffers()[0].offer_id))
        (second,) = [row for row in self.offers() if row.bid_id != first.bid_id]
        bids = [first.bid_id, second.bid_id]
        self.assertEqual(self.poolBids(TxTypes.XMR_SWAP_A_LOCK), bids)

        self.server.expireRequests(first.expire_at - 1)
        self.assertEqual(self.poolBids(TxTypes.XMR_SWAP_A_LOCK), bids)
        self.server.expireRequests(first.expire_at)
        self.assertEqual(self.poolBids(TxTypes.XMR_SWAP_A_LOCK), [None, second.bid_id])
        self.server.expireRequests(second.expire_at)
        self.assertEqual(self.poolBids(TxTypes.XMR_SWAP_A_LOCK), [None, None])

    def test_an_unsigned_led_setup_returns_its_refund_address_at_expiry(self):
        swap, setup, accept = self.leadingSetup()
        self.assertEqual(self.poolBids(TxTypes.XMR_SWAP_A_LOCK_REFUND), [swap.bid_id])
        self.server.expireRequests(swap.expire_at - 1)
        self.assertEqual(self.poolBids(TxTypes.XMR_SWAP_A_LOCK_REFUND), [swap.bid_id])
        self.server.expireRequests(swap.expire_at)
        self.assertEqual(self.poolBids(TxTypes.XMR_SWAP_A_LOCK_REFUND), [None])

    def test_a_completed_led_swap_returns_its_refund_address(self):
        swap = self.releasedSwap()
        spend_tx = self.appSpendsLockA(swap)
        self.server.processLockTxASpend(
            swap.bid_id,
            self.sc.ci(Coins.BTC).getTxid(spend_tx).hex(),
            spend_tx.hex(),
            self.sc.tip_height,
        )
        self.assertEqual(self.poolBids(TxTypes.XMR_SWAP_A_LOCK_REFUND), [swap.bid_id])
        self.assertIsNone(self.offers()[0].outcome)
        self.redeemLockB(swap.bid_id)
        self.assertFalse(self.offers()[0].in_progress)
        self.assertEqual(self.offers()[0].outcome, GlueSwapOutcomes.COMPLETED)
        self.assertEqual(self.poolBids(TxTypes.XMR_SWAP_A_LOCK_REFUND), [None])
        self.assertEqual(self.poolBids(TxTypes.XMR_SWAP_B_LOCK_SPEND), [swap.bid_id])

    def test_a_led_swap_keeps_its_refund_address_once_lock_a_is_sent(self):
        swap = self.readyToRelease()
        self.deactivate(swap, "num_failed_refunded")
        self.server.expireRequests(swap.expire_at)
        self.assertEqual(self.poolBids(TxTypes.XMR_SWAP_A_LOCK_REFUND), [swap.bid_id])

    def test_a_followed_swap_keeps_dest_af_once_lock_a_is_seen(self):
        swap = self.followedLockA(24 * 60 * 60)
        self.server.setTxState(swap.a_lock_tx_id, TxStates.TX_CONFIRMED, None)
        self.deactivate(swap, "num_successful_swaps")
        self.server.expireRequests(swap.expire_at)
        self.assertEqual(self.poolBids(TxTypes.XMR_SWAP_A_LOCK), [swap.bid_id])

    def test_a_follower_locks_b_with_lock_time_1_to_spare(self):
        swap = self.followedLockA(lock_remaining=24 * 60 * 60)
        self.assertIsNotNone(self.offers()[0].b_lock_tx_id)
        self.assertNotIn(
            (EventLogTypes.LOCK_TX_B_ABANDONED_LOCK_CLOSE, swap.bid_id), self.sc.events
        )

    def test_a_follower_does_not_lock_b_too_close_to_lock_time_1(self):
        swap = self.followedLockA(lock_remaining=3600)
        self.assertIsNone(self.offers()[0].b_lock_tx_id)
        self.runAction(self.server.sendSwapCoinBLockTx, swap.bid_id)
        self.assertIsNone(self.offers()[0].b_lock_tx_id)
        self.assertEqual(
            self.sc.events.count(
                (EventLogTypes.LOCK_TX_B_ABANDONED_LOCK_CLOSE, swap.bid_id)
            ),
            1,
        )

    def test_a_follower_locks_b_only_on_an_unspent_lock_a(self):
        swap = self.followedLockA(lock_remaining=24 * 60 * 60, lock_a_unspent=False)
        self.assertIsNone(self.offers()[0].b_lock_tx_id)
        self.assertIn(
            (ActionTypes.SEND_GS_SWAP_LOCK_TX_B, swap.bid_id), self.sc.actions
        )
        self.assertNotIn(
            (EventLogTypes.LOCK_TX_B_ABANDONED_LOCK_CLOSE, swap.bid_id), self.sc.events
        )

        self.lock_outputs[swap.a_lock_tx_id] = {"block_height": 400, "block_time": NOW}
        self.sc.ci(swap.coin_from).getChainMedianTime = lambda: None
        self.runAction(self.server.sendSwapCoinBLockTx, swap.bid_id)
        self.assertIsNotNone(self.offers()[0].b_lock_tx_id)

    def test_a_followed_swap_returns_dest_af_while_lock_a_is_unseen(self):
        self.sendAccept(self.leader.accept(self.offered()))
        swap = self.offers()[0]
        self.deliver(self.leader.sign(swap), MessageTypes.GLUE_SWAP_SIGN, swap.bid_id)
        self.assertTrue(self.offers()[0].in_progress)
        self.deactivate(self.offers()[0], "num_failed_error")
        self.assertEqual(self.poolBids(TxTypes.XMR_SWAP_A_LOCK), [None])

    def test_a_network_revoke_reaches_only_live_requests(self):
        self.offered()
        request = self.requests()[0]
        network_offer_id = hashlib.sha256(b"network offer").digest()[:28]
        bridged_offer_id = hashlib.sha256(b"bridged offer").digest()[:28]
        cursor = self.sc.openDB()
        try:
            self.sc.add(
                GlueOffer(
                    offer_id=bridged_offer_id,
                    kind=OfferKinds.BRIDGED,
                    request_id=self.request_id,
                    client_pkh=request.client_pkh,
                    bsx_offer_id=network_offer_id,
                    expire_at=request.expire_at,
                ),
                cursor,
            )
        finally:
            self.sc.closeDB(cursor)

        def revokes() -> list:
            self.sent().clear()
            self.server.revokeBridgedOffers(network_offer_id)
            return [self.leader.decrypt(data) for data in self.sent()]

        sent = revokes()
        self.assertEqual(len(sent), 1)
        msg_type, payload = sent[0]
        self.assertEqual(msg_type, MessageTypes.GLUE_BRIDGED_OFFER_REVOKE)
        revoke = BridgedOfferRevoke(init_all=False)
        revoke.from_bytes(payload)
        self.assertEqual(revoke.bridged_offer_id, bridged_offer_id)

        request.setState(SwapRequestStates.REVOKED)
        cursor = self.sc.openDB()
        try:
            self.sc.updateDB(request, cursor, ["request_id"])
        finally:
            self.sc.closeDB(cursor)
        self.assertEqual(revokes(), [])

    def assertPrunedWithItsOffers(self, state: SwapRequestStates) -> None:
        self.offered()
        self.server.pruneRows(self.sc.now)
        self.assertEqual(len(self.glueOffers()), 1)

        request = self.requests()[0]
        self.assertNotEqual(request_outpoints(self.sc, request.request_id), set())
        request.setState(state)
        cursor = self.sc.openDB()
        try:
            self.sc.updateDB(request, cursor, ["request_id"])
        finally:
            self.sc.closeDB(cursor)
        self.server.pruneRows(
            request.expire_at + self.server.prune_retention_seconds + 1
        )
        self.assertEqual(self.requests(), [])
        self.assertEqual(self.glueOffers(), [])
        self.assertEqual(request_outpoints(self.sc, request.request_id), set())

    def rows(self, cls) -> list:
        cursor = self.sc.openDB()
        try:
            return list(self.sc.query(cls, cursor, {}))
        finally:
            self.sc.closeDB(cursor, commit=False)

    def expiredRequestWithOffer(self, accepted_at: int):
        offer_id = self.offered()
        request = self.requests()[0]
        request.setState(SwapRequestStates.EXPIRED)
        cursor = self.sc.openDB()
        try:
            self.sc.updateDB(request, cursor, ["request_id"])
            offer = self.sc.queryOne(GlueOffer, cursor, {"offer_id": offer_id})
            offer.accepted_at = accepted_at
            self.sc.updateDB(offer, cursor, ["offer_id"], ["accepted_at"])
        finally:
            self.sc.closeDB(cursor)
        return request, offer

    def endedPrivateSwap(
        self, ended_at: int, state: int = BidStates.SWAP_COMPLETED
    ) -> GlueSwapOffer:
        request, offer = self.expiredRequestWithOffer(ended_at - 600)
        swap = GlueSwapOffer()
        swap.bid_id = hashlib.sha256(b"ended swap").digest()[:28]
        swap.request_id = request.request_id
        swap.in_progress = 0
        swap.setState(state, ended_at)
        swap.ended_at = ended_at
        offer.swap_id = swap.bid_id
        cursor = self.sc.openDB()
        try:
            self.sc.add(swap, cursor)
            self.sc.updateDB(offer, cursor, ["offer_id"], ["swap_id"])
        finally:
            self.sc.closeDB(cursor)
        return swap

    def test_an_ended_private_swap_goes_with_its_request_after_the_retention(self):
        day = 24 * 60 * 60
        self.assertEqual(self.server.swap_retention_days, 30)
        self.assertFalse(self.server.keep_swap_history)
        swap = self.endedPrivateSwap(NOW)
        self.server.pruneRows(NOW + 30 * day)
        self.assertEqual(len(self.requests()), 1)
        self.assertEqual(len(self.rows(GlueSwapOffer)), 1)
        self.server.pruneRows(NOW + 30 * day + 1)
        self.assertEqual(self.requests(), [])
        self.assertEqual(self.glueOffers(), [])
        self.assertEqual(request_outpoints(self.sc, swap.request_id), set())
        self.assertEqual(self.rows(GlueSwapOffer), [])
        self.assertEqual(self.rows(GlueSwapHistory), [])

    def test_an_errored_private_swap_is_never_pruned(self):
        self.endedPrivateSwap(NOW, BidStates.BID_ERROR)
        self.server.pruneRows(NOW + 1000 * 24 * 60 * 60)
        self.assertEqual(len(self.rows(GlueSwapOffer)), 1)
        self.assertEqual(len(self.requests()), 1)
        self.assertEqual(len(self.glueOffers()), 1)

    def test_a_kept_history_row_holds_the_terms_and_nothing_of_the_client(self):
        self.server.keep_swap_history = True
        swap = self.endedPrivateSwap(NOW)
        offer = self.glueOffers()[0]
        self.server.pruneRows(NOW + 31 * 24 * 60 * 60)
        self.assertEqual(self.rows(GlueSwapOffer), [])
        [row] = self.rows(GlueSwapHistory)
        self.assertEqual(
            (row.swap_id, row.request_id, row.kind),
            (swap.bid_id, swap.request_id, SwapHistoryKinds.PRIVATE),
        )
        self.assertEqual(
            (row.coin_from, row.coin_to, row.amount_from, row.amount_to),
            (offer.coin_from, offer.coin_to, offer.amount_from, offer.amount_to),
        )
        self.assertEqual(
            (row.started_at, row.ended_at, row.outcome),
            (NOW - 600, NOW, BidStates.SWAP_COMPLETED),
        )
        cursor = self.sc.openDB()
        try:
            columns = {
                c[1] for c in cursor.execute("PRAGMA table_info(glue_swap_history)")
            }
        finally:
            self.sc.closeDB(cursor, commit=False)
        self.assertEqual(
            columns,
            {
                "swap_id",
                "request_id",
                "kind",
                "coin_from",
                "coin_to",
                "amount_from",
                "amount_to",
                "started_at",
                "ended_at",
                "outcome",
            },
        )

    def test_each_history_row_holds_its_own_swaps_terms(self):
        self.server.keep_swap_history = True
        first = self.endedPrivateSwap(NOW)
        second = GlueSwapOffer()
        second.bid_id = hashlib.sha256(b"second ended swap").digest()[:28]
        second.request_id = first.request_id
        second.in_progress = 0
        second.setState(BidStates.SWAP_COMPLETED, NOW)
        second.ended_at = NOW
        cursor = self.sc.openDB()
        try:
            other = self.sc.queryOne(GlueOffer, cursor, {"swap_id": first.bid_id})
            other.offer_id = hashlib.sha256(b"second accepted offer").digest()[:28]
            other.amount_from += 1
            other.amount_to += 2
            other.swap_id = second.bid_id
            self.sc.add(other, cursor)
            self.sc.add(second, cursor)
        finally:
            self.sc.closeDB(cursor)
        terms = {o.swap_id: (o.amount_from, o.amount_to) for o in self.glueOffers()}
        self.server.pruneRows(NOW + 31 * 24 * 60 * 60)
        rows = self.rows(GlueSwapHistory)
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertEqual((row.amount_from, row.amount_to), terms[row.swap_id])

    def test_a_bridged_history_row_holds_its_bids_offer_terms(self):
        self.server.keep_swap_history = True
        request, offer = self.expiredRequestWithOffer(NOW - 600)
        bid_id = hashlib.sha256(b"bridged history bid").digest()[:28]
        bid = Bid(bid_id=bid_id, state=int(BidStates.SWAP_COMPLETED))
        bid.state_time = NOW
        cursor = self.sc.openDB()
        try:
            bridged = self.sc.queryOne(GlueOffer, cursor, {"offer_id": offer.offer_id})
            bridged.offer_id = hashlib.sha256(b"bridged offer").digest()[:28]
            bridged.amount_from += 3
            bridged.amount_to += 4
            bridged.bid_id = bid_id
            self.sc.add(bridged, cursor)
            self.sc.add(bid, cursor)
            self.sc.add(
                GlueSwapBridge(
                    request_id=request.request_id,
                    offer_id=bridged.offer_id,
                    bid_id=bid_id,
                    swap_id=bid_id,
                    state=SwapBridgeStates.SIGNED,
                    state_time=NOW,
                ),
                cursor,
            )
        finally:
            self.sc.closeDB(cursor)
        self.server.pruneRows(NOW + 31 * 24 * 60 * 60 + 1)
        [row] = self.rows(GlueSwapHistory)
        self.assertEqual((row.kind, row.swap_id), (SwapHistoryKinds.BRIDGED, bid_id))
        self.assertEqual(
            (row.amount_from, row.amount_to),
            (bridged.amount_from, bridged.amount_to),
        )

    def test_a_bridged_swap_keeps_its_request_until_it_ends(self):
        day = 24 * 60 * 60
        request, offer = self.expiredRequestWithOffer(NOW)
        bid_id = hashlib.sha256(b"bridged swap bid").digest()[:28]
        bid = Bid(bid_id=bid_id, state=int(BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED))
        bid.state_time = NOW
        cursor = self.sc.openDB()
        try:
            self.sc.add(bid, cursor)
            self.sc.add(
                GlueSwapBridge(
                    request_id=request.request_id,
                    offer_id=offer.offer_id,
                    bid_id=bid_id,
                    swap_id=bid_id,
                    state=SwapBridgeStates.SIGNED,
                    state_time=NOW,
                ),
                cursor,
            )
        finally:
            self.sc.closeDB(cursor)
        self.server.pruneRows(
            request.expire_at + self.server.prune_retention_seconds + 1
        )
        self.assertEqual(len(self.requests()), 1)
        self.assertEqual(len(self.rows(GlueSwapBridge)), 1)

        # No SwapEnded from the app: the glue's own bid ending counts
        bid.state = int(BidStates.SWAP_COMPLETED)
        bid.state_time = NOW + day
        cursor = self.sc.openDB()
        try:
            self.sc.updateDB(bid, cursor, ["bid_id"], ["state", "state_time"])
        finally:
            self.sc.closeDB(cursor)
        self.server.pruneRows(NOW + 31 * day)
        self.assertEqual(len(self.rows(GlueSwapBridge)), 1)
        self.server.pruneRows(NOW + 31 * day + 1)
        self.assertEqual(self.rows(GlueSwapBridge), [])
        self.assertEqual(self.requests(), [])
        self.assertEqual(self.glueOffers(), [])

    def test_a_bridge_the_app_ended_goes_after_the_retention(self):
        day = 24 * 60 * 60
        request, offer = self.expiredRequestWithOffer(NOW)
        bid_id = hashlib.sha256(b"app ended bridge").digest()[:28]
        bid = Bid(bid_id=bid_id, state=int(BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED))
        bid.state_time = NOW
        swap_bridge = GlueSwapBridge(
            request_id=request.request_id,
            offer_id=offer.offer_id,
            bid_id=bid_id,
            swap_id=bid_id,
        )
        swap_bridge.setState(SwapBridgeStates.SIGNED, NOW)
        cursor = self.sc.openDB()
        try:
            self.sc.add(bid, cursor)
            self.sc.add(swap_bridge, cursor)
        finally:
            self.sc.closeDB(cursor)
        self.client["liteclient"].client_protocol_version = MBSX_PROTOCOL_VERSION
        self.sc.now = NOW + day
        ended = SwapEnded(init_all=False)
        ended.swap_id = bid_id
        ended.state = 1
        process_swap_ended(self.sc, self.server, bytes(28), ended, self.client)
        [ended_bridge] = self.rows(GlueSwapBridge)
        self.assertEqual(
            (ended_bridge.state, ended_bridge.state_time, ended_bridge.app_end_state),
            (SwapBridgeStates.ENDED, NOW + day, 1),
        )
        self.server.pruneRows(NOW + 31 * day)
        self.assertEqual(len(self.rows(GlueSwapBridge)), 1)
        self.server.pruneRows(NOW + 31 * day + 1)
        self.assertEqual(self.rows(GlueSwapBridge), [])
        self.assertEqual(self.requests(), [])

    def test_prune_takes_an_expired_request_and_its_offers(self):
        self.assertPrunedWithItsOffers(SwapRequestStates.EXPIRED)

    def test_prune_takes_a_revoked_request_and_its_offers(self):
        self.assertPrunedWithItsOffers(SwapRequestStates.REVOKED)

    def clientLastSeen(self, client_pubkey: bytes) -> int | None:
        cursor = self.sc.openDB()
        try:
            row = self.sc.queryOne(GlueClient, cursor, {"client_pubkey": client_pubkey})
        finally:
            self.sc.closeDB(cursor, commit=False)
        return None if row is None else row.last_seen_at

    def test_clients_not_seen_for_the_retention_period_are_pruned(self):
        day = 24 * 60 * 60
        gone, recent = bytes([2]) + bytes([7]) * 32, bytes([2]) + bytes([8]) * 32
        self.server.recordClient(gone, 1, None)
        self.sc.now += day
        self.server.recordClient(recent, 1, None)
        self.assertEqual(self.server.client_retention_days, 60)
        prune_at = NOW + 60 * day + 1
        self.server.pruneRows(prune_at)
        self.assertIsNone(self.clientLastSeen(gone))
        self.assertEqual(self.clientLastSeen(recent), NOW + day)
        self.assertEqual(self.clientLastSeen(self.leader.client_pubkey), prune_at)

    def test_a_connected_client_seen_within_a_day_keeps_its_time(self):
        self.server.pruneRows(NOW + 2 * 60 * 60)
        self.assertEqual(self.clientLastSeen(self.leader.client_pubkey), NOW)

    def test_a_zero_retention_keeps_every_client(self):
        gone = bytes([2]) + bytes([7]) * 32
        self.server.recordClient(gone, 1, None)
        self.server.client_retention_days = 0
        self.server.pruneRows(NOW + 1000 * 24 * 60 * 60)
        self.assertEqual(self.clientLastSeen(gone), NOW)

    def test_a_negative_retention_is_refused(self):
        self.sc.settings["glue_server"]["client_retention_days"] = -1
        with self.assertRaises(ValueError):
            GlueServer("127.0.0.1", 0, self.sc).server_close()

    def test_an_offers_estimate_says_what_the_mode_would_send(self):
        def counts(estimate):
            return (
                estimate.num_private,
                estimate.num_providers,
                estimate.num_bridged,
                estimate.num_below_minimum,
            )

        self.assertEqual(counts(self.askEstimate()), (1, 0, 0, 0))
        self.server._mode = GlueServerModes.BRIDGE
        self.sc.now += OFFERS_ESTIMATE_INTERVAL
        self.assertEqual(counts(self.askEstimate()), (0, 0, 0, 0))
        self.assertEqual(self.requests(), [])
        self.assertEqual(self.clientRequests(), 0)
        self.assertEqual(self.clientMisbehaving(), 0)

    def test_offers_estimates_are_rate_limited(self):
        self.assertIsNotNone(self.askEstimate())
        self.sc.now += OFFERS_ESTIMATE_INTERVAL - 1
        self.assertIsNone(self.askEstimate(wait_seconds=1))
        self.assertEqual(self.clientMisbehaving(), 10)
        self.sc.now += 1
        self.assertIsNotNone(self.askEstimate(wait_seconds=2))

    def test_an_early_offers_estimate_over_nostr_is_dropped_unscored(self):
        self.client["nostr"] = True
        self.assertIsNotNone(self.askEstimate())
        self.sc.now += OFFERS_ESTIMATE_INTERVAL - 1
        self.assertIsNone(self.askEstimate(wait_seconds=1))
        self.assertEqual(self.clientMisbehaving(), 0)
        self.sc.now += 1
        self.assertIsNotNone(self.askEstimate(wait_seconds=2))
        del self.client["nostr"]

    def test_a_malformed_offers_estimate_is_refused(self):
        for fields in (
            {"wait_seconds": MAX_ESTIMATE_WAIT_SECONDS + 1},
            {"coin_type_to": int(Coins.PART)},
            {"coin_type_to": int(Coins.LTC)},
            {"amount_from": 0},
            {"spend_all": 2},
        ):
            with self.subTest(fields):
                misbehaving = self.clientMisbehaving()
                self.sc.now += OFFERS_ESTIMATE_INTERVAL
                self.assertIsNone(self.askEstimate(**fields))
                self.assertEqual(self.clientMisbehaving(), misbehaving + 10)

    def test_unregistered_misbehaving_bans_the_address(self):
        client = {"id": 2, "handler": StubHandler(), "address": ("127.0.0.2", 2)}
        self.server.newClient(client, self.server)
        self.assertEqual(client["remote_addr"], "127.0.0.2")
        for _ in range(10):
            self.server.misbehaving(client, 10, "test")
        self.assertEqual(client["handler"].closed, b"misb")

        again = {"id": 3, "handler": StubHandler(), "address": ("127.0.0.2", 3)}
        self.server.newClient(again, self.server)
        self.assertEqual(again["handler"].closed, b"ban")
        self.assertFalse(again["handler"].keep_alive)
        self.assertEqual(self.clientMisbehaving(), 0)

    def test_connections_per_address_are_capped(self):
        self.server.max_connections_per_address = 2

        def connect(n: int, peer: str) -> dict:
            client = {"id": 10 + n, "handler": StubHandler(), "address": (peer, n)}
            self.server.clients.append(client)
            self.server.newClient(client, self.server)
            return client

        kept = [connect(n, "127.0.0.4") for n in range(2)]
        over = connect(2, "127.0.0.4")
        other = connect(3, "127.0.0.5")
        for client in kept + [other]:
            self.assertIsNone(client["handler"].closed)
        self.assertEqual(over["handler"].closed, b"busy")
        self.assertFalse(over["handler"].keep_alive)

    def test_real_ip_is_trusted_only_from_a_proxy(self):
        def connect_via(peer: str) -> dict:
            handler = StubHandler()
            handler.headers = {"x-real-ip": "203.0.113.5"}
            client = {"id": 2, "handler": handler, "address": (peer, 2)}
            self.server.newClient(client, self.server)
            return client

        self.assertEqual(connect_via("10.0.0.2")["remote_addr"], "10.0.0.2")
        self.server.trusted_proxies = {"10.0.0.2"}
        self.assertEqual(connect_via("10.0.0.2")["remote_addr"], "203.0.113.5")
        self.assertEqual(connect_via("10.0.0.3")["remote_addr"], "10.0.0.3")

    def test_client_misbehaving_decays_when_quiet(self):
        self.server.misbehaving(self.client, 20, "test")
        self.sc.now += self.server.ban_seconds
        self.server.misbehaving(self.client, 20, "test")
        self.assertEqual(self.clientMisbehaving(), 40)

        self.sc.now += self.server.ban_seconds + 1
        self.server.misbehaving(self.client, 20, "test")
        self.assertEqual(self.clientMisbehaving(), 20)

    def test_leader_key_equal_to_followers_is_refused(self):
        accept = self.leader.accept(self.offered())
        kbsf = self.serverKbsf()
        ci_to = self.sc.ci(Coins.BTC)
        accept.pubkey_b = ci_to.getPubkey(kbsf)
        accept.kbs_dleag = ci_to.signKeyProof(kbsf, PROOF_KBSL, accept.private_offer_id)
        self.assertAcceptRefused(accept, 0)

    def test_unknown_chain_b_curve_is_refused(self):
        self.sc.coin_interfaces[Coins.XMR] = Ed25519Stub()
        msg = self.leader.request()
        msg.coin_type_to = int(Coins.XMR)
        self.leader.prove(msg)
        self.deliver(msg)
        self.assertAcceptRefused(self.leader.accept(self.glueOffers()[0].offer_id), 10)

    def test_fuzz_request_decoder(self):
        """Random and mutated bytes decode or raise; they never hang."""
        rng = random.Random(1)
        valid = self.leader.request().to_bytes()
        for _ in range(FUZZ_ITERS):
            choice = rng.randrange(3)
            if choice == 0:
                data = rng.randbytes(rng.randrange(0, 600))
            elif choice == 1:
                data = valid[: rng.randrange(0, len(valid))]
            else:
                data = bytearray(valid)
                for _ in range(rng.randrange(1, 4)):
                    data[rng.randrange(len(data))] = rng.randrange(256)
                data = bytes(data)
            try:
                SwapRequest(init_all=False).from_bytes(data)
            except Exception:
                pass

    WELL_FORMED = {
        "pubkey_a": None,
        "pubkey_b": None,
        "kbs_dleag": PROOF_KBSL,
    }

    def wellFormed(self, field: str, rng, accept) -> bytes:
        """A valid key or proof, from a key the accept does not otherwise use."""
        ci_to = self.sc.ci(Coins.BTC)
        key = hashlib.sha256(rng.randbytes(32)).digest()
        if self.WELL_FORMED[field] is None:
            return ci_to.getPubkey(key)
        return ci_to.signKeyProof(key, self.WELL_FORMED[field], accept.private_offer_id)

    def bend(self, msg, field: str, rng) -> None:
        current = getattr(msg, field)
        if isinstance(current, int):
            setattr(
                msg, field, rng.choice([0, 1, -1, 2**31, 2**32, 2**63 - 1, 2**64 - 1])
            )
        elif field in self.WELL_FORMED and rng.randrange(2) == 0:
            setattr(msg, field, self.wellFormed(field, rng, msg))
        else:
            choice = rng.randrange(4)
            if choice == 0:
                setattr(msg, field, b"")
            elif choice == 1:
                setattr(msg, field, current[: rng.randrange(len(current) + 1)])
            elif choice == 2:
                setattr(msg, field, rng.randbytes(max(len(current), 1)))
            else:
                setattr(msg, field, current + rng.randbytes(rng.randrange(1, 40)))

    def test_fuzz_request_handler(self):
        """One field bent per delivery; no request alone becomes a swap."""
        rng = random.Random(2)
        fields = [
            "amount_from",
            "min_amount_to",
            "utxos",
            "expire_at",
            "coin_type_from",
            "coin_type_to",
        ]
        for i in range(FUZZ_ITERS):
            msg = self.leader.request()
            self.bend(msg, rng.choice(fields), rng)
            misbehaving_before = self.clientMisbehaving()
            request_id = hashlib.sha256(f"fuzz {i}".encode()).digest()[:28]
            self.deliver(msg, msg_id=request_id)

            self.assertEqual(self.client["liteclient"].message_queue, deque())
            self.assertGreaterEqual(self.clientMisbehaving(), misbehaving_before)
            self.assertEqual(self.offers(), [])

    def test_fuzz_accept_handler(self):
        """One field bent per accept; every swap set up keeps its invariants."""
        rng = random.Random(3)
        ci_to = self.sc.ci(Coins.BTC)
        fields = [
            "private_offer_id",
            "pubkey_a",
            "pubkey_b",
            "kbs_dleag",
            "kbv",
            "utxos",
            "change_script",
            "coin_to_dest",
        ]
        for i in range(FUZZ_ITERS):
            leader = Leader(self.sc, f"fuzz {i}".encode())
            request_id = hashlib.sha256(f"fuzz {i}".encode()).digest()[:28]
            self.deliver(leader.request(), msg_id=request_id)
            offer_id = self.glueOffers(request_id)[0].offer_id
            accept = leader.accept(offer_id)
            field = rng.choice(fields)
            self.bend(accept, field, rng)
            misbehaving_before = self.clientMisbehaving()
            self.sendAccept(accept)

            honest = getattr(accept, field) == getattr(leader.accept(offer_id), field)
            self.assertEqual(self.client["liteclient"].message_queue, deque())
            self.assertGreaterEqual(self.clientMisbehaving(), misbehaving_before)
            if honest:
                continue
            for swap in self.offers():
                self.assertEqual(
                    swap.pkbs,
                    ci_to.sumPubkeys(swap.pkbsl, swap.pkbsf),
                    f"a swap whose lock key is not its parts, after bending {field}",
                )
                self.assertEqual(
                    ci_to.verifyKeyProof(
                        swap.kbsl_dleag,
                        PROOF_KBSL,
                        self.glueOffers(swap.request_id)[0].offer_id,
                    ),
                    swap.pkbsl,
                    f"a swap on an unbound leader key, after bending {field}",
                )

    def sendUndrained(self, msg, msg_type: int) -> list:
        """Send msg as the leader's smsg without draining, returning what came back."""
        smsg = smsgEncrypt(
            self.leader.client_key,
            SERVER_PUBKEY,
            bytes((msg_type,)) + msg.to_bytes(),
            smsg_timestamp=self.sc.now,
            difficulty_target=0x2100FFFF,
            smsg_version=SMSG_VERSION_BOUND,
        )
        sent_before = len(self.sent())
        self.server.binaryMessageReceived(self.client, None, smsg)
        return self.sent()[sent_before:]

    def test_keepalive(self):
        self.assertEqual(
            self.sendUndrained(KeepAlive(init_all=False), MessageTypes.GLUE_KEEPALIVE),
            [],
        )

        # A glue restart forgets the app, which over Nostr still thinks it shook hands
        del self.client["liteclient"]
        self.client["nostr"] = True
        ack = Ack(message_id=bytes(28), code=0)
        for msg, msg_type in (
            (KeepAlive(init_all=False), MessageTypes.GLUE_KEEPALIVE),
            (ack, MessageTypes.GLUE_ACK),
        ):
            replies = self.sendUndrained(msg, msg_type)
            self.assertEqual(len(replies), 1)
            reply_type, payload = self.leader.decrypt(replies[0])
            self.assertEqual(reply_type, MessageTypes.GLUE_KEEPALIVE)
            reply = KeepAlive(init_all=False)
            reply.from_bytes(payload)
            self.assertEqual(reply.handshake_required, 1)
        self.assertNotIn("127.0.0.1", self.server._address_misbehaviour_scores)

        del self.client["nostr"]
        self.assertEqual(self.sendUndrained(ack, MessageTypes.GLUE_ACK), [])
        self.assertEqual(self.server._address_misbehaviour_scores["127.0.0.1"][0], 10)


class Ed25519Stub:
    """Enough of a chain-B interface for the curve check to be reached."""

    def curve_type(self):
        return Curves.ed25519

    def getPubkey(self, key: bytes) -> bytes:
        return hashlib.sha256(b"ed25519 pub " + key).digest()

    def get_fee_rate(self, conf_target: int = 2):
        return 0.0001, "test"

    def make_int(self, amount) -> int:
        return int(amount * 10**12)


if __name__ == "__main__":
    logging.basicConfig(level=logging.DEBUG)
    unittest.main()
