# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import json
import logging
import sqlite3
import threading
import unittest
from functools import partial
from types import SimpleNamespace
from unittest.mock import patch

from basicswap.contrib.test_framework.script import (
    CScript,
    LegacySignatureHash,
    OP_CHECKSIG,
    OP_DUP,
    OP_EQUALVERIFY,
    OP_HASH160,
    SIGHASH_ALL,
)
from basicswap.contrib.test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from basicswap import funds_proof
import basicswap.util_xmr as xmr_util
from basicswap.interface.bch.bch import BCHInterface
from basicswap.interface.btc.btc import BTCInterface
from basicswap.interface.btcb2.btcb2 import BTCB2Interface
from basicswap.interface.dash.dash import DASHInterface
from basicswap.interface.dcr.dcr import DCRInterface
from basicswap.interface.doge.doge import DOGEInterface
from basicswap.interface.pivx.pivx import PIVXInterface
from basicswap.interface.eth.eth import ETHInterface
from basicswap.interface.firo.firo import FIROInterface
from basicswap.interface.ltc.ltc import LTCInterface
from basicswap.interface.part.part import (
    PARTInterface,
    PARTInterfaceAnon,
    PARTInterfaceBlind,
)
from basicswap.interface.wow.wow import WOWInterface
from basicswap.interface.xmr.xmr import FROZEN_FOR_CALL, XMRInterface
from basicswap.basicswap import BasicSwap
from basicswap.basicswap_util import BidStates, TxTypes
from basicswap.chainparams import Coins
from basicswap.db import Bid, DBKVString, DBMethods, Offer, SwapTx, XmrSwap, create_db_
from basicswap.messages_npb import (
    ADSBidIntentAcceptMessage,
    ADSBidIntentMessage,
    XmrBidMessage,
)
from basicswap.util import TemporaryError
from basicswap.util.crypto import hash160, sha256
from coincurve import PrivateKey
from tests.basicswap.util.common import REQUIRED_SETTINGS

PUBKEY = bytes.fromhex(
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
)


class FakeElectrum:
    """An Electrum server holding raw txs by txid and unspent outputs by scripthash."""

    def __init__(self, txs: dict, unspent: dict):
        self._txs = txs
        self._unspent = unspent
        self._server = self

    def getTransactionRaw(self, txid: str) -> str | None:
        return self._txs.get(txid)

    def getBlockHeight(self) -> int:
        return 200

    def call(self, method: str, params: list) -> list:
        assert method == "blockchain.scripthash.listunspent", method
        return self._unspent.get(params[0], [])


class FakeWalletManager:
    def __init__(self, addresses: list):
        self.addresses = addresses

    def getSignableAddresses(self, coin_type) -> dict:
        return {address: "unused" for address in self.addresses}


def electrumInterface(backend) -> BTCInterface:
    settings = dict(REQUIRED_SETTINGS)
    settings.update({"rpcport": 0, "rpcauth": "none", "connection_type": "electrum"})
    ci = BTCInterface(settings, "regtest")
    ci._backend = backend
    return ci


def scripthash(script: bytes) -> str:
    return sha256(script)[::-1].hex()


class ElectrumTxOutTest(unittest.TestCase):
    def setUp(self):
        self.ci = electrumInterface(None)
        self.script = self.ci.getDestForAddress(
            self.ci.pubkey_to_segwit_address(PUBKEY)
        )
        tx = CTransaction()
        tx.vin.append(CTxIn(COutPoint(1, 0)))
        tx.vout.append(CTxOut(5000, b"\x6a"))
        tx.vout.append(CTxOut(123456, self.script))
        self.txid = bytes.fromhex(tx.rehash())
        self.tx_hex = tx.serialize().hex()

    def txOut(self, n: int, unspent: list, txs: dict | None = None):
        self.ci._backend = FakeElectrum(
            {self.txid.hex(): self.tx_hex} if txs is None else txs,
            {scripthash(self.script): unspent},
        )
        return self.ci.getTxOut(self.txid, n)

    def test_an_unspent_output_has_its_value_and_script(self):
        txo = self.txOut(1, [{"tx_hash": self.txid.hex(), "tx_pos": 1}])
        self.assertEqual(txo.nValue, 123456)
        self.assertEqual(txo.scriptPubKey, self.script)

    def test_an_output_the_server_does_not_list_unspent_is_none(self):
        self.assertIsNone(self.txOut(1, []))
        self.assertIsNone(self.txOut(1, [{"tx_hash": self.txid.hex(), "tx_pos": 0}]))
        self.assertIsNone(self.txOut(1, [{"tx_hash": "00" * 32, "tx_pos": 1}]))

    def test_an_unknown_tx_or_output_index_is_none(self):
        listed = [{"tx_hash": self.txid.hex(), "tx_pos": 1}]
        self.assertIsNone(self.txOut(1, listed, txs={}))
        self.assertIsNone(self.txOut(2, listed))


class ElectrumUtxoScriptsTest(unittest.TestCase):
    def test_each_wallet_output_carries_its_address_script(self):
        ci = electrumInterface(None)
        address = ci.pubkey_to_segwit_address(PUBKEY)
        script = ci.getDestForAddress(address)
        unspent = [{"tx_hash": "11" * 32, "tx_pos": 0, "value": 7000, "height": 150}]
        ci._backend = FakeElectrum({}, {scripthash(script): unspent})
        ci._wallet_manager = FakeWalletManager([address])
        # height 0 is in the mempool, 200 the last block
        mempool = {"tx_hash": "22" * 32, "tx_pos": 0, "value": 7000, "height": 0}
        last = {"tx_hash": "33" * 32, "tx_pos": 0, "value": 7000, "height": 200}
        unspent += [mempool, last]
        self.assertEqual(len(ci.listUtxos(0)), 3)
        utxos = ci.listUtxos()
        self.assertEqual([u["txid"] for u in utxos], ["11" * 32, "33" * 32])
        self.assertEqual(utxos[0]["scriptPubKey"], script.hex())
        self.assertTrue(
            ci.isOwnershipProofScript(bytes.fromhex(utxos[0]["scriptPubKey"]))
        )


def bidMessages() -> list:
    forward = XmrBidMessage()
    forward.protocol_version = 11
    forward.offer_msg_id = bytes(range(28))
    forward.time_valid = 600
    forward.amount = 10**8
    forward.amount_to = 5 * 10**11
    forward.pkaf = bytes(33)
    forward.kbvf = bytes(32)
    forward.message_nets = "smsg"
    reverse = ADSBidIntentMessage()
    reverse.protocol_version = 11
    reverse.offer_msg_id = bytes(range(28))
    reverse.time_valid = 600
    reverse.amount_from = 5 * 10**11
    reverse.amount_to = 10**8
    reverse.message_nets = "smsg"
    accept = ADSBidIntentAcceptMessage()
    accept.bid_msg_id = bytes(range(28))
    accept.pkaf = bytes(33)
    accept.kbvf = bytes(32)
    accept.kbsf_dleag = bytes(64)
    accept.dest_af = bytes(20)
    return [forward, reverse, accept]


class RecordingCi:
    def __init__(self, error=None, num_outputs: int = 1):
        self.error = error
        self.num_outputs = num_outputs
        self.calls = []

    def getWalletOwnershipProof(self, amount, commitment):
        self.calls.append(("prove", amount, commitment))
        return b"proof"

    def getOwnershipProofOutpoints(self, proof):
        return [COutPoint(n, 0) for n in range(self.num_outputs)]

    def fundsProofError(self, proof, outpoints, amount, commitment):
        self.calls.append(("check", proof, outpoints, amount, commitment))
        return self.error


class CommitmentTest(unittest.TestCase):
    def test_the_commitment_covers_the_message_but_not_its_proof(self):
        for msg in bidMessages():
            with self.subTest(type(msg).__name__):
                commitment = funds_proof.fundsProofCommitment(msg)
                msg.funds_proof = b"any proof"
                self.assertEqual(funds_proof.fundsProofCommitment(msg), commitment)
                for field in ("offer_msg_id", "amount_to", "bid_msg_id", "dest_af"):
                    if not hasattr(msg, field):
                        continue
                    value = getattr(msg, field)
                    setattr(
                        msg, field, bytes(28) if isinstance(value, bytes) else value + 1
                    )
                    self.assertNotEqual(
                        funds_proof.fundsProofCommitment(msg), commitment, field
                    )
                    setattr(msg, field, value)

    def test_the_receiver_gets_the_senders_commitment_from_the_received_bytes(self):
        for msg in bidMessages():
            with self.subTest(type(msg).__name__):
                sent = funds_proof.fundsProofCommitment(msg)
                msg.funds_proof = b"\x01" * 300
                received = type(msg)(init_all=False)
                received.from_bytes(msg.to_bytes())
                self.assertEqual(
                    funds_proof.receivedFundsProof(received), (msg.funds_proof, sent)
                )


class ProveAndCheckTest(unittest.TestCase):
    def test_the_proof_covers_the_amount_under_the_commitment(self):
        for msg in bidMessages():
            with self.subTest(type(msg).__name__):
                ci = RecordingCi()
                self.assertEqual(funds_proof.makeFundsProof(ci, msg, 700), b"proof")
                commitment = funds_proof.fundsProofCommitment(msg)
                self.assertIsNone(
                    funds_proof.fundsProofError(ci, b"proof", commitment, 600)
                )
                self.assertEqual(ci.calls[0], ("prove", 700, commitment))
                name, proof, outpoints, amount, checked = ci.calls[1]
                self.assertEqual(
                    (name, proof, [(o.hash, o.n) for o in outpoints], amount, checked),
                    ("check", b"proof", [(0, 0)], 600, commitment),
                )

    def test_a_missing_or_failing_proof_is_an_error(self):
        msg = bidMessages()[0]
        received = XmrBidMessage(init_all=False)
        received.from_bytes(msg.to_bytes())
        proof, commitment = funds_proof.receivedFundsProof(received)
        for missing in (proof, None):
            self.assertEqual(
                funds_proof.fundsProofError(RecordingCi(), missing, commitment, 1),
                "no funds proof",
            )
        self.assertEqual(
            funds_proof.fundsProofError(
                RecordingCi("invalid funds proof"), b"proof", commitment, 1
            ),
            "invalid funds proof",
        )


class OutputCapTest(unittest.TestCase):
    def test_a_proof_names_at_most_the_cap_of_outputs(self):
        cap = funds_proof.MAX_FUNDS_PROOF_OUTPUTS
        msg = bidMessages()[0]
        self.assertEqual(
            funds_proof.makeFundsProof(RecordingCi(num_outputs=cap), msg, 1), b"proof"
        )
        with self.assertRaisesRegex(ValueError, f"at most {cap} outputs"):
            funds_proof.makeFundsProof(RecordingCi(num_outputs=cap + 1), msg, 1)

        self.assertIsNone(
            funds_proof.fundsProofError(
                RecordingCi(num_outputs=cap), b"proof", bytes(32), 1
            )
        )
        over = RecordingCi(num_outputs=cap + 1)
        self.assertEqual(
            funds_proof.fundsProofError(over, b"proof", bytes(32), 1),
            "funds proof names too many outputs",
        )
        self.assertEqual(over.calls, [])


class SplitInfoTest(unittest.TestCase):
    def test_proof_bids_fill_the_split_messages_without_adding_one(self):
        for split_info, dleag_len, expect in (
            ("16000:17000", 48893, "14893:17000"),
            ("9000:11000", 48893, "4893:11000"),
            ("16000:17000", 100, "100:17000"),
        ):
            with self.subTest(split_info=split_info, dleag_len=dleag_len):
                xmr_swap = XmrSwap()
                xmr_swap.msg_split_info = split_info
                self.assertEqual(
                    funds_proof.splitInfoWithFullSplits(xmr_swap, dleag_len), expect
                )


SCRIPTSIG_COINS = (DASHInterface, DOGEInterface, FIROInterface, PIVXInterface)
PROVABLE = (
    BTCInterface,
    LTCInterface,
    BTCB2Interface,
    PARTInterface,
) + SCRIPTSIG_COINS
COMMITMENT = bytes(range(32))


class SignedProof:
    """A proof over num_outputs outputs of a key each, and the node that holds them."""

    def __init__(self, cls, num_outputs: int = 2, commitment: bytes = COMMITMENT):
        settings = dict(REQUIRED_SETTINGS)
        settings.update({"rpcport": 0, "rpcauth": "none"})
        self.ci = cls(settings, "regtest")
        self.segwit = cls not in SCRIPTSIG_COINS
        self.utxos = {
            (0x1234 + i, i): self.ci.txoType()(150000 + i, self.script(self.key(i)))
            for i in range(num_outputs)
        }
        self.ci.getTxOut = lambda txid, n: {
            (h.to_bytes(32, "big"), i): txo for (h, i), txo in self.utxos.items()
        }.get((txid, n))
        self.outpoints = [COutPoint(*key) for key in self.utxos]
        self.keys = [self.key(i) for i in range(num_outputs)]
        self.commitment = commitment
        self.value = sum(txo.nValue for txo in self.utxos.values())
        self.return_script = self.script(self.keys[0])

    @staticmethod
    def key(n: int) -> PrivateKey:
        return PrivateKey(bytes(31) + bytes((7 + n,)))

    def script(self, key) -> bytes:
        return bytes(
            self.ci.getScriptForPubkeyHash(
                self.ci.getPubkeyHash(key.public_key.format())
            )
        )

    def tx(self):
        tx = self.ci.getOwnershipProofTx(
            self.outpoints, self.return_script, self.value, self.commitment
        )
        for i, key in enumerate(self.keys):
            self.sign(tx, i, key)
        return tx

    def sign(self, tx, i: int, key, pubkey: bytes | None = None, hash_type=None):
        """Input i signed by key, as the output pubkey pays would be."""
        pubkey = pubkey or key.public_key.format()
        if self.segwit:
            spent = [
                {
                    "value": self.utxos[(o.hash, o.n)].nValue,
                    "address": self.ci.pubkey_to_segwit_address(k.public_key.format()),
                }
                for o, k in zip(self.outpoints, self.keys)
            ]
            script_code = CScript(
                [OP_DUP, OP_HASH160, hash160(pubkey), OP_EQUALVERIFY, OP_CHECKSIG]
            )
            digest = self.ci.walletSignatureHash(tx, i, script_code, spent)
            sig = self.ci._signDigest(key.secret, digest)
        else:
            script = self.script(self.keys[i])
            digest, _ = LegacySignatureHash(CScript(script), tx, i, SIGHASH_ALL)
            sig = key.sign(digest, hasher=None) + bytes((SIGHASH_ALL,))
        if hash_type is not None:
            sig = sig[:-1] + bytes((hash_type,))
        self.setPushes(tx, i, [sig, pubkey])

    def pushes(self, tx, i: int) -> list:
        if self.segwit:
            return list(tx.wit.vtxinwit[i].scriptWitness.stack)
        return list(CScript(tx.vin[i].scriptSig))

    def setPushes(self, tx, i: int, pushes: list) -> None:
        if not self.segwit:
            tx.vin[i].scriptSig = CScript(pushes)
            return
        while len(tx.wit.vtxinwit) <= i:
            tx.wit.vtxinwit.append(CTxInWitness())
        tx.wit.vtxinwit[i].scriptWitness.stack = pushes

    def error(self, tx, amount: int | None = None) -> str | None:
        return funds_proof.fundsProofError(
            self.ci,
            tx.serialize(),
            COMMITMENT,
            self.value if amount is None else amount,
        )


class OwnershipProofTest(unittest.TestCase):
    def eachCoin(self, check, **kwargs) -> None:
        for cls in PROVABLE:
            with self.subTest(cls.__name__, **kwargs):
                check(SignedProof(cls, **kwargs))

    def test_a_proof_signed_by_every_outputs_key_covers_their_sum(self):
        for num_outputs in (1, 2, 6):

            def check(proof):
                self.assertIsNone(proof.error(proof.tx()))
                self.assertEqual(
                    proof.error(proof.tx(), proof.value + 1),
                    "funds proof below the amount offered",
                )

            self.eachCoin(check, num_outputs=num_outputs)

    def test_an_output_named_twice_is_refused(self):
        def check(proof):
            proof.outpoints = [COutPoint(0x1234, 0) for _ in range(6)]
            proof.keys *= 6
            proof.value *= 6
            self.assertEqual(
                proof.error(proof.tx()), "funds proof names an output twice"
            )

        self.eachCoin(check, num_outputs=1)

    def test_an_output_that_is_spent_is_refused(self):
        def check(proof):
            tx = proof.tx()
            proof.utxos.popitem()
            self.assertEqual(proof.error(tx), "funds proof input not in the UTXO set")

        self.eachCoin(check)

    def assertForged(self, proof, tx) -> None:
        self.assertEqual(proof.error(tx), "invalid funds proof")

    def test_another_keys_signature_is_refused(self):
        stranger = PrivateKey(bytes(31) + b"\x63")

        def check(proof):
            for i, key in enumerate(proof.keys):
                tx = proof.tx()
                proof.sign(tx, i, stranger, pubkey=key.public_key.format())
                self.assertForged(proof, tx)

        self.eachCoin(check)

    def test_a_key_the_output_does_not_pay_is_refused(self):
        stranger = PrivateKey(bytes(31) + b"\x63")

        def check(proof):
            for i in range(len(proof.keys)):
                tx = proof.tx()
                proof.sign(tx, i, stranger)
                self.assertForged(proof, tx)

        self.eachCoin(check)

    def test_an_input_without_its_one_signature_and_key_is_refused(self):
        def check(proof):
            for i in range(len(proof.keys)):
                sig, pubkey = proof.pushes(proof.tx(), i)
                for pushes in (
                    [],
                    [sig],
                    [sig, pubkey, pubkey],
                    [b"", pubkey],
                    [sig[:-1], pubkey],
                    [sig[:9] + sig[:9], pubkey],
                    [sig[:9] + sig[-1:], pubkey],
                ):
                    tx = proof.tx()
                    proof.setPushes(tx, i, pushes)
                    self.assertForged(proof, tx)

        self.eachCoin(check)

    def test_an_unsigned_proof_is_refused(self):
        def check(proof):
            proof.keys = []
            self.assertForged(proof, proof.tx())

        self.eachCoin(check, num_outputs=1)
        self.eachCoin(check, num_outputs=2)

    def test_a_proof_changed_after_it_was_signed_is_refused(self):
        def check(proof):
            tx = proof.tx()
            tx.nLockTime = 0
            self.assertForged(proof, tx)
            tx = proof.tx()
            tx.vout[1].nValue -= 1
            self.assertForged(proof, tx)

        self.eachCoin(check)

    def test_a_signature_declaring_another_hash_type_is_refused(self):
        def check(proof):
            for i, key in enumerate(proof.keys):
                tx = proof.tx()
                proof.sign(tx, i, key, hash_type=3)
                self.assertForged(proof, tx)

        self.eachCoin(check)

    def test_a_proof_signed_for_another_message_is_refused(self):
        def check(proof):
            self.assertForged(proof, proof.tx())

        self.eachCoin(check, commitment=bytes(32))

    def test_a_proof_tx_of_another_form_is_refused(self):
        def returnElsewhere(proof):
            proof.return_script = proof.script(PrivateKey(bytes(31) + b"\x63"))

        def returnLess(proof):
            proof.value -= 1

        for change in (returnElsewhere, returnLess):

            def check(proof):
                value = proof.value
                change(proof)
                tx = proof.tx()
                proof.value = value
                self.assertForged(proof, tx)

            self.eachCoin(check)
        # Spendable now, a proof could be sent to the chain

        def check(proof):
            tx = proof.ci.getOwnershipProofTx(
                proof.outpoints, proof.return_script, proof.value, COMMITMENT
            )
            tx.nLockTime = 0
            for i, key in enumerate(proof.keys):
                proof.sign(tx, i, key)
            self.assertForged(proof, tx)

        self.eachCoin(check)

    def test_a_script_the_wallet_proves_is_one_the_verifier_reads(self):
        def check(proof):
            script = proof.script(proof.keys[0])
            self.assertTrue(proof.ci.isOwnershipProofScript(script))
            for other in (b"", b"\x51", script[:-1], bytes(22), bytes(25)):
                self.assertFalse(proof.ci.isOwnershipProofScript(other))
            other_form = (
                CScript([OP_DUP, OP_HASH160, bytes(20), OP_EQUALVERIFY, OP_CHECKSIG])
                if proof.ci.isScriptP2WPKH(script)
                else CScript([0, bytes(20)])
            )
            self.assertFalse(proof.ci.isOwnershipProofScript(bytes(other_form)))

        self.eachCoin(check)


class FakeMoneroWallet:
    """wallet2's outputs: key image -> [amount, unlocked, frozen], and its attributes."""

    def __init__(self, outputs: dict, fail_transfer=None):
        self.outputs = {k: list(v) for k, v in outputs.items()}
        self.attributes = {}
        self.fail_transfer = fail_transfer
        self.frozen_during = []
        self.opened = False

    def frozen(self) -> set:
        return {k for k, (_, _, frozen) in self.outputs.items() if frozen}

    def __call__(self, method, params=None, **kwargs):
        assert self.opened
        return getattr(self, method)(**(params or {}))

    def incoming_transfers(self, transfer_type):
        return {
            "transfers": [
                {"key_image": k, "amount": amount, "unlocked": unlocked, "frozen": f}
                for k, (amount, unlocked, f) in self.outputs.items()
            ]
        }

    def freeze(self, key_image):
        self.outputs[key_image][2] = True
        return {}

    def thaw(self, key_image):
        self.outputs[key_image][2] = False
        return {}

    def set_attribute(self, key, value):
        self.attributes[key] = value
        return {}

    def get_attribute(self, key):
        if key not in self.attributes:
            raise ValueError(
                "RPC error: {'code': -45, 'message': 'Attribute not found.'}"
            )
        return {"value": self.attributes[key]}

    def get_reserve_proof(self, all, account_index, amount, message):
        """wallet2's choice: the smallest output that covers, else the largest ones."""
        assert (all, account_index) == (False, 0)
        free = sorted(
            ((v[0], k) for k, v in self.outputs.items() if not v[2]), reverse=True
        )
        while len(free) >= 2 and free[1][0] >= amount:
            free.pop(0)
        named, total = [], 0
        while total < amount:
            if not free:
                raise ValueError("RPC error: Not enough balance in this account")
            value, key_image = free.pop(0)
            named.append(key_image)
            total += value
        return {"signature": ",".join(named)}

    def transfer(self, destinations, **params):
        self.frozen_during.append(self.frozen())
        if self.fail_transfer:
            raise self.fail_transfer.pop(0)
        left: int = sum(d["amount"] for d in destinations)
        for key_image, (amount, unlocked, frozen) in list(self.outputs.items()):
            if left > 0 and unlocked and not frozen:
                left -= amount
                del self.outputs[key_image]
        if left > 0:
            raise ValueError("RPC error: not enough money")
        return {"tx_hash": "00" * 32}

    def refresh(self):
        return {}


KI = ["%02x" % n * 32 for n in range(16)]


def namedOutputs(signature: str) -> list:
    return [(bytes.fromhex(k), 0, bytes.fromhex(k)) for k in signature.split(",")]


def fakeXmr(wallet):
    with patch.object(XMRInterface, "__init__", lambda self: None):
        ci = XMRInterface()
    ci.rpc_wallet = wallet
    ci._mx_wallet = threading.Lock()
    ci._wallet_filename = "w"
    ci._log = SimpleNamespace(debug=lambda *a: None)
    ci.openWallet = lambda name: setattr(wallet, "opened", name == "w")
    ci.getMainWalletAddress = lambda: "addr"
    return ci


class MoneroProofTest(unittest.TestCase):
    def setUp(self):
        patcher = patch.object(xmr_util, "reserve_proof_outputs", namedOutputs)
        patcher.start()
        self.addCleanup(patcher.stop)

    def named(self, wallet, amount: int, **kwargs) -> list:
        proof = fakeXmr(wallet).getWalletOwnershipProof(amount, bytes(32), **kwargs)
        address, signature = proof.decode().split(":")
        self.assertEqual(address, "addr")
        return signature.split(",")

    def wallet(self, *amounts, locked=(), frozen=()) -> FakeMoneroWallet:
        return FakeMoneroWallet(
            {KI[n]: (a, n not in locked, n in frozen) for n, a in enumerate(amounts)}
        )

    def test_a_proof_leaves_out_outputs_that_are_not_spendable(self):
        wallet = self.wallet(10, 11, 12, 13, locked=(1,), frozen=(2,))
        self.assertEqual(self.named(wallet, 10), [KI[0]])
        self.assertEqual(self.named(wallet, 11), [KI[3]])
        with self.assertRaisesRegex(ValueError, "Not enough balance"):
            self.named(wallet, 24)
        self.assertEqual(wallet.frozen(), {KI[2]})

    def test_a_proof_names_an_open_bids_output_only_when_the_others_fall_short(self):
        wallet = self.wallet(10, 12, 7)
        avoid = {KI[0], KI[9]}
        self.assertEqual(self.named(wallet, 9), [KI[0]])
        self.assertEqual(self.named(wallet, 9, avoid=avoid), [KI[1]])
        self.assertEqual(self.named(wallet, 19, avoid=avoid), [KI[1], KI[2]])
        self.assertEqual(self.named(wallet, 20, avoid=avoid), [KI[1], KI[0]])
        fee = dict(avoid=avoid, lock_fee=lambda n: n)
        self.assertEqual(self.named(wallet, 17, **fee), [KI[1], KI[2]])
        self.assertEqual(self.named(wallet, 18, **fee), [KI[1], KI[0]])
        self.assertEqual(self.named(wallet, 9, avoid=set(KI[:3])), [KI[0]])
        self.assertEqual(wallet.frozen(), set())

    def test_a_proof_shares_an_output_before_it_names_more_than_the_cap(self):
        cap: int = funds_proof.MAX_FUNDS_PROOF_OUTPUTS
        wallet = self.wallet(50, *[10] * (cap + 1))
        avoid = {KI[0]}
        self.assertNotIn(KI[0], self.named(wallet, 10 * cap, avoid=avoid))
        self.assertIn(KI[0], self.named(wallet, 10 * cap + 1, avoid=avoid))
        wallet = self.wallet(40, *[1] * cap, 50)
        self.assertEqual(self.named(wallet, 40, avoid=avoid), [KI[cap + 1]])

    def test_what_the_user_froze_does_not_pay_in_place_of_an_open_bids_output(self):
        wallet = self.wallet(10, 12, frozen=(1,))
        self.assertEqual(self.named(wallet, 9, avoid={KI[0]}), [KI[0]])
        self.lock(wallet, 9, {KI[0]})
        self.assertEqual(wallet.frozen_during, [{KI[1]}])
        self.assertEqual(list(wallet.outputs), [KI[1]])

    def test_a_proof_and_a_lock_thaw_what_a_stopped_call_left_first(self):
        def leftOver() -> FakeMoneroWallet:
            wallet = self.wallet(10, 12, frozen=(1,))
            wallet.set_attribute(FROZEN_FOR_CALL, json.dumps([KI[1]]))
            return wallet

        self.assertEqual(self.named(leftOver(), 9, avoid={KI[0]}), [KI[1]])
        wallet = leftOver()
        self.lock(wallet, 9, {KI[0]})
        self.assertEqual(list(wallet.outputs), [KI[0]])
        self.assertEqual(wallet.frozen(), set())

    def test_a_proofs_outputs_cover_the_fee_of_spending_that_many(self):
        wallet = FakeMoneroWallet(
            {KI[1]: (10, True, False), KI[2]: (9, True, False), KI[3]: (8, True, False)}
        )
        self.assertEqual(self.named(wallet, 9, lock_fee=lambda n: n), KI[1:2])
        self.assertEqual(self.named(wallet, 17, lock_fee=lambda n: 1), KI[1:3])
        self.assertEqual(self.named(wallet, 17, lock_fee=lambda n: n), KI[1:3])
        self.assertEqual(self.named(wallet, 18, lock_fee=lambda n: n), KI[1:4])
        with self.assertRaisesRegex(ValueError, "Not enough balance"):
            self.named(wallet, 25, lock_fee=lambda n: n)

    def test_what_a_crash_left_frozen_is_thawed_but_not_what_the_user_froze(self):
        wallet = FakeMoneroWallet(
            {
                KI[1]: (10, True, True),
                KI[2]: (10, True, True),
                KI[3]: (10, True, False),
                KI[4]: (10, True, False),
            }
        )
        ci = fakeXmr(wallet)
        thaw, wallet.thaw = wallet.thaw, None
        with self.assertRaises(TypeError):
            ci.getWalletOwnershipProof(5, bytes(32), avoid={KI[3]})
        self.assertEqual(wallet.frozen(), set(KI[1:4]))
        wallet.thaw = thaw
        wallet.opened = False
        fakeXmr(wallet).thawAfterCall()
        self.assertEqual(wallet.frozen(), set(KI[1:3]))
        self.assertEqual(self.named(wallet, 15), [KI[4], KI[3]])
        self.assertEqual(wallet.frozen(), set(KI[1:3]))
        wallet.freeze(KI[3])
        wallet.freeze(KI[4])
        with self.assertRaisesRegex(ValueError, "Not enough balance"):
            self.named(wallet, 5)
        self.assertEqual(wallet.frozen(), set(KI[1:5]))

    def test_an_unreadable_list_of_frozen_outputs_stops_the_proof(self):
        wallet = FakeMoneroWallet({KI[1]: (10, True, False)})

        def get_attribute(key):
            raise ValueError("RPC error: busy")

        wallet.get_attribute = get_attribute
        with self.assertRaisesRegex(ValueError, "busy"):
            self.named(wallet, 5)

    def test_the_lock_fee_is_the_wallets_by_its_number_of_inputs(self):
        ci = fakeXmr(None)
        ci._lockTxFeeModel = lambda: ([5, 6], lambda num_inputs: 7 * num_inputs)
        self.assertEqual([ci.lockTxFee(1)(n) for n in (1, 3)], [7, 21])

    def lock(self, wallet, amount: int, avoid=frozenset(), batch: bool = False) -> None:
        """A lock with a fee of 1 an input."""
        ci = fakeXmr(wallet)
        ci._addr_prefix, ci._fee_priority = 18, 0
        ci._log = SimpleNamespace(
            debug=lambda *a: None, info=lambda *a: None, id=str, addr=str
        )
        ci._lockTxFeeModel = lambda: ([], lambda num_inputs: num_inputs)
        ci.findPendingLockTx = lambda addresses: None
        kbv, Kbs = bytes(31) + b"\x09", ci.getPubkey(bytes(31) + b"\x0a")
        if batch:
            ci.publishBLockTxs([(kbv, Kbs, amount)], avoid=avoid)
        else:
            ci.publishBLockTx(kbv, Kbs, amount, 0, avoid=avoid)

    def test_a_lock_spends_an_open_bids_output_only_when_the_others_fall_short(self):
        for batch in (False, True):
            for amount, avoid, frozen, left in (
                (9, set(), set(), [1, 2]),
                (9, {KI[0]}, {KI[0]}, [0, 2]),
                (17, {KI[0]}, {KI[0]}, [0]),
                # The others can't pay the fee of spending both
                (18, {KI[0]}, set(), [2]),
                (9, {KI[0], KI[1], KI[2]}, set(), [1, 2]),
            ):
                with self.subTest(batch=batch, amount=amount, avoid=len(avoid)):
                    wallet = self.wallet(10, 12, 7)
                    self.lock(wallet, amount, avoid, batch)
                    self.assertEqual(wallet.frozen_during, [frozen])
                    self.assertEqual(wallet.frozen(), set())
                    self.assertEqual(list(wallet.outputs), [KI[n] for n in left])

    def test_a_lock_the_others_can_not_pay_after_all_spends_an_open_bids_output(self):
        wallet = self.wallet(10, 12)
        wallet.fail_transfer = [ValueError("RPC error: not enough unlocked money")]
        self.lock(wallet, 9, {KI[0]})
        self.assertEqual(wallet.frozen_during, [{KI[0]}, set()])
        self.assertEqual(list(wallet.outputs), [KI[1]])

        # It may have been sent, and nothing was left out of the second
        for errors, avoid in (
            (["timed out"], {KI[0]}),
            (["not enough money"], {KI[0], KI[1]}),
        ):
            wallet = self.wallet(10, 12)
            wallet.fail_transfer = [ValueError(e) for e in errors]
            with self.assertRaisesRegex(ValueError, errors[0]):
                self.lock(wallet, 9, avoid)
            self.assertEqual(len(wallet.frozen_during), 1)
            self.assertEqual(wallet.frozen(), set())

    def test_a_lock_does_not_ask_for_a_fee_with_nothing_to_leave_out(self):
        wallet = self.wallet(10)
        ci_fee = patch.object(XMRInterface, "lockTxFee", side_effect=TemporaryError)
        with ci_fee:
            self.lock(wallet, 9)
            with self.assertRaises(TemporaryError):
                self.lock(wallet, 9, {KI[0]})

    def test_a_proofs_key_images_are_read_from_it(self):
        proof = f"addr:{KI[1]},{KI[2]}".encode()
        self.assertEqual(fakeXmr(None).provenKeyImages(proof), {KI[1], KI[2]})

    def test_a_proof_naming_a_key_image_twice_is_refused(self):
        ci = fakeXmr(None)
        checked = []
        ci.verifyReserveProof = lambda *args: checked.append(args) or True
        outputs = [(bytes(32), 0, b"a" * 32), (bytes(32), 1, b"a" * 32)]
        with patch.object(xmr_util, "reserve_proof_outputs", return_value=outputs):
            self.assertEqual(
                funds_proof.fundsProofError(ci, b"addr:sig", COMMITMENT, 5),
                "funds proof names a key image twice",
            )
        self.assertEqual(checked, [])
        outputs[1] = (bytes(32), 1, b"b" * 32)
        with patch.object(xmr_util, "reserve_proof_outputs", return_value=outputs):
            self.assertIsNone(
                funds_proof.fundsProofError(ci, b"addr:sig", COMMITMENT, 5)
            )
            ci.verifyReserveProof = lambda *args: False
            self.assertEqual(
                funds_proof.fundsProofError(ci, b"addr:sig", COMMITMENT, 5),
                "invalid funds proof",
            )
        self.assertEqual(checked, [("addr", COMMITMENT.hex(), "sig", 5)])


class LockFeeTest(unittest.TestCase):
    """The fee a proof allows for is what funding its outputs' lock tx takes."""

    def test_the_fee_covers_a_lock_tx_of_every_coin_and_number_of_inputs(self):
        for cls in PROVABLE:
            for num_inputs in (1, 2, 6):
                with self.subTest(cls.__name__, num_inputs=num_inputs):
                    proof = SignedProof(cls, num_outputs=num_inputs)
                    tx = proof.tx()
                    # A P2WSH lock output and change in place of the proof's two
                    tx.vout[0] = proof.ci.txoType()(1, CScript([0, bytes(32)]))
                    vsize: int = proof.ci.getTxVSize(tx)
                    fee: int = proof.ci.lockTxFee(1000)(num_inputs)
                    self.assertGreaterEqual(fee, vsize)
                    self.assertLess(fee, vsize + 5 * (num_inputs + 1))
                    self.assertEqual(proof.ci.lockTxFee(3000)(num_inputs), 3 * fee)

    def test_electrum_funding_has_a_floor_of_1_sat_per_vbyte(self):
        ci = SignedProof(BTCInterface).ci
        fee = ci.lockTxFee(1000)
        self.assertLess(ci.lockTxFee(500)(1), fee(1))
        ci.useBackend = lambda: True
        for num_inputs in (1, 6):
            # As _fundTxElectrum counts one
            needs: int = 10 + 34 + num_inputs * 68 + 34
            self.assertGreaterEqual(fee(num_inputs), needs)
            self.assertEqual(ci.lockTxFee(500)(num_inputs), fee(num_inputs))
            self.assertEqual(ci.lockTxFee(2000)(num_inputs), 2 * fee(num_inputs))


class HeldOutputsTest(unittest.TestCase):
    def btc(self, amounts=(1, 2, 3, 4)):
        settings = dict(REQUIRED_SETTINGS)
        settings.update({"rpcport": 0, "rpcauth": "none", "use_segwit": True})
        ci = BTCInterface(settings, "regtest")
        script = bytes(ci.getScriptForPubkeyHash(bytes(20))).hex()
        ci.listUtxos = lambda min_conf=1: [
            {"txid": f"{n:064x}", "vout": n, "amount": n, "scriptPubKey": script}
            for n in amounts
        ]
        ci.signTxWithWallet = lambda tx: tx
        return ci

    @staticmethod
    def key(n: int) -> tuple:
        return bytes.fromhex(f"{n:064x}"), n

    @staticmethod
    def named(ci, *args, **kwargs) -> list:
        proof = ci.getWalletOwnershipProof(args[0] * 10**8, bytes(32), **kwargs)
        return [o.n for o in ci.getOwnershipProofOutpoints(proof)]

    def test_a_bitcoin_proof_skips_held_outputs_and_keeps_to_only(self):
        ci = self.btc()
        key = self.key
        self.assertEqual(self.named(ci, 5), [4, 1])
        self.assertEqual(self.named(ci, 5, held={key(4)}), [3, 2])
        self.assertEqual(self.named(ci, 2, only={key(1), key(2)}), [2])
        with self.assertRaisesRegex(ValueError, "Not enough single-key funds"):
            self.named(ci, 4, only={key(1), key(2)})

    def test_a_bitcoin_proof_names_the_smallest_outputs_that_cover(self):
        ci = self.btc((5, 90, 1, 20, 2))
        for amount, expect in (
            (1, [1]),
            (3, [5]),
            (20, [20]),
            (21, [90]),
            (91, [90, 1]),
            (96, [90, 20]),
            (112, [90, 20, 2]),
            (118, [90, 20, 5, 2, 1]),
        ):
            with self.subTest(amount=amount):
                self.assertEqual(self.named(ci, amount), expect)

    def test_only_a_plan_legs_proof_names_outputs_that_are_not_yet_mined(self):
        for cls in (BTCInterface, LTCInterface):
            with self.subTest(cls.__name__):
                ci = SignedProof(cls).ci
                script = bytes(ci.getScriptForPubkeyHash(bytes(20))).hex()
                mined = {"txid": "01" * 32, "vout": 1, "amount": 9}
                unmined = {"txid": "02" * 32, "vout": 2, "amount": 2}
                utxos = [dict(u, scriptPubKey=script) for u in (mined, unmined)]
                ci.rpc_wallet = lambda method, params: utxos[: 2 - params[0]]
                ci.signTxWithWallet = lambda tx: tx
                leg = {(bytes.fromhex("02" * 32), 2)}
                self.assertEqual(self.named(ci, 2), [1])
                self.assertEqual(self.named(ci, 2, only=leg), [2])

    def test_a_bitcoin_proof_names_only_outputs_the_wallet_signs_with_one_key(self):
        ci = self.btc((1, 2, 300))
        utxos = ci.listUtxos()
        utxos[0]["spendable"] = False
        utxos[1]["scriptPubKey"] = bytes(CScript([OP_HASH160, bytes(20), b"x"])).hex()
        utxos[2]["spendable"] = True
        ci.listUtxos = lambda min_conf: utxos
        proof = ci.getWalletOwnershipProof(1, bytes(32))
        self.assertEqual(
            [(o.hash, o.n) for o in ci.getOwnershipProofOutpoints(proof)], [(300, 300)]
        )

    def test_a_bitcoin_proofs_outputs_cover_the_fee_of_spending_that_many(self):
        ci = self.btc((3, 4, 9))
        coin = 10**8
        self.assertEqual(self.named(ci, 8, lock_fee=lambda n: n * coin), [9])
        self.assertEqual(self.named(ci, 9, lock_fee=lambda n: 1), [9, 3])
        self.assertEqual(self.named(ci, 10, lock_fee=lambda n: n * coin), [9, 3])
        self.assertEqual(self.named(ci, 11, lock_fee=lambda n: n * coin), [9, 4])
        self.assertEqual(self.named(ci, 12, lock_fee=lambda n: n * coin), [9, 4, 3])
        with self.assertRaisesRegex(ValueError, "Not enough single-key funds"):
            self.named(ci, 14, lock_fee=lambda n: n * coin)

    def test_a_bitcoin_proofs_outputs_are_locked_for_its_bid(self):
        ci = self.btc()
        locked = []
        ci.lockOutput = lambda txid, vout, bid_id=None, cursor=None: locked.append(
            (txid, vout, bid_id)
        )
        proof = ci.getWalletOwnershipProof(5 * 10**8, bytes(32))
        prevouts = ci.holdOwnershipProofOutputs(proof, b"bid", None)
        self.assertEqual(
            prevouts,
            [{"txid": f"{n:064x}", "vout": n} for n in (4, 1)],
        )
        self.assertEqual(locked, [(f"{n:064x}", n, b"bid") for n in (4, 1)])

    def test_funding_from_given_outputs_suits_every_coins_node(self):
        for cls in PROVABLE:
            with self.subTest(cls.__name__):
                ci = SignedProof(cls).ci
                calls = []

                def rpc_wallet(method, params):
                    calls.append(params)
                    return {"hex": params[0]}

                ci.rpc_wallet = rpc_wallet
                tx = CTransaction()
                tx.vout.append(ci.txoType()(1, b"\x51"))
                held = [{"txid": "ab" * 32, "vout": 3}]
                funded = ci.loadTx(
                    ci.fundTx(tx.serialize(), 1000, prevouts=held), allow_witness=False
                )
                self.assertEqual(
                    [(f"{i.prevout.hash:064x}", i.prevout.n) for i in funded.vin],
                    [("ab" * 32, 3)],
                )
                # Nodes older than Bitcoin Core 0.21 refuse an option they don't know
                self.assertEqual(
                    "add_inputs" in calls[0][1],
                    cls not in (FIROInterface, PIVXInterface),
                )

    def test_held_bitcoin_outputs_are_worth_what_is_unspent(self):
        proof = SignedProof(BTCInterface)
        held = [{"txid": f"{h:064x}", "vout": n} for h, n in proof.utxos]
        self.assertEqual(proof.ci.unspentValue(held), 300001)
        proof.utxos.popitem()
        self.assertEqual(proof.ci.unspentValue(held), 150000)

    def swapClient(self, kv: dict) -> SimpleNamespace:
        released = []
        sc = SimpleNamespace(
            kv=kv,
            released=released,
            getStringKV=lambda key, cursor=None: kv.get(key),
            clearStringKV=lambda key, cursor=None: kv.pop(key),
            ci=lambda coin: SimpleNamespace(
                unlockPrevout=lambda prevout, cursor=None: released.append(prevout)
            ),
            log=SimpleNamespace(warning=lambda *a: None),
        )
        return sc

    def test_releasing_a_bid_unlocks_and_forgets_its_held_outputs(self):
        held = [{"txid": "aa", "vout": 1}]
        sc = self.swapClient({"bid_prevouts:01": json.dumps(held)})
        BasicSwap.unlockPlanReservedOutputs(sc, b"\x01", Coins.BTC, None)
        self.assertEqual(sc.released, held)
        self.assertEqual(sc.kv, {})
        BasicSwap.unlockPlanReservedOutputs(sc, b"\x01", Coins.BTC, None)
        self.assertEqual(sc.released, held)

    def test_releasing_a_swap_unlocks_what_the_bidder_and_the_offerer_held(self):
        released = []
        kv = {
            "bid_prevouts:01": json.dumps([{"txid": "aa", "vout": 1}]),
            "offerer_prevouts:01": json.dumps([{"txid": "bb", "vout": 2}]),
            "offerer_prevouts:02": json.dumps([{"txid": "cc", "vout": 3}]),
        }
        sc = self.swapClient(kv)
        sc.ci = lambda coin: SimpleNamespace(
            unlockPrevout=lambda prevout, cursor=None: released.append(
                (coin, prevout["txid"])
            )
        )
        sc.unlockPlanReservedOutputs = partial(BasicSwap.unlockPlanReservedOutputs, sc)
        BasicSwap.unlockReservedOutputs(sc, b"\x01", Coins.XMR, Coins.BTC, None)
        self.assertEqual(released, [(Coins.BTC, "aa"), (Coins.XMR, "bb")])
        self.assertEqual(list(kv), ["offerer_prevouts:02"])

    def heldFor(self, sc, bid_numbers, unspent: dict, prefix="bid_prevouts"):
        """Of locks of 100 each, with a fee of 10 an input."""
        ci = SimpleNamespace(
            unspentValue=lambda prevouts: sum(unspent[p["txid"]] for p in prevouts),
            lockTxFee=lambda fee_rate: lambda num_inputs: num_inputs * fee_rate,
            coin_type=lambda: Coins.BTC,
            coin_name=lambda: "Bitcoin",
        )
        sc.unlockPlanReservedOutputs = partial(BasicSwap.unlockPlanReservedOutputs, sc)
        sc.log = SimpleNamespace(warning=sc.warnings.append, id=bytes.hex)
        held = BasicSwap.heldLockPrevouts(
            sc, ci, [(bytes((n,)), 100) for n in bid_numbers], 10, None, prefix
        )
        return None if held is None else [p["txid"] for p in held]

    def holding(self) -> SimpleNamespace:
        sc = self.swapClient(
            {
                "bid_prevouts:01": json.dumps([{"txid": "aa", "vout": 1}]),
                "bid_prevouts:02": json.dumps(
                    [{"txid": "bb", "vout": 2}, {"txid": "cc", "vout": 2}]
                ),
                "offerer_prevouts:01": json.dumps([{"txid": "dd", "vout": 3}]),
            }
        )
        sc.warnings = []
        return sc

    def test_held_outputs_fund_their_locks(self):
        sc = self.holding()
        unspent = {"aa": 110, "bb": 60, "cc": 60, "dd": 110}
        self.assertEqual(self.heldFor(sc, [1], unspent), ["aa"])
        self.assertEqual(self.heldFor(sc, [1, 2], unspent), ["aa", "bb", "cc"])
        self.assertEqual(self.heldFor(sc, [1], unspent, "offerer_prevouts"), ["dd"])
        self.assertEqual((sc.released, sc.warnings), ([], []))

    def test_held_outputs_that_no_longer_cover_every_lock_are_let_go(self):
        for unspent in (
            {"aa": 109, "bb": 60, "cc": 60},
            {"aa": 110, "bb": 60, "cc": 59},
        ):
            with self.subTest(unspent):
                sc = self.holding()
                self.assertIsNone(self.heldFor(sc, [1, 2], unspent))
                self.assertEqual([p["txid"] for p in sc.released], ["aa", "bb", "cc"])
                self.assertEqual(list(sc.kv), ["offerer_prevouts:01"])
                self.assertEqual(len(sc.warnings), 1)

    def test_a_batch_with_a_lock_that_has_no_outputs_held_lets_the_others_go(self):
        sc = self.holding()
        self.assertIsNone(self.heldFor(sc, [1, 3], {"aa": 110}))
        self.assertEqual([p["txid"] for p in sc.released], ["aa"])
        self.assertEqual(sc.warnings, [])


class OpenBidsOutputsTest(unittest.TestCase):
    """A test proof lists the key images it names, as "a,b"."""

    def setUp(self):
        self.sc = DBMethods()
        self.sc.db = sqlite3.connect(":memory:")
        self.addCleanup(self.sc.db.close)
        create_db_(self.sc.db, logging.getLogger("test"))
        self.cursor = self.sc.db.cursor()
        self.ci = SimpleNamespace(
            coin_type=lambda: Coins.XMR,
            sharesProvenOutputs=lambda: True,
            provenKeyImages=lambda proof: set(proof.decode().split(",")),
            lockTxFee=lambda fee_rate: ("fee at", fee_rate),
        )
        self.num_bids = 0

    def addBid(
        self,
        bidder_proof=None,
        offerer_proof=None,
        sent: bool = True,
        coins=(Coins.BTC, Coins.XMR),
        state=BidStates.BID_SENT,
        active_ind: int = 1,
    ) -> bytes:
        """sent: this node's bid, else a bid on its offer."""
        self.num_bids += 1
        row_id = bytes((self.num_bids,)) * 28
        coin_from, coin_to = coins
        self.sc.add(
            Offer(
                offer_id=row_id,
                coin_from=coin_from,
                coin_to=coin_to,
                was_sent=0 if sent else 1,
            ),
            self.cursor,
        )
        self.sc.add(
            Bid(
                bid_id=row_id,
                offer_id=row_id,
                active_ind=active_ind,
                was_sent=sent,
                state=int(state),
                funds_proof=bidder_proof,
                offerer_funds_proof=offerer_proof,
            ),
            self.cursor,
        )
        return row_id

    def keyImages(self, *args) -> set:
        return BasicSwap.openBidsKeyImages(self.sc, self.ci, self.cursor, *args)

    def test_this_nodes_proofs_for_open_bids_name_what_to_leave_out(self):
        self.assertEqual(self.keyImages(), set())
        reverse = (Coins.XMR, Coins.BTC)
        first = self.addBid(b"a,b")
        locked = BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED
        second = self.addBid(b"c", state=locked)
        # What this node proved for an accept, and what its bidder did
        third = self.addBid(
            b"btc", b"d", False, reverse, BidStates.BID_REQUEST_ACCEPTED
        )
        self.assertEqual(self.keyImages(), {"a", "b", "c", "d"})
        self.assertEqual(self.keyImages([second]), {"a", "b", "d"})
        self.assertEqual(self.keyImages([first, second, third]), set())

    def test_other_proofs_are_not_left_out(self):
        reverse = (Coins.XMR, Coins.BTC)
        self.addBid(b"theirs", sent=False, state=BidStates.BID_RECEIVED)
        self.addBid(b"btc", b"theirs", True, reverse)
        self.addBid(b"ltc", coins=(Coins.BTC, Coins.LTC))
        self.addBid(None)
        self.addBid(b"inactive", active_ind=0)
        for state in (
            BidStates.SWAP_COMPLETED,
            BidStates.BID_EXPIRED,
            BidStates.BID_ABANDONED,
            BidStates.SWAP_TIMEDOUT,
            BidStates.BID_ERROR,
            BidStates.XMR_SWAP_FAILED_REFUNDED,
        ):
            self.addBid(b"ended", state=state)
        self.assertEqual(self.keyImages(), set())

    def test_a_proof_for_a_coin_that_shares_its_outputs_leaves_them_out(self):
        self.sc.openBidsKeyImages = partial(BasicSwap.openBidsKeyImages, self.sc)
        self.addBid(b"a")
        with patch.object(funds_proof, "makeFundsProof") as make:
            BasicSwap.makeLockFundsProof(self.sc, self.ci, "msg", 7, 3, self.cursor)
        make.assert_called_once_with(
            self.ci, "msg", 7, avoid={"a"}, lock_fee=("fee at", 3)
        )
        # Nothing of it is locked for the bid
        BasicSwap.holdFundsProofOutputs(
            self.sc, self.ci, b"bid", b"a", "bid_prevouts", self.cursor
        )
        records = "SELECT key, value FROM kv_string"
        self.assertEqual(self.cursor.execute(records).fetchall(), [])

        self.sc.setStringKV = lambda key, value, cursor: self.sc.add(
            DBKVString(key=key, value=value), cursor
        )
        self.ci.sharesProvenOutputs = lambda: False
        self.ci.holdOwnershipProofOutputs = lambda proof, bid_id, cursor: ["held"]
        BasicSwap.holdFundsProofOutputs(
            self.sc, self.ci, b"bid", b"a", "bid_prevouts", self.cursor
        )
        self.assertEqual(
            self.cursor.execute(records).fetchall(),
            [(f"bid_prevouts:{b'bid'.hex()}", '["held"]')],
        )


class RelockHeldOutputsTest(unittest.TestCase):
    def setUp(self):
        self.sc = DBMethods()
        self.sc.db = sqlite3.connect(":memory:")
        self.addCleanup(self.sc.db.close)
        create_db_(self.sc.db, logging.getLogger("test"))
        self.cursor = self.sc.db.cursor()
        self.locked = []
        self.warnings = []
        self.errors = {}
        self.sc.ci = self.ci
        self.sc.isCoinActive = lambda coin: coin != Coins.DASH
        self.sc.activeCoins = lambda: []
        self.sc.log = SimpleNamespace(warning=self.warnings.append, id=bytes.hex)

    def ci(self, coin):
        def lockPrevout(prevout, bid_id, cursor):
            if prevout["txid"] in self.errors:
                raise self.errors[prevout["txid"]]
            self.locked.append((Coins(coin).name, prevout["txid"], bid_id[0]))

        def thawAfterCall():
            name: str = f"thaw {Coins(coin).name}"
            if name in self.errors:
                raise self.errors[name]
            self.locked.append(name)

        return SimpleNamespace(lockPrevout=lockPrevout, thawAfterCall=thawAfterCall)

    def hold(self, n: int, coin_from, coin_to, prefix: str, *txids) -> None:
        bid_id = bytes((n, 0xAB)) * 14
        offer_id = bytes((n,)) * 28
        self.sc.add(
            Offer(offer_id=offer_id, coin_from=coin_from, coin_to=coin_to), self.cursor
        )
        self.sc.add(Bid(bid_id=bid_id, offer_id=offer_id, active_ind=1), self.cursor)
        held = json.dumps([{"txid": txid, "vout": 0} for txid in txids])
        self.sc.add(DBKVString(key=f"{prefix}:{bid_id.hex()}", value=held), self.cursor)

    def test_every_held_output_is_locked_again_in_its_coins_wallet(self):
        self.hold(1, Coins.BTC, Coins.XMR, "bid_prevouts", "aa", "bb")
        self.hold(2, Coins.XMR, Coins.LTC, "offerer_prevouts", "cc")
        self.hold(3, Coins.XMR, Coins.LTC, "bid_prevouts", "dd")
        self.hold(4, Coins.BTC, Coins.DASH, "bid_prevouts", "ee")
        self.hold(5, Coins.PART, Coins.BTC, "bid_prevouts", "ff", "a0")
        self.sc.add(DBKVString(key="plan_target:01", value="5"), self.cursor)
        # Its own lock tx has spent ff
        spent = ValueError("Invalid parameter, expected unspent output")
        self.errors = {
            "aa": ValueError("busy"),
            "cc": ConnectionRefusedError("down"),
            "ff": spent,
        }
        BasicSwap.relockHeldOutputs(self.sc, self.cursor)
        self.assertEqual(
            self.locked, [("XMR", "bb", 1), ("LTC", "dd", 3), ("BTC", "a0", 5)]
        )
        self.assertEqual(len(self.warnings), 2)
        self.errors = {}
        self.locked.clear()
        BasicSwap.relockHeldOutputs(self.sc, self.cursor)
        self.assertEqual(
            self.locked,
            [
                ("XMR", "aa", 1),
                ("XMR", "bb", 1),
                ("LTC", "dd", 3),
                ("BTC", "ff", 5),
                ("BTC", "a0", 5),
                ("XMR", "cc", 2),
            ],
        )

    def test_what_a_stopped_call_left_frozen_is_thawed_before_outputs_are_relocked(
        self,
    ):
        self.hold(1, Coins.BTC, Coins.XMR, "bid_prevouts", "aa")
        self.sc.activeCoins = lambda: [Coins.WOW, Coins.XMR]
        self.errors = {"thaw WOW": ConnectionRefusedError("down")}
        BasicSwap.relockHeldOutputs(self.sc, self.cursor)
        self.assertEqual(self.locked, ["thaw XMR", ("XMR", "aa", 1)])
        self.assertEqual(len(self.warnings), 1)


class BidFundsProofTest(unittest.TestCase):
    def test_a_bid_proves_its_own_lock_and_a_plan_leg_its_reserved_outputs(self):
        ci = SimpleNamespace(
            sharesProvenOutputs=lambda: False,
            lockTxFee=lambda fee_rate: ("fee at", fee_rate),
            lockedOutpoints=lambda: {"locked"},
        )
        forgotten = {"txid": "bb" * 32, "vout": 2}
        sc = SimpleNamespace(
            ci=lambda coin: ci, heldPrevouts=lambda cursor: [forgotten]
        )
        sc.makeLockFundsProof = partial(BasicSwap.makeLockFundsProof, sc)
        msg = SimpleNamespace(amount_to=5000)
        offer = SimpleNamespace(coin_to=Coins.BTC)
        xmr_offer = SimpleNamespace(a_fee_rate=2, b_fee_rate=3)
        reserved = [{"txid": "aa" * 32, "vout": 1}]
        for extra_options, only in (
            ({}, None),
            ({"reserved_prevouts": reserved}, {(bytes.fromhex("aa" * 32), 1)}),
        ):
            with patch.object(funds_proof, "makeFundsProof") as make:
                BasicSwap.makeBidFundsProof(
                    sc, offer, xmr_offer, msg, extra_options, None
                )
            held = {"locked", (bytes.fromhex("bb" * 32), 2)}
            make.assert_called_once_with(
                ci, msg, 5000, held=held, only=only, lock_fee=("fee at", 3)
            )


class FollowerFundsTest(unittest.TestCase):
    """The leader's check of the follower's proof just before its own lock is sent.
    A test proof lists the outputs it names, as "1,2"."""

    def setUp(self):
        self.sc = DBMethods()
        self.sc.db = sqlite3.connect(":memory:")
        create_db_(self.sc.db, logging.getLogger("test"))
        self.cursor = self.sc.db.cursor()
        self.checked = []
        self.answer = None
        self.sc.ci = self.ci
        self.sc.is_reverse_ads_bid = lambda coin_from, coin_to: coin_from == Coins.XMR
        self.num_bids = 0

    def tearDown(self):
        self.sc.db.close()

    def ci(self, coin):
        def fundsProofError(proof, outpoints, amount, commitment):
            self.checked.append((Coins(coin), proof, amount, commitment))
            if isinstance(self.answer, Exception):
                raise self.answer
            return self.answer

        return SimpleNamespace(
            coin_name=lambda: Coins(coin).name,
            getOwnershipProofOutpoints=lambda proof: [
                SimpleNamespace(hash=int(n), n=0) for n in proof.decode().split(",")
            ],
            fundsProofError=fundsProofError,
        )

    def addBid(
        self,
        amount_to: int,
        bidder_proof: bytes | None,
        offerer_proof: bytes | None = None,
        state=BidStates.XMR_SWAP_HAVE_SCRIPT_COIN_SPEND_TX,
        coins=(Coins.BTC, Coins.XMR),
        commitment: bytes | None = b"signed",
        lock_b: bool = False,
        active_ind: int = 1,
    ) -> tuple:
        self.num_bids += 1
        offer = Offer(
            offer_id=b"offer" + bytes((self.num_bids,)),
            coin_from=int(coins[0]),
            coin_to=int(coins[1]),
            funds_proof=True,
        )
        bid = Bid(
            bid_id=b"bid" + bytes((self.num_bids,)),
            offer_id=offer.offer_id,
            active_ind=active_ind,
            amount_to=amount_to,
            funds_proof=bidder_proof,
            offerer_funds_proof=offerer_proof,
            funds_proof_commitment=commitment,
            state=int(state),
        )
        self.sc.add(offer, self.cursor)
        self.sc.add(bid, self.cursor)
        if lock_b:
            self.sc.add(
                SwapTx(bid_id=bid.bid_id, tx_type=TxTypes.XMR_SWAP_B_LOCK), self.cursor
            )
        return bid, offer

    def check(self, *args, **kwargs):
        bid, offer = self.addBid(
            *args, state=BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_TX_SIGS, **kwargs
        )
        self.checked.clear()
        return BasicSwap.followerFundsProofError(self.sc, bid, offer, self.cursor)

    def test_the_followers_proof_is_checked_for_its_lock(self):
        self.assertIsNone(self.check(500, b"1,2"))
        self.assertEqual(self.checked, [(Coins.XMR, b"1,2", 500, b"signed")])
        self.assertIsNone(self.check(700, b"1", b"3", coins=(Coins.XMR, Coins.BTC)))
        self.assertEqual(self.checked, [(Coins.XMR, b"3", 700, b"signed")])
        self.answer = "invalid funds proof"
        self.assertEqual(self.check(500, b"1"), "invalid funds proof")

    def test_a_missing_proof_is_an_error(self):
        self.assertEqual(self.check(500, None, b"1"), "no funds proof")
        self.assertEqual(
            self.check(500, b"1", None, coins=(Coins.XMR, Coins.BTC)), "no funds proof"
        )
        self.assertEqual(self.checked, [])

    def test_locks_owed_on_the_same_outputs_add_up(self):
        for args, kwargs in (
            ((100, b"2,9"), {}),
            (
                (1000, b"8,2", None),
                {"state": BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED},
            ),
            ((10000, b"2", b"1"), {"coins": (Coins.XMR, Coins.BTC)}),
        ):
            self.addBid(*args, **kwargs)
        self.assertIsNone(self.check(5, b"1,2"))
        self.assertEqual([c[2] for c in self.checked], [11105])

    def test_bids_that_owe_no_lock_on_the_outputs_are_not_counted(self):
        for args, kwargs in (
            ((100, b"3"), {}),
            ((100, b"1"), {"lock_b": True}),
            ((100, b"1"), {"active_ind": 0}),
            ((100, b"1"), {"commitment": None}),
            ((100, b"1"), {"state": BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_TX_SIGS}),
            ((100, b"1"), {"state": BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED}),
            ((100, b"1"), {"state": BidStates.XMR_SWAP_SCRIPT_TX_PREREFUND}),
            ((100, b"1"), {"coins": (Coins.BTC, Coins.LTC)}),
            ((100, b"1", b"3"), {"coins": (Coins.XMR, Coins.BTC)}),
        ):
            self.addBid(*args, **kwargs)
        self.assertIsNone(self.check(5, b"1,2"))
        self.assertEqual([c[2] for c in self.checked], [5])

    def test_a_node_that_does_not_answer_is_asked_again(self):
        for error in (ValueError("RPC error: no daemon"), ConnectionError("refused")):
            self.answer = error
            with self.assertRaises(TemporaryError):
                self.check(500, b"1")


class FundsProofPairTest(unittest.TestCase):
    def test_both_coins_of_a_reverse_offer_must_be_provable(self):
        def ci(coin):
            return SimpleNamespace(
                coin_name=lambda: Coins(coin).name,
                canProveFunds=lambda: coin != Coins.PART_ANON,
            )

        sc = SimpleNamespace(
            ci=ci,
            is_reverse_ads_bid=lambda coin_from, coin_to: coin_from
            in (Coins.XMR, Coins.PART_ANON),
        )
        for coin_from, coin_to, expect in (
            (Coins.BTC, Coins.XMR, None),
            (Coins.XMR, Coins.BTC, None),
            (Coins.BTC, Coins.PART_ANON, "PART_ANON bids can't prove their funds"),
            (Coins.PART_ANON, Coins.BTC, "PART_ANON offers can't prove their funds"),
        ):
            with self.subTest(coin_from=coin_from, coin_to=coin_to):
                self.assertEqual(
                    BasicSwap.fundsProofPairError(sc, coin_from, coin_to), expect
                )
        sc.is_reverse_ads_bid = lambda coin_from, coin_to: False
        self.assertIsNone(BasicSwap.fundsProofPairError(sc, Coins.PART_ANON, Coins.BTC))


class CanProveFundsTest(unittest.TestCase):
    def test_the_coins_that_can_prove_funds(self):
        can = (
            BTCInterface,
            BTCB2Interface,
            LTCInterface,
            FIROInterface,
            PARTInterface,
            XMRInterface,
            WOWInterface,
        )
        cannot = (
            PARTInterfaceBlind,
            PARTInterfaceAnon,
            DCRInterface,
            ETHInterface,
            BCHInterface,
        )
        for cls in can:
            self.assertTrue(cls.canProveFunds(), cls.__name__)
        for cls in cannot:
            self.assertFalse(cls.canProveFunds(), cls.__name__)


if __name__ == "__main__":
    unittest.main()
