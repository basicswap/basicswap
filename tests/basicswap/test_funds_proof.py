# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import unittest

from basicswap.contrib.test_framework.script import (
    CScript,
    LegacySignatureHash,
    SIGHASH_ALL,
)
from basicswap.contrib.test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
)
from basicswap import funds_proof
from basicswap.interface.bch.bch import BCHInterface
from basicswap.interface.btc.btc import BTCInterface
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
from basicswap.interface.xmr.xmr import XMRInterface
from basicswap.db import XmrSwap
from basicswap.messages_npb import ADSBidIntentMessage, XmrBidMessage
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
        utxos = ci.listUtxos()
        self.assertEqual(len(utxos), 1)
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
    return [forward, reverse]


class RecordingCi:
    def __init__(self, error=None, num_outputs: int = 1):
        self.error = error
        self.num_outputs = num_outputs
        self.calls = []

    def getWalletOwnershipProof(self, amount, commitment):
        self.calls.append(("prove", amount, commitment))
        return b"proof"

    def getOwnershipProofOutpoints(self, proof):
        return [("outpoint", proof)] * self.num_outputs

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
                msg.amount_to += 1
                self.assertNotEqual(funds_proof.fundsProofCommitment(msg), commitment)
                msg.amount_to -= 1
                msg.offer_msg_id = bytes(28)
                self.assertNotEqual(funds_proof.fundsProofCommitment(msg), commitment)

    def test_the_offerer_gets_the_bidders_commitment_from_the_received_bytes(self):
        for msg in bidMessages():
            with self.subTest(type(msg).__name__):
                sent = funds_proof.fundsProofCommitment(msg)
                msg.funds_proof = b"\x01" * 300
                received = type(msg)(init_all=False)
                received.from_bytes(msg.to_bytes())
                self.assertEqual(received.funds_proof, msg.funds_proof)
                self.assertEqual(funds_proof.fundsProofCommitment(received), sent)


class ProveAndCheckTest(unittest.TestCase):
    def test_the_proof_covers_amount_to_under_the_commitment(self):
        for msg in bidMessages():
            with self.subTest(type(msg).__name__):
                ci = RecordingCi()
                self.assertEqual(funds_proof.makeFundsProof(ci, msg), b"proof")
                msg.funds_proof = b"proof"
                self.assertIsNone(funds_proof.fundsProofError(ci, msg))
                commitment = funds_proof.fundsProofCommitment(msg)
                self.assertEqual(ci.calls[0], ("prove", msg.amount_to, commitment))
                self.assertEqual(
                    ci.calls[1],
                    (
                        "check",
                        b"proof",
                        [("outpoint", b"proof")],
                        msg.amount_to,
                        commitment,
                    ),
                )

    def test_a_missing_or_failing_proof_is_an_error(self):
        msg = bidMessages()[0]
        self.assertEqual(
            funds_proof.fundsProofError(RecordingCi(), msg), "no funds proof"
        )
        received = XmrBidMessage(init_all=False)
        received.from_bytes(msg.to_bytes())
        self.assertEqual(
            funds_proof.fundsProofError(RecordingCi(), received), "no funds proof"
        )
        msg.funds_proof = b"proof"
        self.assertEqual(
            funds_proof.fundsProofError(RecordingCi("invalid funds proof"), msg),
            "invalid funds proof",
        )


class OutputCapTest(unittest.TestCase):
    def test_a_proof_names_at_most_the_cap_of_outputs(self):
        cap = funds_proof.MAX_FUNDS_PROOF_OUTPUTS
        msg = bidMessages()[0]
        self.assertEqual(
            funds_proof.makeFundsProof(RecordingCi(num_outputs=cap), msg), b"proof"
        )
        with self.assertRaisesRegex(ValueError, f"at most {cap} outputs"):
            funds_proof.makeFundsProof(RecordingCi(num_outputs=cap + 1), msg)

        msg.funds_proof = b"proof"
        self.assertIsNone(
            funds_proof.fundsProofError(RecordingCi(num_outputs=cap), msg)
        )
        over = RecordingCi(num_outputs=cap + 1)
        self.assertEqual(
            funds_proof.fundsProofError(over, msg), "funds proof names too many outputs"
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


class LegacyOwnershipProofTest(unittest.TestCase):
    def signedProof(self, ci, commitment: bytes):
        key = PrivateKey(bytes(31) + b"\x07")
        pubkey = key.public_key.format()
        script = bytes(ci.getScriptForPubkeyHash(hash160(pubkey)))
        outpoint = COutPoint(0x1234, 1)
        utxos = {outpoint: ci.txoType()(150000, script)}
        tx = ci.getOwnershipProofTx([outpoint], script, 150000, commitment)
        sighash, _ = LegacySignatureHash(CScript(script), tx, 0, SIGHASH_ALL)
        sig = key.sign(sighash, hasher=None) + bytes((SIGHASH_ALL,))
        tx.vin[0].scriptSig = CScript([sig, pubkey])
        return tx.serialize(), [outpoint], utxos

    def test_coins_without_segwit_verify_a_proof_signed_in_the_scriptsig(self):
        commitment = bytes(range(32))
        for cls in (DASHInterface, DOGEInterface, PIVXInterface):
            with self.subTest(cls.__name__):
                settings = dict(REQUIRED_SETTINGS)
                settings.update({"rpcport": 0, "rpcauth": "none", "use_segwit": False})
                ci = cls(settings, "regtest")
                proof, outpoints, utxos = self.signedProof(ci, commitment)
                self.assertTrue(
                    ci.verifyOwnershipProof(proof, outpoints, utxos, commitment)
                )
                self.assertFalse(
                    ci.verifyOwnershipProof(proof, outpoints, utxos, bytes(32))
                )
                other = {outpoints[0]: ci.txoType()(150000, b"\x51")}
                self.assertFalse(
                    ci.verifyOwnershipProof(proof, outpoints, other, commitment)
                )
                self.assertFalse(
                    BTCInterface.verifyOwnershipProof(
                        ci, proof, outpoints, utxos, commitment
                    )
                )


class CanProveFundsTest(unittest.TestCase):
    def test_the_coins_that_can_prove_funds(self):
        can = (
            BTCInterface,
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
