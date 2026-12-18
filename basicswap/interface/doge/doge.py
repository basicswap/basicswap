# -*- coding: utf-8 -*-

# Copyright (c) 2024 The BasicSwap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

from basicswap.interface.btc.btc import BTCInterface
from basicswap.chainparams import Coins
from basicswap.util.crypto import hash160

from coincurve.keys import PublicKey
from basicswap.contrib.test_framework.script import (
    CScript,
    OP_DUP,
    OP_CHECKSIG,
    OP_HASH160,
    OP_EQUAL,
    OP_EQUALVERIFY,
    LegacySignatureHash,
    SIGHASH_ALL,
)


class DOGEInterface(BTCInterface):
    @staticmethod
    def retargetInterval() -> int | None:
        return None

    @staticmethod
    def coin_type():
        return Coins.DOGE

    def max_money(self) -> int:
        return 10000000000 * self.COIN()

    @staticmethod
    def est_lock_tx_vsize() -> int:
        return 192

    @staticmethod
    def est_tx_input_vsize() -> int:
        # P2PKH
        return 148

    @staticmethod
    def xmr_swap_b_lock_spend_tx_vsize() -> int:
        return 192

    def __init__(self, coin_settings, network, swap_client=None, **kwargs):
        super().__init__(
            coin_settings=coin_settings,
            network=network,
            swap_client=swap_client,
            **kwargs,
        )

    def getScriptDest(self, script: bytearray) -> bytearray:
        # P2SH

        script_hash = hash160(script)
        assert len(script_hash) == 20

        return CScript([OP_HASH160, script_hash, OP_EQUAL])

    def verifyOwnershipProof(
        self, proof: bytes, outpoints: list, utxos: dict, commitment: bytes
    ) -> bool:
        try:
            tx = self.loadTx(proof)
            expect = self.getOwnershipProofTx(
                outpoints,
                utxos[outpoints[0]].scriptPubKey,
                sum(utxos[outpoint].nValue for outpoint in outpoints),
                commitment,
            )
            if len(tx.vin) != len(outpoints):
                return False
            unsigned = self.loadTx(proof)
            for txin in unsigned.vin:
                txin.scriptSig = b""
            if self.getTxid(unsigned) != self.getTxid(expect):
                return False
            for i, outpoint in enumerate(outpoints):
                pushes = list(CScript(tx.vin[i].scriptSig))
                if len(pushes) != 2:
                    return False
                sig, pubkey = pushes
                prevout_script = utxos[outpoint].scriptPubKey
                if prevout_script != self.getScriptForPubkeyHash(
                    self.getPubkeyHash(pubkey)
                ):
                    return False
                if len(sig) < 1 or sig[-1] != SIGHASH_ALL:
                    return False
                sighash, err = LegacySignatureHash(
                    CScript(prevout_script), tx, i, SIGHASH_ALL
                )
                if err is not None:
                    return False
                if not PublicKey(pubkey).verify(sig[:-1], sighash, hasher=None):
                    return False
        except Exception as e:
            self._log.debug(f"verifyOwnershipProof: {e}")
            return False
        return True

    def getScriptForPubkeyHash(self, pkh: bytes) -> bytearray:
        # Return P2PKH
        return CScript([OP_DUP, OP_HASH160, pkh, OP_EQUALVERIFY, OP_CHECKSIG])

    def supportsTaproot(self) -> bool:
        return False

    def isValidTxoDest(self, script: bytes) -> bool:
        if self.isScriptP2PKH(script):
            return True
        if self.isScriptP2SH(script):
            return True
        return False

    def encodeScriptDest(self, script_dest: bytes) -> str:
        # Extract hash from script
        script_hash = script_dest[2:-1]
        return self.sh_to_address(script_hash)

    def getBLockSpendTxFee(self, tx, fee_rate: int) -> int:
        add_bytes = 107
        size = len(tx.serialize_with_witness()) + add_bytes
        pay_fee = self.feeForVSize(fee_rate, size)
        self._log.info(
            f"BLockSpendTx fee_rate, size, fee: {fee_rate}, {size}, {pay_fee}."
        )
        return pay_fee
