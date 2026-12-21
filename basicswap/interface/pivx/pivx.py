# -*- coding: utf-8 -*-

# Copyright (c) 2022 tecnovert
# Copyright (c) 2024 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

from basicswap.interface.btc.btc import BTCInterface
from basicswap.rpc import make_rpc_func
from basicswap.chainparams import Coins
from basicswap.util.address import decodeAddress
from basicswap.interface.pivx.contrib.messages import CTransaction
from basicswap.contrib.test_framework.messages import (
    CTransaction as BTCTransaction,
    StrictBytesIO,
)
from coincurve.keys import PublicKey
from basicswap.contrib.test_framework.script import (
    CScript,
    OP_DUP,
    OP_HASH160,
    OP_CHECKSIG,
    OP_EQUALVERIFY,
    LegacySignatureHash,
    SIGHASH_ALL,
)


class PIVXInterface(BTCInterface):
    @staticmethod
    def retargetInterval() -> int | None:
        return None

    @staticmethod
    def coin_type():
        return Coins.PIVX

    def __init__(self, coin_settings, network, swap_client=None, **kwargs):
        super().__init__(
            coin_settings=coin_settings,
            network=network,
            swap_client=swap_client,
            **kwargs,
        )
        # No multiwallet support
        self.rpc_wallet = make_rpc_func(
            self._rpcport, self._rpcauth, host=self._rpc_host
        )
        self.rpc_wallet_watch = self.rpc_wallet

    def encryptWallet(self, password: str, check_seed: bool = True):
        # Watchonly wallets are not encrypted

        seed_id_before: str = self.getWalletSeedID()

        self.rpc_wallet("encryptwallet", [password], timeout=120)

        if check_seed is False or seed_id_before == "Not found":
            return
        seed_id_after: str = self.getWalletSeedID()

        if seed_id_before == seed_id_after:
            return
        self._log.warning(f"{self.ticker()} wallet seed changed after encryption.")
        self._log.debug(
            f"seed_id_before: {seed_id_before} seed_id_after: {seed_id_after}."
        )
        self.setWalletSeedWarning(True)
        # Workaround for https://github.com/bitcoin/bitcoin/issues/26607
        chain_client_settings = self._sc.getChainClientSettings(
            self.coin_type()
        )  # basicswap.json

        if chain_client_settings.get("manage_daemon", False) is False:
            self._log.warning(
                f"{self.ticker()} manage_daemon is false. Can't attempt to fix."
            )
            return

    def signTxWithWallet(self, tx):
        rv = self.rpc("signrawtransaction", [tx.hex()])
        return bytes.fromhex(rv["hex"])

    def createRawFundedTransaction(
        self,
        addr_to: str,
        amount: int,
        sub_fee: bool = False,
        lock_unspents: bool = True,
        feerate: int = None,
        change_addr: str = None,
    ) -> str:
        txn = self.rpc(
            "createrawtransaction", [[], {addr_to: self.format_amount(amount)}]
        )
        if feerate:
            fee_rate = self.format_amount(feerate)
            fee_src = "specified"
        else:
            fee_rate, fee_src = self.get_fee_rate(self._conf_target)
        self._log.debug(
            f"Fee rate: {fee_rate}, source: {fee_src}, block target: {self._conf_target}"
        )
        options = {
            "lockUnspents": lock_unspents,
            "feeRate": fee_rate,
        }
        if change_addr:
            options["changeAddress"] = change_addr
        if sub_fee:
            options["subtractFeeFromOutputs"] = [
                0,
            ]
        return self.rpc("fundrawtransaction", [txn, options])["hex"]

    def createRawSignedTransaction(self, addr_to, amount) -> str:
        txn_funded = self.createRawFundedTransaction(addr_to, amount)
        return self.rpc("signrawtransaction", [txn_funded])["hex"]

    def decodeAddress(self, address):
        return decodeAddress(address)[1:]

    def getBlockWithTxns(self, block_hash):
        block = self.rpc("getblock", [block_hash, True])
        tx_rv = []
        for txid_str in block["tx"]:
            tx_dec = self.rpc("getrawtransaction", [txid_str, True])
            tx_rv.append(tx_dec)
        block["tx"] = tx_rv
        return block

    def withdrawCoin(self, value, addr_to, subfee):
        params = [addr_to, value, "", "", subfee]
        return self.rpc("sendtoaddress", params)

    def getSpendableBalance(self) -> int:
        return self.make_int(self.rpc("getwalletinfo")["balance"])

    def getBalances(self) -> tuple[int, int]:
        wi = self.rpc("getwalletinfo")
        balance = self.make_int(wi["balance"])
        return balance, balance + self.make_int(wi["unconfirmed_balance"])

    def loadTx(self, tx_bytes: bytes, allow_witness: bool = True) -> CTransaction:
        # Load tx from bytes to internal representation
        tx = CTransaction()
        tx.deserialize(StrictBytesIO(tx_bytes))
        return tx

    def verifyOwnershipProof(
        self, proof: bytes, outpoints: list, utxos: dict, commitment: bytes
    ) -> bool:
        try:
            # Bitcoin's CTransaction: LegacySignatureHash copies a witness PIVX's lacks
            tx = BTCTransaction()
            tx.deserialize(StrictBytesIO(proof), allow_witness=False)
            expect = self.getOwnershipProofTx(
                outpoints,
                utxos[outpoints[0]].scriptPubKey,
                sum(utxos[outpoint].nValue for outpoint in outpoints),
                commitment,
            )
            if len(tx.vin) != len(outpoints):
                return False
            unsigned = BTCTransaction(tx)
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

    def getBLockSpendTxFee(self, tx, fee_rate: int) -> int:
        add_bytes = 107
        size = len(tx.serialize_with_witness()) + add_bytes
        pay_fee = self.feeForVSize(fee_rate, size)
        self._log.info(
            f"BLockSpendTx fee_rate, size, fee: {fee_rate}, {size}, {pay_fee}."
        )
        return pay_fee

    def signTxWithKey(self, tx: bytes, key: bytes, prev_amount=None) -> bytes:
        key_wif = self.encodeKey(key)
        rv = self.rpc(
            "signrawtransaction",
            [
                tx.hex(),
                [],
                [
                    key_wif,
                ],
            ],
        )
        return bytes.fromhex(rv["hex"])

    def findConfirmedTxnByHash(self, txid_hex: str):
        # Only works for wallet txns
        try:
            rv = self.rpc("gettransaction", [txid_hex])
        except Exception as e:  # noqa: F841
            self._log.debug(
                "findConfirmedTxnByHash getrawtransaction failed: {}".format(txid_hex)
            )
            return None
        if "confirmations" in rv and rv["confirmations"] >= self.blocks_confirmed:
            block_height = self.getBlockHeader(rv["blockhash"])["height"]
            return {"txid": txid_hex, "amount": 0, "height": block_height}
        return None

    def getChainMedianTime(self) -> int:
        bestblockhash = self.rpc("getbestblockhash")
        bestblockheader = self.rpc(
            "getblockheader",
            [
                bestblockhash,
            ],
        )
        return bestblockheader["mediantime"]
