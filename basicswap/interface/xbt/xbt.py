# -*- coding: utf-8 -*-

# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Bitcoin Blake2b swap interface."""

from struct import pack

from basicswap.chainparams import Coins
from basicswap.contrib.test_framework.messages import ser_string, sha256
from basicswap.interface.btc.btc import BTCInterface
from basicswap.interface.electrum_blockchain import (
    InvalidHeader,
    hash_header,
    serialize_header,
)
from basicswap.interface.xbt.chainparams import FORK_HEIGHT, XBT_FORK_HASH
from basicswap.interface.xbt.headers import XBTHeaderNet, tagged_hash
from basicswap.util import TemporaryError, ensure


class XBTInterface(BTCInterface):
    swap_sighash_type = 0x21  # ALL | UNIFIED

    @staticmethod
    def coin_type():
        return Coins.XBT

    def getAlternateRPCSeedID(self, seed: bytes) -> bytes:
        return self._getRPCSeedHash(seed)

    def setBackend(self, backend) -> None:
        super().setBackend(backend)
        if hasattr(backend, "setRawTransactionDecoder"):
            backend.setRawTransactionDecoder(self._describeElectrumTransaction)

    def _describeElectrumTransaction(self, txid, raw):
        # Verbose transaction lookup is optional on Electrum servers.
        details = self._describeTxLocal(raw)
        details.update(hex=raw, confirmations=0)
        backend = self.getBackend()
        for output in details["vout"]:
            script = bytes.fromhex(output["scriptPubKey"]["hex"])
            if not script or script.startswith(b"\x6a"):
                continue
            try:
                history = backend.getScriptHistory(script)
            except Exception:
                continue
            entry = next((row for row in history if row["txid"] == txid), None)
            if entry is None:
                continue
            height = entry["height"]
            if (
                height > 0
                and self._verifyTxMerkleElectrum(backend, txid, height) is True
            ):
                sync = self._headerChainElectrum(backend)
                chain = sync.bc_mgr.get_best_chain()
                header = chain.read_header(height)
                block_hash = hash_header(header)
                if header and self._merkle_block_hashes.get(txid) == block_hash:
                    details.update(
                        blockhash=block_hash,
                        blocktime=header["timestamp"],
                        height=height,
                        confirmations=chain.height() - height + 1,
                    )
            break
        return details

    def testDaemonRPC(self, with_wallet=True):
        if self._connection_type != "electrum":
            self.checkSwapChain(allow_sync=True)
        return super().testDaemonRPC(with_wallet)

    def ensureFundingReady(self) -> None:
        if self._connection_type == "electrum":
            self.checkSwapChain()

    def _verifiedElectrumTip(self, backend, tip, *, allow_ancestor=False):
        # The caller holds the header sync lock while using the selected chain.
        peer, height, raw = tip
        sync = self._headerChainElectrum(backend)
        chain = sync.bc_mgr.get_best_chain()
        if peer != backend.getServer().primary_key():
            raise TemporaryError("XBT Electrum primary changed during verification")
        if allow_ancestor:
            header = chain.read_header(height)
            if header and serialize_header(header) == raw:
                return chain, height
        if (
            sync.blockchain is chain
            and sync.tip_header
            and chain.check_header(sync.tip_header)
            and sync.tip >= chain.net.activation
            and chain.height() - sync.tip <= 1
        ):
            if sync.tip == height and serialize_header(sync.tip_header) == raw:
                return chain, height
            # A block can arrive between background sync and a swap action.
            # Only advance a single direct child of the verified best tip.
            if height == sync.tip + 1 and sync.tip == chain.height():
                try:
                    header = chain.net.decode_header(raw, height)
                except InvalidHeader as e:
                    raise TemporaryError(f"Invalid XBT Electrum tip: {e}") from e
                if chain.can_connect(header):
                    sync.process_header_at_tip(height, header)
                    backend.setVerifiedHeaderTip(peer, header)
                    return chain, height
        raise TemporaryError("XBT Electrum chain is not synchronized")

    def checkSwapChain(self, allow_sync=False):
        if self._connection_type == "electrum":
            backend = self.getBackend()
            tip = backend.getHeaderTip(fresh=True)
            with self._header_sync_lock:
                self._verifiedElectrumTip(backend, tip)
            return
        self._checkRPCChain(self.rpc, allow_sync=allow_sync)

    def getSweepDestination(self, rpc_wallet) -> str:
        # A BTC wallet can return a valid XBT address. Verify the receiving daemon.
        self._checkRPCChain(rpc_wallet)
        return super().getSweepDestination(rpc_wallet)

    def _checkRPCChain(self, rpc, *, allow_sync=False):
        info = rpc("getdeploymentinfo")
        deployment = info.get("blake2b", {})
        if self._network == "mainnet":
            ensure(
                deployment.get("height") == FORK_HEIGHT,
                "Unexpected Bitcoin Blake2b deployment",
            )
        else:
            ensure(
                rpc("getblockhash", [0]) == self.chainparams_network()["genesis_hash"],
                "Unexpected Bitcoin Blake2b RPC network",
            )
            if self._network == "testnet":
                ensure(
                    deployment.get("height") == 150308,
                    "Expected Bitcoin Blake2b testnet4",
                )
        height = info["height"]
        activation = deployment.get("height")
        ensure(isinstance(activation, int), "Missing Bitcoin Blake2b deployment height")
        if allow_sync and height < activation:
            return
        # Knots reports the rules for the next block. Wait for the fork block itself.
        ensure(
            height >= activation and deployment.get("active") is True,
            "Bitcoin Blake2b fork is not active",
        )
        if self._network == "mainnet":
            ensure(
                rpc("getblockhash", [FORK_HEIGHT]) == XBT_FORK_HASH,
                "Unexpected Bitcoin Blake2b fork checkpoint",
            )

    def _electrumHeaderNet(self):
        return XBTHeaderNet(self._network, self._electrumCheckpoints())

    def checkRefundSpendParent(self, txid: bytes, height: int) -> None:
        # The first refund spend reveals an adaptor secret. An older primary
        # on the verified chain can relay it, but an unresolved fork must wait.
        backend = self.getBackend()
        tip = backend.getHeaderTip(fresh=True)
        with self._header_sync_lock:
            chain, peer_height = self._verifiedElectrumTip(
                backend, tip, allow_ancestor=True
            )
            parent_hash = self._merkle_block_hashes.get(txid.hex())
            ensure(
                parent_hash
                and chain.check_hash(height, parent_hash)
                and peer_height - height + 1 >= max(1, self.blocks_confirmed),
                "XBT refund parent or primary tip is no longer verified",
            )

    def publishTx(self, tx: bytes):
        self.checkSwapChain()
        return super().publishTx(tx)

    def publishRefundTx(self, tx: bytes) -> str:
        if not self.useBackend():
            return self.publishTx(tx)
        # The swap engine has verified maturity. Every XBT peer authenticates
        # the fork during its handshake, including peers with a lagging tip.
        txid = self.getBackend().broadcastTransactionToPeers(
            tx.hex(), self.isTxExistsError
        )
        return self._recordElectrumBroadcast(tx, txid)

    def withdrawCoin(self, value: float, addr_to: str, subfee: bool):
        if self.useBackend():
            return super().withdrawCoin(value, addr_to, subfee)
        funded = self.createRawFundedTransaction(
            addr_to, self.make_int(value), sub_fee=subfee, lock_unspents=False
        )
        return self.publishTx(self.signTxWithWallet(bytes.fromhex(funded)))

    def swapSignatureHash(self, script, tx, input_n, value):
        # Contract and mercy spends commit to a single prevout.
        ensure(input_n == 0 and len(tx.vin) == 1, "Expected a single swap input")
        script = bytes(script)
        # The ordinary swap scripts spend P2WSH. The mercy spend uses P2WPKH
        # with the corresponding P2PKH scriptCode.
        if self.isScriptP2PKH(script):
            spent_script = self.getScriptForPubkeyHash(script[3:23])
        else:
            spent_script = self.getScriptDest(script)
        return self._unifiedHash(script, tx, input_n, [value], [spent_script])

    def walletSignatureHash(self, tx, index, script_code, utxos):
        scripts = [self.getDestForAddress(u["address"]) for u in utxos]
        return self._unifiedHash(
            bytes(script_code), tx, index, [u["value"] for u in utxos], scripts
        )

    def _unifiedHash(self, script, tx, input_n, values, spent_scripts):
        return tagged_hash(
            "UnifiedSighash",
            b"".join(
                (
                    bytes((0, self.swap_sighash_type)),
                    pack("<iIB", tx.nVersion, tx.nLockTime, 0),
                    sha256(b"".join(vin.prevout.serialize() for vin in tx.vin)),
                    sha256(b"".join(pack("<q", value) for value in values)),
                    sha256(b"".join(ser_string(s) for s in spent_scripts)),
                    sha256(b"".join(pack("<I", vin.nSequence) for vin in tx.vin)),
                    sha256(b"".join(out.serialize() for out in tx.vout)),
                    pack("<BI", 1, input_n),
                    ser_string(script),
                )
            ),
        )

    def signTxWithWallet(self, tx: bytes) -> bytes:
        self.ensureFundingReady()
        return super().signTxWithWallet(tx)

    def signRawTransactionWithWallet(self, tx_hex: str) -> dict:
        self.checkSwapChain()
        return self.rpc_wallet(
            "signrawtransactionwithwallet", [tx_hex, [], "ALL|UNIFIED"]
        )

    def signTxWithKey(self, tx, key, prev_amount=None):
        return self._signTxWithKeyLocal(tx, key, prev_amount)
