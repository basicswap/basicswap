# -*- coding: utf-8 -*-

# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Bitcoin Blake2b swap interface."""

import time
from struct import pack

from basicswap.chainparams import Coins
from basicswap.contrib.test_framework.messages import ser_string, sha256
from basicswap.interface.btc.btc import BTCInterface
from basicswap.interface.electrum_blockchain import (
    MAX_NUM_HEADERS_PER_REQUEST,
    hash_header,
    serialize_header,
)
from basicswap.interface.btcb2.chainparams import FORK_HEIGHT, BTCB2_FORK_HASH
from basicswap.interface.btcb2.headers import BTCB2HeaderNet, tagged_hash
from basicswap.util import TemporaryError, ensure


class BTCB2Interface(BTCInterface):
    swap_sighash_type = 0x21  # ALL | UNIFIED

    @staticmethod
    def coin_type():
        return Coins.BTCB2

    getAlternateRPCSeedID = BTCInterface._getRPCSeedHash

    def setBackend(self, backend) -> None:
        super().setBackend(backend)
        backend.raw_transaction_details = self._describeElectrumTransaction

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
            height = next(
                (row["height"] for row in history if row["txid"] == txid), None
            )
            if height is None:
                continue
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

    def _electrumServerTips(self, backend):
        server = backend.getServer()
        tips = server.get_server_tips(include_unannounced=True)
        tips.setdefault(server.primary_key(), None)
        return tips

    def _syncElectrumPeer(self, backend, key, sync, announced):
        from .electrum import BTCB2ElectrumTip

        primary = key == backend.getServer().primary_key()
        try:
            if primary:
                peer, height, raw = backend.header_tip.read()
                if key != peer:
                    raise TemporaryError("BTCB2 Electrum primary changed")
            else:
                # Electrs may stop sending notifications while its index advances.
                height, raw = BTCB2ElectrumTip.poll(sync.server.call)
            if sync.tip == height and sync.bc_mgr.check_header(sync.tip_header):
                if serialize_header(sync.tip_header) == raw:
                    return
            header = sync.bc_mgr.net.decode_header(raw, height)
            sync.process_header_at_tip(height, header)
        except Exception:
            self._header_syncs.pop(key, None)
            raise

    def _finishElectrumHeaderSync(self, backend):
        key = backend.getServer().primary_key()
        sync = self._header_syncs.get(key)
        best = self._header_bc_mgr.get_best_chain()
        self._headers_synced = bool(
            sync
            and sync.blockchain is best
            and best.check_header(sync.tip_header)
            and best.height() - sync.tip <= 1
            and self._header_bc_mgr.has_more_work_than_forks(best)
        )
        backend.header_tip.set_verified(
            key, sync.tip_header if self._headers_synced else None
        )

    def _refreshElectrumTip(self, backend):
        tip = backend.header_tip.read(fresh=True)
        if self._header_bc_mgr is not None and tip != backend.header_tip.verified_tip:
            gap = tip[1] - self._header_bc_mgr.get_best_chain().height()
            if 0 < gap <= MAX_NUM_HEADERS_PER_REQUEST:
                self._syncHeadersElectrum(backend)
        return tip

    def _verifiedElectrumTip(self, backend, tip, *, allow_ancestor=False):
        peer, height, raw = tip
        sync = self._headerChainElectrum(backend)
        chain = sync.bc_mgr.get_best_chain()
        if peer == backend.getServer().primary_key() and height >= chain.net.activation:
            if tip == backend.header_tip.verified_tip or allow_ancestor:
                header = chain.read_header(height)
                if header and serialize_header(header) == raw:
                    return chain, height
        raise TemporaryError("BTCB2 Electrum chain is not synchronized")

    def checkSwapChain(self, allow_sync=False):
        if self._connection_type == "electrum":
            backend = self.getBackend()
            tip = self._refreshElectrumTip(backend)
            with self._header_sync_lock:
                self._verifiedElectrumTip(backend, tip)
            return
        self.checkRPCChain(self.rpc, allow_sync=allow_sync)

    def checkRPCChain(self, rpc, *, allow_sync=False):
        info = rpc("getdeploymentinfo")
        deployment = info.get("blake2b", {})
        activation = deployment.get("height")
        expected = {"mainnet": FORK_HEIGHT, "testnet": 150308}.get(self._network)
        if expected is not None:
            ensure(activation == expected, "Unexpected Bitcoin Blake2b deployment")
        ensure(type(activation) is int, "Missing Bitcoin Blake2b deployment height")
        if self._network != "mainnet":
            genesis = self.chainparams_network()["genesis_hash"]
            ensure(
                rpc("getblockhash", [0]) == genesis,
                "Unexpected Bitcoin Blake2b RPC network",
            )
        height = info["height"]
        if allow_sync and height < activation:
            return
        # Knots reports the rules for the next block. Wait for the fork block itself.
        ensure(
            height >= activation and deployment.get("active") is True,
            "Bitcoin Blake2b fork is not active",
        )
        if self._network == "mainnet":
            ensure(
                rpc("getblockhash", [FORK_HEIGHT]) == BTCB2_FORK_HASH,
                "Unexpected Bitcoin Blake2b fork checkpoint",
            )

    def _electrumHeaderNet(self):
        return BTCB2HeaderNet(self._network, self._electrumCheckpoints())

    def checkRefundSpendParent(self, txid: bytes, height: int) -> None:
        # The first refund spend reveals an adaptor secret. An older primary
        # on the verified chain can relay it, but an unresolved fork must wait.
        backend = self.getBackend()
        tip = self._refreshElectrumTip(backend)
        with self._header_sync_lock:
            chain, peer_height = self._verifiedElectrumTip(
                backend, tip, allow_ancestor=True
            )
            parent_hash = self._merkle_block_hashes.get(txid.hex())
            ensure(
                parent_hash
                and chain.check_hash(height, parent_hash)
                and peer_height - height + 1 >= max(1, self.blocks_confirmed),
                "BTCB2 refund parent or primary tip is no longer verified",
            )

    def publishTx(self, tx: bytes):
        self.checkSwapChain()
        return super().publishTx(tx)

    def publishRefundTx(self, tx: bytes) -> str:
        if not self.useBackend():
            return self.publishTx(tx)
        return super().publishTx(tx, electrum_broadcast=self._broadcastRefund)

    def _broadcastRefund(self, tx_hex: str) -> str:
        """Try the primary, then connected peers in descending tip order."""
        server = self.getBackend().getServer()
        txid = self.getTxid(tx_hex).hex()
        primary = server.primary_key()
        tips = server.get_server_tips()
        tips.pop(primary, None)
        deadline = time.monotonic() + 30
        last_error = TemporaryError("Timed out broadcasting transaction")
        for key in (primary, *sorted(tips, key=tips.get, reverse=True)):
            timeout = min(10, deadline - time.monotonic())
            if timeout <= 0:
                break
            try:
                result = server.call_on(
                    key, "blockchain.transaction.broadcast", [tx_hex], timeout=timeout
                )
                if result != txid:
                    raise ValueError("Unexpected broadcast transaction ID")
            except Exception as e:
                if not self.isTxExistsError(str(e)):
                    last_error = e
                    continue
            return txid
        raise last_error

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
        if self.useBackend():
            self.checkSwapChain()
        return super().signTxWithWallet(tx)

    def signRawTransactionWithWallet(self, tx_hex: str) -> dict:
        self.checkSwapChain()
        return self.rpc_wallet(
            "signrawtransactionwithwallet", [tx_hex, [], "ALL|UNIFIED"]
        )

    def signTxWithKey(self, tx, key, prev_amount=None):
        return self._signTxWithKeyLocal(tx, key, prev_amount)
