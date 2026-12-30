# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Bitcoin Blake2b swap interface."""

from struct import pack

from basicswap.chainparams import Coins
from basicswap.contrib.test_framework.messages import ser_string, sha256
from basicswap.interface.btc.btc import BTCInterface
from basicswap.interface.electrum_blockchain import serialize_header
from basicswap.interface.btcb2.chainparams import FORK_HEIGHT, BTCB2_FORK_HASH
from basicswap.interface.btcb2.electrum import BTCB2ElectrumConnection, electrum_network
from basicswap.interface.btcb2.headers import BTCB2HeaderNet, tagged_hash
from basicswap.util import TemporaryError, ensure


class BTCB2Interface(BTCInterface):
    sighash_type = 0x21  # ALL | UNIFIED
    electrum_connection_class = BTCB2ElectrumConnection

    @staticmethod
    def supportsElectrum(chain: str) -> bool:
        return chain in ("mainnet", "regtest")

    @staticmethod
    def validateElectrumSettings(chain, clearnet, onion, use_tor) -> None:
        electrum_network(chain, clearnet, onion, use_tor)

    @staticmethod
    def coin_type():
        return Coins.BTCB2

    getAlternateRPCSeedID = BTCInterface._getRPCSeedHash

    def testDaemonRPC(self, with_wallet=True):
        if self._connection_type != "electrum":
            self.checkSwapChain(allow_sync=True)
        return super().testDaemonRPC(with_wallet)

    def _verifiedElectrumTip(self, backend, *, allow_ancestor=False):
        # Check the primary's actual header before signing. BTC and BTCB2
        # share the same genesis and can report the same height.
        server = backend.getServer()
        peer = server.primary_key()
        tip = server.call("blockchain.headers.subscribe", [])
        height = tip.get("height") if isinstance(tip, dict) else None
        if type(height) is not int or height < 1:
            raise TemporaryError("Invalid BTCB2 Electrum tip")
        raw = tip.get("hex") or server.call("blockchain.block.header", [height])
        sync = self._headerChainElectrum(backend)
        chain = sync.bc_mgr.get_best_chain()
        if (
            peer is not None
            and peer == server.primary_key()
            and height >= chain.net.activation
            and (allow_ancestor or chain.height() - height <= 1)
            and sync.bc_mgr.has_more_work_than_forks(chain)
        ):
            header = chain.read_header(height)
            if header and serialize_header(header) == bytes.fromhex(raw):
                return chain, height
        raise TemporaryError("BTCB2 Electrum chain is not synchronized")

    def checkSwapChain(self, allow_sync=False):
        if self._connection_type == "electrum":
            with self._header_sync_lock:
                self._verifiedElectrumTip(self.getBackend())
            return
        self.checkRPCChain(self.rpc, allow_sync=allow_sync)

    def checkRPCChain(self, rpc, *, allow_sync=False):
        info = rpc("getdeploymentinfo")
        deployment = info.get("blake2b", {})
        activation = deployment.get("height")
        ensure(type(activation) is int, "Missing Bitcoin Blake2b deployment height")
        expected = self.chainparams_network().get("fork_height")
        if expected is not None:
            ensure(activation == expected, "Unexpected Bitcoin Blake2b deployment")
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

    def publishRefundSpend(self, tx: bytes, parent_txid: bytes, parent_info) -> str:
        if not self.useBackend():
            return self.publishTx(tx)
        # This spend reveals an adaptor secret. Require a current parent proof
        # on the verified chain, even if the swap recorded it as confirmed.
        height = parent_info["height"] if parent_info else 0
        with self._header_sync_lock:
            chain, peer_height = self._verifiedElectrumTip(
                self.getBackend(), allow_ancestor=True
            )
            parent_hash = self._merkle_block_hashes.get(parent_txid.hex())
            ensure(
                height > 0
                and parent_hash
                and chain.check_hash(height, parent_hash)
                and peer_height - height + 1 >= max(1, self.blocks_confirmed),
                "BTCB2 refund parent or primary tip is no longer verified",
            )
        return super().publishTx(tx)

    def publishTx(self, tx: bytes):
        self.checkSwapChain()
        return super().publishTx(tx)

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
                    bytes((0, self.sighash_type)),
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

    def signTxWithWallet(self, tx: bytes, prevtxs: list | None = None) -> bytes:
        if self.useBackend():
            self.checkSwapChain()
        return super().signTxWithWallet(tx, prevtxs)

    def signRawTransactionWithWallet(self, tx_hex: str, prevtxs=None) -> dict:
        self.checkSwapChain()
        return self.rpc_wallet(
            "signrawtransactionwithwallet", [tx_hex, prevtxs or [], "ALL|UNIFIED"]
        )

    def signTxWithKey(self, tx, key, prev_amount=None):
        return self._signTxWithKeyLocal(tx, key, prev_amount)
