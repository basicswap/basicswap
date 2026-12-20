# -*- coding: utf-8 -*-

# Copyright (c) 2020-2024 tecnovert
# Copyright (c) 2024-2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import base64
import copy
import hashlib
import json
import logging
import mmap
import os
import shutil
import sqlite3
import threading
import time
import traceback

from pathlib import Path

from basicswap.basicswap_util import (
    getVoutByAddress,
    getVoutByScriptPubKey,
)
from basicswap.interface.base import Secp256k1Interface
from basicswap.interface.electrumx import ElectrumConnection
from basicswap.interface.utils import FeeValidator
from basicswap.util import (
    FEE_RATE_CACHE_SECONDS,
    TemporaryError,
    b2i,
    ensure,
    i2b,
    i2h,
)
from basicswap.util.extkey import ExtKeyPair
from basicswap.util.script import (
    SerialiseNumCompact,
    decodeScriptNum,
    getCompactSizeLen,
    getWitnessElementLen,
)
from basicswap.util.address import (
    b58decode,
    b58encode,
    decodeAddress,
    decodeWif,
    pubkeyToAddress,
    toWIF,
)
from basicswap.util.crypto import (
    hash160,
    sha256,
)
from basicswap.interface.electrum_blockchain import (
    BlockchainManager,
    ChainConflict,
    ChainResolutionMode,
    HeaderNet,
    HeaderSync,
    MerkleVerificationFailure,
    hash_header,
    is_valid_tx,
    verify_tx_is_in_block,
)
from coincurve.keys import (
    PrivateKey,
    PublicKey,
)
from coincurve.types import ffi
from coincurve.ecdsaotves import (
    ecdsaotves_enc_sign,
    ecdsaotves_enc_verify,
    ecdsaotves_dec_sig,
    ecdsaotves_rec_enc_key,
)

from basicswap.contrib.test_framework import segwit_addr
from basicswap.contrib.test_framework.descriptors import descsum_create
from basicswap.contrib.test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    MAX_BIP125_RBF_SEQUENCE,
    StrictBytesIO,
)
from basicswap.contrib.test_framework.script import (
    CScript,
    CScriptOp,
    LegacySignatureHash,
    OP_0,
    OP_1,
    OP_2,
    OP_CHECKMULTISIG,
    OP_CHECKSEQUENCEVERIFY,
    OP_CHECKSIG,
    OP_DROP,
    OP_DUP,
    OP_ELSE,
    OP_ENDIF,
    OP_EQUAL,
    OP_EQUALVERIFY,
    OP_HASH160,
    OP_IF,
    OP_RETURN,
    SIGHASH_ALL,
    SegwitV0SignatureHash,
)
from basicswap.basicswap_util import (
    ADAPTOR_SIG_LOCK_SPEND_FEE_BUFFER,
    TxLockTypes,
)

from basicswap.chainparams import Coins, electrum_coins
from basicswap.rpc import RPCError, callrpc_batch, make_rpc_func, openrpc

SEQUENCE_LOCKTIME_GRANULARITY = 9  # 512 seconds
SEQUENCE_LOCKTIME_TYPE_FLAG = 1 << 22
SEQUENCE_LOCKTIME_MASK = 0x0000FFFF
MAX_PROOF_UTXOS = 4
CPFP_URGENT_MULTIPLIER = 1.5
CPFP_MAX_RATE_MULTIPLIER = 8
# The highest height a locktime can name, so an ownership proof can never be mined
OWNERSHIP_PROOF_LOCKTIME = 499999999


def ensure_op(v, err_string="Bad opcode"):
    ensure(v, err_string)


def findOutput(tx, script_pk: bytes, vout: int | None = None):
    if vout is not None:
        # Several outputs may pay the script, only the validated one counts
        if 0 <= vout < len(tx.vout) and tx.vout[vout].scriptPubKey == script_pk:
            return vout
        return None
    for i in range(len(tx.vout)):
        if tx.vout[i].scriptPubKey == script_pk:
            return i
    return None


def find_vout_for_address_from_txobj(tx_obj, addr: str, prefer=None) -> int:
    """
    Locate the vout index of the given transaction sending to the
    given address, the first one prefer accepts if any.
    Raises runtime error exception if not found.
    """
    first = None
    for i in range(len(tx_obj["vout"])):
        scriptPubKey = tx_obj["vout"][i]["scriptPubKey"]
        if "addresses" in scriptPubKey:
            pays_addr = any([addr == a for a in scriptPubKey["addresses"]])
        else:
            pays_addr = addr == scriptPubKey.get("address")
        if not pays_addr:
            continue
        if prefer is None or prefer(tx_obj["vout"][i]):
            return i
        if first is None:
            first = i
    if first is not None:
        return first
    raise RuntimeError(
        "Vout not found for address: txid={}, addr={}".format(tx_obj["txid"], addr)
    )


def extractScriptLockScriptValues(script_bytes: bytes) -> (bytes, bytes):
    script_len = len(script_bytes)
    ensure(script_len == 71, "Bad script length")
    o = 0
    ensure_op(script_bytes[o] == OP_2)
    ensure_op(script_bytes[o + 1] == 33)
    o += 2
    pk1 = script_bytes[o : o + 33]
    o += 33
    ensure_op(script_bytes[o] == 33)
    o += 1
    pk2 = script_bytes[o : o + 33]
    o += 33
    ensure_op(script_bytes[o] == OP_2)
    ensure_op(script_bytes[o + 1] == OP_CHECKMULTISIG)

    return pk1, pk2


def extractScriptLockRefundScriptValues(script_bytes: bytes):
    script_len = len(script_bytes)
    ensure(script_len > 76, "Bad script length")
    ensure_op(script_bytes[0] == OP_IF)
    ensure_op(script_bytes[1] == OP_1)
    ensure_op(script_bytes[2] == OP_CHECKSEQUENCEVERIFY)
    ensure_op(script_bytes[3] == OP_DROP)
    ensure_op(script_bytes[4] == OP_2)
    ensure_op(script_bytes[5] == 33)
    pk1 = script_bytes[6 : 6 + 33]
    ensure_op(script_bytes[39] == 33)
    pk2 = script_bytes[40 : 40 + 33]
    ensure_op(script_bytes[73] == OP_2)
    ensure_op(script_bytes[74] == OP_CHECKMULTISIG)
    ensure_op(script_bytes[75] == OP_ELSE)
    o = 76
    csv_val, nb = decodeScriptNum(script_bytes, o)
    o += nb

    ensure(script_len == o + 5 + 33, "Bad script length")  # Fails if script too long
    ensure_op(script_bytes[o] == OP_CHECKSEQUENCEVERIFY)
    o += 1
    ensure_op(script_bytes[o] == OP_DROP)
    o += 1
    ensure_op(script_bytes[o] == 33)
    o += 1
    pk3 = script_bytes[o : o + 33]
    o += 33
    ensure_op(script_bytes[o] == OP_CHECKSIG)
    o += 1
    ensure_op(script_bytes[o] == OP_ENDIF)

    return pk1, pk2, csv_val, pk3


class BTCInterface(FeeValidator, Secp256k1Interface):
    _scantxoutset_lock = threading.Lock()
    _MAX_SCANTXOUTSET_RETRIES = 3
    sighash_type = SIGHASH_ALL
    electrum_connection_class = ElectrumConnection

    @classmethod
    def supportsElectrum(cls, chain: str) -> bool:
        return cls.coin_type() in electrum_coins

    @staticmethod
    def retargetInterval() -> int | None:
        return 2016

    @staticmethod
    def coin_type():
        return Coins.BTC

    @staticmethod
    def canProveFunds() -> bool:
        return True

    @staticmethod
    def COIN():
        return COIN

    @staticmethod
    def exp() -> int:
        return 8

    @staticmethod
    def nbk() -> int:
        return 32

    @staticmethod
    def nbK() -> int:  # No. of bytes requires to encode a public key
        return 33

    @staticmethod
    def witnessScaleFactor() -> int:
        return 4

    @staticmethod
    def dustRelayFee() -> int:
        return 3000

    # The module's outputDustThreshold, so both sides find the same outputs dust
    @classmethod
    def outputDustThreshold(cls, script: bytes) -> int:
        if len(script) > 0 and script[0] == OP_RETURN:
            return 0
        n: int = len(script)
        witness: bool = (
            4 <= n <= 42
            and (script[0] == OP_0 or OP_1 <= script[0] <= OP_1 + 15)
            and script[1] + 2 == n
        )
        input_size: int = (
            32 + 4 + 1 + 4 + (107 // cls.witnessScaleFactor() if witness else 107)
        )
        size: int = 8 + (1 if n < 253 else 3) + n + input_size
        fee: int = cls.feeForVSize(cls.dustRelayFee(), size)
        return 1 if fee == 0 and cls.dustRelayFee() > 0 else fee

    @staticmethod
    def txVersion() -> int:
        return 2

    @staticmethod
    def getTxOutputValue(tx) -> int:
        rv = 0
        for output in tx.vout:
            rv += output.nValue
        return rv

    @staticmethod
    def est_lock_tx_vsize() -> int:
        return 110

    @classmethod
    def est_tx_input_vsize(cls) -> int:
        # est_lock_tx_vsize covers one input, each further input adds this.
        return 41 + 108 // cls.witnessScaleFactor()

    @classmethod
    def est_split_tx_vsize(cls, num_outputs: int) -> int:
        # One input, plus change.
        return 10 + cls.est_tx_input_vsize() + (num_outputs + 1) * 34

    @staticmethod
    def supports_add_inputs() -> bool:
        return True

    @staticmethod
    def xmr_swap_a_lock_spend_tx_vsize() -> int:
        return 147

    @staticmethod
    def xmr_swap_a_lock_refund_tx_vsize() -> int:
        return 150

    @staticmethod
    def xmr_swap_b_lock_spend_tx_vsize() -> int:
        return 110

    @staticmethod
    def getdustlimit() -> int:
        return 5460

    @staticmethod
    def txoType():
        return CTxOut

    @staticmethod
    def outpointType():
        return COutPoint

    @staticmethod
    def txiType():
        return CTxIn

    @staticmethod
    def getExpectedSequence(lockType: int, lockVal: int) -> int:
        ensure(lockVal >= 1, "Bad lockVal")
        if lockType == TxLockTypes.SEQUENCE_LOCK_BLOCKS:
            return lockVal
        if lockType == TxLockTypes.SEQUENCE_LOCK_TIME:
            secondsLocked = lockVal
            # Ensure the locked time is never less than lockVal
            if secondsLocked % (1 << SEQUENCE_LOCKTIME_GRANULARITY) != 0:
                secondsLocked += 1 << SEQUENCE_LOCKTIME_GRANULARITY
            secondsLocked >>= SEQUENCE_LOCKTIME_GRANULARITY
            return secondsLocked | SEQUENCE_LOCKTIME_TYPE_FLAG
        raise ValueError("Unknown lock type")

    @staticmethod
    def decodeSequence(lock_value: int) -> int:
        # Return the raw value
        if lock_value & SEQUENCE_LOCKTIME_TYPE_FLAG:
            return (
                lock_value & SEQUENCE_LOCKTIME_MASK
            ) << SEQUENCE_LOCKTIME_GRANULARITY
        return lock_value & SEQUENCE_LOCKTIME_MASK

    @staticmethod
    def depth_spendable() -> int:
        return 0

    @staticmethod
    def findOutput(tx, script_pk: bytes) -> int | None:
        return findOutput(tx, script_pk)

    def __init__(self, coin_settings, network, swap_client=None, **kwargs):
        self._sc = swap_client
        self._log = self._sc.log if self._sc and self._sc.log else logging
        super().__init__(
            coin_settings=coin_settings,
            network=network,
            swap_client=swap_client,
            **kwargs,
        )
        self._rpc_fee_rate_cache = {}
        self._rpc_host = coin_settings.get("rpchost", "127.0.0.1")
        self._rpcport = coin_settings["rpcport"]
        self._rpcauth = coin_settings["rpcauth"]
        self.rpc = make_rpc_func(self._rpcport, self._rpcauth, host=self._rpc_host)
        self._rpc_wallet = coin_settings.get("wallet_name", "wallet.dat")
        self._rpc_wallet_watch = coin_settings.get(
            "watch_wallet_name", self._rpc_wallet
        )
        self.rpc_wallet = make_rpc_func(
            self._rpcport, self._rpcauth, host=self._rpc_host, wallet=self._rpc_wallet
        )
        if self._rpc_wallet_watch == self._rpc_wallet:
            self.rpc_wallet_watch = self.rpc_wallet
        else:
            self.rpc_wallet_watch = make_rpc_func(
                self._rpcport,
                self._rpcauth,
                host=self._rpc_host,
                wallet=self._rpc_wallet_watch,
            )
        self.blocks_confirmed = coin_settings["blocks_confirmed"]
        self.setConfTarget(coin_settings["conf_target"])
        self._use_segwit = coin_settings["use_segwit"]
        self._connection_type = coin_settings["connection_type"]
        self._is_knots: bool = False
        self._expect_seedid_hex = None
        self._use_descriptors = coin_settings.get("use_descriptors", False)
        # Use hardened account indices to match existing wallet keys, only applies when use_descriptors is True
        self._use_legacy_key_paths = coin_settings.get("use_legacy_key_paths", False)
        self._disable_lock_tx_rbf = False
        self._wallet_manager = None
        self._backend = None
        self._pending_utxos_map: dict[tuple, list] = {}
        self._pending_utxos_lock = threading.Lock()
        self._utxo_reserve_lock = threading.RLock()
        self._merkle_verified: dict[str, int] = {}
        self._merkle_block_hashes: dict[str, str] = {}
        self._header_bc_mgr = None
        self._header_syncs: dict[str, HeaderSync] = {}
        self._header_sync_lock = threading.Lock()
        self._headers_synced: bool = False
        self._buried_history: set[str] = set()
        self._median_time_cache: int | None = None

    def setBackend(self, backend) -> None:
        self._backend = backend
        if hasattr(backend, "setTxidFunction"):
            backend.setTxidFunction(lambda tx_hex: self.getTxid(tx_hex).hex())
        self._log.debug(f"{self.coin_name()} using backend: {type(backend).__name__}")

    def getBackend(self):
        return self._backend

    def useBackend(self) -> bool:
        return self._connection_type == "electrum" and self._backend is not None

    def _getTxInputsKey(self, tx) -> tuple:
        return tuple((vin.prevout.hash, vin.prevout.n) for vin in tx.vin)

    def _getPendingUtxos(self, tx) -> list | None:
        tx_key = self._getTxInputsKey(tx)
        with self._pending_utxos_lock:
            return self._pending_utxos_map.get(tx_key)

    def _clearPendingUtxos(self, tx) -> None:
        tx_key = self._getTxInputsKey(tx)
        with self._pending_utxos_lock:
            self._pending_utxos_map.pop(tx_key, None)

    def getWalletManager(self):
        if self._wallet_manager is not None:
            return self._wallet_manager
        if self._sc and hasattr(self._sc, "getWalletManager"):
            wm = self._sc.getWalletManager()
            if wm and wm.isInitialized(self.coin_type()):
                self._wallet_manager = wm
                return wm
        return None

    def open_rpc(self, wallet=None, timeout=10):
        # Timeout is per call
        return openrpc(
            self._rpcport,
            self._rpcauth,
            wallet=wallet,
            host=self._rpc_host,
            timeout=timeout,
        )

    def json_request(self, rpc_conn, method, params):
        try:
            v = rpc_conn.json_request(method, params)
            r = json.loads(v.decode("utf-8"))
        except Exception as ex:
            traceback.print_exc()
            raise ValueError("RPC Server Error " + str(ex))
        if "error" in r and r["error"] is not None:
            raise RPCError(r["error"])
        return r["result"]

    def close_rpc(self, rpc_conn):
        rpc_conn.close()

    def checkWallets(self) -> int:
        if self._connection_type == "electrum":
            wm = self.getWalletManager()
            if wm and wm.isInitialized(self.coin_type()):
                return 1
            return 0

        wallets = self.rpc("listwallets")

        if self._rpc_wallet not in wallets:
            self._log.debug(
                f'{self.ticker()} wallet: "{self._rpc_wallet}" not active, attempting to load.'
            )
            try:
                self.rpc(
                    "loadwallet",
                    [
                        self._rpc_wallet,
                    ],
                )
                wallets = self.rpc("listwallets")
            except Exception as e:
                self._log.debug(f'Error loading wallet "{self._rpc_wallet}": {e}.')
                if "legacy wallet" in str(e).lower():
                    self._log.error(
                        f'{self.coin_name()} wallet "{self._rpc_wallet}" is a legacy wallet.  Stop BasicSwap and run basicswap-prepare --migratewallets.'
                    )
                elif "does not exist" in str(e) or "Path does not exist" in str(e):
                    try:
                        wallet_dirs = self.rpc("listwalletdir")
                        existing = [w["name"] for w in wallet_dirs.get("wallets", [])]
                    except Exception:
                        existing = []
                    if len(existing) == 0:
                        self._log.info(
                            f'Creating wallet "{self._rpc_wallet}" for {self.coin_name()}.'
                        )
                        try:
                            self.createWallet(self._rpc_wallet)
                            wallets = self.rpc("listwallets")
                            if self.getWalletSeedID() == "Not found":
                                self._log.info(
                                    f"Initializing HD seed for {self.coin_name()}."
                                )
                                self._sc.initialiseWallet(self.coin_type())
                        except Exception as create_e:
                            self._log.error(f"Error creating wallet: {create_e}")

        if (
            self._rpc_wallet_watch != self._rpc_wallet
            and self._rpc_wallet_watch not in wallets
        ):
            self._log.debug(
                f'{self.ticker()} watchonly wallet: "{self._rpc_wallet_watch}" not active, attempting to load.'
            )
            try:
                self.rpc(
                    "loadwallet",
                    [
                        self._rpc_wallet_watch,
                    ],
                )
                wallets = self.rpc("listwallets")
            except Exception as e:
                self._log.debug(
                    f'Error loading {self.ticker()} watchonly wallet "{self._rpc_wallet_watch}": {e}.'
                )

        # Wallet name is "" for some LTC and PART installs on older cores
        if self._rpc_wallet not in wallets and len(wallets) > 0:
            if "" in wallets:
                # Setting wallet= in the coin .conf file should also work
                self._log.warning(
                    f"Nameless {self.ticker()} wallet found."
                    + '\nPlease set the "wallet_name" coin setting to "" or recreate the wallet'
                )

        if self._rpc_wallet not in wallets:
            raise RuntimeError(
                f'{self.ticker()} wallet "{self._rpc_wallet}" not active'
            )
        if self._rpc_wallet_watch not in wallets:
            raise RuntimeError(
                f'{self.ticker()} watchonly wallet "{self._rpc_wallet_watch}" not active'
            )
        return len(wallets)

    def checkSwapChain(self) -> None:
        # Upgrading an older Knots node moves it to the Blake2b chain while basicswap runs
        if self._is_knots:
            self.checkRPCChain(self.rpc)

    def checkRPCChain(self, rpc) -> None:
        # Knots from 29.4.1 follows the Blake2b fork, where Bitcoin's addresses and signatures stay valid
        if self.coin_type() != Coins.BTC:
            return
        try:
            info = rpc("getdeploymentinfo")
        except RPCError as e:
            # Not in Bitcoin Core before 23, which can't follow the fork
            if e.message == "Method not found":
                return
            raise
        ensure(
            "blake2b" not in info,
            "The Bitcoin node follows the Bitcoin Blake2b chain, not Bitcoin",
        )

    def testDaemonRPC(self, with_wallet=True) -> None:
        if self._connection_type == "electrum":
            if self.useBackend():
                self._backend.getBlockHeight()
                return
            raise ValueError(f"No electrum backend available for {self.coin_name()}")
        if not with_wallet and self.coin_type() == Coins.BTC:
            self.checkRPCChain(self.rpc)
            subversion: str = self.rpc("getnetworkinfo")["subversion"]
            self._is_knots = "knots" in subversion.lower()
        self.rpc_wallet("getwalletinfo" if with_wallet else "getblockchaininfo")

    def getDaemonVersion(self):
        if self._core_version is None:
            if self.useBackend():
                try:
                    self._core_version = self._backend.getServerVersion()
                except Exception:
                    self._core_version = "electrum"
            else:
                self._core_version = self.rpc("getnetworkinfo", timeout=30)["version"]
        return self._core_version

    def getElectrumServer(self) -> str:
        if self.useBackend() and hasattr(self._backend, "getServerHost"):
            return self._backend.getServerHost()
        return None

    def getBlockchainInfo(self):
        if self.useBackend():
            return {"blocks": self.getChainHeight(), "verificationprogress": 1.0}
        return self.rpc("getblockchaininfo")

    def getChainHeight(self) -> int:
        if self.useBackend():
            sync = self._headerChainElectrum(self._backend)
            return sync.bc_mgr.get_best_chain().height()
        return self.rpc("getblockcount")

    def getTxLocktime(self, tx_data: bytes) -> int:
        tx_obj = self.loadTx(tx_data)
        return tx_obj.nLockTime

    def getTxInSequence(self, tx_data: bytes, vout: int) -> int:
        tx_obj = self.loadTx(tx_data)
        return tx_obj.vin[vout].nSequence

    def getChainMedianTime(self) -> int | None:
        if self.useBackend():
            return self._getChainMedianTimeElectrum()
        try:
            mtp = self.rpc("getblockchaininfo")["mediantime"]
            self._median_time_cache = mtp
            return mtp
        except Exception as e:
            # A stale value overstates csvLockRemaining by the length of the outage
            self._log.warning(f"getChainMedianTime rpc error: {e}")
            return None

    def _getChainMedianTimeElectrum(self) -> int | None:
        backend = self.getBackend()
        if not backend:
            self._log.warning("getChainMedianTime: no electrum backend available")
            return None
        return self._medianTimePastElectrum(backend, None)

    def _getMedianTimePastAtHeight(self, height: int) -> int | None:
        if self._connection_type != "electrum":
            return super()._getMedianTimePastAtHeight(height)

        backend = self.getBackend()
        if not backend:
            self._log.warning("getMedianTimePastAtHeight: no electrum backend")
            return None
        return self._medianTimePastElectrum(backend, height)

    def _medianTimePastElectrum(self, backend, height: int | None) -> int | None:
        sync = self._headerChainElectrum(backend)
        if height is None:
            height = sync.bc_mgr.get_best_chain().height()
        if height < 0:
            return None
        times = []
        for h in range(max(0, height - 10), height + 1):
            header = self._readHeaderElectrum(sync, h)
            if header is None:
                return None
            times.append(header["timestamp"])
        times.sort()
        return times[len(times) // 2]

    def isCsvLockMature(
        self,
        lock_type: int,
        encoded_sequence: int,
        parent_block_height: int | None,
        parent_block_time: int | None,
        chain_height: int | None = None,
        chain_mtp: int | None = None,
        coin_mtp: int | None = None,
    ) -> bool:
        if parent_block_height is None or parent_block_height < 1:
            return False
        lock_value: int = self.decodeSequence(encoded_sequence)
        if lock_type == TxLockTypes.SEQUENCE_LOCK_BLOCKS:
            if chain_height is None:
                chain_height = self.getChainHeight()
            return chain_height + 1 >= parent_block_height + lock_value
        if lock_type == TxLockTypes.SEQUENCE_LOCK_TIME:
            if parent_block_time is None or parent_block_time < 1:
                return False
            if coin_mtp is None:
                coin_mtp = self.getMedianTimePastAtHeight(
                    max(parent_block_height - 1, 0)
                )
            if coin_mtp is None:
                return False
            if chain_mtp is None:
                chain_mtp = self.getChainMedianTime()
            if chain_mtp is None:
                return False
            return chain_mtp >= coin_mtp + lock_value
        raise ValueError(f"Unknown lock type {lock_type}")

    def isAbsLockTimeMature(
        self,
        nlocktime: int,
        chain_height: int | None = None,
        chain_mtp: int | None = None,
    ) -> bool:
        if nlocktime == 0:
            return True
        if nlocktime < 500000000:
            if chain_height is None:
                chain_height = self.getChainHeight()
            return chain_height + 1 >= nlocktime
        if chain_mtp is None:
            chain_mtp = self.getChainMedianTime()
        if chain_mtp is None:
            return False
        return chain_mtp >= nlocktime

    def getMempoolTx(self, txid):
        if self._connection_type == "electrum":
            backend = self.getBackend()
            if backend:
                tx_info = backend.getTransaction(txid.hex())
                if tx_info:
                    return tx_info.get("hex") if isinstance(tx_info, dict) else tx_info
                tx_hex = backend.getTransactionRaw(txid.hex())
                if tx_hex:
                    return tx_hex
            return None
        return self.rpc("getrawtransaction", [txid.hex()])

    def bumpTxCPFP(
        self, tx: bytes, urgent: bool = False, agreed_rate: int | None = None
    ) -> tuple | None:
        """Spend this wallet's output of unconfirmed tx so the pair reaches the
        2-block feerate, with a premium when urgent. Not urgent, the package pays
        at most CPFP_MAX_RATE_MULTIPLIER x agreed_rate (sat/kvB), or x the tx's
        own rate without one; urgent, at most high_feerate. A tx the node rejected
        for its fee goes in as a package. (child txid, sat/vB) if bumped."""
        if self.coin_type() != Coins.BTC:
            return None
        parent = self.loadTx(tx)
        parent.rehash()
        n = next(
            (
                i
                for i, o in enumerate(parent.vout)
                if bytes(o.scriptPubKey[:2]) == b"\x00\x14"
                and self.isAddressMine(self.getAddressFromScriptPubKey(o.scriptPubKey))
            ),
            None,
        )
        if n is None:
            return None
        state = self._cpfpParentState(parent, n)
        if state is None:
            return None
        child_fee, in_mempool = state
        parent_fee: int | None = self._cpfpParentFee(parent)
        if parent_fee is None:
            return None
        parent_vsize: int = self.getTxVSize(parent)

        target: int = self.make_int(self.get_fee_rate(2)[0], r=1)
        if urgent:
            target = int(target * CPFP_URGENT_MULTIPLIER)
            max_rate: int = self._high_feerate
        else:
            if agreed_rate is None:
                agreed_rate = parent_fee * 1000 // parent_vsize
            max_rate = agreed_rate * CPFP_MAX_RATE_MULTIPLIER
        if max_rate > 0:
            target = min(target, max_rate)
        child = CTransaction()
        child.nVersion = self.txVersion()
        child.vin.append(
            CTxIn(COutPoint(parent.sha256, n), nSequence=MAX_BIP125_RBF_SEQUENCE)
        )
        child.vout.append(self.txoType()(0, parent.vout[n].scriptPubKey))
        child_vsize: int = self.getTxVSize(
            child,
            add_witness_bytes=self.getWitnessStackSerialisedLength(
                [self.getP2WPKHDummyWitness()]
            ),
        )
        package_vsize: int = parent_vsize + child_vsize
        if (parent_fee + child_fee) * 1000 >= target * package_vsize:
            return None
        fee: int = self.feeForVSize(target, package_vsize) - parent_fee
        if child_fee:
            # BIP125 replacement pays the incremental relay fee, 1 sat/vB
            fee = max(fee, child_fee + child_vsize)
        if max_rate > 0 and parent_fee + fee > self.feeForVSize(
            max_rate, package_vsize
        ):
            return None
        child.vout[0].nValue = parent.vout[n].nValue - fee
        if child.vout[0].nValue <= self.getdustlimit():
            return None
        # An unconfirmed Electrum receive output can't be spent, so a re-bump
        # can't evict a tx built on the child
        dest_addr: str = (
            self.getNewAddress(True)
            if self.useBackend()
            else self.rpc_wallet("getrawchangeaddress", ["bech32"])
        )
        child.vout[0].scriptPubKey = self.getDestForAddress(dest_addr)

        prevtx = {
            "txid": parent.hash,
            "vout": n,
            "scriptPubKey": parent.vout[n].scriptPubKey.hex(),
            "amount": self.format_amount(parent.vout[n].nValue),
        }
        signed: bytes = self.signTxWithWallet(child.serialize(), [prevtx])
        if in_mempool:
            child_txid = self.publishTx(signed)
        else:
            rv = self.rpc("submitpackage", [[tx.hex(), signed.hex()]])
            ensure(rv["package_msg"] == "success", f"submitpackage: {rv}")
            child_txid = self.getTxid(signed).hex()
        return child_txid, target / 1000

    def _cpfpParentState(self, parent, n: int) -> tuple | None:
        """(fee of its children, in mempool) if a child can help."""
        txid: str = parent.hash
        if self.useBackend():
            backend = self.getBackend()
            history = backend.getScriptHistory(bytes(parent.vout[n].scriptPubKey))
            fees = {h["txid"]: h["fee"] for h in history if h["height"] <= 0}
            if txid not in fees:
                return None
            fees.pop(txid)
            # Anyone can pay this script, only a spend of parent:n is a child
            child_fee: int = 0
            for other_txid, other_hex in backend.getTransactionBatchRaw(
                list(fees)
            ).items():
                if other_hex and any(
                    i.prevout.hash == parent.sha256 and i.prevout.n == n
                    for i in self.loadTx(bytes.fromhex(other_hex)).vin
                ):
                    child_fee += fees[other_txid]
            return child_fee, True
        try:
            entry = self.rpc("getmempoolentry", [txid])
            return (
                self.make_int(entry["fees"]["descendant"])
                - self.make_int(entry["fees"]["base"]),
                True,
            )
        except RPCError:
            pass
        reason = self.rpc("testmempoolaccept", [[parent.serialize().hex()]])[0].get(
            "reject-reason"
        )
        if reason != "mempool min fee not met":
            return None
        return 0, False

    def _cpfpParentFee(self, parent) -> int | None:
        """parent's fee from its inputs' values, read from the node, or from
        txid-checked prev txs with Electrum, never a server's fee figure."""
        values: list[int] = []
        if self.useBackend():
            prev_txs = self.getBackend().getTransactionBatchRaw(
                list({i2h(i.prevout.hash) for i in parent.vin})
            )
            for i in parent.vin:
                prev_hex = prev_txs.get(i2h(i.prevout.hash))
                if not prev_hex:
                    return None
                prev = self.loadTx(bytes.fromhex(prev_hex))
                if i.prevout.n >= len(prev.vout):
                    return None
                values.append(prev.vout[i.prevout.n].nValue)
        else:
            for i in parent.vin:
                txout = self.rpc("gettxout", [i2h(i.prevout.hash), i.prevout.n, False])
                if txout is None:
                    return None
                values.append(self.make_int(txout["value"]))
        return sum(values) - sum(o.nValue for o in parent.vout)

    def rpcBatch(self, method: str, params_list: list, timeout=None) -> list:
        return callrpc_batch(
            self._rpcport,
            self._rpcauth,
            method,
            params_list,
            host=self._rpc_host,
            timeout=timeout,
        )

    def getBlockHashes(self, start_height: int, count: int) -> list[bytes]:
        batch_size: int = 1000
        hashes: list[bytes] = []
        for offset in range(0, count, batch_size):
            heights = range(
                start_height + offset, start_height + min(offset + batch_size, count)
            )
            hashes += [
                bytes.fromhex(h)[::-1]
                for h in self.rpcBatch("getblockhash", [[height] for height in heights])
            ]
        return hashes

    def getBlockHeaderFromHeight(self, height):
        if self._connection_type == "electrum":
            return self._getBlockHeaderFromHeightElectrum(height)
        block_hash = self.rpc("getblockhash", [height])
        return self.rpc("getblockheader", [block_hash])

    def _getBlockHeaderFromHeightElectrum(self, height):
        backend = self.getBackend()
        if not backend:
            raise ValueError("No electrum backend available")

        header = self._readHeaderElectrum(self._headerChainElectrum(backend), height)
        if header is None:
            raise ValueError(f"No verified header at height {height}")
        return {
            "height": height,
            "hash": hash_header(header),
            "time": header["timestamp"],
        }

    def _verifyTxMerkleElectrum(
        self, backend, txid_hex: str, block_height: int
    ) -> bool | None:
        # True: proof verified. False: server returned a proof that does not
        # match the header - fail closed.
        # None: could not fetch a proof (transient error or stale height) -
        # treat as unverified but do not cache the result.
        if block_height <= 0:
            return None
        header = self._readHeaderElectrum(
            self._headerChainElectrum(backend), block_height
        )
        if header is None:
            return None
        block_hash = hash_header(header)
        if (
            self._merkle_verified.get(txid_hex) == block_height
            and self._merkle_block_hashes.get(txid_hex) == block_hash
        ):
            return True
        try:
            proof = backend._server.get_merkle(txid_hex, block_height)
            if not proof or "merkle" not in proof or "pos" not in proof:
                self._log.debug(
                    f"Merkle proof missing for {self._log.id(txid_hex)} at height {block_height}"
                )
                return None
            if proof.get("block_height", block_height) != block_height:
                self._log.debug(
                    f"Merkle proof for {self._log.id(txid_hex)} is at height {proof.get('block_height')}, not {block_height}"
                )
                return None
            verify_tx_is_in_block(
                txid_hex,
                proof["merkle"],
                proof["pos"],
                header,
                block_height,
                self._isValidTxBytes,
            )
        except MerkleVerificationFailure as e:
            self._log.error(
                f"Merkle verification failed for {self._log.id(txid_hex)} at height {block_height}: {e}"
            )
            backend._server.failover(str(e))
            return False
        except Exception as e:
            self._log.debug(
                f"Merkle verification could not complete for {self._log.id(txid_hex)} at height {block_height}: {e}"
            )
            return None
        self._merkle_verified[txid_hex] = block_height
        self._merkle_block_hashes[txid_hex] = block_hash
        return True

    def _electrumCheckpointsDir(self) -> str:
        return os.path.join(os.path.dirname(__file__), "checkpoints")

    def _electrumCheckpoints(self) -> list:
        path = os.path.join(self._electrumCheckpointsDir(), f"{self._network}.json")
        if not os.path.exists(path):
            return []
        with open(path) as fp:
            return json.load(fp)

    def _electrumHeaderNet(self) -> HeaderNet:
        return HeaderNet(
            genesis=self.chainparams_network()["genesis_hash"],
            checkpoints=self._electrumCheckpoints(),
            testnet=self._network != "mainnet",
            max_target=0x00000000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF,
            first_target=0x00000000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF,
            target_timespan=14 * 24 * 60 * 60,
        )

    def _isValidTxBytes(self, data: bytes) -> bool:
        return is_valid_tx(data)

    def syncElectrumHeaders(self) -> None:
        if self.useBackend() and self._backend:
            self._syncHeadersElectrum(self._backend)

    def _syncHeadersElectrum(self, backend) -> None:
        server = backend._server
        with self._header_sync_lock:
            if self._header_bc_mgr is None:
                self._header_bc_mgr = BlockchainManager(
                    headers_dir=Path(
                        self._sc.data_dir,
                        "electrum_headers",
                        self.chainparams()["name"],
                        self._network,
                    ),
                    net=self._electrumHeaderNet(),
                    log=self._log,
                )
            bc_mgr = self._header_bc_mgr
            tips = {}
            try:
                primary_tip: int = backend.getBlockHeight()
                tips = server.get_server_tips()
                tips[server.primary_key()] = primary_tip
            except Exception as e:
                self._log.warning(f"{self.coin_name()} header sync failed: {e}")
            for key, tip in tips.items():
                if key is None:
                    continue
                sync = self._header_syncs.get(key)
                if sync is None:
                    sync = HeaderSync(bc_mgr, server.server_caller(key), self._log)
                    self._header_syncs[key] = sync
                if sync.tip == tip and bc_mgr.check_header(sync.tip_header):
                    self._headers_synced = True
                    continue
                try:
                    header = sync.get_block_header(
                        tip, mode=ChainResolutionMode.CATCHUP
                    )
                    sync.process_header_at_tip(tip, header)
                    self._headers_synced = True
                except ChainConflict as e:
                    self._log.warning(
                        f"{self.coin_name()} electrum server {key} chain refused: {e}"
                    )
                    self._header_syncs.pop(key, None)
                    server.drop_server(key, str(e))
                except Exception as e:
                    self._log.warning(
                        f"{self.coin_name()} header sync from {key} failed: {e}"
                    )
                    if key != server.primary_key():
                        self._header_syncs.pop(key, None)
                        server.drop_server(key, str(e))
            if tips:
                for key in list(self._header_syncs):
                    if key not in tips:
                        self._header_syncs.pop(key)
                self._switchLaggingServerElectrum(server)

    def _headerChainElectrum(self, backend) -> HeaderSync:
        if not self._headers_synced:
            raise TemporaryError(f"{self.coin_name()} headers not synced yet")
        server = backend._server
        primary_key = server.primary_key()
        sync = self._header_syncs.get(primary_key)
        if sync is None:
            sync = HeaderSync(
                self._header_bc_mgr, server.server_caller(primary_key), self._log
            )
        return sync

    def _switchLaggingServerElectrum(self, server) -> None:
        best = self._header_bc_mgr.get_best_chain()
        primary_key = server.primary_key()
        primary = self._header_syncs.get(primary_key)
        if (
            primary is not None
            and primary.blockchain is best
            and best.height() - primary.tip <= 1
        ):
            return
        best_header = best.header_at_tip()
        if best_header is None:
            return
        for key, sync in self._header_syncs.items():
            if key == primary_key or sync.tip_header is None:
                continue
            if sync.blockchain is best and hash_header(sync.tip_header) == hash_header(
                best_header
            ):
                self._log.info(
                    f"{self.coin_name()} electrum server {primary_key} is lagging or on another chain, switching to {key}"
                )
                server.switch_primary(key)
                return

    def _readHeaderElectrum(self, sync: HeaderSync, height: int) -> dict | None:
        chain = sync.bc_mgr.get_best_chain()
        header = chain.read_header(height)
        if header is None and height <= chain.net.max_checkpoint():
            try:
                sync.request_chunk_below_max_checkpoint(height=height)
            except Exception as e:
                self._log.debug(f"Headers at {height} unavailable: {e}")
                return None
            header = sync.bc_mgr.get_best_chain().read_header(height)
        return header

    def getBestBlockHash(self) -> str:
        if self._connection_type == "electrum":
            raise NotImplementedError(
                "getBestBlockHash by hash not available in electrum mode"
            )
        return self.rpc("getbestblockhash")

    def getBlockHeader(self, block_hash: str) -> dict:
        if self._connection_type == "electrum":
            raise NotImplementedError(
                "getBlockHeader by hash not available in electrum mode"
            )
        return self.rpc("getblockheader", [block_hash])

    def getRawBlockHeader(self, block_hash: str):
        if self._connection_type == "electrum":
            raise NotImplementedError(
                "getRawBlockHeader by hash not available in electrum mode"
            )
        return self.rpc("getblockheader", [block_hash, False])

    def getPrevBlockInChain(self, block_header_in):
        block_header = copy.deepcopy(block_header_in)
        while True:
            previousblockhash = block_header.get("previousblockhash", None)
            if previousblockhash is None:
                raise RuntimeError("previousblockhash not in block_header")
            if block_header["confirmations"] > 0:
                return block_header
            block_header = self.rpc("getblockheader", [previousblockhash])

    def getBlockHeaderAt(self, time_target: int, block_after=False):
        blockchaininfo = self.rpc("getblockchaininfo")
        last_block_header = self.rpc(
            "getblockheader", [blockchaininfo["bestblockhash"]]
        )

        max_tries = 5000
        for i in range(max_tries):
            prev_block_header = self.rpc(
                "getblockheader", [last_block_header["previousblockhash"]]
            )
            if prev_block_header["time"] <= time_target:
                return last_block_header if block_after else prev_block_header

            last_block_header = prev_block_header
        raise ValueError(f"Block header not found at time: {time_target}")

    def getWalletAccountPath(self) -> str:
        # Use a bip44 style path, however the seed (derived from the particl mnemonic keychain) can't be turned into a bip39 mnemonic without the matching entropy
        purpose: int = 84  # native segwit
        coin_type: int = self.chainparams_network()["bip44"]
        account: int = 0
        return f"{purpose}h/{coin_type}h/{account}h"

    def initialiseWallet(self, key_bytes: bytes, restore_time: int = -1) -> None:
        ensure(len(key_bytes) == 32, "Invalid key length")
        self._have_checked_seed = False

        if self._connection_type == "electrum":
            self._log.info(f"Initialising {self.coin_name()} wallet in electrum mode")
            wm = self.getWalletManager()
            if wm:
                wm.initialize(self.coin_type(), key_bytes)
                self._log.info(
                    f"{self.coin_name()} WalletManager initialized successfully"
                )
            else:
                self._log.warning(
                    f"No WalletManager available for {self.coin_name()} electrum mode"
                )
            return

        if self._use_descriptors:
            self._log.info(
                "Importing descriptors. Using {} paths".format(
                    "legacy" if self._use_legacy_key_paths is True else "bip44"
                )
            )
            ek = ExtKeyPair()
            ek.set_seed(key_bytes)
            ek_encoded: str = self.encode_secret_extkey(ek.encode_v())
            if self._use_legacy_key_paths:
                # Match keys from legacy wallets (created from sethdseed)
                desc_external = descsum_create(f"wpkh({ek_encoded}/0h/0h/*h)")
                desc_internal = descsum_create(f"wpkh({ek_encoded}/0h/1h/*h)")
            else:
                # Use a bip44 path so the seed can be exported as a mnemonic
                path: str = self.getWalletAccountPath()
                desc_external = descsum_create(f"wpkh({ek_encoded}/{path}/0/*)")
                desc_internal = descsum_create(f"wpkh({ek_encoded}/{path}/1/*)")

            rescan_from = "now" if restore_time == -1 else restore_time
            descriptors = [
                {"desc": desc_external, "timestamp": rescan_from, "active": True},
                {
                    "desc": desc_internal,
                    "timestamp": rescan_from,
                    "active": True,
                    "internal": True,
                },
            ]
            if not self._use_legacy_key_paths:
                # Keys from legacy wallets (created from sethdseed)
                for chain in (0, 1):
                    descriptors.append(
                        {
                            "desc": descsum_create(
                                f"combo({ek_encoded}/0h/{chain}h/*h)"
                            ),
                            "timestamp": rescan_from,
                            "active": False,
                        }
                    )
            rv = self.rpc_wallet("importdescriptors", [descriptors])

            num_successful: int = 0
            for entry in rv:
                if entry.get("success", False) is True:
                    num_successful += 1
            if num_successful != len(descriptors):
                self._log.error(f"Failed to import descriptors: {rv}.")
                raise ValueError("Failed to import descriptors.")
        else:
            key_wif = self.encodeKey(key_bytes)
            try:
                self.rpc_wallet("sethdseed", [True, key_wif])
            except Exception as e:
                self._log.debug(f"sethdseed failed: {e}")

                """
                # TODO: Find derived key counts
                if "Already have this key" in str(e):
                    key_id: bytes = self.getSeedHash(key_bytes)
                    self.setActiveKeyChain(key_id)
                else:
                """
                if "Already have this key" not in str(e):
                    raise
                self._log.info(
                    f"{self.coin_name()} wallet already has the correct HD seed."
                )

    def canExportToElectrum(self) -> bool:
        # keychains must be unhardened to export into electrum
        return self._use_descriptors is True and self._use_legacy_key_paths is False

    def getAccountKey(
        self,
        key_bytes: bytes,
        extkey_prefix: int | None = None,
        coin_type_overide: int | None = None,
    ) -> str:
        # For electrum, must start with zprv to get P2WPKH, addresses
        # extkey_prefix: 0x04b2430c
        ek = ExtKeyPair()
        ek.set_seed(key_bytes)
        path: str = self.getWalletAccountPath()
        account_ek = ek.derive_path(path)
        return self.encode_secret_extkey(account_ek.encode_v(), extkey_prefix)

    def getWalletKeyChains(
        self, key_bytes: bytes, extkey_prefix: int | None = None
    ) -> dict[str, str]:
        ek = ExtKeyPair()
        ek.set_seed(key_bytes)

        # extkey must contain keydata to derive hardened child keys

        if self.canExportToElectrum():
            path: str = self.getWalletAccountPath()
            external_extkey = ek.derive_path(f"{path}/0")
            internal_extkey = ek.derive_path(f"{path}/1")
        else:
            # Match keychain paths of legacy wallets
            external_extkey = ek.derive_path("0h/0h")
            internal_extkey = ek.derive_path("0h/1h")

        def encode_extkey(extkey):
            return self.encode_secret_extkey(extkey.encode_v(), extkey_prefix)

        rv = {
            "external": encode_extkey(external_extkey),
            "internal": encode_extkey(internal_extkey),
        }
        return rv

    def getWalletInfo(self):
        if self.useBackend():
            cached = getattr(self, "_cached_wallet_info", None)
            if cached is not None:
                return cached

            db_balance = 0
            wm = self.getWalletManager()
            if wm:
                try:
                    db_balance = wm.getCachedTotalBalance(self.coin_type())
                except Exception:
                    pass

            return {
                "balance": db_balance / self.COIN() if db_balance else 0,
                "unconfirmed_balance": 0,
                "immature_balance": 0,
                "encrypted": True,
                "locked": False,
                "locked_utxos": 0,
                "syncing": True,
            }

        rv = self.rpc_wallet("getwalletinfo")
        if any(
            field not in rv
            for field in ("balance", "unconfirmed_balance", "immature_balance")
        ):
            # Bitcoin Core 30 removed these fields from getwalletinfo.
            balances = self.rpc_wallet("getbalances")["mine"]
            rv.setdefault("balance", balances["trusted"])
            rv.setdefault("unconfirmed_balance", balances["untrusted_pending"])
            rv.setdefault("immature_balance", balances["immature"])

        rv["encrypted"] = "unlocked_until" in rv
        rv["locked"] = rv.get("unlocked_until", 1) <= 0
        rv["locked_utxos"] = len(self.rpc_wallet("listlockunspent"))
        return rv

    def _queryElectrumWalletInfo(self, funded_only: bool = False) -> None:
        wm = self.getWalletManager()
        if wm is None:
            return
        total_confirmed_sats = 0
        total_unconfirmed_sats = 0
        addresses = wm.getAllAddresses(
            self.coin_type(),
            funded_only=funded_only,
            watch_only_require_key=True,
        )
        if addresses:
            detailed_balances = self._backend.getDetailedBalance(addresses)
            for bal_info in detailed_balances.values():
                total_confirmed_sats += bal_info["confirmed"]
                total_unconfirmed_sats += bal_info["unconfirmed"]

        balance_btc = total_confirmed_sats / self.COIN()
        unconfirmed_btc = total_unconfirmed_sats / self.COIN()

        result = {
            "balance": balance_btc,
            "unconfirmed_balance": unconfirmed_btc,
            "immature_balance": 0,
            "encrypted": True,
            "locked": False,
            "locked_utxos": 0,
        }

        self._cached_wallet_info = result

    def refreshElectrumWalletInfo(self, full_scan: bool = False):
        if not self.useBackend():
            return

        do_full_scan = full_scan
        if not do_full_scan:
            scan_counter = getattr(self, "_electrum_scan_counter", 0)
            self._electrum_scan_counter = scan_counter + 1
            do_full_scan = scan_counter % 6 == 0

        try:
            if hasattr(self._backend, "setBackgroundMode"):
                self._backend.setBackgroundMode(True)
            try:
                self._queryElectrumWalletInfo(funded_only=not do_full_scan)

                wm = self.getWalletManager()
                if wm and self._backend:
                    wm.syncBalances(
                        self.coin_type(), self._backend, funded_only=not do_full_scan
                    )

                try:
                    self._backend.estimateFee(self._conf_target)
                except Exception:
                    pass

                # The result feeds a banner from the cache, no need to refresh
                # it more often than the full scans.
                if do_full_scan and self._sc._check_electrum_legacy_funds:
                    try:
                        coin_type = self.coin_type()
                        if coin_type in electrum_coins:
                            result = self._sc._computeElectrumLegacyFundsInfo(coin_type)
                            self._sc._cached_electrum_legacy_funds[int(coin_type)] = (
                                result
                            )
                    except Exception:
                        pass
            finally:
                if hasattr(self._backend, "setBackgroundMode"):
                    self._backend.setBackgroundMode(False)
        except Exception as e:
            self._log.debug(f"refreshElectrumWalletInfo error: {e}")

    def getWalletRestoreHeight(self) -> int:
        if self.useBackend():
            height = self.getChainHeight()
            self._log.debug(
                f"getWalletRestoreHeight: electrum mode, using current height {height}"
            )
            return height

        if self._use_descriptors:
            descriptor = self.getActiveDescriptor()
            if descriptor is None:
                start_time = 0
            else:
                start_time = descriptor["timestamp"]
        else:
            start_time = self.rpc_wallet("getwalletinfo")["keypoololdest"]

        blockchaininfo = self.getBlockchainInfo()
        best_block = blockchaininfo["bestblockhash"]

        chain_synced = round(blockchaininfo["verificationprogress"], 1)
        if chain_synced < 1.0:
            raise ValueError(f"{self.coin_name()} chain isn't synced.")

        self._log.debug(f"Finding block at time: {start_time}")

        rpc_conn = self.open_rpc()
        try:
            block_hash = best_block
            while True:
                block_header = self.json_request(
                    rpc_conn, "getblockheader", [block_hash]
                )
                if block_header["time"] < start_time:
                    return block_header["height"]
                if "previousblockhash" not in block_header:  # Genesis block
                    return block_header["height"]
                block_hash = block_header["previousblockhash"]
        finally:
            self.close_rpc(rpc_conn)
        raise ValueError(f"{self.coin_name()} wallet restore height not found.")

    def getActiveDescriptor(self):
        descriptors = self.rpc_wallet("listdescriptors")["descriptors"]
        for descriptor in descriptors:
            if (
                descriptor["desc"].startswith("wpkh")
                and descriptor["active"] is True
                and descriptor["internal"] is False
            ):
                return descriptor
        return None

    def getWalletSeedID(self) -> str:
        if self.useBackend():
            wm = self.getWalletManager()
            if wm:
                seed_id = wm.getSeedID(self.coin_type())
                if seed_id:
                    return seed_id
            return "Not found"

        if self._use_descriptors:
            descriptor = self.getActiveDescriptor()
            if descriptor is None:
                self._log.debug("Could not find active descriptor.")
                return "Not found"
            desc = descriptor["desc"]
            origin_end = desc.find("]")
            if origin_end >= 0:
                start = origin_end + 1
            else:
                start = desc.find("(") + 1
            inner = desc[start:]

            end = inner.find("/")
            if end < 10:
                return "Could not parse descriptor"
            extkey = inner[:end]

            extkey_data = b58decode(extkey)[4:-4]
            extkey_data_hash: bytes = hash160(extkey_data)
            return extkey_data_hash.hex()

        wi = self.rpc_wallet("getwalletinfo")
        return "Not found" if "hdseedid" not in wi else wi["hdseedid"]

    def getWalletSeedIDRetry(self, max_attempts: int = 5) -> str:
        last_seed_err = None
        for _attempt in range(max_attempts):
            try:
                return self.getWalletSeedID()
            except Exception as e:
                last_seed_err = e
                self._log.debug(
                    f"getWalletSeedID failed (attempt {_attempt + 1}/{max_attempts}): {e}"
                )
                if _attempt < max_attempts - 1:
                    time.sleep(2**_attempt)  # exponential backoff
        raise last_seed_err

    def checkExpectedSeed(self, expect_seedid: str) -> bool:
        wallet_seed_id = self.getWalletSeedID()
        self._expect_seedid_hex = expect_seedid
        self._have_checked_seed = True
        return expect_seedid == wallet_seed_id

    def getNewAddress(self, use_segwit: bool, label: str = "swap_receive") -> str:
        if self._connection_type == "electrum":
            wm = self.getWalletManager()
            if wm:
                return wm.getNewAddress(self.coin_type(), internal=False, label=label)
            raise ValueError(
                f"{self.coin_name()} wallet not initialized (electrum mode)"
            )

        args = [label]
        if use_segwit:
            args.append("bech32")
        return self.rpc_wallet("getnewaddress", args)

    def isValidAddress(self, address: str) -> bool:
        if self._connection_type == "electrum":
            try:
                self.getDestForAddress(address)
                return True
            except Exception:
                return False

        # validateaddress accepts every witness version, not only those this coin can pay
        if self.isSegwitAddress(address):
            try:
                self.getDestForAddress(address)
            except Exception:
                return False

        try:
            rv = self.rpc_wallet("validateaddress", [address])
            if rv["isvalid"] is True:
                return True
        except Exception as e:  # noqa: F841
            self._log.debug("validateaddress failed: {}".format(address))
        return False

    def isAddressMine(self, address: str, or_watch_only: bool = False) -> bool:
        if self._connection_type == "electrum":
            wm = self.getWalletManager()
            if wm:
                info = wm.getAddressInfo(self.coin_type(), address)
                if info:
                    if or_watch_only is False and info["is_watch_only"] is True:
                        return False
                    return True
            return False

        try:
            addr_info = self.rpc_wallet("getaddressinfo", [address])
            if addr_info["ismine"]:
                return True
            if or_watch_only is False:
                return False
            if addr_info["iswatchonly"]:
                return True
            if self._use_descriptors:
                wo_addr_info = self.rpc_wallet_watch("getaddressinfo", [address])
                if wo_addr_info["ismine"]:
                    return True
        except Exception as e:
            self._log.debug(f"isAddressMine RPC check failed: {e}")

        return False

    def checkAddressMine(self, address: str) -> None:
        addr_info = self.rpc_wallet("getaddressinfo", [address])
        ensure(addr_info["ismine"], "ismine is false")
        if self.sc._restrict_unknown_seed_wallets:
            ensure(
                addr_info["hdseedid"] == self._expect_seedid_hex, "unexpected seedid"
            )

    def _estimateFeeRateRPC(self, conf_target: int) -> (float, str):
        try:
            fee_rate: float = self.rpc_wallet("estimatesmartfee", [conf_target])[
                "feerate"
            ]
            ensure(fee_rate > 0.0, "Negative feerate")
            return fee_rate, "estimatesmartfee"
        except Exception:
            try:
                fee_rate: float = self.rpc_wallet("getwalletinfo")["paytxfee"]
                ensure(fee_rate > 0.0, "Non positive feerate")
                return fee_rate, "paytxfee"
            except Exception:
                return self.getRelayFee(), "relayfee"

    def get_fee_rate(self, conf_target: int = 2) -> (float, str):
        chain_client_settings = self._sc.getChainClientSettings(
            self.coin_type()
        )  # basicswap.json
        override_feerate = chain_client_settings.get("override_feerate", None)
        if override_feerate:
            self._log.debug(
                f"Fee rate override used for {self.coin_name()}: {override_feerate}"
            )
            return override_feerate, "override_feerate"

        min_relay_fee = chain_client_settings.get("min_relay_fee", None)

        def try_get_fee_rate(self, conf_target):

            if self.useBackend():
                fee_rate = self._backend.estimateFee(conf_target)
                if (
                    self._high_feerate > 0
                    and self.make_int(fee_rate, r=1) > self._high_feerate
                ):
                    raise TemporaryError(
                        f"{self.coin_name()} electrum fee estimate {fee_rate} is above high_feerate {self._high_feerate}"
                    )
                return max(fee_rate, self.getHardMinFee()[0]), "electrum"

            now: float = time.time()
            cached = self._rpc_fee_rate_cache.get(conf_target)
            if cached is not None and now - cached[0] < FEE_RATE_CACHE_SECONDS:
                return cached[1]
            fee_rate_and_src = self._estimateFeeRateRPC(conf_target)
            if fee_rate_and_src[1] == "estimatesmartfee":
                self._rpc_fee_rate_cache[conf_target] = (now, fee_rate_and_src)
            return fee_rate_and_src

        fee_rate, rate_src = try_get_fee_rate(self, conf_target)
        if min_relay_fee and min_relay_fee > fee_rate:
            self._log.warning(
                "Feerate {} ({}) is below min relay fee {} for {}".format(
                    self.format_amount(fee_rate, True, 1),
                    rate_src,
                    self.format_amount(min_relay_fee, True, 1),
                    self.coin_name(),
                )
            )
            return min_relay_fee, "min_relay_fee"
        return fee_rate, rate_src

    def _ensureFeeRateWithinMax(self, fee_rate, fee_src) -> None:
        # Refuse a fee rate above the configured maximum (_high_feerate).
        # An explicit operator override is exempt.
        if fee_src == "override_feerate":
            return
        if self._high_feerate > 0 and self.make_int(fee_rate, r=1) > self._high_feerate:
            raise ValueError(
                f"{self.coin_name()} fee rate {fee_rate} ({fee_src}) exceeds "
                f"maximum {self._high_feerate}; refusing to build transaction. "
                f"Check the fee source or set override_feerate."
            )

    def isSegwitAddress(self, address: str) -> bool:
        bech32_prefix: str = self.chainparams_network().get("hrp", "")
        return (
            len(bech32_prefix) > 0
            and address.lower().startswith(bech32_prefix + "1")
            and address in (address.lower(), address.upper())
        )

    def supportsTaproot(self) -> bool:
        return True

    def decodeAddress(self, address: str) -> bytes:
        if self.isSegwitAddress(address):
            version, program = segwit_addr.decode_segwit_address(
                self.chainparams_network()["hrp"], address
            )
            ensure(program is not None, "Invalid segwit address")
            ensure(version == 0, f"Not a version 0 segwit address: {address}")
            return bytes(program)
        return decodeAddress(address)[1:]

    def pubkey_to_segwit_address(self, pk: bytes) -> str:
        bech32_prefix = self.chainparams_network()["hrp"]
        version = 0
        pkh = hash160(pk)
        return segwit_addr.encode_segwit_address(bech32_prefix, version, pkh)

    def encode_secret_extkey(self, ek_data: bytes, prefix=None) -> str:
        ensure(len(ek_data) == 74, "Invalid extkey size")
        if prefix is None:
            prefix = self.chainparams_network()["ext_secret_key_prefix"]
        data: bytes = prefix.to_bytes(4, "big") + ek_data
        checksum = sha256(sha256(data))
        return b58encode(data + checksum[0:4])

    def encode_public_extkey(self, ek_data: bytes) -> str:
        ensure(len(ek_data) == 74, "Invalid extkey size")
        prefix = self.chainparams_network()["ext_public_key_prefix"]
        data: bytes = prefix.to_bytes(4, "big") + ek_data
        checksum = sha256(sha256(data))
        return b58encode(data + checksum[0:4])

    def pkh_to_address(self, pkh: bytes) -> str:
        # pkh is ripemd160(sha256(pk))
        ensure(len(pkh) == 20, "Invalid pubkeyhash size")
        prefix = self.chainparams_network()["pubkey_address"]
        data = bytes((prefix,)) + pkh
        checksum = sha256(sha256(data))
        return b58encode(data + checksum[0:4])

    def sh_to_address(self, sh: bytes) -> str:
        ensure(len(sh) == 20, "Invalid scripthash size")
        prefix = self.chainparams_network()["script_address"]
        data = bytes((prefix,)) + sh
        checksum = hashlib.sha256(hashlib.sha256(data).digest()).digest()
        return b58encode(data + checksum[0:4])

    def encode_p2wsh(self, script: bytes) -> str:
        bech32_prefix = self.chainparams_network()["hrp"]
        version = 0
        program = script[2:]  # strip version and length
        return segwit_addr.encode_segwit_address(bech32_prefix, version, program)

    def encodeScriptDest(self, script: bytes) -> str:
        return self.encode_p2wsh(script)

    def getDestForAddress(self, address: str) -> bytes:
        if self.isSegwitAddress(address):
            version, witprog = segwit_addr.decode_segwit_address(
                self.chainparams_network()["hrp"], address
            )
            ensure(witprog is not None, "Invalid segwit address")
            ensure(
                version == 0
                or (version == 1 and len(witprog) == 32 and self.supportsTaproot()),
                f"{self.coin_name()} cannot pay a version {version} segwit address",
            )
            return CScript([CScriptOp.encode_op_n(version), bytes(witprog)])

        addr_data = decodeAddress(address)
        prefix_byte = addr_data[0]
        addr_hash = addr_data[1:]

        script_address = self.chainparams_network().get("script_address")
        script_address2 = self.chainparams_network().get("script_address2")

        if prefix_byte == script_address or (
            script_address2 is not None and prefix_byte == script_address2
        ):
            return CScript([OP_HASH160, addr_hash, OP_EQUAL])
        else:
            return CScript([OP_DUP, OP_HASH160, addr_hash, OP_EQUALVERIFY, OP_CHECKSIG])

    def getScriptForSwapDest(self, dest: bytes) -> bytes | None:
        """The script decodeSwapDest's dest pays, None for one this coin can't pay."""
        if len(dest) == 20:
            return bytes(self.getScriptForPubkeyHash(dest))
        return dest if self.isValidTxoDest(dest) else None

    def decodeSwapDest(self, address: str) -> bytes:
        dest_script: bytes = bytes(self.getDestForAddress(address))
        if not self.isScriptP2TR(dest_script):
            pkh: bytes = self.decodeAddress(address)
            if (
                len(pkh) == 20
                and bytes(self.getScriptForPubkeyHash(pkh)) == dest_script
            ):
                return pkh
        ensure(
            self.isValidTxoDest(dest_script),
            f"{self.coin_name()} cannot pay a swap to {address}",
        )
        return dest_script

    def getFeeDestForAddress(self, address: str) -> bytes:
        """A P2PKH, P2SH or witness v0 address: the types lite clients decode for
        this coin.  Their fee outputs to other witness versions are unchecked."""
        if self.isSegwitAddress(address):
            hrp: str = self.chainparams_network()["hrp"]
            version, _ = segwit_addr.decode_segwit_address(hrp, address)
            ensure(version == 0, "not a witness v0 address")
        else:
            ensure(
                self.isP2PKHOrP2SHAddress(address),
                "not a P2PKH, P2SH or witness v0 address",
            )
        return self.getDestForAddress(address)

    def isP2PKHOrP2SHAddress(self, address: str) -> bool:
        """Whether address is base58 under this chain's P2PKH or P2SH prefix."""
        try:
            data = decodeAddress(address)
        except ValueError:
            return False
        params = self.chainparams_network()
        return (
            data is not None
            and len(data) == 21
            and data[0]
            in (
                params["pubkey_address"],
                params["script_address"],
                params.get("script_address2"),
            )
        )

    def addressToScripthash(self, address: str) -> str:
        script = self.getDestForAddress(address)
        return sha256(script)[::-1].hex()

    def encode_p2sh(self, script: bytes) -> str:
        return pubkeyToAddress(self.chainparams_network()["script_address"], script)

    def pubkey_to_address(self, pk: bytes) -> str:
        ensure(len(pk) == 33, "Invalid compressed pubkey size")
        return self.pkh_to_address(hash160(pk))

    def getAddressHashFromKey(self, key: bytes) -> bytes:
        pk = self.getPubkey(key)
        return hash160(pk)

    def getSeedHash(self, seed: bytes) -> bytes:
        if self._connection_type == "electrum":
            ek = ExtKeyPair()
            ek.set_seed(seed)
            return hash160(ek.encode_p())

        return self._getRPCSeedHash(seed)

    def _getRPCSeedHash(self, seed: bytes) -> bytes:
        if self._use_descriptors:
            ek = ExtKeyPair()
            ek.set_seed(seed)

            if self._use_legacy_key_paths is False:
                path = self.getWalletAccountPath()
                ek = ek.derive_path(path)
            return hash160(ek.encode_p())

        return self.getAddressHashFromKey(seed)[::-1]

    def getAlternateRPCSeedID(self, seed: bytes) -> bytes:
        # BTC and LTC wallets persist this ID when switching connection modes.
        return self.getAddressHashFromKey(seed)[::-1]

    def encodeKey(self, key_bytes: bytes) -> str:
        wif_prefix = self.chainparams_network()["key_prefix"]
        return toWIF(wif_prefix, key_bytes)

    def encodeSegwitAddress(self, key_hash: bytes) -> str:
        return segwit_addr.encode_segwit_address(
            self.chainparams_network()["hrp"], 0, key_hash
        )

    def decodeSegwitAddress(self, addr: str) -> bytes:
        return bytes(
            segwit_addr.decode_segwit_address(self.chainparams_network()["hrp"], addr)[
                1
            ]
        )

    def decodeKey(self, k: str) -> bytes:
        return decodeWif(k)

    def getScriptForPubkeyHash(self, pkh: bytes) -> CScript:
        # p2wpkh
        return CScript([OP_0, pkh])

    def loadTx(self, tx_bytes: bytes, allow_witness: bool = True) -> CTransaction:
        # Load tx from bytes to internal representation
        # Transactions with no inputs require allow_witness set to false to decode correctly
        tx = CTransaction()
        tx.deserialize(StrictBytesIO(tx_bytes), allow_witness)
        return tx

    def createSCLockTx(
        self, value: int, script: bytearray, vkbv: bytes = None
    ) -> bytes:
        tx = CTransaction()
        tx.nVersion = self.txVersion()
        tx.nLockTime = 0  # TODO: match locktimes by core
        tx.vout.append(self.txoType()(value, self.getScriptDest(script)))
        return tx.serialize()

    def fundSCLockTx(
        self,
        tx_bytes,
        feerate,
        vkbv=None,
        bid_id: bytes = None,
        cursor=None,
        prevouts=None,
    ) -> bytes:
        funded_tx = self.fundTx(
            tx_bytes, feerate, bid_id=bid_id, cursor=cursor, prevouts=prevouts
        )

        if self._disable_lock_tx_rbf:
            tx = self.loadTx(funded_tx)
            for txi in tx.vin:
                txi.nSequence = 0xFFFFFFFE
            funded_tx = tx.serialize_with_witness()
        return funded_tx

    def genScriptLockRefundTxScript(self, Kal, Kaf, csv_val) -> CScript:
        ensure(len(Kal) == 33, "invalid Kal length")
        ensure(len(Kaf) == 33, "invalid Kaf length")

        # fmt: off
        return CScript([
            CScriptOp(OP_IF),
            1, CScriptOp(OP_CHECKSEQUENCEVERIFY), CScriptOp(OP_DROP),
            2, Kal, Kaf, 2, CScriptOp(OP_CHECKMULTISIG),
            CScriptOp(OP_ELSE),
            csv_val, CScriptOp(OP_CHECKSEQUENCEVERIFY), CScriptOp(OP_DROP),
            Kaf, CScriptOp(OP_CHECKSIG),
            CScriptOp(OP_ENDIF)])
        # fmt: on

    def isScriptP2PKH(self, script: bytes) -> bool:
        if len(script) != 25:
            return False
        if script[0] != OP_DUP:
            return False
        if script[1] != OP_HASH160:
            return False
        if script[2] != 20:
            return False
        if script[23] != OP_EQUALVERIFY:
            return False
        if script[24] != OP_CHECKSIG:
            return False
        return True

    def isScriptP2SH(self, script: bytes) -> bool:
        if len(script) != 23:
            return False
        if script[0] != OP_HASH160:
            return False
        if script[1] != 20:
            return False
        if script[22] != OP_EQUAL:
            return False
        return True

    def isScriptP2WPKH(self, script: bytes) -> bool:
        if len(script) != 22:
            return False
        if script[0] != OP_0:
            return False
        if script[1] != 20:
            return False
        return True

    def isScriptP2WSH(self, script: bytes) -> bool:
        if len(script) != 34:
            return False
        if script[0] != OP_0:
            return False
        if script[1] != 32:
            return False
        return True

    def isScriptP2TR(self, script: bytes) -> bool:
        if len(script) != 34:
            return False
        if script[0] != OP_1:
            return False
        if script[1] != 32:
            return False
        return True

    def isValidTxoDest(self, script: bytes) -> bool:
        if self.isScriptP2PKH(script):
            return True
        if self.isScriptP2SH(script):
            return True
        if self.isScriptP2WPKH(script):
            return True
        if self.isScriptP2WSH(script):
            return True
        if self.supportsTaproot() and self.isScriptP2TR(script):
            return True
        return False

    def getScriptDummyWitness(
        self, script: bytes, verifying: bool = True
    ) -> list[bytes]:
        if self.isScriptP2WPKH(script):
            return self.getP2WPKHDummyWitness(verifying)
        raise ValueError("Unknown script type")

    def createSCLockRefundTx(
        self,
        tx_lock_bytes,
        script_lock,
        Kal,
        Kaf,
        lock1_value,
        csv_val,
        tx_fee_rate,
        vkbv=None,
    ):
        tx_lock = self.loadTx(tx_lock_bytes)

        output_script: bytes = self.getScriptDest(script_lock)
        locked_n: int = findOutput(tx_lock, output_script)
        ensure(locked_n is not None, "Output not found in tx")
        locked_coin: int = tx_lock.vout[locked_n].nValue

        tx_lock.rehash()
        tx_lock_id_int = tx_lock.sha256

        refund_script = self.genScriptLockRefundTxScript(Kal, Kaf, csv_val)
        tx = CTransaction()
        tx.nVersion = self.txVersion()
        tx.vin.append(
            CTxIn(
                COutPoint(tx_lock_id_int, locked_n),
                nSequence=lock1_value,
                scriptSig=self.getScriptScriptSig(script_lock),
            )
        )
        tx.vout.append(self.txoType()(locked_coin, self.getScriptDest(refund_script)))

        dummy_witness_stack = self.getScriptLockTxDummyWitness(script_lock)
        witness_bytes: int = self.getWitnessStackSerialisedLength(dummy_witness_stack)
        vsize: int = self.getTxVSize(tx, add_witness_bytes=witness_bytes)
        pay_fee: int = self.feeForVSize(tx_fee_rate, vsize)
        tx.vout[0].nValue = locked_coin - pay_fee

        tx.rehash()
        self._log.info(
            "createSCLockRefundTx {}{}.".format(
                self._log.id(i2b(tx.sha256)),
                (
                    ""
                    if self._log.safe_logs
                    else f":\n    fee_rate, vsize, fee: {tx_fee_rate}, {vsize}, {pay_fee}"
                ),
            )
        )

        return tx.serialize(), refund_script, tx.vout[0].nValue

    def createSCLockRefundSpendTx(
        self,
        tx_lock_refund_bytes,
        script_lock_refund,
        pkh_refund_to,
        tx_fee_rate,
        vkbv=None,
    ):
        # Returns the coinA locked coin to the leader
        # The follower will sign the multisig path with a signature encumbered by the leader's coinB spend pubkey
        # If the leader publishes the decrypted signature the leader's coinB spend privatekey will be revealed to the follower

        tx_lock_refund = self.loadTx(tx_lock_refund_bytes)

        output_script: bytes = self.getScriptDest(script_lock_refund)
        locked_n: int = findOutput(tx_lock_refund, output_script)
        ensure(locked_n is not None, "Output not found in tx")
        locked_coin: int = tx_lock_refund.vout[locked_n].nValue

        tx_lock_refund.rehash()
        tx_lock_refund_hash_int = tx_lock_refund.sha256

        tx = CTransaction()
        tx.nVersion = self.txVersion()
        tx.vin.append(
            CTxIn(
                COutPoint(tx_lock_refund_hash_int, locked_n),
                nSequence=1,
                scriptSig=self.getScriptScriptSig(script_lock_refund),
            )
        )

        script_out: bytes | None = self.getScriptForSwapDest(pkh_refund_to)
        if script_out is None:
            raise ValueError("Unknown pkh_refund_to type")
        tx.vout.append(self.txoType()(locked_coin, script_out))

        dummy_witness_stack = self.getScriptLockRefundSpendTxDummyWitness(
            script_lock_refund
        )
        witness_bytes: int = self.getWitnessStackSerialisedLength(dummy_witness_stack)
        vsize: int = self.getTxVSize(tx, add_witness_bytes=witness_bytes)
        pay_fee: int = self.feeForVSize(tx_fee_rate, vsize)
        tx.vout[0].nValue = locked_coin - pay_fee

        tx.rehash()
        self._log.info(
            "createSCLockRefundSpendTx {}{}.".format(
                self._log.id(i2b(tx.sha256)),
                (
                    ""
                    if self._log.safe_logs
                    else f":\n    fee_rate, vsize, fee: {tx_fee_rate}, {vsize}, {pay_fee}"
                ),
            )
        )

        return tx.serialize()

    def createSCLockRefundSpendToFTx(
        self,
        tx_lock_refund_bytes,
        script_lock_refund,
        pkh_dest,
        tx_fee_rate,
        vkbv=None,
        pubkey_dest=None,
    ):
        # Lock refund swipe tx
        # Sends the coinA locked coin to the follower

        tx_lock_refund = self.loadTx(tx_lock_refund_bytes)

        output_script = self.getScriptDest(script_lock_refund)
        locked_n = findOutput(tx_lock_refund, output_script)
        ensure(locked_n is not None, "Output not found in tx")
        locked_coin = tx_lock_refund.vout[locked_n].nValue

        A, B, lock2_value, C = extractScriptLockRefundScriptValues(script_lock_refund)

        tx_lock_refund.rehash()
        tx_lock_refund_hash_int = tx_lock_refund.sha256

        tx = CTransaction()
        tx.nVersion = self.txVersion()
        tx.vin.append(
            CTxIn(
                COutPoint(tx_lock_refund_hash_int, locked_n),
                nSequence=lock2_value,
                scriptSig=self.getScriptScriptSig(script_lock_refund),
            )
        )

        tx.vout.append(
            self.txoType()(locked_coin, self.getScriptForPubkeyHash(pkh_dest))
        )

        dummy_witness_stack = self.getScriptLockRefundSwipeTxDummyWitness(
            script_lock_refund
        )
        witness_bytes = self.getWitnessStackSerialisedLength(dummy_witness_stack)
        vsize = self.getTxVSize(tx, add_witness_bytes=witness_bytes)
        pay_fee = self.feeForVSize(tx_fee_rate, vsize)
        tx.vout[0].nValue = locked_coin - pay_fee

        tx.rehash()
        self._log.info(
            "createSCLockRefundSpendToFTx {}{}.".format(
                self._log.id(i2b(tx.sha256)),
                (
                    ""
                    if self._log.safe_logs
                    else f":\n    fee_rate, vsize, fee: {tx_fee_rate}, {vsize}, {pay_fee}"
                ),
            )
        )

        return tx.serialize()

    def createSCLockSpendTx(
        self,
        tx_lock_bytes,
        script_lock,
        pkh_dest,
        tx_fee_rate,
        vkbv=None,
        fee_info={},
        tx_lock_refund_bytes=None,
    ):
        tx_lock = self.loadTx(tx_lock_bytes)
        output_script = self.getScriptDest(script_lock)
        locked_n: int = findOutput(tx_lock, output_script)
        ensure(locked_n is not None, "Output not found in tx")
        locked_coin: int = tx_lock.vout[locked_n].nValue

        tx_lock.rehash()
        tx_lock_id_int = tx_lock.sha256

        tx = CTransaction()
        tx.nVersion = self.txVersion()
        tx.vin.append(
            CTxIn(
                COutPoint(tx_lock_id_int, locked_n),
                scriptSig=self.getScriptScriptSig(script_lock),
            )
        )

        if self.isValidAddressHash(pkh_dest):
            script_out: bytes = self.getScriptForPubkeyHash(pkh_dest)
        elif self.isValidTxoDest(pkh_dest):
            script_out: bytes = pkh_dest
        else:
            raise ValueError("Unknown pkh_dest type")
        tx.vout.append(self.txoType()(locked_coin, script_out))

        dummy_witness_stack = self.getScriptLockTxDummyWitness(script_lock)
        witness_bytes: int = self.getWitnessStackSerialisedLength(dummy_witness_stack)
        vsize: int = self.getTxVSize(tx, add_witness_bytes=witness_bytes)
        if tx_lock_refund_bytes is None:
            pay_fee: int = self.feeForVSize(tx_fee_rate, vsize)
        else:
            pay_fee: int = (
                self.getLockRefundTxFee(locked_coin, tx_lock_refund_bytes)
                + ADAPTOR_SIG_LOCK_SPEND_FEE_BUFFER
            )
        tx.vout[0].nValue = locked_coin - pay_fee

        fee_info["fee_paid"] = pay_fee
        fee_info["rate_used"] = tx_fee_rate
        fee_info["witness_bytes"] = witness_bytes
        fee_info["vsize"] = vsize

        tx.rehash()
        self._log.info(
            "createSCLockSpendTx {}{}.".format(
                self._log.id(i2b(tx.sha256)),
                (
                    ""
                    if self._log.safe_logs
                    else f":\n    fee_rate, vsize, fee: {tx_fee_rate}, {vsize}, {pay_fee}"
                ),
            )
        )

        return tx.serialize()

    def verifySCLockTx(
        self,
        tx_bytes,
        script_out,
        swap_value,
        Kal,
        Kaf,
        feerate,
        check_lock_tx_inputs,
        vkbv=None,
    ):
        # Verify:
        #

        # Not necessary to check the lock txn is mineable, as protocol will wait for it to confirm
        # However by checking early we can avoid wasting time processing unmineable txns
        # Check fee is reasonable

        tx = self.loadTx(tx_bytes)
        txid = self.getTxid(tx)
        self._log.info("Verifying lock tx: {}.".format(self._log.id(txid)))

        ensure(tx.nVersion == self.txVersion(), "Bad version")
        # locktime must be <= chainheight + 2
        # TODO: Locktime is set to 0 to keep compaitibility with older nodes.
        #       Set locktime to current chainheight in createSCLockTx.
        if tx.nLockTime != 0:
            current_height: int = self.getChainHeight()
            if tx.nLockTime > current_height + 2:
                raise ValueError(
                    f"{self.coin_name()} - Bad nLockTime {tx.nLockTime}, current height {current_height}"
                )

        script_pk = self.getScriptDest(script_out)
        locked_n = findOutput(tx, script_pk)
        ensure(locked_n is not None, "Output not found in tx")
        locked_coin = tx.vout[locked_n].nValue

        # Check value
        ensure(locked_coin == swap_value, "Bad locked value")

        # Check script
        A, B = extractScriptLockScriptValues(script_out)
        ensure(A == Kal, "Bad script pubkey")
        ensure(B == Kaf, "Bad script pubkey")

        if check_lock_tx_inputs:
            # TODO: Check that inputs are unspent
            # Verify fee rate
            inputs_value = 0
            add_bytes = 0
            add_witness_bytes = getCompactSizeLen(len(tx.vin))
            for pi in tx.vin:
                ptx = self.rpc("getrawtransaction", [i2h(pi.prevout.hash), True])
                prevout = ptx["vout"][pi.prevout.n]
                inputs_value += self.make_int(prevout["value"])

                prevout_type = prevout["scriptPubKey"]["type"]
                if prevout_type == "witness_v0_keyhash":
                    add_witness_bytes += 107  # sig 72, pk 33 and 2 size bytes
                    add_witness_bytes += getCompactSizeLen(107)
                else:
                    # Assume P2PKH, TODO more types
                    add_bytes += (
                        107  # OP_PUSH72 <ecdsa_signature> OP_PUSH33 <public_key>
                    )

            outputs_value = 0
            for txo in tx.vout:
                outputs_value += txo.nValue
            fee_paid = inputs_value - outputs_value
            ensure(fee_paid > 0, "Zero or negative fee")

            vsize = self.getTxVSize(tx, add_bytes, add_witness_bytes)
            fee_rate_paid = fee_paid * 1000 // vsize

            self._log.info(
                "tx amount, vsize, feerate: %ld, %ld, %ld",
                locked_coin,
                vsize,
                fee_rate_paid,
            )

            if not self.compareFeeRates(fee_rate_paid, feerate):
                self._log.warning(
                    "feerate paid doesn't match expected: %ld, %ld",
                    fee_rate_paid,
                    feerate,
                )
                # TODO: Display warning to user

        return txid, locked_n

    def verifySCLockRefundTx(
        self,
        tx_bytes,
        lock_tx_bytes,
        script_out,
        prevout_id,
        prevout_n,
        prevout_seq,
        prevout_script,
        Kal,
        Kaf,
        csv_val_expect,
        swap_value,
        feerate,
        vkbv=None,
    ):
        # Verify:
        #   Must have only one input with correct prevout and sequence
        #   Must have only one output to the p2wsh of the lock refund script
        #   Output value must be locked_coin - lock tx fee

        tx = self.loadTx(tx_bytes)
        txid = self.getTxid(tx)
        self._log.info("Verifying lock refund tx: {}.".format(self._log.id(txid)))

        ensure(tx.nVersion == self.txVersion(), "Bad version")
        ensure(tx.nLockTime == 0, "nLockTime not 0")
        ensure(len(tx.vin) == 1, "tx doesn't have one input")

        ensure(tx.vin[0].nSequence == prevout_seq, "Bad input nSequence")
        ensure(
            tx.vin[0].scriptSig == self.getScriptScriptSig(prevout_script),
            "Input scriptsig mismatch",
        )
        ensure(
            tx.vin[0].prevout.hash == b2i(prevout_id)
            and tx.vin[0].prevout.n == prevout_n,
            "Input prevout mismatch",
        )

        ensure(len(tx.vout) == 1, "tx doesn't have one output")

        script_pk = self.getScriptDest(script_out)
        locked_n = findOutput(tx, script_pk)
        ensure(locked_n is not None, "Output not found in tx")
        locked_coin = tx.vout[locked_n].nValue
        ensure(self.money_range(locked_coin), "Bad output value range")

        # Check script and values
        A, B, csv_val, C = extractScriptLockRefundScriptValues(script_out)
        ensure(A == Kal, "Bad script pubkey")
        ensure(B == Kaf, "Bad script pubkey")
        ensure(csv_val == csv_val_expect, "Bad script csv value")
        ensure(C == Kaf, "Bad script pubkey")
        # A non-minimal push decodes to the same values but makes the lock 2 spend non-standard
        ensure(
            script_out == self.genScriptLockRefundTxScript(Kal, Kaf, csv_val_expect),
            "Bad lock refund script",
        )

        fee_paid = swap_value - locked_coin
        ensure(fee_paid > 0, "negative fee_paid")

        dummy_witness_stack = self.getScriptLockTxDummyWitness(prevout_script)
        witness_bytes = self.getWitnessStackSerialisedLength(dummy_witness_stack)
        vsize = self.getTxVSize(tx, add_witness_bytes=witness_bytes)
        fee_rate_paid = fee_paid * 1000 // vsize

        self._log.info_s(
            "tx amount, vsize, feerate: %ld, %ld, %ld",
            locked_coin,
            vsize,
            fee_rate_paid,
        )

        if not self.compareFeeRates(fee_rate_paid, feerate):
            raise ValueError(f"Bad fee rate, expected: {feerate}")

        return txid, locked_coin, locked_n

    def verifySCLockRefundSpendTx(
        self,
        tx_bytes,
        lock_refund_tx_bytes,
        lock_refund_tx_id,
        prevout_script,
        Kal,
        prevout_n,
        prevout_value,
        feerate,
        vkbv=None,
    ):
        # Verify:
        #   Must have only one input with correct prevout (n is always 0) and sequence
        #   Must have only one output sending lock refund tx value - fee to leader's address, TODO: follower shouldn't need to verify destination addr
        tx = self.loadTx(tx_bytes)
        txid = self.getTxid(tx)
        self._log.info("Verifying lock refund spend tx: {}.".format(self._log.id(txid)))

        ensure(tx.nVersion == self.txVersion(), "Bad version")
        ensure(tx.nLockTime == 0, "nLockTime not 0")
        ensure(len(tx.vin) == 1, "tx doesn't have one input")

        ensure(tx.vin[0].nSequence == 1, "Bad input nSequence")
        ensure(
            tx.vin[0].scriptSig == self.getScriptScriptSig(prevout_script),
            "Input scriptsig mismatch",
        )
        ensure(
            tx.vin[0].prevout.hash == b2i(lock_refund_tx_id)
            and tx.vin[0].prevout.n == 0,
            "Input prevout mismatch",
        )

        ensure(len(tx.vout) == 1, "tx doesn't have one output")

        # Destination doesn't matter to the follower
        """
        p2wpkh = CScript([OP_0, hash160(Kal)])
        locked_n = findOutput(tx, p2wpkh)
        ensure(locked_n is not None, 'Output not found in lock refund spend tx')
        """
        tx_value = tx.vout[0].nValue
        ensure(self.money_range(tx_value), "Bad output value range")

        fee_paid = prevout_value - tx_value
        ensure(fee_paid > 0, "negative fee_paid")

        dummy_witness_stack = self.getScriptLockRefundSpendTxDummyWitness(
            prevout_script
        )
        witness_bytes = self.getWitnessStackSerialisedLength(dummy_witness_stack)
        vsize = self.getTxVSize(tx, add_witness_bytes=witness_bytes)
        fee_rate_paid = fee_paid * 1000 // vsize

        self._log.info_s(
            "tx amount, vsize, feerate: %ld, %ld, %ld", tx_value, vsize, fee_rate_paid
        )

        if not self.compareFeeRates(fee_rate_paid, feerate):
            raise ValueError(f"Bad fee rate, expected: {feerate}")

        return True

    def verifySCLockSpendTx(
        self,
        tx_bytes,
        lock_tx_bytes,
        lock_tx_script,
        a_pkhash_f,
        feerate,
        vkbv=None,
        tx_lock_refund_bytes=None,
    ):
        # Verify:
        #   Must have only one input with correct prevout (n is always 0) and sequence
        #   Must have only one output with destination and amount

        tx = self.loadTx(tx_bytes)
        txid = self.getTxid(tx)
        self._log.info(f"Verifying lock spend tx: {self._log.id(txid)}.")

        ensure(tx.nVersion == self.txVersion(), "Bad version")
        ensure(tx.nLockTime == 0, "nLockTime not 0")
        ensure(len(tx.vin) == 1, "tx doesn't have one input")

        lock_tx = self.loadTx(lock_tx_bytes)
        lock_tx_id = self.getTxid(lock_tx)

        output_script: bytes = self.getScriptDest(lock_tx_script)
        locked_n: int = findOutput(lock_tx, output_script)
        ensure(locked_n is not None, "Output not found in tx")
        locked_coin: int = lock_tx.vout[locked_n].nValue

        ensure(tx.vin[0].nSequence == 0, "Bad input nSequence")
        ensure(
            tx.vin[0].scriptSig == self.getScriptScriptSig(lock_tx_script),
            "Input scriptsig mismatch",
        )
        ensure(
            tx.vin[0].prevout.hash == b2i(lock_tx_id)
            and tx.vin[0].prevout.n == locked_n,
            "Input prevout mismatch",
        )

        ensure(len(tx.vout) == 1, "tx doesn't have one output")

        if self.isValidAddressHash(a_pkhash_f):
            expect_txo_script: bytes = self.getScriptForPubkeyHash(a_pkhash_f)
        elif self.isValidTxoDest(a_pkhash_f):
            expect_txo_script: bytes = a_pkhash_f
        else:
            raise ValueError("Unknown a_pkhash_f type")
        ensure(tx.vout[0].scriptPubKey == expect_txo_script, "Bad output destination")

        # The value of the lock tx output should already be verified, if the fee is as expected the difference will be the correct amount
        ensure(self.money_range(tx.vout[0].nValue), "Bad output value range")
        fee_paid = locked_coin - tx.vout[0].nValue
        ensure(fee_paid > 0, "Zero or negative fee")

        dummy_witness_stack = self.getScriptLockTxDummyWitness(lock_tx_script)
        witness_bytes: int = self.getWitnessStackSerialisedLength(dummy_witness_stack)
        vsize: int = self.getTxVSize(tx, add_witness_bytes=witness_bytes)
        fee_rate_paid: int = fee_paid * 1000 // vsize

        self._log.info_s(
            "tx amount, vsize, feerate: %ld, %ld, %ld",
            tx.vout[0].nValue,
            vsize,
            fee_rate_paid,
        )

        if tx_lock_refund_bytes is None:
            if not self.compareFeeRates(fee_rate_paid, feerate):
                raise ValueError(f"Bad fee rate, expected: {feerate}")
            return True

        expect_fee: int = (
            self.getLockRefundTxFee(locked_coin, tx_lock_refund_bytes)
            + ADAPTOR_SIG_LOCK_SPEND_FEE_BUFFER
        )
        if fee_paid != expect_fee:
            raise ValueError(f"Bad fee, expected: {expect_fee}, paid: {fee_paid}")

        return True

    def swapSignatureHash(self, script, tx, input_n, value):
        return SegwitV0SignatureHash(script, tx, input_n, self.sighash_type, value)

    def walletSignatureHash(self, tx, index, script_code, utxos):
        return self.swapSignatureHash(script_code, tx, index, utxos[index]["value"])

    def signTx(
        self,
        key_bytes: bytes,
        tx_bytes: bytes,
        input_n: int,
        prevout_script: bytes,
        prevout_value: int,
    ) -> bytes:
        tx = self.loadTx(tx_bytes)
        sig_hash = self.swapSignatureHash(prevout_script, tx, input_n, prevout_value)

        return self._signDigest(key_bytes, sig_hash)

    def _signDigest(self, key_bytes, sig_hash):
        eck = PrivateKey(key_bytes)
        for i in range(10000):
            # Grind for low-R value
            if i == 0:
                nonce = (ffi.NULL, ffi.NULL)
            else:
                extra_entropy = i.to_bytes(4, "little") + (b"\0" * 28)
                nonce = (ffi.NULL, ffi.new("unsigned char [32]", extra_entropy))
            sig = eck.sign(sig_hash, hasher=None, custom_nonce=nonce)
            if len(sig) < 71:
                return sig + bytes((self.sighash_type,))
        raise RuntimeError("sign failed.")

    def signTxOtVES(
        self,
        key_sign: bytes,
        pubkey_encrypt: bytes,
        tx_bytes: bytes,
        input_n: int,
        prevout_script: bytes,
        prevout_value: int,
    ) -> bytes:
        tx = self.loadTx(tx_bytes)
        sig_hash = self.swapSignatureHash(prevout_script, tx, input_n, prevout_value)

        return ecdsaotves_enc_sign(key_sign, pubkey_encrypt, sig_hash)

    def verifyTxOtVES(
        self,
        tx_bytes: bytes,
        ct: bytes,
        Ks: bytes,
        Ke: bytes,
        input_n: int,
        prevout_script: bytes,
        prevout_value,
    ):
        tx = self.loadTx(tx_bytes)
        sig_hash = self.swapSignatureHash(prevout_script, tx, input_n, prevout_value)
        return ecdsaotves_enc_verify(Ks, Ke, sig_hash, ct)

    def decryptOtVES(self, k: bytes, esig: bytes) -> bytes:
        return ecdsaotves_dec_sig(k, esig) + bytes((self.sighash_type,))

    def recoverEncKey(self, esig, sig, K):
        return ecdsaotves_rec_enc_key(K, esig, sig[:-1])  # Strip sighash type

    def verifyTxSig(
        self,
        tx_bytes: bytes,
        sig: bytes,
        K: bytes,
        input_n: int,
        prevout_script: bytes,
        prevout_value: int,
    ) -> bool:
        # A signature with another hash type could verify against our configured
        # digest here but fail on the node, which uses the declared hash type.
        if isinstance(sig, bytes) is False or len(sig) < 1:
            return False
        sig_hash_type = sig[-1]
        if sig_hash_type != self.sighash_type:
            return False

        tx = self.loadTx(tx_bytes)
        sig_hash = self.swapSignatureHash(prevout_script, tx, input_n, prevout_value)

        pubkey = PublicKey(K)
        return pubkey.verify(sig[:-1], sig_hash, hasher=None)

    def getOwnershipProofTx(
        self, outpoints: list, return_script: bytes, total_value: int, commitment: bytes
    ) -> CTransaction:
        tx = CTransaction()
        tx.nVersion = self.txVersion()
        tx.nLockTime = OWNERSHIP_PROOF_LOCKTIME
        for outpoint in outpoints:
            tx.vin.append(
                CTxIn(COutPoint(outpoint.hash, outpoint.n), nSequence=0xFFFFFFFE)
            )
        tx.vout.append(self.txoType()(0, CScript([OP_RETURN, commitment])))
        tx.vout.append(self.txoType()(total_value, return_script))
        return tx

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
            if self.getTxid(tx) != self.getTxid(expect):
                return False
            if len(tx.wit.vtxinwit) != len(outpoints):
                return False
            spent = [
                {
                    "value": utxos[outpoint].nValue,
                    "address": self.getAddressFromScriptPubKey(
                        utxos[outpoint].scriptPubKey
                    ),
                }
                for outpoint in outpoints
            ]
            for i, outpoint in enumerate(outpoints):
                stack = tx.wit.vtxinwit[i].scriptWitness.stack
                if len(stack) != 2:
                    return False
                sig, pubkey = stack
                pkh = self.getPubkeyHash(pubkey)
                if utxos[outpoint].scriptPubKey != self.getScriptForPubkeyHash(pkh):
                    return False
                script_code = CScript(
                    [OP_DUP, OP_HASH160, pkh, OP_EQUALVERIFY, OP_CHECKSIG]
                )
                if len(sig) < 1 or sig[-1] != self.sighash_type:
                    return False
                sig_hash = self.walletSignatureHash(expect, i, script_code, spent)
                if not PublicKey(pubkey).verify(sig[:-1], sig_hash, hasher=None):
                    return False
        except Exception as e:
            self._log.debug(f"verifyOwnershipProof: {e}")
            return False
        return True

    def verifyScriptSigOwnershipProof(
        self, proof: bytes, outpoints: list, utxos: dict, commitment: bytes
    ) -> bool:
        """verifyOwnershipProof for coins without segwit, which sign in the scriptSig."""
        try:
            # Not loadTx: LegacySignatureHash copies a witness other coins' txs lack
            tx = CTransaction()
            tx.deserialize(StrictBytesIO(proof), allow_witness=False)
            expect = self.getOwnershipProofTx(
                outpoints,
                utxos[outpoints[0]].scriptPubKey,
                sum(utxos[outpoint].nValue for outpoint in outpoints),
                commitment,
            )
            unsigned = CTransaction(tx)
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

    def getOwnershipProofOutpoints(self, proof: bytes) -> list:
        return [txin.prevout for txin in self.loadTx(proof).vin]

    def fundsProofError(
        self, proof: bytes, outpoints: list, amount: int, commitment: bytes
    ) -> str | None:
        utxos = {}
        for outpoint in outpoints:
            txo = self.getTxOut(outpoint.hash.to_bytes(32, "big"), outpoint.n)
            if txo is None:
                return "funds proof input not in the UTXO set"
            utxos[outpoint] = txo
        if sum(txo.nValue for txo in utxos.values()) < amount:
            return "funds proof below the amount offered"
        if not self.verifyOwnershipProof(proof, outpoints, utxos, commitment):
            return "invalid funds proof"
        return None

    def isOwnershipProofScript(self, script: bytes) -> bool:
        if self.isScriptP2WPKH(script):
            pkh = script[2:]
        elif self.isScriptP2PKH(script):
            pkh = script[3:23]
        else:
            return False
        return script == self.getScriptForPubkeyHash(pkh)

    def lockTxFee(self, fee_rate: int):
        """The fee funding a lock tx takes, by the number of inputs."""
        input_vsize: int = self.est_tx_input_vsize()
        # Version, counts and locktime, a P2WSH lock output, 44 on Particl, and change:
        # Litecoin's node and _fundTxElectrum ask for its fee before they drop it
        base_vsize: int = 11 + 44 + 34
        # _fundTxElectrum pays 1 sat/vB or more
        min_rate: int = 1000 if self.useBackend() else 0

        def fee(num_inputs: int) -> int:
            return self.feeForVSize(
                max(fee_rate, min_rate), base_vsize + num_inputs * input_vsize
            )

        return fee

    def unspentValue(self, prevouts: list[dict]) -> int:
        txos = (self.getTxOut(bytes.fromhex(p["txid"]), p["vout"]) for p in prevouts)
        return sum(txo.nValue for txo in txos if txo is not None)

    def getWalletOwnershipProof(
        self,
        amount: int,
        commitment: bytes,
        held=frozenset(),
        only=None,
        lock_fee=None,
    ) -> bytes:
        """held: (txid, vout) outpoints the proof can't name; only: the outpoints it
        must pick from, when set; lock_fee: what its outputs must cover on top of
        amount, by their number."""
        usable = []
        # What a plan reserved can come from its own split tx, not yet mined
        for utxo in self.listUtxos(1 if only is None else 0):
            script = bytes.fromhex(utxo["scriptPubKey"])
            if not self.isOwnershipProofScript(script):
                continue
            if not utxo.get("spendable", True):
                continue
            outpoint_key = (bytes.fromhex(utxo["txid"]), utxo["vout"])
            if outpoint_key in held:
                continue
            if only is not None and outpoint_key not in only:
                continue
            outpoint = COutPoint(int(utxo["txid"], 16), utxo["vout"])
            usable.append((self.make_int(utxo["amount"]), outpoint, script))
        usable.sort(key=lambda u: u[0])

        def needed(num_outputs: int) -> int:
            return amount + (lock_fee(num_outputs) if lock_fee else 0)

        chosen = []
        total: int = 0
        while not chosen or total < needed(len(chosen)):
            ensure(usable, "Not enough single-key funds for an ownership proof")
            # The peer sees these and they're held, so take the smallest that
            # covers what's left, or the largest when none does
            left: int = needed(len(chosen) + 1) - total
            i = next(
                (i for i, (value, _, _) in enumerate(usable) if value >= left),
                len(usable) - 1,
            )
            value, outpoint, script = usable.pop(i)
            chosen.append((outpoint, script))
            total += value
        tx = self.getOwnershipProofTx(
            [outpoint for outpoint, _ in chosen], chosen[0][1], total, commitment
        )
        return self.signTxWithWallet(tx.serialize())

    def lockedOutpoints(self) -> set:
        if self.useBackend():
            wm = self.getWalletManager()
            locked = wm.getLockedUTXOs(self.coin_type()) if wm else []
        else:
            locked = self.rpc_wallet("listlockunspent")
        return {(bytes.fromhex(u["txid"]), u["vout"]) for u in locked}

    def holdOwnershipProofOutputs(
        self, proof: bytes, bid_id: bytes, cursor=None
    ) -> list[dict]:
        prevouts = [
            {"txid": outpoint.hash.to_bytes(32, "big").hex(), "vout": outpoint.n}
            for outpoint in self.getOwnershipProofOutpoints(proof)
        ]
        for prevout in prevouts:
            self.lockPrevout(prevout, bid_id=bid_id, cursor=cursor)
        return prevouts

    def fundTx(
        self,
        tx: bytes,
        feerate: int,
        lock_unspents: bool = True,
        subfee: bool = False,
        bid_id: bytes = None,
        cursor=None,
        prevouts=None,
    ) -> bytes:
        if self.useBackend():
            return self._fundTxElectrum(
                tx,
                feerate,
                lock_unspents=lock_unspents,
                subfee=subfee,
                bid_id=bid_id,
                cursor=cursor,
                prevouts=prevouts,
            )

        feerate_str = self.format_amount(feerate)
        # TODO: Unlock unspents if bid cancelled
        # TODO: Manually select only segwit prevouts
        options = {
            "lockUnspents": lock_unspents,
            "feeRate": feerate_str,
        }
        if prevouts:
            tx_obj = self.loadTx(tx, allow_witness=False)
            for prevout in prevouts:
                tx_obj.vin.append(
                    CTxIn(
                        COutPoint(b2i(bytes.fromhex(prevout["txid"])), prevout["vout"])
                    )
                )
            tx = tx_obj.serialize_without_witness()
            if self.supports_add_inputs():
                options["add_inputs"] = False
        if subfee:
            tx_obj = self.loadTx(tx, allow_witness=False)
            num_vouts: int = len(tx_obj.vout)
            ensure(num_vouts > 0, "Missing tx outputs")
            options["subtractFeeFromOutputs"] = list(range(num_vouts))
        rv = self.rpc_wallet("fundrawtransaction", [tx.hex(), options])
        tx_bytes: bytes = bytes.fromhex(rv["hex"])
        return tx_bytes

    def _fundTxElectrum(
        self,
        tx,
        feerate,
        lock_unspents: bool = True,
        subfee: bool = False,
        bid_id: bytes = None,
        cursor=None,
        prevouts=None,
    ) -> bytes:
        wm = self.getWalletManager()
        backend = self.getBackend()
        if not wm or not backend:
            raise ValueError("Electrum backend or WalletManager not available")

        parsed_tx = self.loadTx(tx, allow_witness=False)
        total_output = sum(out.nValue for out in parsed_tx.vout)

        addr_to_sh = wm.getSignableAddresses(self.coin_type())

        if not addr_to_sh:
            raise ValueError("No addresses available")

        scripthashes = list(addr_to_sh.values())
        sh_to_addr = {sh: addr for addr, sh in addr_to_sh.items()}

        batch_utxos = backend.getBatchUnspent(scripthashes)

        # Our own change is spendable before it confirms, as the node wallet does.
        internal_addrs = wm.getInternalAddresses(self.coin_type())

        utxos = []
        locked_count = 0
        unconfirmed_count = 0
        for sh, sh_utxos in batch_utxos.items():
            addr = sh_to_addr.get(sh, "")
            if not addr:
                self._log.warning(f"_fundTxElectrum: no address for scripthash {sh}")
            for utxo in sh_utxos:
                utxo["address"] = addr
                if addr:
                    computed_sh = self.addressToScripthash(addr)
                    if computed_sh != sh:
                        self._log.error(
                            f"_fundTxElectrum: scripthash mismatch for {addr}: "
                            f"stored={sh}, computed={computed_sh}"
                        )
                if (
                    utxo.get("confirmations", 0) < 1
                    and not prevouts
                    and addr not in internal_addrs
                ):
                    unconfirmed_count += 1
                    continue
                if wm.isUTXOLocked(
                    self.coin_type(),
                    utxo.get("txid", ""),
                    utxo.get("vout", 0),
                    cursor=cursor,
                    bid_id=bid_id,
                ):
                    locked_count += 1
                    continue
                utxos.append(utxo)

        if prevouts:
            wanted = {(p["txid"], p["vout"]) for p in prevouts}
            utxos = [u for u in utxos if (u["txid"], u["vout"]) in wanted]
            if len(utxos) < len(wanted):
                raise ValueError("Preselected inputs are not spendable")

        if not utxos:
            if locked_count > 0 or unconfirmed_count > 0:
                raise ValueError(
                    f"No spendable UTXOs ({locked_count} locked for pending swaps, "
                    f"{unconfirmed_count} awaiting confirmation)"
                )
            raise ValueError("No UTXOs available")

        utxos.sort(key=lambda x: x.get("value", 0), reverse=True)

        input_vsize = 68
        est_vsize = 10 + len(parsed_tx.vout) * 34 + input_vsize
        feerate_satkb = (
            feerate if isinstance(feerate, int) else int(feerate * 100000000)
        )
        est_fee = max(est_vsize, self.feeForVSize(feerate_satkb, est_vsize))

        selected_utxos = []
        total_input = 0
        target = total_output if subfee else total_output + est_fee

        for utxo in utxos:
            selected_utxos.append(utxo)
            total_input += utxo.get("value", 0)
            est_vsize = (
                10 + len(parsed_tx.vout) * 34 + len(selected_utxos) * input_vsize + 34
            )
            est_fee = max(est_vsize, self.feeForVSize(feerate_satkb, est_vsize))
            target = total_output if subfee else total_output + est_fee
            if total_input >= target:
                break

        if total_input < target:
            raise ValueError(
                f"Insufficient funds: have {total_input}, need {target} sats"
            )

        funded_tx = CTransaction()
        funded_tx.nVersion = self.txVersion()

        dummy_witness_stack = []
        for utxo in selected_utxos:
            txid_bytes = bytes.fromhex(utxo["txid"])[::-1]
            txid_int = int.from_bytes(txid_bytes, "little")
            funded_tx.vin.append(
                CTxIn(COutPoint(txid_int, utxo["vout"]), nSequence=0xFFFFFFFD)
            )
            dummy_witness_stack.append(self.getP2WPKHDummyWitness())

        for out in parsed_tx.vout:
            funded_tx.vout.append(out)

        witness_bytes_len_est = self.getWitnessStackSerialisedLength(
            dummy_witness_stack
        )

        min_relay_fee = 250

        rough_vsize = 10 + (len(funded_tx.vout) + 1) * 34 + len(selected_utxos) * 68
        rough_fee = max(self.feeForVSize(feerate_satkb, rough_vsize), min_relay_fee)
        rough_change = (
            (total_input - total_output)
            if subfee
            else (total_input - total_output - rough_fee)
        )
        dust_limit = self.getdustlimit()

        if rough_change > dust_limit:
            try:
                change_addr = wm.getNewAddress(
                    self.coin_type(), internal=True, mark_used=lock_unspents
                )
            except Exception as e:
                self._log.warning(f"Failed to generate new internal address: {e}")
                change_addr = wm.getExistingInternalAddress(self.coin_type())
            if not change_addr:
                change_addr = selected_utxos[0].get("address")
            pkh = self.decodeAddress(change_addr)
            change_script = self.getScriptForPubkeyHash(pkh)
            funded_tx.vout.append(self.txoType()(rough_change, change_script))

            final_vsize = self.getTxVSize(
                funded_tx, add_witness_bytes=witness_bytes_len_est
            )
            final_fee = max(self.feeForVSize(feerate_satkb, final_vsize), min_relay_fee)
            change = (
                (total_input - total_output)
                if subfee
                else (total_input - total_output - final_fee)
            )

            if change > dust_limit:
                funded_tx.vout[-1].nValue = change
            else:
                funded_tx.vout.pop()
                final_vsize = self.getTxVSize(
                    funded_tx, add_witness_bytes=witness_bytes_len_est
                )
                final_fee = max(
                    self.feeForVSize(feerate_satkb, final_vsize), min_relay_fee
                )
                change = 0
        else:
            final_vsize = self.getTxVSize(
                funded_tx, add_witness_bytes=witness_bytes_len_est
            )
            final_fee = max(self.feeForVSize(feerate_satkb, final_vsize), min_relay_fee)
            change = 0

        if subfee:
            new_value = funded_tx.vout[0].nValue - final_fee
            if new_value <= dust_limit:
                raise ValueError(
                    f"Output {funded_tx.vout[0].nValue} too small to cover fee {final_fee}"
                )
            funded_tx.vout[0].nValue = new_value

        if lock_unspents:
            lock_expires_in = 86400 if bid_id is not None else 3600
            with self._utxo_reserve_lock:
                for utxo in selected_utxos:
                    if wm.isUTXOLocked(
                        self.coin_type(),
                        utxo.get("txid", ""),
                        utxo.get("vout", 0),
                        cursor=cursor,
                        bid_id=bid_id,
                    ):
                        raise ValueError(
                            "UTXO reserved by a concurrent operation, retry funding"
                        )
                for utxo in selected_utxos:
                    wm.lockUTXO(
                        self.coin_type(),
                        utxo.get("txid", ""),
                        utxo.get("vout", 0),
                        value=utxo.get("value", 0),
                        address=utxo.get("address"),
                        bid_id=bid_id,
                        expires_in=lock_expires_in,
                        cursor=cursor,
                    )

        tx_serialized = funded_tx.serialize()
        tx_key = self._getTxInputsKey(funded_tx)
        with self._pending_utxos_lock:
            self._pending_utxos_map[tx_key] = selected_utxos

        self._log.debug(
            f"_fundTxElectrum: outputs={len(parsed_tx.vout)}, utxos={len(utxos)}, "
            f"selected={len(selected_utxos)}, input={total_input}, output={total_output}, "
            f"fee={final_fee}, change={change}"
        )
        self._log.info_s(
            "_fundTxElectrum tx amount, vsize, feerate(sat/kB): %ld, %ld, %ld",
            total_output,
            final_vsize,
            feerate_satkb,
        )

        return tx_serialized

    def getNonSegwitOutputs(self):
        unspents = self.rpc_wallet("listunspent", [0, 99999999])
        nonsegwit_unspents = []
        for u in unspents:
            if u.get("spendable", False) is False:
                continue
            if "desc" in u:
                desc = u["desc"]
                if self.use_p2shp2wsh():
                    if not desc.startswith("sh(wpkh"):
                        nonsegwit_unspents.append(
                            {
                                "txid": u["txid"],
                                "vout": u["vout"],
                                "amount": u["amount"],
                            }
                        )
                else:
                    if not desc.startswith("wpkh"):
                        nonsegwit_unspents.append(
                            {
                                "txid": u["txid"],
                                "vout": u["vout"],
                                "amount": u["amount"],
                            }
                        )
        return nonsegwit_unspents

    def lockNonSegwitPrevouts(self) -> None:
        if self.useBackend():
            return

        to_lock = self.getNonSegwitOutputs()

        if len(to_lock) > 0:
            self._log.debug(f"Locking {len(to_lock)} non segwit prevouts")
            self.rpc_wallet("lockunspent", [False, to_lock])

    def listInputs(self, tx_bytes: bytes):
        tx = self.loadTx(tx_bytes)

        if self.useBackend():
            inputs = []
            for pi in tx.vin:
                inputs.append(
                    {
                        "txid": i2h(pi.prevout.hash),
                        "vout": pi.prevout.n,
                        "islocked": False,
                    }
                )
            return inputs

        all_locked = self.rpc_wallet("listlockunspent")
        inputs = []
        for pi in tx.vin:
            txid_hex = i2h(pi.prevout.hash)
            islocked = any(
                [
                    txid_hex == a["txid"] and pi.prevout.n == a["vout"]
                    for a in all_locked
                ]
            )
            inputs.append(
                {"txid": txid_hex, "vout": pi.prevout.n, "islocked": islocked}
            )
        return inputs

    def unlockInputs(self, tx_data: bytes, cursor=None) -> None:
        tx = self.loadTx(tx_data)
        if self.useBackend():
            wm = self.getWalletManager()
            backend = self.getBackend()
            if not wm or not backend:
                raise ValueError("Electrum backend or WalletManager not available")
            for txi in tx.vin:
                wm.unlockUTXO(
                    self.coin_type(),
                    i2h(txi.prevout.hash),
                    txi.prevout.n,
                    cursor=cursor,
                )
            return

        inputs = []
        for txi in tx.vin:
            inputs.append({"txid": i2h(txi.prevout.hash), "vout": txi.prevout.n})
        try:
            self.rpc_wallet("lockunspent", [True, inputs])
            for txi in tx.vin:
                txid_hex: str = i2h(txi.prevout.hash)
                self._log.debug(
                    f"Unlocked UTXO {self._log.id(txid_hex)}:{txi.prevout.n}"
                )
        except Exception as e:
            # Suppress log message when utxo is already spent
            if "expected unspent output" in str(e):
                pass
            else:
                raise

    def lockPrefundedTxInputs(
        self, tx_data: bytes, bid_id: bytes = None, cursor=None
    ) -> None:
        tx = self.loadTx(tx_data)
        if self.useBackend():
            wm = self.getWalletManager()
            backend = self.getBackend()
            if not wm or not backend:
                raise ValueError("Electrum backend or WalletManager not available")

            lock_expires_in = 86400 if bid_id is not None else 3600
            for txi in tx.vin:
                wm.lockUTXO(
                    self.coin_type(),
                    i2h(txi.prevout.hash),
                    txi.prevout.n,
                    bid_id=bid_id,
                    expires_in=lock_expires_in,
                    cursor=cursor,
                )
            return

        inputs = []
        for txi in tx.vin:
            inputs.append({"txid": i2h(txi.prevout.hash), "vout": txi.prevout.n})
        try:
            self.rpc_wallet("lockunspent", [False, inputs])
            for txi in tx.vin:
                txid_hex: str = i2h(txi.prevout.hash)
                self._log.debug(f"Locked UTXO {self._log.id(txid_hex)}:{txi.prevout.n}")
        except Exception as e:
            if "already locked" in str(e):
                self._log.debug("UTXO already locked")
            else:
                self._log.warning(f"Error locking UTXOs: {e}")

    def _txOutputAddresses(self, tx) -> list[str]:
        addresses = [
            self.getAddressFromScriptPubKey(txo.scriptPubKey) for txo in tx.vout
        ]
        return [a for a in addresses if a]

    def claimChangeAddresses(self, tx, cursor) -> None:
        if not self.getWalletManager().claimAddresses(
            self.coin_type(), self._txOutputAddresses(tx), cursor
        ):
            raise ValueError("Change address already taken, retry funding")

    def releaseChangeAddresses(self, tx, cursor) -> None:
        self.getWalletManager().releaseAddresses(
            self.coin_type(), self._txOutputAddresses(tx), cursor
        )

    def hasBuriedHistoryElectrum(self, address: str, req_conf: int = 3) -> bool:
        if address in self._buried_history:
            return True
        backend = self.getBackend()
        if not backend.hasHistory(address):
            return False
        try:
            tip = self.getChainHeight()
            script = self.getDestForAddress(address)
            # History is in blockchain order, so an address's first confirmed tx funds it
            for entry in backend.getAddressHistory(address):
                height = entry["height"]
                if height <= 0 or tip - height + 1 < req_conf:
                    continue
                tx_hex = backend.getTransactionRaw(entry["txid"])
                proven = (
                    tx_hex is not None
                    and script
                    in [
                        txo.scriptPubKey
                        for txo in self.loadTx(bytes.fromhex(tx_hex)).vout
                    ]
                    and self._verifyTxMerkleElectrum(backend, entry["txid"], height)
                    is True
                )
                if proven:
                    self._buried_history.add(address)
                return proven
        except Exception as e:
            self._log.debug(f"{self.coin_name()} history of {address} unproven: {e}")
        return False

    def splitOutputs(self, values):
        """Pay each value to a new address of this wallet in one transaction and
        broadcast it. Returns the outputs it created, which are spendable as
        preselected inputs before they confirm."""
        fee_rate, fee_src = self.get_fee_rate(self._conf_target)
        self._ensureFeeRateWithinMax(fee_rate, fee_src)

        tx = CTransaction()
        tx.nVersion = self.txVersion()
        scripts = []
        for value in values:
            addr = self.getNewAddress(self._use_segwit, "plan_split")
            scripts.append(self.getScriptForPubkeyHash(self.decodeAddress(addr)))
            tx.vout.append(self.txoType()(value, scripts[-1]))

        funded_tx = self.fundTx(tx.serialize(), self.make_int(fee_rate))
        signed_tx = self.signTxWithWallet(funded_tx)
        txid: str = self.publishTx(signed_tx)
        self._log.info(f"Split {len(values)} plan outputs in tx {self._log.id(txid)}")

        outputs, tx_obj = [], self.loadTx(signed_tx)
        for script in scripts:
            n = next(
                i for i, txo in enumerate(tx_obj.vout) if txo.scriptPubKey == script
            )
            outputs.append({"txid": txid, "vout": n, "value": tx_obj.vout[n].nValue})
        return outputs

    def _getSpendableOutputsElectrum(self, include_locked: bool = False) -> list:
        wm = self.getWalletManager()
        backend = self.getBackend()
        if not wm or not backend:
            raise TemporaryError("Waiting for the Electrum wallet to be ready")
        rv = []
        addr_to_sh = wm.getSignableAddresses(self.coin_type())
        if not addr_to_sh:
            raise TemporaryError("Waiting for Electrum wallet addresses")
        internal_shs = {
            addr_to_sh[a]
            for a in wm.getInternalAddresses(self.coin_type())
            if a in addr_to_sh
        }
        batch_utxos = backend.getBatchUnspent(list(addr_to_sh.values()))
        for sh, sh_utxos in batch_utxos.items():
            for utxo in sh_utxos:
                if utxo.get("confirmations", 0) < 1 and sh not in internal_shs:
                    continue
                if not include_locked and wm.isUTXOLocked(
                    self.coin_type(), utxo.get("txid", ""), utxo.get("vout", 0)
                ):
                    continue
                rv.append(
                    {
                        "txid": utxo["txid"],
                        "vout": utxo["vout"],
                        "value": utxo["value"],
                    }
                )
        return rv

    def getSpendableOutputs(self):
        if self._connection_type == "electrum":
            return self._getSpendableOutputsElectrum()

        return [
            {
                "txid": u["txid"],
                "vout": u["vout"],
                "value": self.make_int(u["amount"]),
            }
            for u in self.rpc_wallet("listunspent", [0])
            if u.get("spendable", False) and u.get("safe", True)
        ]

    def lockOutput(self, txid_hex: str, vout: int, bid_id=None, cursor=None) -> None:
        if self.useBackend():
            wm = self.getWalletManager()
            if not wm:
                raise ValueError("WalletManager not available")
            wm.lockUTXO(
                self.coin_type(),
                txid_hex,
                vout,
                bid_id=bid_id,
                expires_in=86400,
                cursor=cursor,
            )
            return

        # Core keeps these in memory only, so a daemon restart drops them
        try:
            self.rpc_wallet("lockunspent", [False, [{"txid": txid_hex, "vout": vout}]])
        except Exception as e:
            if "already locked" not in str(e):
                raise

    def unlockOutput(self, txid_hex: str, vout: int, cursor=None) -> None:
        if self.useBackend():
            wm = self.getWalletManager()
            if not wm:
                raise ValueError("WalletManager not available")
            wm.unlockUTXO(self.coin_type(), txid_hex, vout, cursor=cursor)
            return

        try:
            self.rpc_wallet("lockunspent", [True, [{"txid": txid_hex, "vout": vout}]])
        except Exception as e:
            # Spending the output releases the lock with it
            if "expected unspent output" not in str(e):
                raise

    def signRawTransactionWithWallet(self, tx_hex: str, prevtxs=None) -> dict:
        return self.rpc_wallet("signrawtransactionwithwallet", [tx_hex, prevtxs or []])

    def signTxWithWallet(self, tx: bytes, prevtxs: list | None = None) -> bytes:
        if self.useBackend():
            return self._signTxWithWalletElectrum(tx, prevtxs)

        rv = self.signRawTransactionWithWallet(tx.hex(), prevtxs)
        ensure(
            rv.get("complete", False),
            "Wallet could not sign tx: {}".format(rv.get("errors", "")),
        )
        return bytes.fromhex(rv["hex"])

    def _signTxWithWalletElectrum(
        self, tx: bytes, prevtxs: list | None = None
    ) -> bytes:
        from coincurve import PrivateKey

        wm = self.getWalletManager()
        backend = self.getBackend()
        if not wm or not backend:
            raise ValueError("Electrum backend or WalletManager not available")

        parsed_tx = self.loadTx(tx)

        utxos = self._getPendingUtxos(parsed_tx)
        fetched_from_backend = False
        if not utxos or len(utxos) != len(parsed_tx.vin):
            fetched_from_backend = True
            utxos = []
            known = {(p["txid"], p["vout"]): p for p in prevtxs or []}
            tx_batch_raw = backend.getTransactionBatchRaw(
                [
                    i2h(vin.prevout.hash)
                    for vin in parsed_tx.vin
                    if (i2h(vin.prevout.hash), vin.prevout.n) not in known
                ]
            )

            for vin in parsed_tx.vin:
                txid_hex = i2h(vin.prevout.hash)
                vout_n = vin.prevout.n
                prev = known.get((txid_hex, vout_n))
                if prev is not None:
                    script = bytes.fromhex(prev["scriptPubKey"])
                    value = self.make_int(prev["amount"])
                else:
                    prev_tx_hex = tx_batch_raw.get(txid_hex)
                    if not prev_tx_hex:
                        raise ValueError(f"Previous tx {txid_hex} not found")
                    prev_tx = self.loadTx(bytes.fromhex(prev_tx_hex))
                    if vout_n >= len(prev_tx.vout):
                        raise ValueError(
                            f"Previous tx {txid_hex} has no output {vout_n}"
                        )
                    script = prev_tx.vout[vout_n].scriptPubKey
                    value = prev_tx.vout[vout_n].nValue
                utxos.append(
                    {
                        "address": self.getAddressFromScriptPubKey(script),
                        "value": value,
                        "txid": txid_hex,
                        "vout": vout_n,
                    }
                )

        for i, (vin, utxo) in enumerate(zip(parsed_tx.vin, utxos)):
            address = utxo.get("address")
            if not address:
                raise ValueError(f"Cannot find address for input {i}")

            priv_key = wm.getPrivateKey(self.coin_type(), address)
            if not priv_key:
                if wm.importAddress(self.coin_type(), address, max_scan_index=2000):
                    priv_key = wm.getPrivateKey(self.coin_type(), address)
            if not priv_key:
                scripthash = self.addressToScripthash(address)
                found_addr = wm.findAddressByScripthash(self.coin_type(), scripthash)
                if found_addr:
                    self._log.debug(
                        f"_signTxWithWalletElectrum: found address by scripthash: "
                        f"{address[:10]}... -> {found_addr[:10]}..."
                    )
                    priv_key = wm.getPrivateKey(self.coin_type(), found_addr)
            if not priv_key:
                addr_info = wm.getAddressInfo(self.coin_type(), address)
                if addr_info and addr_info.get("is_watch_only"):
                    self._log.error(
                        f"_signTxWithWalletElectrum: Address {address} is watch-only without private key. "
                        f"This UTXO cannot be spent. The funds may have been received from an external source "
                        f"or the wallet was not properly initialized when the address was created. "
                        f"label={addr_info.get('label', 'unknown')}"
                    )
                else:
                    self._log.error(
                        f"_signTxWithWalletElectrum: Cannot find private key for address {address}, "
                        f"txid={utxo.get('txid', 'unknown')[:16]}..., vout={utxo.get('vout', -1)}"
                    )
                raise ValueError(f"Cannot find private key for address {address}")

            pk = PrivateKey(priv_key)
            pubkey = pk.public_key.format()

            expected_pkh = self.decodeAddress(address)
            actual_pkh = hash160(pubkey)
            if expected_pkh != actual_pkh:
                self._log.error(
                    f"Private key mismatch for address {address}: "
                    f"expected pkh {expected_pkh.hex()}, got {actual_pkh.hex()}"
                )
                raise ValueError(f"Private key does not match address {address}")

            script_code = CScript(
                [OP_DUP, OP_HASH160, expected_pkh, OP_EQUALVERIFY, OP_CHECKSIG]
            )
            digest = self.walletSignatureHash(parsed_tx, i, script_code, utxos)
            sig = self._signDigest(priv_key, digest)

            parsed_tx.wit.vtxinwit.append(CTxInWitness())
            parsed_tx.wit.vtxinwit[i].scriptWitness.stack = [sig, pubkey]

        self._log.debug(
            f"_signTxWithWalletElectrum: signed {len(utxos)} inputs "
            f"(fetched={'yes' if fetched_from_backend else 'no'})"
        )

        self._clearPendingUtxos(parsed_tx)

        return parsed_tx.serialize()

    def signTxWithKey(
        self, tx: bytes, key: bytes, prev_amount: int | None = None
    ) -> bytes:
        if self.useBackend():
            return self._signTxWithKeyLocal(tx, key, prev_amount)

        key_wif = self.encodeKey(key)
        rv = self.rpc(
            "signrawtransactionwithkey",
            [
                tx.hex(),
                [
                    key_wif,
                ],
            ],
        )
        return bytes.fromhex(rv["hex"])

    def _signTxWithKeyLocal(
        self, tx: bytes, key: bytes, prev_amount: int | None = None
    ) -> bytes:
        from coincurve import PrivateKey

        if prev_amount is None:
            raise ValueError(
                "_signTxWithKeyLocal requires prev_amount for signature hash"
            )

        pk = PrivateKey(key)
        pubkey = pk.public_key.format()
        pkh = hash160(pubkey)

        script_code = CScript([OP_DUP, OP_HASH160, pkh, OP_EQUALVERIFY, OP_CHECKSIG])

        sig = self.signTx(key, tx, 0, script_code, prev_amount)

        parsed_tx = self.loadTx(tx)
        parsed_tx.wit.vtxinwit.clear()
        parsed_tx.wit.vtxinwit.append(CTxInWitness())
        parsed_tx.wit.vtxinwit[0].scriptWitness.stack = [sig, pubkey]

        self._log.debug(
            f"_signTxWithKeyLocal: signed tx with key, prev_amount={prev_amount}"
        )

        return parsed_tx.serialize()

    def publishTx(self, tx: bytes):
        if self.useBackend():
            return self._backend.broadcastTransaction(tx.hex())
        return self.rpc("sendrawtransaction", [tx.hex()])

    def getAddressFromScriptPubKey(self, script) -> str | None:
        """Extract address from scriptPubKey."""
        script_bytes = bytes(script) if hasattr(script, "__bytes__") else script
        if len(script_bytes) == 22 and script_bytes[0] == 0 and script_bytes[1] == 20:
            pkh = script_bytes[2:22]
            return self.encodeSegwitAddress(pkh)
        if len(script_bytes) == 25 and script_bytes[0:3] == b"\x76\xa9\x14":
            pkh = script_bytes[3:23]
            return self.pkh_to_address(pkh)
        return None

    def encodeTx(self, tx) -> bytes:
        return tx.serialize()

    def getTxid(self, tx) -> bytes:
        if isinstance(tx, str):
            tx = bytes.fromhex(tx)
        if isinstance(tx, bytes):
            tx = self.loadTx(tx)
        tx.rehash()
        return i2b(tx.sha256)

    def getTxOutputPos(self, tx, script):
        if isinstance(tx, bytes):
            tx = self.loadTx(tx)
        script_pk = self.getScriptDest(script)
        return findOutput(tx, script_pk)

    def getPubkeyHash(self, K: bytes) -> bytes:
        return hash160(K)

    def getScriptDest(self, script):
        return CScript([OP_0, sha256(script)])

    def getP2WSHScriptDest(self, script):
        return CScript([OP_0, sha256(script)])

    def getScriptScriptSig(self, script: bytes) -> bytes:
        return bytes()

    def getP2SHP2WSHDest(self, script):
        script_hash = sha256(script)
        ensure(len(script_hash) == 32, "Invalid scripthash size")
        p2wsh_hash = hash160(CScript([OP_0, script_hash]))
        ensure(len(p2wsh_hash) == 20, "Invalid p2wsh size")
        return CScript([OP_HASH160, p2wsh_hash, OP_EQUAL])

    def getP2SHP2WSHScriptSig(self, script):
        script_hash = sha256(script)
        ensure(len(script_hash) == 32, "Invalid script hash size")
        return CScript(
            [
                CScript(
                    [
                        OP_0,
                        script_hash,
                    ]
                ),
            ]
        )

    def getPkDest(self, K: bytes) -> bytearray:
        return self.getScriptForPubkeyHash(self.getPubkeyHash(K))

    def _rpc_scantxoutset(self, descriptors: list):
        with BTCInterface._scantxoutset_lock:
            for attempt in range(self._MAX_SCANTXOUTSET_RETRIES):
                try:
                    return self.rpc("scantxoutset", ["start", descriptors])
                except ValueError as e:
                    if "Scan already in progress" in str(e):
                        self._log.warning(
                            "scantxoutset: scan already in progress (attempt %d/%d), aborting",
                            attempt + 1,
                            self._MAX_SCANTXOUTSET_RETRIES,
                        )
                        try:
                            self.rpc("scantxoutset", ["abort"])
                        except Exception as abort_err:
                            self._log.debug(
                                "scantxoutset abort returned: %s", abort_err
                            )
                        time.sleep(0.5)
                    else:
                        raise
            raise ValueError(
                "scantxoutset failed after {} retries – scan could not be started".format(
                    self._MAX_SCANTXOUTSET_RETRIES
                )
            )

    def scanTxOutset(self, dest):
        if self._connection_type == "electrum":
            return self._scanTxOutsetElectrum(dest)
        return self._rpc_scantxoutset(["raw({})".format(dest.hex())])

    def _scanTxOutsetElectrum(self, dest):
        backend = self.getBackend()
        if not backend:
            return {"success": False, "unspents": [], "total_amount": 0}

        scripthash = self.scriptToScripthash(dest)
        try:
            utxos = backend._server.call(
                "blockchain.scripthash.listunspent", [scripthash]
            )
            chain_height = backend.getBlockHeight()
            total = sum(u.get("value", 0) for u in utxos)
            return {
                "success": True,
                "height": chain_height,
                "unspents": [
                    {
                        "txid": u["tx_hash"],
                        "vout": u["tx_pos"],
                        "amount": u["value"] / self.COIN(),
                        "height": u.get("height", 0),
                    }
                    for u in utxos
                ],
                "total_amount": total / self.COIN(),
            }
        except Exception as e:
            self._log.debug(f"_scanTxOutsetElectrum error: {e}")
            return {"success": False, "unspents": [], "total_amount": 0}

    def getTransaction(self, txid: bytes):
        if self._connection_type == "electrum":
            return self._getTransactionElectrum(txid)
        try:
            return bytes.fromhex(self.rpc("getrawtransaction", [txid.hex()]))
        except Exception as e:  # noqa: F841
            # TODO: filter errors
            return None

    def _getTransactionElectrum(self, txid: bytes):
        backend = self.getBackend()
        if not backend:
            return None
        try:
            tx_info = backend.getTransaction(txid.hex())
            if tx_info:
                tx_hex = tx_info.get("hex") if isinstance(tx_info, dict) else tx_info
                return bytes.fromhex(tx_hex)
            tx_hex = backend.getTransactionRaw(txid.hex())
            if tx_hex:
                return bytes.fromhex(tx_hex)
        except Exception as e:
            self._log.debug(f"_getTransactionElectrum failed for {txid.hex()}: {e}")
        return None

    def getWalletTransaction(self, txid: bytes):
        if self._connection_type == "electrum":
            return self._getTransactionElectrum(txid)
        try:
            return bytes.fromhex(self.rpc_wallet("gettransaction", [txid.hex()])["hex"])
        except Exception as e:  # noqa: F841
            # TODO: filter errors
            return None

    def isWalletTransaction(self, tx: bytes) -> bool:
        # A failed lookup raises, unlike getWalletTransaction it can't stand for a tx the wallet lacks
        txid: str = self.getTxid(tx).hex()
        try:
            if self._connection_type == "electrum":
                # A server answers a script's history with a list, an unknown txid with an error like any other
                script = bytes(self.loadTx(tx).vout[0].scriptPubKey)
                history = self.getBackend().getScriptHistory(script)
                return any(entry["txid"] == txid for entry in history)
            self.rpc_wallet("gettransaction", [txid])
        except Exception as e:
            if "Invalid or non-wallet transaction id" in str(e):
                return False
            raise TemporaryError(
                f"{self.coin_name()} wallet transaction lookup failed: {e}"
            )
        return True

    def getWatchedTransaction(self, txid: bytes):
        """A tx paying an address getLockTxHeight imported as watch-only."""
        if self._connection_type == "electrum":
            return self._getTransactionElectrum(txid)
        try:
            return bytes.fromhex(
                self.rpc_wallet_watch("gettransaction", [txid.hex(), True])["hex"]
            )
        except Exception as e:  # noqa: F841
            return None

    def listWalletTransactions(self, count=100, skip=0, include_watchonly=True):
        if self._connection_type == "electrum":
            return self._listWalletTransactionsElectrum(count, skip)
        try:
            transactions = self.rpc_wallet(
                "listtransactions", ["*", count, skip, include_watchonly]
            )
        except Exception as e:
            self._log.error(f"listWalletTransactions failed: {e}")
            return []
        return self._annotateWalletTransactions(
            transactions, count, skip, include_watchonly
        )

    def _annotateWalletTransactions(self, transactions, count, skip, include_watchonly):
        return transactions

    @staticmethod
    def _electrumVoutAddress(vout):
        script_pub_key = vout.get("scriptPubKey", {}) if isinstance(vout, dict) else {}
        if script_pub_key.get("address"):
            return script_pub_key["address"]
        addresses = script_pub_key.get("addresses")
        if addresses:
            return addresses[0]
        return None

    def _electrumHistoryMeta(self, backend, addresses, ttl: int = 30) -> dict:
        now = time.time()
        cached = getattr(self, "_electrum_history_meta", None)
        if cached is not None and (now - cached[0]) < ttl:
            return cached[1]

        tx_heights = {}
        try:
            history_map = backend.getAddressHistoryBatch(addresses)
        except Exception as e:
            self._log.debug(f"listWalletTransactions electrum history error: {e}")
            history_map = {}
        for entries in history_map.values():
            for entry in entries:
                txid = entry.get("txid", entry.get("tx_hash"))
                if txid:
                    tx_heights[txid] = entry.get("height", 0)

        self._electrum_history_meta = (now, tx_heights)
        return tx_heights

    def getWalletTransactionsPage(
        self, limit: int = 30, offset: int = 0, only_txids=None
    ):
        backend = self.getBackend()
        if not backend:
            return [], 0

        wm = self.getWalletManager()
        addresses = (
            wm.getAllAddresses(self.coin_type(), watch_only_require_key=True)
            if wm is not None
            else []
        )
        if not addresses:
            return [], 0
        address_set = set(addresses)

        chain_height = backend.getBlockHeight()

        tx_heights = self._electrumHistoryMeta(backend, addresses)
        if not tx_heights:
            return [], 0

        ordered_txids = sorted(
            tx_heights.keys(),
            key=lambda t: tx_heights[t] if tx_heights[t] > 0 else chain_height + 1,
            reverse=True,
        )
        if only_txids is not None:
            ordered_txids = [t for t in ordered_txids if t.lower() in only_txids]

        total = len(ordered_txids)
        page_txids = ordered_txids[offset : offset + limit]
        if not page_txids:
            return [], total

        tx_details = backend.getTransactionBatch(page_txids)

        parent_txids = set()
        for txid in page_txids:
            tx = tx_details.get(txid)
            if not tx:
                continue
            for vin in tx.get("vin", []):
                prev_txid = vin.get("txid")
                if (
                    prev_txid
                    and prev_txid in tx_heights
                    and prev_txid not in tx_details
                ):
                    parent_txids.add(prev_txid)
        if parent_txids:
            tx_details.update(backend.getTransactionBatch(list(parent_txids)))

        owned_outputs = {}
        for txid, tx in tx_details.items():
            if not tx:
                continue
            for vout in tx.get("vout", []):
                addr = self._electrumVoutAddress(vout)
                if addr and addr in address_set:
                    owned_outputs[(txid, vout.get("n"))] = self.make_int(
                        vout.get("value", 0) or 0, r=1
                    )

        transactions = []
        for txid in page_txids:
            tx = tx_details.get(txid)
            if not tx:
                continue

            credit = 0
            for vout in tx.get("vout", []):
                credit += owned_outputs.get((txid, vout.get("n")), 0)

            debit = 0
            for vin in tx.get("vin", []):
                debit += owned_outputs.get((vin.get("txid"), vin.get("vout")), 0)

            net = credit - debit
            height = tx_heights.get(txid, 0)

            confirmations = tx.get("confirmations")
            if confirmations is None:
                confirmations = max(0, chain_height - height + 1) if height > 0 else 0

            if net >= 0:
                category = "receive"
                address = next(
                    (
                        a
                        for vout in tx.get("vout", [])
                        for a in [self._electrumVoutAddress(vout)]
                        if a and a in address_set
                    ),
                    "",
                )
            else:
                category = "send"
                address = next(
                    (
                        a
                        for vout in tx.get("vout", [])
                        for a in [self._electrumVoutAddress(vout)]
                        if a and a not in address_set
                    ),
                    "",
                )

            transactions.append(
                {
                    "txid": txid,
                    "address": address,
                    "confirmations": confirmations,
                    "category": category,
                    "amount": float(self.format_amount(abs(net))),
                    "time": tx.get("blocktime", tx.get("time", 0)),
                    "height": height,
                }
            )

        return transactions, total

    def _listWalletTransactionsElectrum(self, count=100, skip=0):
        transactions, _ = self.getWalletTransactionsPage(count, skip)
        return list(reversed(transactions))

    def setTxSignature(self, tx_bytes: bytes, stack) -> bytes:
        tx = self.loadTx(tx_bytes)
        tx.wit.vtxinwit.clear()
        tx.wit.vtxinwit.append(CTxInWitness())
        tx.wit.vtxinwit[0].scriptWitness.stack = stack
        return tx.serialize()

    def setTxScriptSig(
        self, tx_bytes: bytes, input_no: int, script_sig: bytes
    ) -> bytes:
        tx = self.loadTx(tx_bytes)
        tx.vin[0].scriptSig = script_sig
        return tx.serialize()

    def stripTxSignature(self, tx_bytes) -> bytes:
        tx = self.loadTx(tx_bytes)
        tx.wit.vtxinwit.clear()
        return tx.serialize()

    def extractLeaderSig(self, tx_bytes: bytes) -> bytes:
        tx = self.loadTx(tx_bytes)
        return tx.wit.vtxinwit[0].scriptWitness.stack[1]

    def extractFollowerSig(self, tx_bytes: bytes) -> bytes:
        tx = self.loadTx(tx_bytes)
        return tx.wit.vtxinwit[0].scriptWitness.stack[2]

    def createBLockTx(self, Kbs, output_amount, vkbv=None) -> bytes:
        tx = CTransaction()
        tx.nVersion = self.txVersion()
        p2wpkh_script_pk = self.getPkDest(Kbs)
        tx.vout.append(self.txoType()(output_amount, p2wpkh_script_pk))
        return tx.serialize()

    def encodeSharedAddress(self, Kbv: bytes, Kbs: bytes) -> str:
        return self.pubkey_to_segwit_address(Kbs)

    def fundBLockTx(
        self,
        Kbs: bytes,
        output_amount: int,
        feerate: int,
        bid_id: bytes = None,
        cursor=None,
        fee_outputs=(),
        prevouts=None,
    ) -> tuple[bytes, int] | None:
        """Returned signed but unpublished, so the tx is recorded before it
        can be on chain."""
        b_lock_tx = self.createBLockTx(Kbs, output_amount)
        if len(fee_outputs) > 0:
            tx = self.loadTx(b_lock_tx, allow_witness=False)
            tx.vout += fee_outputs
            b_lock_tx = tx.serialize()
        b_lock_tx = self.fundTx(
            b_lock_tx, feerate, bid_id=bid_id, cursor=cursor, prevouts=prevouts
        )
        lock_vout = findOutput(self.loadTx(b_lock_tx), self.getPkDest(Kbs))
        return self.signTxWithWallet(b_lock_tx), lock_vout

    def publishBLockTx(
        self,
        kbv: bytes,
        Kbs: bytes,
        output_amount: int,
        feerate: int,
        unlock_time: int = 0,
        fee_outputs=(),
        prevouts=None,
    ) -> tuple[bytes, int | None]:
        b_lock_tx, lock_vout = self.fundBLockTx(
            Kbs, output_amount, feerate, fee_outputs=fee_outputs, prevouts=prevouts
        )
        txid = bytes.fromhex(self.publishTx(b_lock_tx))
        return txid, lock_vout

    def fundBLockTxs(
        self, locks, feerate: int, bid_id: bytes = None, cursor=None, prevouts=None
    ) -> bytes | None:
        """Lock several swaps in one transaction, so their change is not chained.
        Returned signed but unpublished, so the tx is recorded before it can be
        on chain."""
        tx = CTransaction()
        tx.nVersion = self.txVersion()
        for _kbv, Kbs, output_amount in locks:
            tx.vout.append(self.txoType()(output_amount, self.getPkDest(Kbs)))

        return self.signTxWithWallet(
            self.fundTx(
                tx.serialize(), feerate, bid_id=bid_id, cursor=cursor, prevouts=prevouts
            )
        )

    def publishBLockTxs(self, locks, feerate: int, unlock_time: int = 0, prevouts=None):
        """Returns the txid and the indexes of locks it pays."""
        b_lock_tx = self.fundBLockTxs(locks, feerate, prevouts=prevouts)
        txid = bytes.fromhex(self.publishTx(b_lock_tx))
        self._log.info(
            "publishBLockTxs {} to {} lock outputs".format(
                self._log.id(txid), len(locks)
            )
        )
        return txid, list(range(len(locks)))

    def getHTLCDest(self, script):
        return (
            self.getScriptDest(script)
            if self.using_segwit()
            else self.get_p2sh_script_pubkey(script)
        )

    def fundHTLCTxs(self, htlcs, feerate: int) -> bytes:
        """Lock several HTLCs in one transaction, so their change is not chained.
        Returned signed but unpublished, so every leg is recorded first."""
        tx = CTransaction()
        tx.nVersion = self.txVersion()
        for script, output_amount in htlcs:
            tx.vout.append(self.txoType()(output_amount, self.getHTLCDest(script)))

        funded_tx = self.fundTx(tx.serialize(), feerate)
        return self.signTxWithWallet(funded_tx)

    def getTxVSize(self, tx, add_bytes: int = 0, add_witness_bytes: int = 0) -> int:
        wsf = self.witnessScaleFactor()
        len_full = len(tx.serialize_with_witness()) + add_bytes + add_witness_bytes
        len_nwit = len(tx.serialize_without_witness()) + add_bytes
        weight = len_nwit * (wsf - 1) + len_full
        return (weight + wsf - 1) // wsf

    def findTxB(
        self,
        kbv: bytes,
        Kbs: bytes,
        cb_swap_value: int,
        cb_block_confirmed: int,
        restore_height: int,
        bid_sender: bool,
        check_amount: bool = True,
    ):
        dest_address = (
            self.pubkey_to_segwit_address(Kbs)
            if self.using_segwit()
            else self.pubkey_to_address(Kbs)
        )
        return self.getLockTxHeight(
            None, dest_address, cb_swap_value, restore_height, find_index=True
        )

    def getBLockSpendTxFee(self, tx, fee_rate: int) -> int:
        witness_bytes = 109
        vsize = self.getTxVSize(tx, add_witness_bytes=witness_bytes)
        pay_fee = self.feeForVSize(fee_rate, vsize)
        self._log.info_s(
            f"BLockSpendTx fee_rate, vsize, fee: {fee_rate}, {vsize}, {pay_fee}."
        )
        return pay_fee

    def getBLockTxo(
        self,
        chain_b_lock_txid: bytes,
        lock_tx_vout: int,
        script_pk: bytes,
    ) -> (int, int):
        locked_n = None
        actual_value = None
        if self.useBackend():
            backend = self.getBackend()
            tx_hex = backend.getTransactionRaw(chain_b_lock_txid.hex())
            if tx_hex:
                lock_tx = self.loadTx(bytes.fromhex(tx_hex))
                locked_n = findOutput(lock_tx, script_pk, lock_tx_vout)
                if locked_n is not None:
                    actual_value = lock_tx.vout[locked_n].nValue
                else:
                    self._log.error(
                        f"spendBLockTx: Output not found in tx {self._log.id(chain_b_lock_txid)}, "
                        f"script_pk={script_pk.hex()}, num_outputs={len(lock_tx.vout)}"
                    )
                    for i, out in enumerate(lock_tx.vout):
                        self._log.debug(
                            f"  vout[{i}]: value={out.nValue}, scriptPubKey={out.scriptPubKey.hex()}"
                        )
            else:
                self._log.warning(
                    f"spendBLockTx: Failed to fetch tx {self._log.id(chain_b_lock_txid)} from backend"
                )
            return locked_n, actual_value
        try:
            wtx = self.rpc_wallet_watch("gettransaction", [chain_b_lock_txid.hex()])
        except ValueError as e:
            if "Invalid or non-wallet transaction id" not in str(e):
                raise
            wtx = self.rpc_wallet("gettransaction", [chain_b_lock_txid.hex()])
        lock_tx = self.loadTx(bytes.fromhex(wtx["hex"]))
        locked_n = findOutput(lock_tx, script_pk, lock_tx_vout)
        if locked_n is not None:
            actual_value = lock_tx.vout[locked_n].nValue
        return locked_n, actual_value

    def spendBLockTx(
        self,
        chain_b_lock_txid: bytes,
        address_to: str,
        kbv: bytes,
        kbs: bytes,
        cb_swap_value: int,
        b_fee: int,
        restore_height: int,
        spend_actual_balance: bool = False,
        lock_tx_vout=None,
        fee_outputs=(),
    ) -> bytes:
        self._log.info(
            f"spendBLockTx: {self._log.id(chain_b_lock_txid)}:{lock_tx_vout}\n"
        )
        Kbs = self.getPubkey(kbs)
        script_pk = self.getPkDest(Kbs)

        locked_n, actual_value = self.getBLockTxo(
            chain_b_lock_txid, lock_tx_vout, script_pk
        )

        ensure(locked_n is not None, "Output not found in tx")

        spend_value = cb_swap_value
        if spend_actual_balance and actual_value is not None:
            if actual_value != cb_swap_value:
                self._log.warning(
                    f"spendBLockTx: Spending actual balance {actual_value}, "
                    f"not expected swap value {cb_swap_value}."
                )
            spend_value = actual_value

        dest_script: bytes = self.getDestForAddress(address_to)

        tx = CTransaction()
        tx.nVersion = self.txVersion()

        script_lock = self.getScriptForPubkeyHash(Kbs)
        chain_b_lock_txid_int = b2i(chain_b_lock_txid)

        tx.vin.append(
            CTxIn(
                COutPoint(chain_b_lock_txid_int, locked_n),
                nSequence=0,
                scriptSig=self.getScriptScriptSig(script_lock),
            )
        )
        tx.vout.append(self.txoType()(spend_value, dest_script))
        tx.vout.extend(fee_outputs)

        pay_fee = self.getBLockSpendTxFee(tx, b_fee)
        tx.vout[0].nValue = (
            spend_value - pay_fee - sum(fee_out.nValue for fee_out in fee_outputs)
        )

        b_lock_spend_tx = tx.serialize()
        b_lock_spend_tx = self.signTxWithKey(
            b_lock_spend_tx, kbs, prev_amount=spend_value
        )

        return bytes.fromhex(self.publishTx(b_lock_spend_tx))

    def importWatchOnlyAddress(self, address: str, label: str) -> None:
        if self._connection_type == "electrum":
            wm = self.getWalletManager()
            if wm:
                wm.importWatchOnlyAddress(
                    self.coin_type(), address, label=label, source="swap"
                )
            return

        if self._use_descriptors:
            desc_watch = descsum_create(f"addr({address})")
            rv = self.rpc_wallet_watch(
                "importdescriptors",
                [
                    [
                        {"desc": desc_watch, "timestamp": "now", "active": False},
                    ],
                ],
            )
            ensure(rv[0]["success"] is True, "importdescriptors failed for watchonly")
            return

        self.rpc_wallet("importaddress", [address, label, False])

    def isWatchOnlyAddress(self, address: str) -> bool:
        if self._use_descriptors:
            return self.rpc_wallet_watch("getaddressinfo", [address])["ismine"]
        addr_info = self.rpc_wallet("getaddressinfo", [address])
        return addr_info["iswatchonly"]

    def getSCLockScriptAddress(self, lock_script: bytes) -> str:
        lock_tx_dest = self.getScriptDest(lock_script)
        return self.encodeScriptDest(lock_tx_dest)

    def getLockTxVout(
        self,
        txid: bytes,
        vout: int,
        dest_address: str,
        return_invalid_txids: bool = False,
    ) -> dict | None:
        try:
            txout = self.rpc("gettxout", [txid.hex(), vout, True])
            if txout is None:
                return None

            block_height: int = 0
            confirmations: int = (
                0 if "confirmations" not in txout else txout["confirmations"]
            )
            if confirmations > 0:
                if "bestblock" in txout:
                    chain_height: int = self.getBlockHeader(txout["bestblock"])[
                        "height"
                    ]
                else:
                    chain_height: int = self.getChainHeight()
                block_height = chain_height - (confirmations - 1)

            # Double check address
            if "addresses" in txout["scriptPubKey"]:
                if (
                    len(txout["scriptPubKey"]["addresses"]) != 1
                    or txout["scriptPubKey"]["addresses"][0] != dest_address
                ):
                    self._log.warning(
                        "getLockTxHeight found txout {}:{} with incorrect address {}".format(
                            self._log.id(txid), vout, txout["scriptPubKey"]["addresses"]
                        )
                    )
                    if return_invalid_txids:
                        return {"invalid": [txid.hex()]}
                    return None
            elif "address" in txout["scriptPubKey"]:
                if txout["scriptPubKey"]["address"] != dest_address:
                    self._log.warning(
                        "getLockTxHeight found txout {}:{} with incorrect address {}".format(
                            self._log.id(txid), vout, txout["scriptPubKey"]["address"]
                        )
                    )
                    if return_invalid_txids:
                        return {"invalid": [txid.hex()]}
                    return None
            else:
                self._log.warning(
                    f"getLockTxHeight found txout {self._log.id(txid)}:{vout} without address"
                )
                if return_invalid_txids:
                    return {"invalid": [txid.hex()]}
                return None

            rv = {
                "txid": txid.hex(),
                "depth": confirmations,
                "index": vout,
                "height": block_height,
                "value": self.make_int(txout["value"]),
            }
            return rv
        except Exception as e:
            self._log.debug(f"getLockTxHeight gettxout error: {e}")
        return None

    def getLockTxHeight(
        self,
        txid: bytes,
        dest_address: str,
        bid_amount: int,
        rescan_from: int,
        find_index: bool = False,
        vout: int = -1,
        return_invalid_txids: bool = False,
    ) -> dict | None:
        if self._connection_type == "electrum":
            return self._getLockTxHeightElectrum(
                txid, dest_address, bid_amount, rescan_from, find_index, vout
            )

        if txid is not None and isinstance(vout, int) and vout >= 0:
            # Prefer to use gettxout if the txid and vout are known
            return self.getLockTxVout(txid, vout, dest_address, return_invalid_txids)

        # Add watchonly address and rescan if required
        if not self.isAddressMine(dest_address, or_watch_only=True):
            self.importWatchOnlyAddress(dest_address, "bid")
            self._log.info(f"Imported watch-only addr: {self._log.addr(dest_address)}")
            self._log.info(
                f"Rescanning {self.coin_name()} chain from height: {rescan_from}"
            )
            self.rpc_wallet_watch("rescanblockchain", [rescan_from])

        invalid_txids: list[str] = []
        return_txid = True if txid is None else False
        if txid is None:
            txns = self.rpc_wallet_watch(
                "listunspent",
                [
                    0,
                    99999999,
                    [
                        dest_address,
                    ],
                ],
            )

            for tx in txns:
                # Double check
                if tx["address"] != dest_address:
                    self._log.warning("listunspent malfunctioning!")
                    continue
                if self.make_int(tx["amount"]) == bid_amount:
                    txid = bytes.fromhex(tx["txid"])
                    break
                else:
                    invalid_txids.append(tx["txid"])

        if txid is None:
            if return_invalid_txids and len(invalid_txids):
                return {"invalid": invalid_txids}
            return None

        try:
            # set `include_watchonly` explicitly to `True` to get transactions for watchonly addresses also in BCH
            tx = self.rpc_wallet_watch("gettransaction", [txid.hex(), True])

            block_height = 0
            if "blockhash" in tx:
                block_header = self.rpc("getblockheader", [tx["blockhash"]])
                block_height = block_header["height"]

            rv = {
                "depth": 0 if "confirmations" not in tx else tx["confirmations"],
                "height": block_height,
            }

            if "mempoolconflicts" in tx and len(tx["mempoolconflicts"]) > 0:
                rv["conflicts"] = tx["mempoolconflicts"]
            elif "walletconflicts" in tx and len(tx["walletconflicts"]) > 0:
                rv["conflicts"] = tx["walletconflicts"]
        except Exception as e:
            self._log.debug(
                f"getLockTxHeight gettransaction failed: {self._log.id(txid)}, {e}"
            )
            return None

        if find_index:
            tx_obj = self.rpc("decoderawtransaction", [tx["hex"]])
            if isinstance(vout, int) and vout >= 0:
                rv["index"] = vout
            else:
                rv["index"] = find_vout_for_address_from_txobj(
                    tx_obj,
                    dest_address,
                    lambda txo: self.make_int(txo["value"]) == bid_amount,
                )
            if rv["index"] is not None and rv["index"] >= 0:
                rv["value"] = self.make_int(tx_obj["vout"][rv["index"]]["value"])

        if return_txid:
            rv["txid"] = txid.hex()

        return rv

    def _setLockVoutElectrum(
        self, backend, txid: bytes, dest_address: str, bid_amount: int, rv: dict
    ) -> bool:
        # False when the tx could not be read, a tx read without an output to dest_address is True with no index
        try:
            tx_info = backend.getTransaction(txid.hex())
            tx_hex = tx_info.get("hex") if isinstance(tx_info, dict) else None
            if not tx_hex:
                tx_hex = backend.getTransactionRaw(txid.hex())
            if not tx_hex:
                return False
            tx = self.loadTx(bytes.fromhex(tx_hex))
            dest_script = self.getDestForAddress(dest_address)
            paying = [
                i
                for i, txout in enumerate(tx.vout)
                if txout.scriptPubKey == dest_script
            ]
            if not paying:
                return True
            idx = next(
                (i for i in paying if tx.vout[i].nValue == bid_amount), paying[0]
            )
            rv["index"] = idx
            rv["value"] = tx.vout[idx].nValue
            return True
        except Exception as e:
            self._log.debug(f"getLockTxHeight electrum index lookup error: {e}")
            return False

    def _getLockTxHeightElectrum(
        self,
        txid,
        dest_address,
        bid_amount,
        rescan_from,
        find_index: bool = False,
        vout: int = -1,
    ):
        backend = self.getBackend()
        if not backend:
            self._log.error("No electrum backend available for getLockTxHeight")
            return None

        self.importWatchOnlyAddress(dest_address, "bid")

        chain_height = self.getChainHeight()
        return_txid = txid is None

        if txid is None:
            utxos = backend.getUnspentOutputs([dest_address])
            for utxo in utxos:
                if utxo.get("value") == bid_amount:
                    txid = bytes.fromhex(utxo["txid"])
                    break

        if txid is None:
            return None

        wm = self.getWalletManager()
        if wm:
            cached = wm.getCachedTxConfirmations(self.coin_type(), txid.hex())
            if cached is not None and cached[1] > 0:
                confirmations, block_height = cached
                if (
                    self._verifyTxMerkleElectrum(backend, txid.hex(), block_height)
                    is not True
                ):
                    block_height = 0
                    confirmations = 0
                else:
                    confirmations = max(1, chain_height - block_height + 1)
                rv = {"depth": confirmations, "height": block_height}
                if find_index and not self._setLockVoutElectrum(
                    backend, txid, dest_address, bid_amount, rv
                ):
                    return None
                if return_txid:
                    rv["txid"] = txid.hex()
                return rv

        try:
            tx_info = backend.getTransaction(txid.hex())
            block_height = 0
            confirmations = 0

            if tx_info and isinstance(tx_info, dict):
                if "height" in tx_info:
                    block_height = tx_info.get("height", 0)
                elif "confirmations" in tx_info:
                    confirmations = tx_info.get("confirmations", 0)
                    if confirmations > 0:
                        block_height = chain_height - confirmations + 1

                if block_height > 0:
                    confirmations = max(0, chain_height - block_height + 1)

            if block_height == 0:
                history = backend.getAddressHistory(dest_address)
                for entry in history:
                    if entry.get("txid") == txid.hex():
                        block_height = entry.get("height", 0)
                        if block_height > 0:
                            confirmations = max(0, chain_height - block_height + 1)
                        break
                else:
                    if not tx_info:
                        return None

            verified = None
            if block_height > 0:
                verified = self._verifyTxMerkleElectrum(
                    backend, txid.hex(), block_height
                )
                if verified is None:
                    # block_height may have been derived from a stale cached
                    # chain height, retry at the height the server reports.
                    hist_height = 0
                    for entry in backend.getAddressHistory(dest_address):
                        if entry.get("txid") == txid.hex():
                            hist_height = entry.get("height", 0)
                            break
                    if hist_height > 0 and hist_height != block_height:
                        verified = self._verifyTxMerkleElectrum(
                            backend, txid.hex(), hist_height
                        )
                        if verified is True:
                            block_height = hist_height
                if verified is True:
                    # Merkle-verified txns have at least one confirmation,
                    # even if the cached chain height lags the tx height.
                    confirmations = max(1, chain_height - block_height + 1)
                else:
                    block_height = 0
                    confirmations = 0

            if wm and verified is True:
                wm.cacheTxConfirmations(
                    self.coin_type(), txid.hex(), confirmations, block_height
                )

            rv = {
                "depth": confirmations,
                "height": block_height if block_height > 0 else 0,
            }
        except Exception as e:
            self._log.debug(
                f"getLockTxHeight electrum failed: {self._log.id(txid)}, {e}"
            )
            return None

        if find_index and not self._setLockVoutElectrum(
            backend, txid, dest_address, bid_amount, rv
        ):
            return None

        if return_txid:
            rv["txid"] = txid.hex()

        return rv

    def scriptToScripthash(self, script: bytes) -> str:
        return sha256(script)[::-1].hex()

    def checkWatchedOutput(self, txid_hex: str, vout: int):
        backend = self.getBackend()
        if not backend:
            return None

        try:
            tx_hex = backend._server.call_background(
                "blockchain.transaction.get", [txid_hex, False]
            )
            if not tx_hex:
                return None

            tx = self.loadTx(bytes.fromhex(tx_hex))
            if self.getTxid(tx).hex() != txid_hex:
                self._log.warning(
                    f"checkWatchedOutput: server returned another tx for {self._log.id(txid_hex)}"
                )
                return None
            script_hex = tx.vout[vout].scriptPubKey.hex()
            scripthash = self.scriptToScripthash(bytes.fromhex(script_hex))

            history = backend._server.call_background(
                "blockchain.scripthash.get_history", [scripthash]
            )
            self._log.debug(
                f"checkWatchedOutput {txid_hex}:{vout} - history has {len(history)} entries"
            )

            for tx_entry in history:
                self._log.debug(
                    f"  history entry: {tx_entry.get('tx_hash')[:16]}... height={tx_entry.get('height', 0)}"
                )
                if tx_entry.get("tx_hash") != txid_hex:
                    spend_hex = backend._server.call_background(
                        "blockchain.transaction.get", [tx_entry["tx_hash"], False]
                    )
                    if not spend_hex:
                        continue
                    spend_tx = self.loadTx(bytes.fromhex(spend_hex))
                    if self.getTxid(spend_tx).hex() != tx_entry["tx_hash"]:
                        continue
                    for i, inp in enumerate(spend_tx.vin):
                        inp_txid = f"{inp.prevout.hash:064x}"
                        if inp_txid == txid_hex and inp.prevout.n == vout:
                            self._log.debug(f"  Found spend in {tx_entry['tx_hash']}")
                            height = tx_entry.get("height", 0)
                            if height > 0:
                                verified = self._verifyTxMerkleElectrum(
                                    backend, tx_entry["tx_hash"], height
                                )
                                if verified is False:
                                    self._log.error(
                                        f"Ignoring watched output spend {tx_entry['tx_hash']}, merkle proof failed"
                                    )
                                    return None
                                if verified is None:
                                    height = 0
                            return {
                                "txid": tx_entry["tx_hash"],
                                "vin": i,
                                "height": height,
                            }
        except Exception as e:
            error_msg = str(e).lower()
            if (
                "no such mempool or blockchain transaction" not in error_msg
                and "missing transaction" not in error_msg
            ):
                self._log.debug(
                    f"checkWatchedOutput exception for {txid_hex}:{vout}: {e}"
                )
        return None

    def checkWatchedScript(self, script: bytes) -> list[dict]:
        """Every output paying script, in the server's history order."""
        found = []
        backend = self.getBackend()
        if not backend:
            return found

        try:
            scripthash = self.scriptToScripthash(script)
            history = backend._server.call_background(
                "blockchain.scripthash.get_history", [scripthash]
            )
            for tx_entry in history:
                tx_hex = backend._server.call_background(
                    "blockchain.transaction.get", [tx_entry["tx_hash"], False]
                )
                if not tx_hex:
                    continue
                tx = self.loadTx(bytes.fromhex(tx_hex))
                if self.getTxid(tx).hex() != tx_entry["tx_hash"]:
                    continue
                paying = [
                    i for i, out in enumerate(tx.vout) if out.scriptPubKey == script
                ]
                if not paying:
                    continue
                height = tx_entry.get("height", 0)
                if height > 0:
                    verified = self._verifyTxMerkleElectrum(
                        backend, tx_entry["tx_hash"], height
                    )
                    if verified is False:
                        self._log.error(
                            f"Ignoring watched script tx {tx_entry['tx_hash']}, merkle proof failed"
                        )
                        return found
                    if verified is None:
                        height = 0
                for i in paying:
                    found.append(
                        {
                            "txid": tx_entry["tx_hash"],
                            "vout": i,
                            "height": height,
                            "value": tx.vout[i].nValue,
                        }
                    )
        except Exception as e:
            self._log.debug(f"_findOutputSpendingScript electrum error: {e}")
        return found

    def getOutput(self, txid, dest_script, expect_value, xmr_swap=None):
        if self._connection_type == "electrum":
            return self._getOutputElectrum(txid, dest_script, expect_value, xmr_swap)

        # TODO: Use getrawtransaction if txindex is active
        utxos = self._rpc_scantxoutset(["raw({})".format(dest_script.hex())])
        if "height" in utxos:  # chain_height not returned by v18 codebase
            chain_height = utxos["height"]
        else:
            chain_height = self.getChainHeight()
        rv = []
        for utxo in utxos["unspents"]:
            if txid and txid.hex() != utxo["txid"]:
                continue

            if expect_value != self.make_int(utxo["amount"]):
                continue

            rv.append(
                {
                    "depth": (
                        0
                        if "height" not in utxo
                        else (chain_height - utxo["height"]) + 1
                    ),
                    "height": 0 if "height" not in utxo else utxo["height"],
                    "amount": self.make_int(utxo["amount"]),
                    "txid": utxo["txid"],
                    "vout": utxo["vout"],
                }
            )
        return rv, chain_height

    def _getOutputElectrum(self, txid, dest_script, expect_value, xmr_swap=None):
        backend = self.getBackend()
        if not backend:
            return [], 0

        scripthash = self.scriptToScripthash(dest_script)
        chain_height = backend.getBlockHeight()
        rv = []

        try:
            utxos = backend._server.call(
                "blockchain.scripthash.listunspent", [scripthash]
            )
            for utxo in utxos:
                utxo_txid = utxo["tx_hash"]
                if txid and txid.hex() != utxo_txid:
                    continue

                utxo_value = utxo["value"]
                if expect_value != utxo_value:
                    continue

                utxo_height = utxo.get("height", 0)
                rv.append(
                    {
                        "depth": (
                            0 if utxo_height <= 0 else (chain_height - utxo_height) + 1
                        ),
                        "height": utxo_height if utxo_height > 0 else 0,
                        "amount": utxo_value,
                        "txid": utxo_txid,
                        "vout": utxo["tx_pos"],
                    }
                )
        except Exception as e:
            self._log.debug(f"_getOutputElectrum error: {e}")

        return rv, chain_height

    def withdrawCoin(self, value: float, addr_to: str, subfee: bool):
        if self.useBackend():
            return self._withdrawCoinElectrum(value, addr_to, subfee)

        params = [addr_to, value, "", "", subfee, True, self._conf_target]
        return self.rpc_wallet("sendtoaddress", params)

    def _withdrawCoinElectrum(self, value: float, addr_to: str, subfee: bool) -> str:

        amount_sats = self.make_int(value)

        tx_hex = self._createRawFundedTransactionElectrum(addr_to, amount_sats, subfee)

        signed_tx = self.signTxWithWallet(bytes.fromhex(tx_hex))

        txid = self._backend.broadcastTransaction(signed_tx.hex())
        return txid

    def signCompact(self, k, message: str) -> bytes:
        message_hash = sha256(bytes(message, "utf-8"))

        privkey = PrivateKey(k)
        return privkey.sign_recoverable(message_hash, hasher=None)[:64]

    def signRecoverable(self, k, message: str) -> bytes:
        message_hash = sha256(bytes(message, "utf-8"))

        privkey = PrivateKey(k)
        return privkey.sign_recoverable(message_hash, hasher=None)

    def verifyCompactSig(self, K, message: str, sig) -> None:
        message_hash = sha256(bytes(message, "utf-8"))
        pubkey = PublicKey(K)
        rv = pubkey.verify_compact(sig, message_hash, hasher=None)
        ensure(rv is True, "Failed to verify compact pubkey")

    def verifySigAndRecover(self, sig, message: str) -> bytes:
        message_hash = sha256(bytes(message, "utf-8"))
        pubkey = PublicKey.from_signature_and_message(sig, message_hash, hasher=None)
        return pubkey.format()

    def signKeyProof(self, k: bytes, message: str, context: bytes) -> bytes:
        """The key, then a signature over a hash that includes it. A signature
        over the message alone doesn't show k is known, a key that cancels
        another can be recovered from one built without it."""
        K = self.getPubkey(k)
        proof_hash = sha256(bytes(message, "utf-8") + K + context)
        return K + PrivateKey(k).sign_recoverable(proof_hash, hasher=None)[:64]

    def verifyKeyProof(self, proof: bytes, message: str, context: bytes) -> bytes:
        ensure(len(proof) == 33 + 64, "Invalid key proof length")
        K = proof[:33]
        proof_hash = sha256(bytes(message, "utf-8") + K + context)
        ensure(
            PublicKey(K).verify_compact(proof[33:], proof_hash, hasher=None),
            "Invalid key proof",
        )
        return K

    def verifyMessage(
        self, address: str, message: str, signature: str, message_magic: str = None
    ) -> bool:
        if message_magic is None:
            message_magic = self.chainparams()["message_magic"]

        message_bytes = (
            SerialiseNumCompact(len(message_magic))
            + bytes(message_magic, "utf-8")
            + SerialiseNumCompact(len(message))
            + bytes(message, "utf-8")
        )
        message_hash = sha256(sha256(message_bytes))
        signature_bytes = base64.b64decode(signature)
        rec_id = (signature_bytes[0] - 27) & 3
        signature_bytes = signature_bytes[1:] + bytes((rec_id,))
        try:
            pubkey = PublicKey.from_signature_and_message(
                signature_bytes, message_hash, hasher=None
            )
        except Exception as e:
            self._log.info("verifyMessage failed: " + str(e))
            return False

        address_hash = self.decodeAddress(address)
        pubkey_hash = hash160(pubkey.format())

        return True if address_hash == pubkey_hash else False

    def showLockTransfers(self, kbv, Kbs, restore_height):
        raise ValueError("Unimplemented")

    def getWitnessStackSerialisedLength(self, witness_stack):
        length: int = 0
        if len(witness_stack) > 0 and isinstance(witness_stack[0], list):
            for input_stack in witness_stack:
                length += getCompactSizeLen(len(input_stack))
                for e in input_stack:
                    length += getWitnessElementLen(len(e))
        else:
            length += getCompactSizeLen(len(witness_stack))
            for e in witness_stack:
                length += getWitnessElementLen(len(e))

        # See core SerializeTransaction
        length += 1  # vinDummy
        length += 1  # flags
        return length

    def describeTx(self, tx_hex: str):
        if self.useBackend():
            return self._describeTxLocal(tx_hex)
        return self.rpc("decoderawtransaction", [tx_hex])

    def _describeTxLocal(self, tx_hex: str) -> dict:
        tx = self.loadTx(bytes.fromhex(tx_hex))
        tx.rehash()

        bech32_prefix = self.chainparams_network()["hrp"]

        vout = []
        for i, out in enumerate(tx.vout):
            script_hex = out.scriptPubKey.hex()
            scriptPubKey = {"hex": script_hex}

            try:
                if (
                    len(out.scriptPubKey) == 22
                    and out.scriptPubKey[0] == 0
                    and out.scriptPubKey[1] == 20
                ):
                    pkh = bytes(out.scriptPubKey[2:22])
                    addr = segwit_addr.encode_segwit_address(bech32_prefix, 0, pkh)
                    scriptPubKey["address"] = addr
                elif (
                    len(out.scriptPubKey) == 34
                    and out.scriptPubKey[0] == 0
                    and out.scriptPubKey[1] == 32
                ):
                    script_hash = bytes(out.scriptPubKey[2:34])
                    addr = segwit_addr.encode_segwit_address(
                        bech32_prefix, 0, script_hash
                    )
                    scriptPubKey["address"] = addr
                elif (
                    len(out.scriptPubKey) == 34
                    and out.scriptPubKey[0] == OP_1
                    and out.scriptPubKey[1] == 32
                    and self.supportsTaproot()
                ):
                    addr = segwit_addr.encode_segwit_address(
                        bech32_prefix, 1, bytes(out.scriptPubKey[2:34])
                    )
                    scriptPubKey["address"] = addr
            except Exception as e:
                self._log.debug(
                    f"decodeTransaction address decode error for output {i}: {e}"
                )

            vout.append(
                {
                    "n": i,
                    "value": self.format_amount(out.nValue),
                    "scriptPubKey": scriptPubKey,
                }
            )

        vin = []
        for inp in tx.vin:
            vin.append(
                {
                    "txid": i2h(inp.prevout.hash),
                    "vout": inp.prevout.n,
                    "sequence": inp.nSequence,
                }
            )

        txid = (
            tx.hash
            if hasattr(tx, "hash") and tx.hash
            else (i2h(tx.sha256) if tx.sha256 else "")
        )

        return {
            "txid": txid,
            "version": tx.nVersion,
            "locktime": tx.nLockTime,
            "vin": vin,
            "vout": vout,
        }

    def decodeRawTransaction(self, tx_hex: str):
        if self.useBackend():
            return self._describeTxLocal(tx_hex)
        return self.rpc("decoderawtransaction", [tx_hex])

    def _getBalanceElectrum(self, include_locked: bool) -> int:
        try:
            return sum(
                output["value"]
                for output in self._getSpendableOutputsElectrum(include_locked)
            )
        except TemporaryError:
            raise
        except Exception as e:
            raise TemporaryError(
                f"Could not check the spendable {self.coin_name()} balance: {e}"
            ) from e

    def getSpendableBalance(self) -> int:
        if self._connection_type == "electrum":
            return self._getBalanceElectrum(include_locked=False)

        return self.make_int(self.rpc_wallet("getbalances")["mine"]["trusted"])

    def getTrustedBalance(self) -> int:
        if self._connection_type == "electrum":
            return self._getBalanceElectrum(include_locked=True)

        return self.getSpendableBalance()

    def getBalances(self) -> tuple[int, int]:
        """(spendable, total) wallet balance."""
        if self.useBackend():
            wi = self.getWalletInfo()
            balance = self.make_int(wi["balance"])
            return balance, balance + self.make_int(wi["unconfirmed_balance"])

        mine = self.rpc_wallet("getbalances")["mine"]
        trusted = self.make_int(mine["trusted"])
        return trusted, trusted + self.make_int(mine["untrusted_pending"])

    def walletCanFundLock(
        self, value: int, feerate: int, lock_script: bytes | None = None, fee_outputs=()
    ) -> bool:
        # Lock tx a to lock_script, else lock tx b, funded but not locked: the
        # wallet's utxos decide how big it gets
        if lock_script is None:
            tx = self.createBLockTx(self.getPubkey((1).to_bytes(32, "big")), value)
        else:
            tx = self.createSCLockTx(value, lock_script)
        if len(fee_outputs) > 0:
            lock_tx = self.loadTx(tx, allow_witness=False)
            lock_tx.vout += fee_outputs
            tx = lock_tx.serialize()
        try:
            self.fundTx(tx, feerate, lock_unspents=False)
        except Exception as e:
            self._log.debug(f"walletCanFundLock: {e}")
            return False
        return True

    def createUTXO(self, value_sats: int):
        # Create a new address and send value_sats to it

        spendable_balance = self.getSpendableBalance()
        if spendable_balance < value_sats:
            raise ValueError("Balance too low")

        address = self.getNewAddress(self._use_segwit, "create_utxo")
        return (
            self.withdrawCoin(self.format_amount(value_sats), address, False),
            address,
        )

    def createRawFundedTransaction(
        self,
        addr_to: str,
        amount: int,
        sub_fee: bool = False,
        lock_unspents: bool = True,
        feerate: int = None,
        change_addr: str = None,
    ) -> str:
        if self.useBackend():
            return self._createRawFundedTransactionElectrum(
                addr_to, amount, sub_fee, lock_unspents=lock_unspents, feerate=feerate
            )

        txn = self.rpc(
            "createrawtransaction", [[], {addr_to: self.format_amount(amount)}]
        )
        if feerate:
            fee_rate = self.format_amount(feerate)
            fee_src = "specified"
        else:
            fee_rate, fee_src = self.get_fee_rate(self._conf_target)
            self._ensureFeeRateWithinMax(fee_rate, fee_src)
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
        return self.rpc_wallet("fundrawtransaction", [txn, options])["hex"]

    def _createRawFundedTransactionElectrum(
        self,
        addr_to: str,
        amount: int,
        sub_fee: bool = False,
        lock_unspents: bool = True,
        feerate: int = None,
    ) -> str:
        if not feerate:
            feerate, fee_src = self.get_fee_rate()
            self._ensureFeeRateWithinMax(feerate, fee_src)
        tx = CTransaction()
        tx.nVersion = self.txVersion()
        script = self.getDestForAddress(addr_to)
        tx.vout.append(self.txoType()(amount, script))
        funded_tx = self.fundTx(
            tx.serialize(), feerate, lock_unspents=lock_unspents, subfee=sub_fee
        )
        return funded_tx.hex()

    def createRawSignedTransaction(self, addr_to, amount) -> str:
        txn_funded = self.createRawFundedTransaction(addr_to, amount)

        if self.useBackend():
            signed = self.signTxWithWallet(bytes.fromhex(txn_funded))
            return signed.hex()

        return self.signRawTransactionWithWallet(txn_funded)["hex"]

    def getBlockWithTxns(self, block_hash: str):
        if self._connection_type == "electrum":
            raise NotImplementedError("getBlockWithTxns not available in electrum mode")
        return self.rpc("getblock", [block_hash, 2])

    def listUtxos(self, min_conf: int = 1):
        if self._connection_type == "electrum":
            return self._listUtxosElectrum(min_conf)
        return self.rpc_wallet("listunspent", [min_conf])

    def _listUtxosElectrum(self, min_conf: int):
        backend = self.getBackend()
        if not backend:
            return []

        utxos = []
        wm = self.getWalletManager()
        addresses = list(wm.getSignableAddresses(self.coin_type())) if wm else []

        chain_height = backend.getBlockHeight()
        for address in addresses:
            try:
                script: bytes = self.getDestForAddress(address)
                addr_utxos = backend._server.call(
                    "blockchain.scripthash.listunspent",
                    [self.scriptToScripthash(script)],
                )
                for u in addr_utxos:
                    height = u.get("height", 0)
                    confirmations = (
                        max(0, chain_height - height + 1) if height > 0 else 0
                    )
                    if confirmations < min_conf:
                        continue
                    utxos.append(
                        {
                            "txid": u["tx_hash"],
                            "vout": u["tx_pos"],
                            "address": address,
                            "scriptPubKey": script.hex(),
                            "amount": u["value"] / self.COIN(),
                            "confirmations": confirmations,
                            "spendable": True,
                        }
                    )
            except Exception as e:
                self._log.debug(f"getUnspentOutputs electrum error for address: {e}")
        return utxos

    def getUnspentsByAddr(self):
        unspent_addr = dict()

        if self.useBackend():
            wm = self.getWalletManager()
            if wm:
                addresses = wm.getAllAddresses(self.coin_type())
                if addresses:
                    return self._backend.getBalance(addresses)
            return unspent_addr

        unspent = self.rpc_wallet("listunspent")
        for u in unspent:
            if u.get("spendable", False) is False:
                continue
            if "address" not in u:
                continue
            if "desc" in u:
                desc = u["desc"]
                if self.using_segwit():
                    if self.use_p2shp2wsh():
                        if not desc.startswith("sh(wpkh"):
                            continue
                    else:
                        if not desc.startswith("wpkh"):
                            continue
                else:
                    if not desc.startswith("pkh"):
                        continue
            unspent_addr[u["address"]] = unspent_addr.get(
                u["address"], 0
            ) + self.make_int(u["amount"], r=1)
        return unspent_addr

    def getUTXOBalance(self, address: str):
        if self._connection_type == "electrum":
            return self._getUTXOBalanceElectrum(address)

        sum_unspent = 0

        self._log.debug("scantxoutset start")
        ro = self._rpc_scantxoutset(["addr({})".format(address)])
        self._log.debug("scantxoutset end")

        for o in ro["unspents"]:
            sum_unspent += self.make_int(o["amount"])
        return sum_unspent

    def _getUTXOBalanceElectrum(self, address: str):
        backend = self.getBackend()
        if not backend:
            return 0

        try:
            scripthash = self.scriptToScripthash(self.getDestForAddress(address))
            utxos = backend._server.call(
                "blockchain.scripthash.listunspent", [scripthash]
            )
            return sum(u.get("value", 0) for u in utxos)
        except Exception as e:
            self._log.debug(f"_getUTXOBalanceElectrum error: {e}")
            return 0

    def signMessage(self, address: str, message: str) -> str:
        if self._connection_type == "electrum":
            return self._signMessageElectrum(address, message)
        return self.rpc_wallet(
            "signmessage",
            [address, message],
        )

    def _signMessageElectrum(self, address: str, message: str) -> str:
        wm = self.getWalletManager()
        if not wm:
            raise ValueError("WalletManager not available")

        privkey = wm.getPrivateKey(self.coin_type(), address)
        if not privkey:
            raise ValueError(f"Private key not found for address: {address}")

        key_wif = self.encodeKey(privkey)
        return self._signMessageWithKeyLocal(key_wif, message)

    def signMessageWithKey(self, key_wif: str, message: str) -> str:
        if self._connection_type == "electrum":
            return self._signMessageWithKeyLocal(key_wif, message)
        return self.rpc("signmessagewithprivkey", [key_wif, message])

    def _signMessageWithKeyLocal(self, key_wif: str, message: str) -> str:
        from coincurve import PrivateKey as CCPrivateKey

        privkey_bytes = decodeWif(key_wif)

        message_magic = self.chainparams()["message_magic"]
        message_bytes = (
            SerialiseNumCompact(len(message_magic))
            + bytes(message_magic, "utf-8")
            + SerialiseNumCompact(len(message))
            + bytes(message, "utf-8")
        )
        message_hash = sha256(sha256(message_bytes))

        pk = CCPrivateKey(privkey_bytes)
        sig = pk.sign_recoverable(message_hash, hasher=None)

        rec_id = sig[64]
        header = 27 + rec_id + 4
        formatted_sig = bytes([header]) + sig[:64]

        return base64.b64encode(formatted_sig).decode("utf-8")

    def getProofOfFunds(self, amount_for, extra_commit_bytes):
        if self.useBackend():
            wm = self.getWalletManager()
            if wm:
                result = wm.findAddressWithCachedBalance(
                    self.coin_type(),
                    amount_for,
                    include_internal=False,
                    max_cache_age=120,
                )

                if result is None and not wm.hasCachedBalances(self.coin_type()):
                    try:
                        addresses = wm.getAllAddresses(
                            self.coin_type(), include_internal=False
                        )
                        if addresses:
                            result = self._backend.findAddressWithBalance(
                                addresses, amount_for
                            )
                    except Exception as e:
                        self._log.warning(
                            f"getProofOfFunds: error querying balance: {e}"
                        )

                ensure(
                    result is not None,
                    "Could not find address with enough funds for proof",
                )
                funds_addr, balance = result
                sign_for_addr = funds_addr

                try:
                    if self.using_segwit():
                        pkh = self.decodeAddress(sign_for_addr)
                        sign_for_addr = self.pkh_to_address(pkh)

                    sign_message = (
                        sign_for_addr + "_swap_proof_" + extra_commit_bytes.hex()
                    )
                    priv_key = wm.getPrivateKey(self.coin_type(), funds_addr)
                    if priv_key:
                        key_wif = self.encodeKey(priv_key)
                        signature = self.signMessageWithKey(key_wif, sign_message)
                        self._log.debug(
                            f"getProofOfFunds electrum: addr={funds_addr[:20]}..., balance={balance}"
                        )
                        return (sign_for_addr, signature, [])
                    else:
                        self._log.error(
                            f"getProofOfFunds electrum: priv_key is None for {funds_addr}"
                        )
                except Exception as e:
                    self._log.error(f"getProofOfFunds electrum: signing failed: {e}")
                    import traceback

                    self._log.error(traceback.format_exc())
                    raise
            raise ValueError("Cannot sign message: address not in WalletManager")

        unspent_addr = self.getUnspentsByAddr()
        sign_for_addr = None
        for addr, value in unspent_addr.items():
            if value >= amount_for:
                sign_for_addr = addr
                break

        ensure(
            sign_for_addr is not None,
            f"Could not find {self.ticker()} address with enough funds for proof",
        )

        self._log.debug(f"sign_for_addr {sign_for_addr}")

        funds_addr: str = sign_for_addr

        if (
            self.using_segwit()
        ):  # TODO: Use isSegwitAddress when scantxoutset can use combo
            # 'Address does not refer to key' for non p2pkh
            pkh = self.decodeAddress(sign_for_addr)
            sign_for_addr = self.pkh_to_address(pkh)
            self._log.debug(f"sign_for_addr converted {sign_for_addr}")

        sign_message: str = sign_for_addr + "_swap_proof_" + extra_commit_bytes.hex()
        if self._use_descriptors:
            # https://github.com/bitcoin/bitcoin/issues/10542
            # https://github.com/bitcoin/bitcoin/issues/26046
            priv_keys = self.rpc_wallet(
                "listdescriptors",
                [
                    True,
                ],
            )
            addr_info = self.rpc_wallet(
                "getaddressinfo",
                [
                    funds_addr,
                ],
            )
            hdkeypath = addr_info["hdkeypath"]
            sign_for_address_key = None
            for descriptor in priv_keys["descriptors"]:
                if descriptor["active"] is False or descriptor["internal"] is True:
                    continue
                desc = descriptor["desc"]
                ensure(desc.startswith("wpkh("), "Unexpected descriptor type")
                ext_key = desc[5:].split(")")[0].split("/", 1)[0]
                ext_key_data = decodeAddress(ext_key)[4:]
                ci_part = self._sc.ci(Coins.PART)
                ext_key_data_part = ci_part.encode_secret_extkey(ext_key_data)
                rv = ci_part.rpc_wallet(
                    "extkey", ["info", ext_key_data_part, hdkeypath]
                )
                extkey_derived = rv["key_info"]["result"]
                ext_key_data = decodeAddress(extkey_derived)[4:]
                ek = ExtKeyPair()
                ek.decode(ext_key_data)
                sign_for_address_key = self.encodeKey(ek._key)
                break
            ensure(sign_for_address_key is not None, "sign_for_address_key not found")
            signature = self.signMessageWithKey(sign_for_address_key, sign_message)
            del priv_keys
        else:
            signature = self.signMessage(sign_for_addr, sign_message)

        prove_utxos = []  # TODO: Send specific utxos
        return (sign_for_addr, signature, prove_utxos)

    def encodeProofUtxos(self, proof_utxos):
        packed_utxos = bytes()
        for utxo in proof_utxos:
            packed_utxos += utxo[0] + utxo[1].to_bytes(2, "big")
        return packed_utxos

    def decodeProofUtxos(self, msg_utxos):
        proof_utxos = []
        if len(msg_utxos) > 0:
            num_utxos = len(msg_utxos) // 34
            ensure(num_utxos <= MAX_PROOF_UTXOS, "Too many proof of funds outpoints")
            p: int = 0
            for i in range(num_utxos):
                proof_utxos.append(
                    (
                        msg_utxos[p : p + 32],
                        int.from_bytes(msg_utxos[p + 32 : p + 34], "big"),
                    )
                )
                p += 34
        return proof_utxos

    def verifyProofOfFunds(self, address, signature, utxos, extra_commit_bytes):
        passed = self.verifyMessage(
            address, address + "_swap_proof_" + extra_commit_bytes.hex(), signature
        )
        ensure(passed is True, "Proof of funds signature invalid")

        if self.using_segwit():
            address = self.encodeSegwitAddress(decodeAddress(address)[1:])

        if self.useBackend():
            backend = self.getBackend()
            if backend:
                try:
                    unspents = backend.getUnspentOutputs([address])
                    total = sum(u.get("value", 0) for u in unspents)
                    self._log.debug(
                        f"verifyProofOfFunds electrum: {address} has {total} sats"
                    )
                    return total
                except Exception as e:
                    self._log.warning(f"Electrum balance check failed: {e}")
                    raise ValueError("Proof of funds balance check failed") from e

        try:
            return self.getUTXOBalance(address)
        except Exception as e:
            self._log.warning(f"scantxoutset failed: {e}")
            raise ValueError("Proof of funds balance check failed") from e

    def isWalletEncrypted(self) -> bool:
        if self._connection_type == "electrum":
            return False
        wallet_info = self.rpc_wallet("getwalletinfo")
        return "unlocked_until" in wallet_info

    def isWalletLocked(self) -> bool:
        if self._connection_type == "electrum":
            return False
        wallet_info = self.rpc_wallet("getwalletinfo")
        if "unlocked_until" in wallet_info and wallet_info["unlocked_until"] <= 0:
            return True
        return False

    def isWalletEncryptedLocked(self) -> (bool, bool):
        if self._connection_type == "electrum":
            return False, False
        wallet_info = self.rpc_wallet("getwalletinfo")
        encrypted = "unlocked_until" in wallet_info
        locked = encrypted and wallet_info["unlocked_until"] <= 0
        return encrypted, locked

    def createWallet(self, wallet_name: str, password: str = "") -> None:
        if self._connection_type == "electrum":
            return
        # wallet_name, disable_private_keys, blank, passphrase, avoid_reuse, descriptors
        self.rpc(
            "createwallet",
            [wallet_name, False, True, password, False, self._use_descriptors],
        )

    def setActiveWallet(self, wallet_name: str) -> None:
        if self._connection_type == "electrum":
            return
        # For debugging
        self.rpc_wallet = make_rpc_func(
            self._rpcport, self._rpcauth, host=self._rpc_host, wallet=wallet_name
        )
        self._rpc_wallet = wallet_name

    def newKeypool(self) -> None:
        if self._connection_type == "electrum":
            return
        self._log.debug("Running newkeypool.")
        self.rpc_wallet("newkeypool")

    def encryptWallet(self, password: str, check_seed: bool = True):
        if self._connection_type == "electrum":
            return
        # Watchonly wallets are not encrypted
        # Workaround for https://github.com/bitcoin/bitcoin/issues/26607
        seed_id_before: str = self.getWalletSeedID()
        orig_active_descriptors = []
        orig_hdchain_bytes = None
        walletpath = None
        max_hdchain_key_count: int = 4000000  # Arbitrary

        chain_client_settings = self._sc.getChainClientSettings(
            self.coin_type()
        )  # basicswap.json
        if (
            chain_client_settings.get("manage_daemon", False)
            and check_seed is True
            and seed_id_before != "Not found"
        ):
            # Store active keys
            self.rpc("unloadwallet", [self._rpc_wallet])

            datadir = chain_client_settings["datadir"]
            if self._network != "mainnet":
                datadir = os.path.join(datadir, self._network)
            try_wallet_path = os.path.join(datadir, self._rpc_wallet)
            if os.path.exists(try_wallet_path):
                walletpath = try_wallet_path
            else:
                try_wallet_path = os.path.join(datadir, "wallets", self._rpc_wallet)
                if os.path.exists(try_wallet_path):
                    walletpath = try_wallet_path

            walletfilepath = walletpath
            if os.path.isdir(walletpath):
                walletfilepath = os.path.join(walletpath, "wallet.dat")

            if walletpath is None:
                self._log.warning(f"Unable to find {self.ticker()} wallet path.")
            else:
                if self._use_descriptors:
                    orig_active_descriptors = []
                    with sqlite3.connect(walletfilepath) as conn:
                        c = conn.cursor()
                        rows = c.execute(
                            "SELECT * FROM main WHERE key in (:kext, :kint)",
                            {
                                "kext": bytes.fromhex(
                                    "1161637469766565787465726e616c73706b02"
                                ),
                                "kint": bytes.fromhex(
                                    "11616374697665696e7465726e616c73706b02"
                                ),
                            },
                        )
                        for row in rows:
                            k, v = row
                            orig_active_descriptors.append({"k": k, "v": v})
                else:
                    seedid_bytes: bytes = bytes.fromhex(seed_id_before)[::-1]
                    with open(walletfilepath, "rb") as fp:
                        with mmap.mmap(fp.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                            pos = mm.find(seedid_bytes)
                            while pos != -1:
                                mm.seek(pos - 8)
                                hdchain_bytes = mm.read(12 + 20)
                                version = int.from_bytes(hdchain_bytes[:4], "little")
                                if version == 2:
                                    external_counter = int.from_bytes(
                                        hdchain_bytes[4:8], "little"
                                    )
                                    internal_counter = int.from_bytes(
                                        hdchain_bytes[-4:], "little"
                                    )
                                    if (
                                        external_counter > 0
                                        and external_counter <= max_hdchain_key_count
                                        and internal_counter > 0
                                        and internal_counter <= max_hdchain_key_count
                                    ):
                                        orig_hdchain_bytes = hdchain_bytes
                                        self._log.debug(
                                            f"Found hdchain for: {seed_id_before} external_counter: {external_counter}, internal_counter: {internal_counter}."
                                        )
                                        break
                                pos = mm.find(seedid_bytes, pos + 1)

            self.rpc("loadwallet", [self._rpc_wallet])

        self.rpc_wallet("encryptwallet", [password], timeout=120)

        if check_seed is False or seed_id_before == "Not found" or walletpath is None:
            return
        seed_id_after: str = self.getWalletSeedID()

        if seed_id_before == seed_id_after:
            return
        self._log.warning(f"{self.ticker()} wallet seed changed after encryption.")
        self._log.debug(
            f"seed_id_before: {seed_id_before} seed_id_after: {seed_id_after}."
        )
        self.setWalletSeedWarning(True)

        if chain_client_settings.get("manage_daemon", False) is False:
            self._log.warning(
                f"{self.ticker()} manage_daemon is false. Can't attempt to fix."
            )
            return
        if self._use_descriptors:
            if len(orig_active_descriptors) < 2:
                self._log.error(
                    "Could not find original active descriptors for wallet."
                )
                return
            self._log.info("Attempting to revert to last descriptors.")
        else:
            if orig_hdchain_bytes is None:
                self._log.error("Could not find hdchain for wallet.")
                return
            self._log.info("Attempting to revert to last hdchain.")
        try:
            # Make a copy of the encrypted wallet before modifying it
            bkp_path = walletpath + ".bkp"
            for i in range(100):
                if not os.path.exists(bkp_path):
                    break
                bkp_path = walletpath + f".bkp{i}"

            if os.path.exists(bkp_path):
                self._log.error("Could not find backup path for wallet.")
                return

            self.rpc("unloadwallet", [self._rpc_wallet])

            if os.path.isfile(walletpath):
                shutil.copy(walletpath, bkp_path)
            else:
                shutil.copytree(walletpath, bkp_path)

            hdchain_replaced: bool = False
            if self._use_descriptors:
                with sqlite3.connect(walletfilepath) as conn:
                    c = conn.cursor()
                    c.executemany(
                        "UPDATE main SET value = :v WHERE key = :k",
                        orig_active_descriptors,
                    )
                    conn.commit()
            else:
                seedid_after_bytes: bytes = bytes.fromhex(seed_id_after)[::-1]
                with open(walletfilepath, "r+b") as fp:
                    with mmap.mmap(fp.fileno(), 0) as mm:
                        pos = mm.find(seedid_after_bytes)
                        while pos != -1:
                            mm.seek(pos - 8)
                            hdchain_bytes = mm.read(12 + 20)
                            version = int.from_bytes(hdchain_bytes[:4], "little")
                            if version == 2:
                                external_counter = int.from_bytes(
                                    hdchain_bytes[4:8], "little"
                                )
                                internal_counter = int.from_bytes(
                                    hdchain_bytes[-4:], "little"
                                )
                                if (
                                    external_counter > 0
                                    and external_counter <= max_hdchain_key_count
                                    and internal_counter > 0
                                    and internal_counter <= max_hdchain_key_count
                                ):
                                    self._log.debug(
                                        f"Replacing hdchain for: {seed_id_after} external_counter: {external_counter}, internal_counter: {internal_counter}."
                                    )
                                    offset: int = pos - 8
                                    mm.seek(offset)
                                    mm.write(orig_hdchain_bytes)
                                    self._log.debug(
                                        f"hdchain replaced at offset: {offset}."
                                    )
                                    hdchain_replaced = True
                                    # Can appear multiple times in file, replace all.
                            pos = mm.find(seedid_after_bytes, pos + 1)

                if hdchain_replaced is False:
                    self._log.error("Could not find new hdchain in wallet.")

            self.rpc("loadwallet", [self._rpc_wallet])

            if hdchain_replaced or self._use_descriptors:
                self.unlockWallet(password, check_seed=False)
                seed_id_after_restore: str = self.getWalletSeedID()
                if seed_id_after_restore == seed_id_before:
                    if hdchain_replaced:
                        self.newKeypool()
                else:
                    self._log.warning(
                        f"Expected seed id not found: {seed_id_before}, have {seed_id_after_restore}."
                    )

                self.lockWallet()

        except Exception as e:
            self._log.error(f"{self.ticker()} recreating wallet failed: {e}.")
            if self._sc.debug_logs:
                self._log.error(traceback.format_exc())

    def changeWalletPassword(
        self, old_password: str, new_password: str, check_seed_if_encrypt: bool = True
    ):
        self._log.info(f"changeWalletPassword - {self.ticker()}")
        if old_password == "":
            if self.isWalletEncrypted():
                raise ValueError("Old password must be set")
            return self.encryptWallet(new_password, check_seed=check_seed_if_encrypt)
        self.rpc_wallet(
            "walletpassphrasechange", [old_password, new_password], timeout=120
        )

    def unlockWallet(
        self,
        password: str,
        check_seed: bool = True,
        encrypt_if_unencrypted: bool = False,
    ) -> None:
        if password == "":
            return
        self._log.info(f"unlockWallet - {self.ticker()}")

        if self.useBackend():
            return

        if self.coin_type() in electrum_coins:
            # Recreate wallet if none found
            # Required when encrypting an existing btc/ltc wallet, or switching from electrum to rpc mode. Workaround is to delete the btc/ltc wallet and recreate.
            wallets = self.rpc("listwallets")
            if self._rpc_wallet not in wallets:
                try:
                    self.rpc("loadwallet", [self._rpc_wallet])
                except Exception as e:
                    if "does not exist" in str(e) or "Path does not exist" in str(e):
                        try:
                            wallet_dirs = self.rpc("listwalletdir")
                            existing = [
                                w["name"] for w in wallet_dirs.get("wallets", [])
                            ]
                        except Exception:
                            existing = []
                        if len(existing) == 0:
                            self._log.info(
                                f'Creating wallet "{self._rpc_wallet}" for {self.coin_name()}.'
                            )
                            self.createWallet(self._rpc_wallet, password)
                    else:
                        raise

            seed_id = self.getWalletSeedIDRetry()
            needs_seed_init = seed_id == "Not found"
            if needs_seed_init:
                self._log.info(f"Initializing HD seed for {self.coin_name()}.")
                if password and self.isWalletEncrypted():
                    # sethdseed requires the passphrase to be entered first
                    self.rpc_wallet(
                        "walletpassphrase", [password, 100000000], timeout=120
                    )
                self._sc.initialiseWallet(self.coin_type())
                if password and not self.isWalletEncrypted():
                    self._log.info(f"Encrypting {self.coin_name()} wallet.")
                    try:
                        self.rpc_wallet("encryptwallet", [password], timeout=120)
                    except Exception as e:
                        self._log.debug(f"encryptwallet returned: {e}")
                    for i in range(10):
                        time.sleep(1)
                        try:
                            self.rpc("listwallets")
                            break
                        except Exception:
                            self._log.debug(
                                f"Waiting for wallet after encryption... {i + 1}/10"
                            )
                    wallets = self.rpc("listwallets")
                    if self._rpc_wallet not in wallets:
                        self.rpc("loadwallet", [self._rpc_wallet])
                self.setWalletSeedWarning(False)
                check_seed = False

        if encrypt_if_unencrypted:
            self.encryptIfUnencrypted(password)
        if self.isWalletEncrypted():
            self.rpc_wallet("walletpassphrase", [password, 100000000], timeout=120)
        if check_seed:
            self._sc.checkWalletSeed(self.coin_type())

    def encryptIfUnencrypted(self, password: str) -> None:
        if self.isWalletEncrypted():
            return
        # Left unencrypted by a password change that failed partway
        self._log.warning(f"{self.coin_name()} wallet is unencrypted, encrypting.")
        self.changeWalletPassword("", password)

    def lockWallet(self):
        self._log.info(f"lockWallet - {self.ticker()}")
        if self.useBackend():
            return
        try:
            self.rpc_wallet("walletlock")
        except Exception as e:
            if "unencrypted wallet" in str(e).lower():
                self._log.debug(
                    f"lockWallet skipped - {self.ticker()} wallet is not encrypted"
                )
                return
            raise

    def get_p2sh_script_pubkey(self, script: bytearray) -> bytearray:
        script_hash = hash160(script)
        ensure(len(script_hash) == 20, "Invalid script hash size")
        return CScript([OP_HASH160, script_hash, OP_EQUAL])

    def get_p2wsh_script_pubkey(self, script: bytearray) -> bytearray:
        return CScript([OP_0, sha256(script)])

    def findConfirmedTxnByHash(self, txid_hex: str):
        # Returns None below blocks_confirmed and on any lookup failure, callers
        # gate fund movements on it
        if self._connection_type == "electrum":
            return self._findConfirmedTxnByHashElectrum(txid_hex)

        # Only works for wallet txns
        try:
            rv = self.rpc_wallet("gettransaction", [txid_hex])
        except Exception as e:  # noqa: F841
            self._log.debug(
                "findConfirmedTxnByHash getrawtransaction failed: {}".format(txid_hex)
            )
            return None
        if "confirmations" in rv and rv["confirmations"] >= self.blocks_confirmed:
            return {"txid": txid_hex, "amount": 0, "height": rv["blockheight"]}
        return None

    def _findConfirmedTxnByHashElectrum(self, txid_hex: str):
        backend = self.getBackend()
        if not backend:
            return None

        try:
            tx_info = backend.getTransaction(txid_hex)
            chain_height = (
                self._headerChainElectrum(backend).bc_mgr.get_best_chain().height()
            )
            block_height = 0
            confirmations = 0
            tx_hex = None

            if tx_info and isinstance(tx_info, dict):
                if "height" in tx_info:
                    block_height = tx_info.get("height", 0)
                elif "block_height" in tx_info:
                    block_height = tx_info.get("block_height", 0)
                elif "confirmations" in tx_info:
                    confirmations = tx_info.get("confirmations", 0)
                    if confirmations > 0:
                        block_height = chain_height - confirmations + 1
                tx_hex = tx_info.get("hex")

            if block_height == 0 and not tx_hex:
                tx_hex = backend.getTransactionRaw(txid_hex)
                if not tx_hex:
                    return None

            if block_height == 0 and tx_hex:
                try:
                    tx = self.loadTx(bytes.fromhex(tx_hex))
                    for txout in tx.vout:
                        try:
                            addr = self.encodeScriptDest(txout.scriptPubKey)
                            if addr:
                                history = backend.getAddressHistory(addr)
                                for entry in history:
                                    if (
                                        entry.get("tx_hash") == txid_hex
                                        or entry.get("txid") == txid_hex
                                    ):
                                        block_height = entry.get("height", 0)
                                        if block_height > 0:
                                            break
                                if block_height > 0:
                                    break
                        except Exception:
                            continue
                except Exception as e:
                    self._log.debug(
                        f"_findConfirmedTxnByHashElectrum address fallback failed: {e}"
                    )

            if block_height > 0:
                confirmations = max(0, chain_height - block_height + 1)
                if confirmations >= self.blocks_confirmed:
                    if (
                        self._verifyTxMerkleElectrum(backend, txid_hex, block_height)
                        is not True
                    ):
                        return None
                    self._log.debug(
                        f"_findConfirmedTxnByHashElectrum found tx {txid_hex[:16]}... "
                        f"height={block_height}, confirmations={confirmations}"
                    )
                    return {"txid": txid_hex, "amount": 0, "height": block_height}

        except Exception as e:
            self._log.debug(f"_findConfirmedTxnByHashElectrum failed: {e}")
        return None

    def createRedeemTxn(
        self, prevout, output_addr: str, output_value: int, txn_script: bytes = None
    ) -> str:
        tx = CTransaction()
        tx.nVersion = self.txVersion()
        prev_txid = b2i(bytes.fromhex(prevout["txid"]))
        tx.vin.append(CTxIn(COutPoint(prev_txid, prevout["vout"])))
        script = self.getDestForAddress(output_addr)
        tx.vout.append(self.txoType()(output_value, script))
        tx.rehash()
        return tx.serialize().hex()

    def createRefundTxn(
        self,
        prevout,
        output_addr: str,
        output_value: int,
        locktime: int,
        sequence: int,
        txn_script: bytes = None,
    ) -> str:
        tx = CTransaction()
        tx.nVersion = self.txVersion()
        tx.nLockTime = locktime
        prev_txid = b2i(bytes.fromhex(prevout["txid"]))
        tx.vin.append(
            CTxIn(
                COutPoint(prev_txid, prevout["vout"]),
                nSequence=sequence,
            )
        )
        script = self.getDestForAddress(output_addr)
        tx.vout.append(self.txoType()(output_value, script))
        tx.rehash()
        return tx.serialize().hex()

    def ensureFunds(self, amount: int) -> None:
        if self.getSpendableBalance() < amount:
            raise ValueError("Balance too low")

    def getHTLCSpendTxVSize(self, redeem: bool = True) -> int:
        tx_vsize = (
            5  # Add a few bytes, sequence in script takes variable amount of bytes
        )
        if self.using_segwit():
            tx_vsize += 143 if redeem else 134
        else:
            tx_vsize += 323 if redeem else 287
        return tx_vsize

    def find_prevout_info(self, txn_hex: str, txn_script: bytes):
        txjs = self.rpc("decoderawtransaction", [txn_hex])

        if self.using_segwit():
            p2wsh = self.getScriptDest(txn_script)
            n = getVoutByScriptPubKey(txjs, p2wsh.hex())
        else:
            addr_to = self.encode_p2sh(txn_script)
            n = getVoutByAddress(txjs, addr_to)

        return {
            "txid": txjs["txid"],
            "vout": n,
            "scriptPubKey": txjs["vout"][n]["scriptPubKey"]["hex"],
            "redeemScript": txn_script.hex(),
            "amount": txjs["vout"][n]["value"],
        }

    def canSendMercyTx(self) -> bool:
        return True

    def swipePaysPubkey(self, swipe_tx: bytes, pubkey: bytes) -> bool:
        script = self.getScriptForPubkeyHash(self.pkh(pubkey))
        return any(
            getattr(out, "scriptPubKey", None) == script
            for out in self.loadTx(swipe_tx).vout
        )

    def createMercyTx(
        self,
        refund_swipe_tx_bytes: bytes,
        refund_swipe_tx_id: bytes,
        lock_refund_tx_script: bytes,
        keyshare: bytes | None,
        tx_fee_rate: int,
        key: bytes | None = None,
        addr_to: str | None = None,
    ) -> bytes:
        # Hands the keyshare to the leader in a tx of its own, spending the
        # swipe's payout output.  Without a keyshare it is the same spend
        # without the reveal, which is how a swap that never sends one still
        # brings the payout home.
        refund_swipe_tx = self.loadTx(refund_swipe_tx_bytes)
        prevout_value: int = refund_swipe_tx.vout[0].nValue
        prevout_script: bytes = refund_swipe_tx.vout[0].scriptPubKey

        tx = CTransaction()
        tx.nVersion = self.txVersion()
        tx.vin.append(CTxIn(COutPoint(b2i(refund_swipe_tx_id), 0)))
        if keyshare is not None:
            tx.vout.append(self.txoType()(0, CScript([OP_RETURN, b"XBSW", keyshare])))
        # Back to the swipe's script without a destination, which leaves the coin
        # on a key derived for the swap that the wallet knows nothing about.
        dest_script: bytes = (
            prevout_script if addr_to is None else self.getDestForAddress(addr_to)
        )
        tx.vout.append(self.txoType()(0, dest_script))

        witness_bytes: int = self.getWitnessStackSerialisedLength(
            self.getP2WPKHDummyWitness()
        )
        vsize: int = self.getTxVSize(tx, add_witness_bytes=witness_bytes)
        pay_fee: int = self.feeForVSize(tx_fee_rate, vsize)
        change: int = prevout_value - pay_fee
        ensure(
            change > self.getdustlimit(),
            "Swipe output too small to send a mercy tx",
        )
        tx.vout[-1].nValue = change

        tx.rehash()
        self._log.info(
            "createMercyTx {}{}.".format(
                self._log.id(i2b(tx.sha256)),
                (
                    ""
                    if self._log.safe_logs
                    else f":\n    fee_rate, vsize, fee: {tx_fee_rate}, {vsize}, {pay_fee}"
                ),
            )
        )
        # The wallet does not hold the swap derived key, so nothing else can spend the output
        script_code = CScript(
            [
                OP_DUP,
                OP_HASH160,
                self.pkh(self.getPubkey(key)),
                OP_EQUALVERIFY,
                OP_CHECKSIG,
            ]
        )
        sig = self.signTx(key, tx.serialize(), 0, script_code, prevout_value)
        pubkey: bytes = self.getPubkey(key)
        return self.setTxSignature(tx.serialize(), [sig, pubkey])

    def extractMercyKeyshare(self, tx: dict) -> bytes | None:
        # OP_RETURN, a 4 byte push of XBSW, then a 32 byte push of the keyshare
        find_tag: bytes = bytes((OP_RETURN, 0x04)) + b"XBSW"
        for vout in tx["vout"]:
            script_bytes = bytes.fromhex(vout["scriptPubKey"]["hex"])
            if len(script_bytes) != 39:
                continue
            if script_bytes[:6] != find_tag or script_bytes[6] != 0x20:
                continue
            return script_bytes[7:]
        return None

    def isTxExistsError(self, err_str: str) -> bool:
        # The text changed in Bitcoin Core 28, and its case differs between forks
        err_lower: str = err_str.lower()
        return (
            "transaction already in block chain" in err_lower
            or "transaction outputs already in utxo set" in err_lower
        )

    def isTxNonFinalError(self, err_str: str) -> bool:
        err_lower = err_str.lower()
        return (
            "non-bip68-final" in err_lower
            or "non-final" in err_lower
            or "locktime requirement not satisfied" in err_lower
        )

    def combine_non_segwit_prevouts(self):
        self._log.info("Combining non-segwit prevouts")
        if self._use_segwit is False:
            raise RuntimeError("Not configured to use segwit outputs.")
        prevouts_to_spend = self.getNonSegwitOutputs()
        if len(prevouts_to_spend) < 1:
            raise RuntimeError("No non-segwit outputs found.")

        total_amount: int = 0
        for n, prevout in enumerate(prevouts_to_spend):
            total_amount += self.make_int(prevout["amount"])
        addr_to: str = self.getNewAddress(
            self._use_segwit, "combine_non_segwit_prevouts"
        )

        txn = self.rpc(
            "createrawtransaction",
            [prevouts_to_spend, {addr_to: self.format_amount(total_amount)}],
        )
        fee_rate, rate_src = self.get_fee_rate(self._conf_target)
        self._ensureFeeRateWithinMax(fee_rate, rate_src)
        fee_rate_str: str = self.format_amount(fee_rate, True, 1)
        self._log.debug(
            f"Using fee rate: {fee_rate_str}, src: {rate_src}, confirms target: {self._conf_target}"
        )
        options = {
            "add_inputs": False,
            "subtractFeeFromOutputs": [
                0,
            ],
            "feeRate": fee_rate_str,
        }
        tx_fee_set = self.rpc_wallet("fundrawtransaction", [txn, options])["hex"]
        tx_signed = self.signRawTransactionWithWallet(tx_fee_set)["hex"]
        tx = self.rpc(
            "decoderawtransaction",
            [
                tx_signed,
            ],
        )
        self._log.info(
            "Submitting tx to combine non-segwit prevouts: {}".format(
                self._log.id(bytes.fromhex(tx["txid"]))
            )
        )
        self.publishTx(bytes.fromhex(tx_signed))

        return tx["txid"]

    def validatePrefundedTxAmounts(self, tx_data: bytes) -> (bytes, int):
        # unspent_utxos = self.listUtxos()
        tx_obj = self.loadTx(tx_data, allow_witness=False)
        electrum_backend = self.getBackend() if self.useBackend() else None

        total_out: int = 0
        total_in: int = 0
        for txo in tx_obj.vout:
            total_out += txo.nValue

        dummy_witness_stack = []
        used_utxos = set()
        for txi in tx_obj.vin:
            txi_txid_hex: str = i2h(txi.prevout.hash)
            txi_vout: int = txi.prevout.n
            if (txi_txid_hex, txi_vout) in used_utxos:
                raise ValueError(f"Duplicate txin {txi_txid_hex} {txi_vout}")

            if electrum_backend:
                prev_hex = electrum_backend.findTransaction(txi_txid_hex, verbose=False)
                if prev_hex is None:
                    raise ValueError(f"Missing prevout tx {txi_txid_hex}")
                prev_tx = self.loadTx(bytes.fromhex(prev_hex))
                if len(prev_tx.vout) <= txi_vout:
                    raise ValueError(f"Missing txout {txi_vout} in {txi_txid_hex} ")

                total_in += prev_tx.vout[txi_vout].nValue
            else:
                prev_tx = self.rpc_wallet("gettransaction", [txi_txid_hex])
                prev_tx_obj = self.describeTx(prev_tx["hex"])

                txo = prev_tx_obj["vout"][txi_vout]
                total_in += self.make_int(txo["value"])
            dummy_witness_stack.append(self.getP2WPKHDummyWitness(verifying=True))
            used_utxos.add((txi_txid_hex, txi_vout))

        fee: int = total_in - total_out
        witness_bytes_len_est: int = self.getWitnessStackSerialisedLength(
            dummy_witness_stack
        )
        vsize = self.getTxVSize(tx_obj, add_witness_bytes=witness_bytes_len_est)
        fee_rate = fee * 1000 // vsize

        return self.getTxid(tx_obj), fee_rate

    def _getTxOutInfoElectrum(
        self, txid: bytes, n: int, include_mempool: bool = False
    ) -> dict | None:
        backend = self.getBackend()
        if not backend:
            raise TemporaryError(f"No {self.coin_name()} electrum backend")

        tx_hex = backend.findTransaction(txid.hex(), verbose=False)
        if tx_hex is None:
            return None
        script = self.loadTx(bytes.fromhex(tx_hex)).vout[n].scriptPubKey
        block_height: int = next(
            (
                entry["height"]
                for entry in backend.getScriptHistory(script)
                if entry["txid"] == txid.hex()
            ),
            0,
        )
        if block_height < 1:
            return None

        verified = self._verifyTxMerkleElectrum(backend, txid.hex(), block_height)
        if verified is False:
            raise ValueError(f"Merkle proof failed for {txid.hex()}")
        if verified is not True:
            raise TemporaryError(f"No merkle proof for {txid.hex()} yet")
        header = self._readHeaderElectrum(
            self._headerChainElectrum(backend), block_height
        )
        if header is None:
            raise TemporaryError(f"No {self.coin_name()} header at {block_height} yet")
        return {
            "block_hash": bytes.fromhex(hash_header(header)),
            "block_height": block_height,
            "block_time": header["timestamp"],
        }

    def getTxOut(self, txid: bytes, n: int):
        if self.useBackend():
            return self._getTxOutElectrum(txid, n)
        txout = self.rpc("gettxout", [txid.hex(), n])
        if txout is None:
            return None
        return self.txoType()(
            self.make_int(txout["value"]),
            bytes.fromhex(txout["scriptPubKey"]["hex"]),
        )

    def _getTxOutElectrum(self, txid: bytes, n: int):
        backend = self.getBackend()
        tx_hex = backend.getTransactionRaw(txid.hex())
        if tx_hex is None:
            return None
        tx = self.loadTx(bytes.fromhex(tx_hex))
        if n >= len(tx.vout):
            return None
        script = bytes(tx.vout[n].scriptPubKey)
        unspent = backend._server.call(
            "blockchain.scripthash.listunspent", [self.scriptToScripthash(script)]
        )
        if not any(u["tx_hash"] == txid.hex() and u["tx_pos"] == n for u in unspent):
            return None
        return self.txoType()(tx.vout[n].nValue, script)

    def getTxOutInfo(
        self, txid: bytes, n: int, include_mempool: bool = False
    ) -> dict | None:
        # None for an output spent, unconfirmed or unknown; a failed read raises
        if self._connection_type == "electrum":
            return self._getTxOutInfoElectrum(txid, n, include_mempool)
        txout = self.rpc("gettxout", [txid.hex(), n, include_mempool])
        if txout is None:
            return None
        confirmations: int = (
            0 if "confirmations" not in txout else txout["confirmations"]
        )
        if confirmations < 1:
            return None
        bestheader_info = None
        if "bestblock" in txout:
            bestheader_info = self.getBlockHeader(txout["bestblock"])
            chain_tip_height: int = bestheader_info["height"]
        else:
            chain_tip_height = self.getChainHeight()

        if confirmations == 1 and bestheader_info is not None:
            header_info = bestheader_info
        else:
            block_height: int = chain_tip_height - (confirmations - 1)
            header_info = self.getBlockHeaderFromHeight(block_height)

        block_hash: bytes = bytes.fromhex(header_info["hash"])
        return {
            "block_hash": block_hash,
            "block_height": header_info["height"],
            "block_time": header_info["time"],
        }
