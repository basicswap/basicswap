# -*- coding: utf-8 -*-

# Copyright (c) 2020-2024 tecnovert
# Copyright (c) 2024-2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import json
import logging
import os
import secrets
import time

from typing import NamedTuple

import basicswap.util_xmr as xmr_util
from coincurve.ed25519 import (
    ed25519_add,
    ed25519_get_pubkey,
    ed25519_scalar_add,
)
from coincurve.keys import PrivateKey
from coincurve.dleag import (
    dleag_prove,
    dleag_verify,
    dleag_proof_len,
    verify_ed25519_point,
)

from basicswap.interface.base import (
    Curves,
)
from basicswap.util import (
    i2b,
    b2i,
    b2h,
    dumpj,
    ensure,
    ChainNotSyncedError,
    TemporaryError,
)
from basicswap.util.network import RPC_DEADLINE_ERROR, is_private_ip_address
from basicswap.rpc_xmr import make_xmr_rpc_func, make_xmr_rpc2_func
from basicswap.chainparams import Coins
from basicswap.interface.xmr.chainparams import XMR_COIN
from basicswap.interface.base import CoinInterface

ed25519_l = 2**252 + 27742317777372353535851937790883648493
CHAIN_SYNCED_CACHE_SECONDS: int = 30


LOCK_SWEEP_WAIT_SECONDS = 30
ENGINE_SYNC_WAIT_SECONDS = 5
SEND_RAW_TX_REFUSALS = (
    "low_mixin",
    "double_spend",
    "invalid_input",
    "invalid_output",
    "too_big",
    "overspend",
    "fee_too_low",
    "too_few_outputs",
    "sanity_check_failed",
    "tx_extra_too_big",
    "nonzero_unlock_time",
)


class XMRTxOut(NamedTuple):
    nValue: int
    scriptPubKey: bytes


class ReserveProofOutput(NamedTuple):
    hash: int
    n: int


class FeeOutputsError(ValueError):
    pass


class XMRInterface(CoinInterface):
    @staticmethod
    def curve_type():
        return Curves.ed25519

    @staticmethod
    def coin_type():
        return Coins.XMR

    @staticmethod
    def ticker_str() -> int:
        return Coins.XMR.name

    @staticmethod
    def COIN():
        return XMR_COIN

    @staticmethod
    def exp() -> int:
        return 12

    @staticmethod
    def nbk() -> int:
        return 32

    @staticmethod
    def nbK() -> int:  # No. of bytes requires to encode a public key
        return 32

    @staticmethod
    def depth_spendable() -> int:
        return 10

    @staticmethod
    def confirmations(chain_height: int, tx_height: int) -> int:
        # getChainHeight is monerod's block count, one above the top block's height
        return chain_height - tx_height

    @staticmethod
    def est_lock_tx_vsize() -> int:
        # TODO: Estimate with ringsize
        return 1604

    @staticmethod
    def xmr_swap_b_lock_spend_tx_vsize() -> int:
        # TODO: Estimate with ringsize
        return 1604

    def is_transient_error(self, ex) -> bool:
        str_error: str = str(ex).lower()
        if any(
            response in str_error
            for response in [
                "failed to get earliest fork height",
                "failed to get output distribution",
                "not enough money",
                "not enough unlocked money",
                "tx not possible",  # v0.18
                "transaction not possible",  # v0.19+
                "request-sent",
                "idle",
                "busy",
                "responsenotready",
                "connection",
            ]
        ):
            return True
        return super().is_transient_error(ex)

    def __init__(self, coin_settings, network, swap_client=None, **kwargs):
        super().__init__(
            coin_settings=coin_settings,
            network=network,
            swap_client=swap_client,
            **kwargs,
        )

        self._addr_prefix = self.chainparams_network()["address_prefix"]
        self._subaddr_prefix = self.chainparams_network()["subaddress_prefix"]

        self.blocks_confirmed = coin_settings["blocks_confirmed"]
        self._restore_height = coin_settings.get("restore_height", 0)
        self.setFeePriority(coin_settings.get("fee_priority", 0))
        self._sc = swap_client
        self._log = self._sc.log if self._sc and self._sc.log else logging
        self._wallet_password = None
        self._have_checked_seed = False
        self._wallet_filename = coin_settings.get("wallet_name", "swap_wallet")
        self._cached_main_wallet_address = None

        daemon_login = None
        if coin_settings.get("rpcuser", "") != "":
            daemon_login = (
                coin_settings.get("rpcuser", ""),
                coin_settings.get("rpcpassword", ""),
            )

        rpchost = coin_settings.get("rpchost", "127.0.0.1")
        proxy_host = None
        proxy_port = None
        # Connect to the daemon over a proxy if not running locally
        if swap_client:
            chain_client_settings = swap_client.getChainClientSettings(self.coin_type())
            manage_daemon: bool = chain_client_settings["manage_daemon"]
            if swap_client.use_tor_proxy:
                if manage_daemon is False:
                    log_str: str = ""
                    have_cc_tor_opt = "use_tor" in chain_client_settings
                    if have_cc_tor_opt and chain_client_settings["use_tor"] is False:
                        log_str = (
                            f" bypassing proxy (use_tor false for {self.coin_name()})"
                        )
                    elif have_cc_tor_opt is False and is_private_ip_address(rpchost):
                        log_str = " bypassing proxy (private ip address)"
                    else:
                        proxy_host = swap_client.tor_proxy_host
                        proxy_port = swap_client.tor_proxy_port
                        log_str = f" through proxy at {proxy_host}"
                    self._log.info(
                        f"Connecting to remote {self.coin_name()} daemon at {rpchost}{log_str}."
                    )
                else:
                    self._log.info(
                        f"Not connecting to local {self.coin_name()} daemon through proxy."
                    )
            elif manage_daemon is False:
                self._log.info(
                    f"Connecting to remote {self.coin_name()} daemon at {rpchost}."
                )

        self._rpctimeout = coin_settings.get("rpctimeout", 60)
        self._walletrpctimeout = coin_settings.get("walletrpctimeout", 120)
        # walletrpctimeoutlong likely unneeded
        self._walletrpctimeoutlong = coin_settings.get("walletrpctimeoutlong", 600)
        self._num_chaininfo_retries = coin_settings.get("numchaininforetries", 20)
        self._chaininfo_retry_delay = coin_settings.get("chaininforetrydelay", 1)
        self._chain_synced_until: float = 0

        self.rpc = make_xmr_rpc_func(
            coin_settings["rpcport"],
            daemon_login,
            host=rpchost,
            proxy_host=proxy_host,
            proxy_port=proxy_port,
            default_timeout=self._rpctimeout,
            tag="Node(j) ",
        )
        self.rpc2 = make_xmr_rpc2_func(
            coin_settings["rpcport"],
            daemon_login,
            host=rpchost,
            proxy_host=proxy_host,
            proxy_port=proxy_port,
            default_timeout=self._rpctimeout,
            tag="Node ",
        )  # non-json endpoint
        self.rpc_wallet = make_xmr_rpc_func(
            coin_settings["walletrpcport"],
            coin_settings["walletrpcauth"],
            host=coin_settings.get("walletrpchost", "127.0.0.1"),
            default_timeout=self._walletrpctimeout,
            tag="Wallet ",
        )

        self._engine = None
        self._engine_config = None
        if coin_settings.get("use_mbsx_engine", False):
            if daemon_login is not None:
                raise ValueError(
                    f"{self.coin_name()}: the mbsx engine can't log in to the daemon"
                )
            # Not the coin's datadir: a Docker swap client mounts only its own folder
            name: str = "mbsx_engine_{}{}".format(
                self.ticker_mainnet().lower(),
                "" if network == "mainnet" else "_" + network,
            )
            self._engine_config = {
                "network": network,
                "db_path": os.path.join(swap_client.data_dir, name + ".db"),
                "log_file": os.path.join(swap_client.data_dir, name + ".log"),
                "max_logfile_bytes": swap_client._max_logfile_bytes,
                "max_logfiles": swap_client._max_logfiles,
                "daemons": [f"http://{rpchost}:{coin_settings['rpcport']}"],
                "watch_idle_seconds": coin_settings.get(
                    "mbsx_engine_watch_idle_seconds", 24 * 60 * 60
                ),
            }
            if proxy_host is not None:
                self._engine_config["proxy"] = {"host": proxy_host, "port": proxy_port}
            self.checkXmrEngineLoads()

    def checkXmrEngineLoads(self) -> None:
        try:
            from mbsx_engine.engine import loadLibrary

            loadLibrary()
        except (ImportError, OSError, AttributeError) as e:
            raise ValueError(
                f"{self.coin_name()}: use_mbsx_engine is set and the mbsx engine doesn't load: {e}"
            ) from e

    def xmrEngine(self):
        """The mbsx engine, opened with the wallet password once the wallets are unlocked."""
        if self._engine is not None:
            return self._engine
        from mbsx_engine import EngineError, EngineProcess

        password: str | None = self._wallet_password
        if password is None:
            encrypted, locked = self._sc.getLockedState()
            if encrypted:
                raise TemporaryError(
                    f"{self.coin_name()} wallets are locked, the mbsx engine stays closed"
                )
            password = ""
        try:
            self._engine = EngineProcess(self._engine_config, password)
        except EngineError as e:
            raise TemporaryError(f"{self.coin_name()} mbsx engine: {e}") from e
        return self._engine

    def closeXmrEngine(self) -> None:
        if self._engine is not None:
            self._engine.close()
            self._engine = None

    def setFeePriority(self, new_priority):
        ensure(new_priority >= 0 and new_priority < 4, "Invalid fee_priority value")
        self._fee_priority = new_priority

    def createWallet(self, params):
        if self._wallet_password is not None:
            params["password"] = self._wallet_password
        rv = self.rpc_wallet("generate_from_keys", params)
        if "address" in rv:
            new_address: str = rv["address"]
            is_watch_only: bool = "Watch-only" in rv.get("info", "")
            self._log.info(
                "Generated{} {} wallet: {}".format(
                    " watch-only" if is_watch_only else "",
                    self.coin_name(),
                    self._log.addr(new_address),
                )
            )
        else:
            self._log.debug("generate_from_keys %s", dumpj(rv))
            raise ValueError("generate_from_keys failed")

    def openWallet(self, filename):
        is_default: bool = filename == self._wallet_filename
        if is_default and self._cached_main_wallet_address is not None:
            try:
                if (
                    self.rpc_wallet("get_address")["address"]
                    == self._cached_main_wallet_address
                ):
                    return
            except Exception as e:
                if self.is_transient_error(e):
                    raise

        self._openWallet(filename)

        if is_default:
            try:
                self._cached_main_wallet_address = self.rpc_wallet("get_address")[
                    "address"
                ]
            except Exception:
                pass

    def _openWallet(self, filename):
        self._chain_synced_until = 0
        params = {"filename": filename}
        if self._wallet_password is not None:
            params["password"] = self._wallet_password

        try:
            self.rpc_wallet("open_wallet", params)
        except Exception as e:
            if "no connection to daemon" in str(e):
                self._log.debug(f"{self.coin_name()} {e}")
                return  # Allow startup with a busy daemon
            if any(
                x in str(e)
                for x in (
                    "invalid signature",
                    "std::bad_alloc",
                    "basic_string::_M_replace_aux",
                    "input stream error",
                )
            ):
                self._log.error(f"{self.coin_name()} wallet is corrupt.")
                chain_client_settings = self._sc.getChainClientSettings(
                    self.coin_type()
                )  # basicswap.json
                if chain_client_settings.get("manage_wallet_daemon", False):
                    self._log.info(f"Renaming {self.coin_name()} wallet cache file.")
                    walletpath = os.path.join(
                        chain_client_settings.get("datadir", "none"),
                        "wallets",
                        filename,
                    )
                    if not os.path.isfile(walletpath):
                        self._log.warning(
                            f"Could not find {self.coin_name()} wallet cache file."
                        )
                        raise
                    bkp_path = walletpath + ".corrupt"
                    for i in range(100):
                        if not os.path.exists(bkp_path):
                            break
                        bkp_path = walletpath + f".corrupt{i}"
                    if os.path.exists(bkp_path):
                        self._log.error(
                            f"Could not find backup path for {self.coin_name()} wallet."
                        )
                        raise
                    os.rename(walletpath, bkp_path)
                    # Drop through to open_wallet
                else:
                    raise
            else:
                try:
                    self.rpc_wallet("close_wallet")
                    self._log.debug(f"Closing {self.coin_name()} wallet")
                except Exception as e:  # noqa: F841
                    pass

            self.rpc_wallet("open_wallet", params)
            self._log.debug(f"Attempting to open {self.coin_name()} wallet")

        if self._network == "regtest":
            self.rpc_wallet("auto_refresh", {"enable": True, "period": 1})

    def initialiseWallet(
        self, key_view: bytes, key_spend: bytes, restore_height=None
    ) -> None:
        with self._mx_wallet:
            try:
                self.openWallet(self._wallet_filename)
                # TODO: Check address
                return  # Wallet exists
            except Exception as e:
                if self.is_transient_error(e):
                    raise

            Kbv = self.getPubkey(key_view)
            Kbs = self.getPubkey(key_spend)
            address_b58 = xmr_util.encode_address(Kbv, Kbs, self._addr_prefix)

            params = {
                "filename": self._wallet_filename,
                "address": address_b58,
                "viewkey": b2h(key_view[::-1]),
                "spendkey": b2h(key_spend[::-1]),
                "restore_height": self._restore_height,
            }
            self.createWallet(params)
            self.openWallet(self._wallet_filename)

    def ensureWalletExists(self) -> None:
        with self._mx_wallet:
            self.openWallet(self._wallet_filename)

    def testDaemonRPC(self, with_wallet=True) -> None:
        self.rpc_wallet("get_languages")

    def getDaemonVersion(self):
        # Returns wallet version
        if self._core_version is None:
            self._core_version = self.rpc_wallet("get_version")["version"]
        return self._core_version

    def getBlockchainInfo(self):
        get_height = self.getChainHeight(full_output=True)
        rv = {
            "blocks": get_height["height"],
            "verificationprogress": 0.0,
        }

        try:
            # get_block_count.block_count is how many blocks are in the longest chain known to the node.
            # get_block_count returns "Internal error" if bootstrap-daemon is active
            if get_height["untrusted"] is True:
                rv["bootstrapping"] = True
                get_info = self.rpc2("get_info", timeout=self._rpctimeout)
                if "height_without_bootstrap" in get_info:
                    rv["blocks"] = get_info["height_without_bootstrap"]

                rv["known_block_count"] = get_info["height"]
                if rv["known_block_count"] > rv["blocks"]:
                    rv["verificationprogress"] = rv["blocks"] / rv["known_block_count"]
            else:
                rv["known_block_count"] = self.rpc(
                    "get_block_count", timeout=self._rpctimeout
                )["count"]
                rv["verificationprogress"] = rv["blocks"] / rv["known_block_count"]
        except Exception as e:
            self._log.warning(f"{self.ticker_str()} get_block_count failed with: {e}")
            rv["verificationprogress"] = 0.0

        return rv

    def getChainHeight(self, full_output: bool = False):
        for i in range(self._num_chaininfo_retries):
            try:
                get_height = self.rpc2("get_height", timeout=self._rpctimeout)
                if (
                    not isinstance(get_height, dict)
                    or type(get_height.get("height")) is not int
                ):
                    raise ValueError("get_height: no height in the reply")
                return get_height if full_output else get_height["height"]
            except Exception as e:
                if (
                    i < self._num_chaininfo_retries - 1
                    and self.is_transient_error(e)
                    and RPC_DEADLINE_ERROR not in str(e)
                ):
                    time.sleep(self._chaininfo_retry_delay)
                    continue
                raise

    def getBlockHeaderFromHeight(self, height: int) -> dict:
        header = self.rpc(
            "get_block_header_by_height", {"height": height}, timeout=self._rpctimeout
        )["block_header"]
        return {
            "hash": header["hash"],
            "height": header["height"],
            "time": header["timestamp"],
        }

    def isChainSynced(self) -> bool:
        if time.monotonic() < self._chain_synced_until:
            return True
        info = self.rpc2("get_info", timeout=self._rpctimeout)
        target_height = info.get("target_height", 0)
        daemon_height = info.get("height", 0)
        if target_height > 0 and target_height > daemon_height:
            return False
        wallet_height = self.rpc_wallet("get_height")["height"]
        if wallet_height + 2 < daemon_height:
            return False
        self._chain_synced_until = time.monotonic() + CHAIN_SYNCED_CACHE_SECONDS
        return True

    def ensureWalletSynced(self) -> None:
        with self._mx_wallet:
            self.openWallet(self._wallet_filename)
            if not self.isChainSynced():
                raise TemporaryError(f"{self.coin_name()} wallet is syncing")

    def getWalletInfo(self):
        with self._mx_wallet:
            try:
                self.openWallet(self._wallet_filename)
            except Exception as e:
                if "Failed to open wallet" in str(e):
                    rv = {
                        "no_data": True,
                        "name": self.coin_name(),
                        "encrypted": True,
                        "locked": True,
                        "balance": 0,
                        "unconfirmed_balance": 0,
                    }
                    return rv
                raise

            rv = {}
            balance_info = self.rpc_wallet("get_balance")

            rv["wallet_blocks"] = self.rpc_wallet("get_height")["height"]
            rv["balance"] = self.format_amount(balance_info["unlocked_balance"])
            rv["unconfirmed_balance"] = self.format_amount(
                balance_info["balance"] - balance_info["unlocked_balance"]
            )
            rv["encrypted"] = False if self._wallet_password is None else True
            rv["locked"] = False
        try:
            rv["max_lock_amount"] = self.format_amount(self.estMaxLockAmount(1))
        except Exception as e:
            self._log.debug(f"{self.coin_name()} max lock amount unavailable: {e}")
        return rv

    def getMainWalletAddress(self) -> str:
        with self._mx_wallet:
            self.openWallet(self._wallet_filename)
            return self.rpc_wallet("get_address")["address"]

    def getNewAddress(self, placeholder) -> str:
        with self._mx_wallet:
            self.openWallet(self._wallet_filename)
            new_address = self.rpc_wallet("create_address", {"account_index": 0})[
                "address"
            ]
            self.rpc_wallet("store")
            return new_address

    def isValidAddress(self, address: str) -> bool:
        try:
            Ks, Kv = xmr_util.decode_address(address, self._addr_prefix)
            ensure(self.verifyPubkey(Ks), "Invalid spend key")
            ensure(self.verifyPubkey(Kv), "Invalid view key")
            return True
        except Exception as e:  # noqa: F841
            # Try subaddress
            try:
                Ks, Kv = xmr_util.decode_address(address, self._subaddr_prefix)
                ensure(self.verifyPubkey(Ks), "Invalid spend key")
                ensure(self.verifyPubkey(Kv), "Invalid view key")
                return True
            except Exception as e:
                self._log.warning(f"Invalid {self.ticker()} address: {e}")
        return False

    def getDestForAddress(self, address: str) -> bytes:
        """The address as the glue's fee rules carry a destination: type byte
        (0 standard, 1 subaddress) then the spend and view points, as the
        module's xmr interface spells its address script."""
        for address_type, prefix in ((0, self._addr_prefix), (1, self._subaddr_prefix)):
            try:
                Ks, Kv = xmr_util.decode_address(address, prefix)
            except Exception:
                continue
            ensure(self.verifyPubkey(Ks), "Invalid spend key")
            ensure(self.verifyPubkey(Kv), "Invalid view key")
            return bytes((address_type,)) + Ks + Kv
        raise ValueError("Invalid address")

    def getFeeDestForAddress(self, address: str) -> bytes:
        return self.getDestForAddress(address)

    @staticmethod
    def feeOutputsNeedViewKey() -> bool:
        return True

    def checkFeeDest(self, address: str, view_key: str) -> bytes:
        dest = self.getFeeDestForAddress(address)
        a = self._feeViewScalar(dest, view_key)
        ensure(
            a is not None and self._viewPointOf(dest, a) == dest[33:],
            "view_key isn't the address's view key",
        )
        return dest

    def _feeViewScalar(self, dest: bytes, view_key: str) -> bytes | None:
        """view_key, in hex as the wallet shows it, as a little endian scalar;
        None unless it and dest, an address as getDestForAddress spells it, are well formed.
        """
        try:
            a = bytes.fromhex(view_key)
        except (TypeError, ValueError):
            return None
        if (
            len(dest) != 65
            or dest[0] not in (0, 1)
            or len(a) != 32
            or not self.verifyKey(a[::-1])
        ):
            return None
        return a

    @staticmethod
    def _viewPointOf(dest: bytes, a: bytes) -> bytes:
        # A subaddress's view point is a times its spend point
        if dest[0] == 0:
            return xmr_util.scalarmult_base(a)
        return xmr_util.scalarmult(a, dest[1:33])

    def encodeScriptDest(self, script: bytes) -> str:
        ensure(len(script) == 65 and script[0] in (0, 1), "Invalid dest")
        prefix = self._subaddr_prefix if script[0] == 1 else self._addr_prefix
        return xmr_util.encode_address(script[33:], script[1:33], prefix)

    @classmethod
    def outputDustThreshold(cls, script: bytes) -> int:
        return 0

    @staticmethod
    def txoType():
        return XMRTxOut

    def getWalletOwnershipProof(
        self, amount: int, commitment: bytes, held=frozenset()
    ) -> bytes:
        """held: (txid, output index) outputs the proof can't name.  wallet2 picks
        a reserve proof's outputs itself, so a proof naming one of those, or one not
        yet spendable, is made again with it frozen."""
        address: str = self.getMainWalletAddress()
        with self._mx_wallet:
            self.openWallet(self._wallet_filename)
            transfers = self.rpc_wallet(
                "incoming_transfers", {"transfer_type": "available"}
            ).get("transfers", [])
            spendable = {t["key_image"] for t in transfers if t["unlocked"]}
            # Nothing stays frozen outside a proof, so this also thaws what a crash left
            frozen = {t["key_image"] for t in transfers if t["frozen"]}
            try:
                while True:
                    rv = self.rpc_wallet(
                        "get_reserve_proof",
                        {
                            "all": False,
                            "account_index": 0,
                            "amount": amount,
                            "message": commitment.hex(),
                        },
                    )
                    clash = {
                        key_image.hex()
                        for txid, index, key_image in xmr_util.reserve_proof_outputs(
                            rv["signature"]
                        )
                        if (txid, index) in held or key_image.hex() not in spendable
                    } - frozen
                    if len(clash) < 1:
                        break
                    self._log.debug(
                        f"Reserve proof named {len(clash)} held or unspendable outputs, making it again with them frozen"
                    )
                    for key_image in clash:
                        self.rpc_wallet("freeze", {"key_image": key_image})
                    frozen |= clash
            finally:
                for key_image in frozen:
                    self.rpc_wallet("thaw", {"key_image": key_image})
        return f"{address}:{rv['signature']}".encode()

    def getOwnershipProofOutpoints(self, proof: bytes) -> list:
        _, signature = proof.decode().split(":")
        return [
            ReserveProofOutput(int.from_bytes(txid, "big"), index)
            for txid, index, _ in xmr_util.reserve_proof_outputs(signature)
        ]

    def reserveProofKeyImages(self, proof: str) -> list[bytes]:
        return [key_image for _, _, key_image in xmr_util.reserve_proof_outputs(proof)]

    def fundsProofError(
        self, proof: bytes, outpoints: list, amount: int, commitment: bytes
    ) -> str | None:
        address, signature = proof.decode().split(":")
        if not self.verifyReserveProof(address, commitment.hex(), signature, amount):
            return "invalid funds proof"
        return None

    def verifyReserveProof(
        self, address: str, message: str, proof: str, amount: int
    ) -> bool:
        """Whether proof, signed over message, shows unspent outputs at address
        worth amount or more."""
        with self._mx_wallet:
            self.openWallet(self._wallet_filename)
            rv = self.rpc_wallet(
                "check_reserve_proof",
                {"address": address, "message": message, "signature": proof},
            )
        return (
            rv.get("good", False) is True
            and rv.get("spent", 1) == 0
            and rv.get("total", 0) >= amount
        )

    def txFeeOutputsError(self, txid: bytes, fee_outputs) -> str | None:
        """None when tx txid pays each (output, view key) of fee_outputs an
        output of its own, the view key as the address's wallets show it."""
        try:
            self.txFeeOutputIndexes(txid, fee_outputs)
        except FeeOutputsError as e:
            return str(e)
        return None

    def txFeeOutputIndexes(self, txid: bytes, fee_outputs) -> list[int]:
        """The index in tx txid of the output paying each (output, view key) of
        fee_outputs, each an output of its own; raises FeeOutputsError if one
        isn't, and TemporaryError if monerod can't be asked."""
        try:
            rv = self.rpc2(
                "get_transactions",
                {"txs_hashes": [txid.hex()], "decode_as_json": True},
            )
        except ValueError as e:
            raise TemporaryError(f"Could not ask for tx {txid.hex()}: {e}")
        txs = rv.get("txs", [])
        if len(txs) != 1 or "as_json" not in txs[0]:
            raise FeeOutputsError(f"Could not fetch tx {txid.hex()}")
        tx = json.loads(txs[0]["as_json"])
        used = []
        for i, (fee_out, view_key) in enumerate(fee_outputs):
            dest: bytes = fee_out.scriptPubKey
            a = self._feeViewScalar(dest, view_key)
            if a is None:
                raise FeeOutputsError(f"Fee output {i} has no address and view key")
            if self._viewPointOf(dest, a) != dest[33:]:
                raise FeeOutputsError(f"Fee output {i}'s view key isn't its address's")
            found = [
                n
                for n, amount in xmr_util.owned_outputs(tx, a, dest[1:33])
                if n not in used and amount == fee_out.nValue
            ]
            if fee_out.nValue < 1 or len(found) < 1:
                raise FeeOutputsError(f"Missing fee output {i}, value {fee_out.nValue}")
            used.append(found[0])
        return used

    def getTxFeeAndSize(self, txid: bytes) -> tuple[int, int] | None:
        """(fee, size in bytes) of tx txid, as monerod has it."""
        rv = self.rpc2(
            "get_transactions", {"txs_hashes": [txid.hex()], "decode_as_json": True}
        )
        txs = rv.get("txs", [])
        if len(txs) != 1 or "as_json" not in txs[0] or "as_hex" not in txs[0]:
            return None
        fee = json.loads(txs[0]["as_json"]).get("rct_signatures", {}).get("txnFee")
        return None if fee is None else (fee, len(txs[0]["as_hex"]) // 2)

    def get_fee_rate(self, conf_target: int = 2):
        # fees - array of unsigned int; Represents the base fees at different priorities [slow, normal, fast, fastest].
        fee_est = self.rpc("get_fee_estimate")
        if conf_target <= 1:
            conf_target = 1  # normal
        else:
            conf_target = 0  # slow
        fee_per_k_bytes = fee_est["fees"][conf_target] * 1000

        return float(self.format_amount(fee_per_k_bytes)), "get_fee_estimate"

    def getSendFeeEstimate(self) -> tuple[int, int, int]:
        """(fee per byte of weight, low tier fee per byte, quantization mask)
        a send pays."""
        # Priority 0 is resolved by the wallet against the backlog, so assume
        # the higher tier it can land on.
        priority: int = self._fee_priority if self._fee_priority > 0 else 2
        fee_est = self.rpc("get_fee_estimate")
        return (
            fee_est["fees"][priority - 1],
            fee_est["fees"][0],
            fee_est["quantization_mask"],
        )

    def getRedeemFeeRate(self) -> int:
        # A sweep ignores the offer's rate.
        return self.getSendFeeEstimate()[0] * 1000

    def getNewRandomKey(self) -> bytes:
        # Note: Returned bytes are in big endian order
        return i2b(9 + secrets.randbelow(ed25519_l - 9))

    def encodeKey(self, vk: bytes) -> str:
        return vk[::-1].hex()

    def decodeKey(self, k_hex: str) -> bytes:
        return bytes.fromhex(k_hex)[::-1]

    def getPubkey(self, privkey):
        return ed25519_get_pubkey(privkey)

    def getAddressFromKeys(self, key_view: bytes, key_spend: bytes) -> str:
        pk_view = self.getPubkey(key_view)
        pk_spend = self.getPubkey(key_spend)
        return xmr_util.encode_address(pk_view, pk_spend, self._addr_prefix)

    def verifyKey(self, k: bytes) -> bool:
        if len(k) != 32:
            return False
        i = b2i(k)
        return i < ed25519_l and i > 8

    def verifyPubkey(self, pubkey_bytes):
        # Calls ed25519_decode_check_point() in secp256k1
        # Checks for small order
        return verify_ed25519_point(pubkey_bytes)

    def proveDLEAG(self, key: bytes, msg32: bytes | None = None) -> bytes:
        privkey = PrivateKey(key)
        return dleag_prove(privkey, msg32=msg32)

    def verifyDLEAG(self, dleag_bytes: bytes, msg32: bytes | None = None) -> bool:
        return dleag_verify(dleag_bytes, msg32=msg32)

    def lengthDLEAG(self) -> int:
        return dleag_proof_len()

    def sumKeys(self, ka: bytes, kb: bytes) -> bytes:
        return ed25519_scalar_add(ka, kb)

    def sumPubkeys(self, Ka: bytes, Kb: bytes) -> bytes:
        return ed25519_add(Ka, Kb)

    def encodeSharedAddress(self, Kbv: bytes, Kbs: bytes) -> str:
        return xmr_util.encode_address(Kbv, Kbs, self._addr_prefix)

    def findPendingLockTx(self, lock_addrs):
        """The first in-flight tx paying any of lock_addrs, and the subset it pays."""
        # An in-flight send is invisible to findTxB: incoming_transfers reads
        # m_transfers, which monero only fills for mined txs.
        lock_addrs = set(lock_addrs)
        txns = self.rpc_wallet("get_transfers", {"out": True, "pending": True})
        for tag in ("pending", "out"):
            for tx in txns.get(tag, []):
                paid = {
                    d.get("address", None) for d in tx.get("destinations", [])
                } & lock_addrs
                if paid:
                    tx_hash: bytes = bytes.fromhex(tx["txid"])
                    self._log.warning(
                        f"Already sending to {len(paid)} of {len(lock_addrs)} lock address(es) in tx: {self._log.id(tx_hash)}"
                    )
                    return tx_hash, paid
        return None

    def findPendingBLockTx(self, kbv: bytes, Kbs: bytes):
        """Txid of a send from our wallet to the joint address, mined or not."""
        with self._mx_wallet:
            self.openWallet(self._wallet_filename)
            in_flight = self.findPendingLockTx(
                {self.encodeSharedAddress(self.getPubkey(kbv), Kbs)}
            )
        return None if in_flight is None else in_flight[0]

    def publishBLockTx(
        self,
        kbv: bytes,
        Kbs: bytes,
        output_amount: int,
        feerate: int,
        unlock_time: int = 0,
        fee_outputs=(),
    ) -> tuple[bytes, int | None]:
        with self._mx_wallet:
            self.openWallet(self._wallet_filename)
            self._log.debug(f"Refreshing {self.coin_name()} wallet")
            self.rpc_wallet("refresh")

            Kbv = self.getPubkey(kbv)
            shared_addr: str = xmr_util.encode_address(Kbv, Kbs, self._addr_prefix)

            in_flight = self.findPendingLockTx({shared_addr})
            if in_flight is not None:
                return in_flight[0], None

            params = {
                "destinations": [{"amount": output_amount, "address": shared_addr}]
                + [
                    {
                        "amount": fee_out.nValue,
                        "address": self.encodeScriptDest(fee_out.scriptPubKey),
                    }
                    for fee_out in fee_outputs
                ],
                "unlock_time": unlock_time,
            }
            if self._fee_priority > 0:
                params["priority"] = self._fee_priority
            rv = self.rpc_wallet("transfer", params)
            self._log.info(
                "publishBLockTx {} to address_b58 {}".format(
                    self._log.id(rv["tx_hash"]),
                    self._log.addr(shared_addr),
                )
            )
            tx_hash: bytes = bytes.fromhex(rv["tx_hash"])
            return tx_hash, None

    def max_batched_lock_outputs(self) -> int:
        # Monero caps a tx at 16 outputs (BULLETPROOF_MAX_OUTPUTS); one is change.
        return 15

    @staticmethod
    def max_tx_inputs() -> int:
        # TODO: change to 128 at fcmp hard fork
        return 100

    def _lockTxFeeModel(self):
        """Unlocked output amounts, smallest first, and the fee of a tx paying
        one coin B lock from n of them. Skips outputs worth less than their
        input fee at the low tier, which the wallet won't spend."""
        with self._mx_wallet:
            self.openWallet(self._wallet_filename)
            if not self.isChainSynced():
                raise TemporaryError(f"{self.coin_name()} wallet is syncing")
            transfers = self.rpc_wallet(
                "incoming_transfers", {"transfer_type": "available"}
            ).get("transfers", [])
            weight_1, weight_2 = (
                self.rpc_wallet(
                    "estimate_tx_size_and_weight", {"n_inputs": n, "n_outputs": 2}
                )["weight"]
                for n in (1, 2)
            )
        fee_per_byte, low_fee_per_byte, mask = self.getSendFeeEstimate()
        input_weight: int = weight_2 - weight_1

        def fee(n_inputs: int) -> int:
            return (weight_1 + (n_inputs - 1) * input_weight) * fee_per_byte + mask

        values = sorted(
            t["amount"]
            for t in transfers
            if t["unlocked"] and t["amount"] >= input_weight * low_fee_per_byte
        )
        return values, fee

    def estLockTxsFee(self, amount: int, num_locks: int) -> int:
        """Fee for num_locks coin B locks of amount between them, whichever
        unlocked outputs the wallet spends. It takes one output that covers the
        amount if it has one, else picks at random, so the smallest first is
        the worst case. A tx may take a second, small input. Locks that don't
        batch go in their own txs, each spending the change of the one before.
        Raises when the worst case is more inputs than one tx can take."""
        values, fee_for = self._lockTxFeeModel()
        ensure(
            len(values) > 0,
            "The {} wallet has no unlocked outputs to spend".format(self.coin_name()),
        )
        extra: int = (num_locks - 1) * fee_for(1)
        if values[-1] >= amount + fee_for(2) + extra:
            return fee_for(2) + extra
        covered: int = 0
        for n_inputs, value in enumerate(values, start=1):
            covered += value
            fee: int = fee_for(max(n_inputs, 2)) + extra
            if covered >= amount + fee:
                ensure(
                    n_inputs <= self.max_tx_inputs(),
                    "The {} wallet could spend {} outputs, more than the {} one transaction can take. Consolidate it first by sending the balance to yourself.".format(
                        self.coin_name(), n_inputs, self.max_tx_inputs()
                    ),
                )
                return fee
        return fee

    def estMaxLockAmount(self, num_locks: int) -> int:
        """Largest total of num_locks coin B locks estLockTxsFee covers."""
        values, fee_for = self._lockTxFeeModel()
        if len(values) < 1:
            return 0
        best: int = values[-1] - fee_for(2)
        covered: int = 0
        for n_inputs, value in enumerate(values[: self.max_tx_inputs()], start=1):
            covered += value
            best = max(best, covered - fee_for(max(n_inputs, 2)))
        return max(0, best - (num_locks - 1) * fee_for(1))

    def publishBLockTxs(self, locks, feerate: int = 0, unlock_time: int = 0):
        """Lock for several swaps at once, so their change is not chained.

        Returns the txid and the indexes of locks it pays.
        """
        with self._mx_wallet:
            self.openWallet(self._wallet_filename)
            self.rpc_wallet("refresh")

            destinations = [
                {
                    "amount": output_amount,
                    "address": xmr_util.encode_address(
                        self.getPubkey(kbv), Kbs, self._addr_prefix
                    ),
                }
                for kbv, Kbs, output_amount in locks
            ]
            in_flight = self.findPendingLockTx({d["address"] for d in destinations})
            if in_flight is not None:
                tx_hash, paid = in_flight
                covered = [
                    n for n, d in enumerate(destinations) if d["address"] in paid
                ]
                if len(covered) < len(destinations):
                    self._log.warning(
                        "In-flight lock tx {} pays {} of {} locks, the rest must send their own.".format(
                            self._log.id(tx_hash), len(covered), len(destinations)
                        )
                    )
                return tx_hash, covered

            params = {"destinations": destinations, "unlock_time": unlock_time}
            if self._fee_priority > 0:
                params["priority"] = self._fee_priority
            rv = self.rpc_wallet("transfer", params)
            self._log.info(
                "publishBLockTxs {} to {} lock addresses".format(
                    self._log.id(rv["tx_hash"]), len(destinations)
                )
            )
            return bytes.fromhex(rv["tx_hash"]), list(range(len(destinations)))

    def lockWatchKey(self, kbv, Kbs) -> bytes:
        return self.getPubkey(kbv) + Kbs

    def watchLockTxB(self, kbv, Kbs, restore_height: int) -> None:
        if self._engine_config is None:
            return
        from mbsx_engine import EngineError

        try:
            self.xmrEngine().addLockWatch(
                self.lockWatchKey(kbv, Kbs), kbv, Kbs, restore_height
            )
        except EngineError as e:
            raise TemporaryError(f"{self.coin_name()} mbsx engine: {e}") from e

    def engineOutputsAtTip(self, engine, key: bytes) -> dict:
        """The watch's outputs, once the engine has scanned to the daemon's tip."""
        engine.refreshTip()
        try:
            node_top: int = self.getChainHeight() - 1
        except ValueError as e:
            raise TemporaryError(f"{self.coin_name()} daemon height: {e}") from e
        give_up_at: float = time.time() + ENGINE_SYNC_WAIT_SECONDS
        while True:
            found = engine.watchOutputs(key)
            # A new watch or spend key rewinds the scan to its start, so at the tip it has seen every block
            if (
                found["scanned_height"] >= node_top
                and engine.status()["chain_height"] >= node_top
            ):
                return found
            if time.time() >= give_up_at or self._sc.delay_event.wait(0.2):
                raise ChainNotSyncedError(
                    f"The {self.coin_name()} mbsx engine has scanned to {found['scanned_height']}, the daemon's tip is {node_top}"
                )

    def findTxBEngine(
        self,
        kbv,
        Kbs,
        cb_swap_value: int,
        restore_height: int,
        check_amount: bool,
    ):
        """findTxB from the mbsx engine's scan of the lock, with no wallet."""
        from mbsx_engine import EngineError

        engine = self.xmrEngine()
        key: bytes = self.lockWatchKey(kbv, Kbs)
        try:
            engine.addLockWatch(key, kbv, Kbs, restore_height)
            found = self.engineOutputsAtTip(engine, key)
        except EngineError as e:
            raise TemporaryError(f"findTxB {self.coin_name()} mbsx engine: {e}") from e

        rv = None
        for output in found["outputs"]:
            # Spendable later or not, a lock paid with an unlock time is refused
            if output["unlock_time"] != 0:
                self._log.warning(
                    "Coin b lock txn is locked: {}, unlock_time {}".format(
                        output["txid"], output["unlock_time"]
                    )
                )
                rv = -1
                continue
            if output["amount"] == cb_swap_value or check_amount is False:
                return {
                    "txid": output["txid"],
                    "amount": output["amount"],
                    "height": output["height"],
                }
            self._log.warning(
                "Incorrect amount detected for coin b lock txn: {}".format(
                    output["txid"]
                )
            )
            rv = -1

        if rv is None:
            synced: bool = False
            try:
                synced = self.isChainSynced()
            except Exception as e:
                self._log.debug(f"findTxB isChainSynced failed: {e}")
            if not synced:
                raise ChainNotSyncedError(
                    "findTxB: the Monero daemon isn't synced, refusing to report the coin B lock tx as missing"
                )
        return rv

    def findTxB(
        self,
        kbv,
        Kbs,
        cb_swap_value: int,
        cb_block_confirmed: int,
        restore_height: int,
        bid_sender: bool,
        check_amount: bool = True,
    ):
        if self._engine_config is not None:
            return self.findTxBEngine(
                kbv, Kbs, cb_swap_value, restore_height, check_amount
            )
        with self._mx_wallet:
            Kbv = self.getPubkey(kbv)
            address_b58 = xmr_util.encode_address(Kbv, Kbs, self._addr_prefix)

            kbv_le = kbv[::-1]
            params = {
                "restore_height": restore_height,
                "filename": address_b58,
                "address": address_b58,
                "viewkey": b2h(kbv_le),
            }

            try:
                self.openWallet(address_b58)
            except Exception as e:  # noqa: F841
                self.createWallet(params)
                self.openWallet(address_b58)

            self._log.debug(f"Refreshing {self.coin_name()} wallet")
            self.rpc_wallet("refresh")

            """
            # Debug
            try:
                current_height = self.rpc_wallet('get_height')['height']
                self._log.info('findTxB XMR current_height %d\nAddress: %s', current_height, address_b58)
            except Exception as e:
                self._log.info('rpc failed %s', str(e))
                current_height = None  # If the transfer is available it will be deep enough
                #   and (current_height is None or current_height - transfer['block_height'] > cb_block_confirmed):
            """
            try:
                open_wallet_addr = self.rpc_wallet("get_address")["address"]
            except Exception:
                open_wallet_addr = "UNKNOWN"
            if open_wallet_addr != address_b58:
                raise TemporaryError(
                    f"findTxB open wallet {open_wallet_addr} does not match swap shared wallet {address_b58}; refusing to check coin B lock amount"
                )
            params = {"transfer_type": "available"}
            transfers = self.rpc_wallet("incoming_transfers", params)
            rv = None
            if "transfers" in transfers:
                for transfer in transfers["transfers"]:
                    # unlocked <- wallet->is_transfer_unlocked() checks unlock_time and CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE
                    if not transfer["unlocked"]:
                        full_tx = self.rpc_wallet(
                            "get_transfer_by_txid", {"txid": transfer["tx_hash"]}
                        )
                        unlock_time = full_tx["transfer"]["unlock_time"]
                        if unlock_time != 0:
                            self._log.warning(
                                "Coin b lock txn is locked: {}, unlock_time {}".format(
                                    transfer["tx_hash"], unlock_time
                                )
                            )
                            rv = -1
                            continue
                    if transfer["amount"] == cb_swap_value or check_amount is False:
                        return {
                            "txid": transfer["tx_hash"],
                            "amount": transfer["amount"],
                            "height": (
                                0
                                if "block_height" not in transfer
                                else transfer["block_height"]
                            ),
                        }
                    else:
                        self._log.warning(
                            "Incorrect amount detected for coin b lock txn: {}".format(
                                transfer["tx_hash"]
                            )
                        )
                        rv = -1

            if rv is None:
                synced: bool = False
                try:
                    synced = self.isChainSynced()
                except Exception as e:
                    self._log.debug(f"findTxB isChainSynced failed: {e}")
                if not synced:
                    raise ChainNotSyncedError(
                        "findTxB: chain/wallet not fully synced, refusing to report the coin B lock tx as missing"
                    )
            return rv

    def getTxDepth(self, txid: bytes) -> int | None:
        return self.getTxDepthAndHeight(txid)[0]

    def getTxDepthAndHeight(self, txid: bytes) -> tuple[int | None, int | None]:
        rv = self.getTransaction(txid)
        if txid.hex() in rv.get("missed_tx", []):
            return None, None
        tx = rv["txs"][0]
        if tx["in_pool"]:
            return 0, None
        return self.getChainHeight() - tx["block_height"], tx["block_height"]

    def spendBLockTx(
        self,
        chain_b_lock_txid: bytes,
        address_to: str,
        kbv: bytes,
        kbs: bytes,
        *args,
        **kwargs,
    ) -> bytes:
        txid, tx = self.createBLockSpendTx(
            chain_b_lock_txid, address_to, kbv, kbs, *args, **kwargs
        )
        if tx is None:
            return txid
        try:
            self.publishTx(tx)
        except TemporaryError:
            raise
        except ValueError as e:
            # A double spend may be this tx already out, so it is kept
            if not self.isTxDoubleSpendError(str(e)):
                self.dropBLockSpendTx(kbv, kbs)
            raise TemporaryError(f"spendBLockTx: {e}") from e
        return txid

    def createBLockSpendTx(
        self,
        chain_b_lock_txid: bytes,
        address_to: str,
        kbv: bytes,
        kbs: bytes,
        cb_swap_value: int,
        b_fee_rate: int,
        restore_height: int,
        spend_actual_balance: bool = False,
        lock_tx_vout=None,
        fee_outputs=(),
    ) -> tuple[bytes, bytes | None]:
        """
        Returns the txid and the unrelayed tx, or None in place of the tx
        when the lock was already spent.

        Notes:
        "Error: No unlocked balance in the specified subaddress(es)" can mean not enough funds after tx fee.
        """
        ensure(len(fee_outputs) == 0, "Lock tx b spend can't carry fee outputs")
        if self._engine_config is not None:
            return self.createBLockSpendTxEngine(
                address_to,
                kbv,
                kbs,
                cb_swap_value,
                restore_height,
                spend_actual_balance,
            )
        with self._mx_wallet:
            Kbv = self.getPubkey(kbv)
            Kbs = self.getPubkey(kbs)
            address_b58 = xmr_util.encode_address(Kbv, Kbs, self._addr_prefix)

            wallet_filename = address_b58 + "_spend"

            params = {
                "filename": wallet_filename,
                "address": address_b58,
                "viewkey": b2h(kbv[::-1]),
                "spendkey": b2h(kbs[::-1]),
                "restore_height": restore_height,
            }

            try:
                self.openWallet(wallet_filename)
            except Exception as e:  # noqa: F841
                self.createWallet(params)
                self.openWallet(wallet_filename)

            self._log.debug(f"Refreshing {self.coin_name()} wallet")
            self.rpc_wallet("refresh")
            rv = self.rpc_wallet("get_balance")
            try:
                open_wallet_addr = self.rpc_wallet("get_address")["address"]
            except Exception:
                open_wallet_addr = "UNKNOWN"
            if open_wallet_addr != address_b58:
                raise TemporaryError(
                    f"spendBLockTx open wallet {open_wallet_addr} does not match swap shared wallet {address_b58}; refusing to spend coin B lock"
                )
            if rv["balance"] < cb_swap_value:
                self._log.warning("Balance is too low, checking for existing spend.")
                txns = self.rpc_wallet("get_transfers", {"out": True})
                if "out" in txns:
                    txns = txns["out"]
                    if len(txns) > 0:
                        txid = txns[0]["txid"]
                        self._log.warning(f"spendBLockTx detected spending tx: {txid}.")

                        # Should check for address_to, but only the from address is found in the output
                        if txns[0]["address"] == address_b58:
                            return bytes.fromhex(txid), None

                self._log.error(
                    "wallet {} balance {}, expected {}".format(
                        wallet_filename, rv["balance"], cb_swap_value
                    )
                )

                if not spend_actual_balance:
                    raise TemporaryError("Invalid balance")

            if spend_actual_balance and rv["balance"] != cb_swap_value:
                self._log.warning(
                    "Spending actual balance {}, not swap value {}.".format(
                        rv["balance"], cb_swap_value
                    )
                )
                cb_swap_value = rv["balance"]
            if rv["unlocked_balance"] < cb_swap_value:
                self._log.error(
                    "wallet {} balance {}, expected {}, blocks_to_unlock {}".format(
                        wallet_filename,
                        rv["unlocked_balance"],
                        cb_swap_value,
                        rv["blocks_to_unlock"],
                    )
                )
                raise TemporaryError("Invalid unlocked_balance")

            params = {"address": address_to, "do_not_relay": True, "get_tx_hex": True}
            if self._fee_priority > 0:
                params["priority"] = self._fee_priority

            rv = self.rpc_wallet("sweep_all", params)

            return bytes.fromhex(rv["tx_hash_list"][0]), bytes.fromhex(
                rv["tx_blob_list"][0]
            )

    def createBLockSpendTxEngine(
        self,
        address_to: str,
        kbv: bytes,
        kbs: bytes,
        cb_swap_value: int,
        restore_height: int,
        spend_actual_balance: bool,
    ) -> tuple[bytes, bytes | None]:
        """createBLockSpendTx from the mbsx engine's watch of the lock, with no wallet."""
        from mbsx_engine import EngineError

        engine = self.xmrEngine()
        Kbs = self.getPubkey(kbs)
        key: bytes = self.lockWatchKey(kbv, Kbs)
        try:
            engine.addLockWatch(key, kbv, Kbs, restore_height)
            engine.setLockSpendKey(key, kbs)
            found = self.engineOutputsAtTip(engine, key)
        except EngineError as e:
            raise TemporaryError(
                f"spendBLockTx {self.coin_name()} mbsx engine: {e}"
            ) from e
        if len(found["spends"]) > 0:
            txid: str = found["spends"][0]["txid"]
            self._log.warning(f"spendBLockTx detected spending tx: {txid}.")
            return bytes.fromhex(txid), None

        balance: int = sum(output["amount"] for output in found["outputs"])
        if balance < cb_swap_value:
            self._log.error(
                f"Coin B lock balance {balance}, expected {cb_swap_value}, mbsx engine"
            )
            if not spend_actual_balance:
                raise TemporaryError("Invalid balance")
        if spend_actual_balance and balance != cb_swap_value:
            self._log.warning(
                f"Spending actual balance {balance}, not swap value {cb_swap_value}."
            )
            cb_swap_value = balance

        try:
            engine.startLockSweep(key, address_to, self._fee_priority)
            give_up_at: float = time.time() + LOCK_SWEEP_WAIT_SECONDS
            while (sweep := engine.lockSweep(key))["state"] == "building":
                if time.time() >= give_up_at or self._sc.delay_event.wait(0.5):
                    raise TemporaryError(
                        "spendBLockTx: the mbsx engine is still building the coin B lock spend"
                    )
            if sweep["state"] == "failed":
                engine.dropSweep(key)
                raise TemporaryError(
                    f"spendBLockTx: the mbsx engine's coin B lock spend failed: {sweep['error']}"
                )
            if sweep["state"] != "built":
                raise TemporaryError(
                    f"spendBLockTx: the mbsx engine's coin B lock spend is {sweep['state']}"
                )
            # The engine sweeps only spendable outputs
            if sweep["amount"] + sweep["fee"] < cb_swap_value:
                engine.dropSweep(key)
                self._log.error(
                    "Coin B lock spendable {}, expected {}, mbsx engine".format(
                        sweep["amount"] + sweep["fee"], cb_swap_value
                    )
                )
                raise TemporaryError("Invalid unlocked_balance")
        except EngineError as e:
            raise TemporaryError(
                f"spendBLockTx {self.coin_name()} mbsx engine: {e}"
            ) from e
        return bytes.fromhex(sweep["txid"]), bytes.fromhex(sweep["tx"])

    def dropBLockSpendTx(self, kbv: bytes, kbs: bytes) -> None:
        """Makes the next createBLockSpendTx build a new tx: the engine returns its built one until dropped."""
        if self._engine_config is None:
            return
        from mbsx_engine import EngineError

        try:
            self.xmrEngine().dropSweep(self.lockWatchKey(kbv, self.getPubkey(kbs)))
        except EngineError as e:
            raise TemporaryError(f"{self.coin_name()} mbsx engine: {e}") from e

    def withdrawCoin(
        self, value, addr_to: str, sweepall: bool, estimate_fee: bool = False
    ) -> str:
        with self._mx_wallet:
            self.openWallet(self._wallet_filename)
            self._log.debug(f"Refreshing {self.coin_name()} wallet")
            self.rpc_wallet("refresh")

            if sweepall:
                balance = self.rpc_wallet("get_balance")
                if balance["balance"] != balance["unlocked_balance"]:
                    raise ValueError(
                        "Balance must be fully confirmed to use sweep all."
                    )
                self._log.info(
                    "{} {} sweep_all.".format(
                        self.ticker_str(),
                        "estimate fee" if estimate_fee else "withdraw",
                    )
                )
                self._log.debug(
                    "{} balance: {}".format(self.ticker_str(), balance["balance"])
                )
                params = {
                    "address": addr_to,
                    "do_not_relay": estimate_fee,
                    "subaddr_indices_all": True,
                }
                if self._fee_priority > 0:
                    params["priority"] = self._fee_priority
                rv = self.rpc_wallet("sweep_all", params)
                if estimate_fee:
                    return {
                        "num_txns": len(rv["fee_list"]),
                        "sum_amount": sum(rv["amount_list"]),
                        "sum_fee": sum(rv["fee_list"]),
                        "sum_weight": sum(rv["weight_list"]),
                    }
                return rv["tx_hash_list"][0]

            value_sats: int = self.make_int(value)
            params = {
                "destinations": [{"amount": value_sats, "address": addr_to}],
                "do_not_relay": estimate_fee,
            }
            if self._fee_priority > 0:
                params["priority"] = self._fee_priority
            rv = self.rpc_wallet("transfer", params)
            if estimate_fee:
                return {
                    "num_txns": 1,
                    "sum_amount": rv["amount"],
                    "sum_fee": rv["fee"],
                    "sum_weight": rv["weight"],
                }
            return rv["tx_hash"]

    def estimateFee(self, value: int, addr_to: str, sweepall: bool) -> str:
        return self.withdrawCoin(value, addr_to, sweepall, estimate_fee=True)

    def showLockTransfers(self, kbv, Kbs, restore_height):
        if self._engine_config is not None:
            return self.showLockTransfersEngine(kbv, Kbs)
        with self._mx_wallet:
            try:
                Kbv = self.getPubkey(kbv)
                address_b58 = xmr_util.encode_address(Kbv, Kbs, self._addr_prefix)
                wallet_file = address_b58 + "_spend"
                try:
                    self.openWallet(wallet_file)
                except Exception:
                    wallet_file = address_b58
                    try:
                        self.openWallet(wallet_file)
                    except Exception:
                        self._log.info(
                            f"showLockTransfers trying to create wallet for address {address_b58}."
                        )
                        kbv_le = kbv[::-1]
                        params = {
                            "restore_height": restore_height,
                            "filename": address_b58,
                            "address": address_b58,
                            "viewkey": b2h(kbv_le),
                        }
                        self.createWallet(params)
                        self.openWallet(address_b58)

                self._log.debug(f"Refreshing {self.coin_name()} wallet")
                self.rpc_wallet("refresh")

                rv = self.rpc_wallet(
                    "get_transfers",
                    {"in": True, "out": True, "pending": True, "failed": True},
                )
                rv["filename"] = wallet_file
                return rv
            except Exception as e:
                return {"error": str(e)}

    def showLockTransfersEngine(self, kbv, Kbs) -> dict:
        """The engine's watch of the lock as it stands; a page view never adds one."""
        from mbsx_engine import EngineError

        try:
            return self.xmrEngine().watchOutputs(self.lockWatchKey(kbv, Kbs))
        except (EngineError, TemporaryError) as e:
            return {"error": str(e)}

    def getSpendableBalance(self) -> int:
        return self.getBalances()[0]

    def getBalances(self) -> tuple[int, int]:
        with self._mx_wallet:
            self.openWallet(self._wallet_filename)
            if not self.isChainSynced():
                raise TemporaryError(f"{self.coin_name()} wallet is syncing")

            balance_info = self.rpc_wallet("get_balance")
            return balance_info["unlocked_balance"], balance_info["balance"]

    def findUnusedSwapWalletCaches(self, max_age_days: int) -> list[tuple[str, int]]:
        wallets_dir = os.path.join(
            self._sc.getChainClientSettings(self.coin_type())["datadir"], "wallets"
        )
        cutoff: float = time.time() - max_age_days * 86400
        caches = []
        for entry in os.scandir(wallets_dir):
            address: str = entry.name.removesuffix("_spend")
            if not entry.is_file():
                continue
            if not os.path.isfile(entry.path + ".keys"):
                continue
            try:
                xmr_util.decode_address(address, self._addr_prefix)
            except Exception:
                continue
            file_stat = entry.stat()
            if file_stat.st_mtime > cutoff:
                continue
            caches.append((entry.path, file_stat.st_size))
        return caches

    def pruneSwapWalletCaches(self, max_age_days: int) -> tuple[int, int]:
        num_removed: int = 0
        bytes_removed: int = 0
        with self._mx_wallet:
            self.openWallet(self._wallet_filename)
            for path, size in self.findUnusedSwapWalletCaches(max_age_days):
                try:
                    os.remove(path)
                except OSError as e:
                    self._log.warning(f"Could not remove {path}: {e}")
                    continue
                num_removed += 1
                bytes_removed += size
        self._log.info(
            f"Removed {num_removed} {self.coin_name()} swap wallet caches ({bytes_removed} bytes)"
        )
        return num_removed, bytes_removed

    def changeWalletPassword(
        self, old_password, new_password, check_seed_if_encrypt: bool = True
    ):
        self._log.info(f"changeWalletPassword - {self.ticker()}")
        orig_password = self._wallet_password
        if old_password != "":
            self._wallet_password = old_password
        # A plain engine db takes the first password when the engine next opens with it
        rekey_engine: bool = self._engine_config is not None and old_password != ""
        try:
            if rekey_engine:
                self.xmrEngine().rekey(new_password)
            with self._mx_wallet:
                self.openWallet(self._wallet_filename)
                self.rpc_wallet(
                    "change_wallet_password",
                    {"old_password": old_password, "new_password": new_password},
                )
                # Clear the wallet-opened flag
                self._cached_main_wallet_address = None
        except Exception as e:  # noqa: F841
            if rekey_engine and self._engine is not None:
                from mbsx_engine import EngineError

                try:
                    self._engine.rekey(old_password)
                except EngineError as rekey_e:
                    self._log.error(
                        f"{self.coin_name()} mbsx engine db left on the new password: {rekey_e}"
                    )
            self._wallet_password = orig_password
            raise
        # Setting the first password leaves the wallet locked, as encryptwallet does
        if old_password == "":
            self.lockWallet()
        else:
            self._wallet_password = new_password

    def unlockWallet(
        self,
        password: str,
        check_seed: bool = True,
        encrypt_if_unencrypted: bool = False,
    ) -> None:
        self._log.info("unlockWallet - {}".format(self.ticker()))
        self._wallet_password = password
        if encrypt_if_unencrypted:
            self.encryptIfUnencrypted(password)

        if check_seed and not self._have_checked_seed:
            self._sc.checkWalletSeed(self.coin_type())

    def lockWallet(self) -> None:
        self._log.info("lockWallet - {}".format(self.ticker()))
        with self._mx_wallet:
            self._wallet_password = None
            self._cached_main_wallet_address = None
            self.closeXmrEngine()
            try:
                self.rpc_wallet("close_wallet")
            except Exception as e:
                if "No wallet file" not in str(e):
                    raise

    def encryptIfUnencrypted(self, password: str) -> None:
        with self._mx_wallet:
            self._cached_main_wallet_address = None
            try:
                self.openWallet(self._wallet_filename)
                return
            except Exception as e:
                if "invalid password" not in str(e).lower():
                    self._log.warning(
                        f"Could not open {self.coin_name()} wallet to check its password: {e}"
                    )
                    return
        # Left without a password by a password change that failed partway
        self._log.warning(f"{self.coin_name()} wallet has no password, setting it.")
        self._wallet_password = ""
        try:
            self.changeWalletPassword("", password)
        finally:
            self._wallet_password = password

    def isAddressMine(self, address: str) -> bool:
        try:
            with self._mx_wallet:
                self.openWallet(self._wallet_filename)
                self.rpc_wallet(
                    "get_address_index",
                    {"address": address},
                )
            return True
        except Exception as e:  # noqa: F841
            pass
        return False

    def ensureFunds(self, amount: int) -> None:
        if self.getSpendableBalance() < amount:
            raise ValueError("Balance too low")

    def publishTx(self, tx: bytes) -> None:
        try:
            rv = self.rpc2("send_raw_transaction", {"tx_as_hex": tx.hex()})
        except ValueError as e:
            # callrpc_xmr2's error for a call with no usable reply, which says nothing of the tx
            raise TemporaryError(f"send_raw_transaction: {e}") from e
        status = rv.get("status") if isinstance(rv, dict) else None
        if status is None:
            raise TemporaryError("send_raw_transaction: no status in the reply")
        if status == "BUSY":
            raise TemporaryError("send_raw_transaction: daemon busy")
        if status != "OK":
            # monerod sends a refusal's reasons as flags and leaves the reason text empty
            reasons = [f.replace("_", " ") for f in SEND_RAW_TX_REFUSALS if rv.get(f)]
            raise ValueError(
                f"send_raw_transaction failed: {', '.join(reasons) or rv.get('reason')}"
            )

    def isTxDoubleSpendError(self, err_str: str) -> bool:
        return "double spend" in err_str

    def getTransaction(self, txid: bytes):
        return self.rpc2(
            "get_transactions",
            {
                "txs_hashes": [
                    txid.hex(),
                ]
            },
        )

    def listWalletTransactions(self, count=100, skip=0, include_watchonly=True):
        try:
            with self._mx_wallet:
                self.openWallet(self._wallet_filename)
                rv = self.rpc_wallet(
                    "get_transfers",
                    {"in": True, "out": True, "pending": True, "failed": True},
                )
                transactions = []
                for tx_type in ["in", "out", "pending", "failed"]:
                    if tx_type in rv:
                        for tx in rv[tx_type]:
                            tx["type"] = tx_type
                            transactions.append(tx)
                transactions.sort(key=lambda x: x.get("timestamp", 0), reverse=True)
                return (
                    transactions[skip : skip + count] if count else transactions[skip:]
                )
        except Exception as e:
            self._log.error(f"listWalletTransactions failed: {e}")
            return []

    def validateFeeRate(
        self, fee_rate: int, concept_type: int, force_bypass: bool = False
    ) -> None:
        pass  # Fee rate isn't used
