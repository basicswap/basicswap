# -*- coding: utf-8 -*-

# Copyright (c) 2024 tecnovert
# Copyright (c) 2025-2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import socks
import threading

from enum import IntEnum
from math import ceil

from basicswap.basicswap_util import (
    getVoutByAddress,
    getVoutByScriptPubKey,
    TxLockTypes,
)
from basicswap.chainparams import (
    chainparams,
    Coins,
)
from basicswap.config import DEFAULT_ALTRUISTIC
from basicswap.script import OpCodes
from basicswap.util import (
    ensure,
    i2b,
    b2i,
    make_int,
    format_amount,
    TemporaryError,
)
from basicswap.util.crypto import (
    hash160,
)
from basicswap.util.ecc import (
    ep,
    getSecretInt,
)
from coincurve.dleag import verify_secp256k1_point
from coincurve.keys import (
    PrivateKey,
    PublicKey,
)


class Curves(IntEnum):
    secp256k1 = 1
    ed25519 = 2


class HTLCInterface:
    """What a secret hash swap needs from a coin. The defaults are for coins with
    Bitcoin's script, 20 byte key hashes and ECDSA signatures."""

    _htlc_op_hash: int = OpCodes.OP_SHA256

    def buildHTLCScript(
        self,
        lock_value: int,
        secret_hash: bytes,
        pkh_redeem: bytes,
        pkh_refund: bytes,
        op_lock: int = OpCodes.OP_CHECKSEQUENCEVERIFY,
    ) -> bytearray:
        from basicswap.protocols.atomic_swap_1 import buildContractScript

        return buildContractScript(
            lock_value,
            secret_hash,
            pkh_redeem,
            pkh_refund,
            op_lock,
            op_hash=self._htlc_op_hash,
        )

    def verifyHTLCScript(self, script: bytes, lock_type: int) -> tuple:
        """Returns valid, secret_hash, pkh_redeem, lock_value, pkh_refund."""
        from basicswap.protocols.atomic_swap_1 import verifyContractScript

        op_lock = (
            OpCodes.OP_CHECKSEQUENCEVERIFY
            if lock_type < TxLockTypes.ABS_LOCK_BLOCKS
            else OpCodes.OP_CHECKLOCKTIMEVERIFY
        )
        return verifyContractScript(script, op_lock=op_lock, op_hash=self._htlc_op_hash)

    def extractHTLCSecretHash(self, script: bytes) -> bytes:
        from basicswap.protocols.atomic_swap_1 import extractScriptSecretHash

        return extractScriptSecretHash(script)

    def extractHTLCLockValue(self, script: bytes) -> int:
        from basicswap.protocols.atomic_swap_1 import extractScriptLockValue

        return extractScriptLockValue(script)

    def maxHTLCScriptLength(self) -> int:
        return 99

    def keyHashLength(self) -> int:
        return 20

    def getContractKeyHash(self, privkey: bytes) -> bytes:
        return self.pkh(self.getPubkey(privkey))

    def getHTLCPrevout(self, tx_hex: str, script: bytes) -> dict:
        """The output of tx_hex locked to script, as createrawtransaction names it."""
        # TODO: Sign in bsx for all coins
        txjs = self._sc.callcoinrpc(Coins.PART, "decoderawtransaction", [tx_hex])
        if self.using_segwit():
            vout = getVoutByScriptPubKey(txjs, self.getScriptDest(script).hex())
        else:
            vout = getVoutByAddress(txjs, self._sc.ci(Coins.PART).encode_p2sh(script))

        return {
            "txid": txjs["txid"],
            "vout": vout,
            "scriptPubKey": txjs["vout"][vout]["scriptPubKey"]["hex"],
            "redeemScript": script.hex(),
            "amount": txjs["vout"][vout]["value"],
        }

    def signHTLCSpend(
        self, tx_bytes: bytes, prevout: dict, privkey: bytes, secret: bytes = None
    ) -> bytes:
        """Signs a redeem when secret is set, else a refund."""
        options = {}
        if self.using_segwit():
            options["force_segwit"] = True
        privkey_wif = self._sc.ci(Coins.PART).encodeKey(privkey)
        return bytes.fromhex(
            self._sc.callcoinrpc(
                Coins.PART,
                "createsignaturewithkey",
                [tx_bytes.hex(), prevout, privkey_wif, "ALL", options],
            )
        )

    def useHTLCWitness(self) -> bool:
        return self.using_segwit()

    def setHTLCWitness(
        self,
        tx_bytes: bytes,
        signature: bytes,
        pubkey: bytes,
        script: bytes,
        secret: bytes = None,
    ) -> bytes:
        if self.useHTLCWitness():
            if secret is None:
                branch = [b""]
            else:
                # Converted to OP_1 in Decred push_script_data
                branch = [secret, bytes((1,))]
            return self.setTxSignature(tx_bytes, [signature, pubkey, *branch, script])

        script_sig = len(signature).to_bytes(1, "big") + signature
        script_sig += (33).to_bytes(1, "big") + pubkey
        if secret is None:
            script_sig += (OpCodes.OP_0).to_bytes(1, "big")
        else:
            script_sig += (32).to_bytes(1, "big") + secret
            script_sig += (OpCodes.OP_1).to_bytes(1, "big")
        script_sig += (
            (OpCodes.OP_PUSHDATA1).to_bytes(1, "big")
            + len(script).to_bytes(1, "big")
            + script
        )
        return self.setTxScriptSig(tx_bytes, 0, script_sig)

    def verifyHTLCSpend(self, tx_bytes: bytes, prevout: dict) -> bool:
        ro = self._sc.callcoinrpc(
            Coins.PART, "verifyrawtransaction", [tx_bytes.hex(), [prevout]]
        )
        return self.isHTLCSpendValid(ro)

    @staticmethod
    def isHTLCSpendValid(ro: dict) -> bool:
        ensure(ro["inputs_valid"] is True, "inputs_valid is false")
        # outputs_valid will be false if not a Particl txn
        # ensure(ro['complete'] is True, 'complete is false')
        ensure(ro["validscripts"] == 1, "validscripts != 1")
        return True

    def findWaitingSecret(
        self, txid: bytes, vout: int, secret_hash: bytes
    ) -> dict | None:
        """The decoded unconfirmed tx that spends txid:vout and shows the preimage of
        secret_hash, None if there is none or the coin does not look for one."""
        return None

    def waitForRefundDepth(self) -> bool:
        """If the participate tx is watched until this node's refund of it has
        blocks_confirmed confirmations, and not only until it is in a block."""
        return False

    def minRate(self) -> int:
        """Least rate of a bid on an offer that sells this coin."""
        return 1


class CoinInterface(HTLCInterface):
    _max_mtp_cache_entries: int = 1000

    @staticmethod
    def retargetInterval() -> int | None:
        return None

    @staticmethod
    def confirmations(chain_height: int, tx_height: int) -> int:
        """How deep a tx mined at tx_height is, by getChainHeight's chain_height."""
        return chain_height - tx_height + 1

    @staticmethod
    def watch_blocks_for_scripts() -> bool:
        return False

    def watchLockTxB(self, kbv, Kbs, restore_height: int) -> None:
        """Starts looking for a lock tx b ahead of findTxB, where the coin can."""

    @staticmethod
    def getVoutValue(vout) -> int:
        return vout.nValue

    @staticmethod
    def setVoutValue(vout, value) -> None:
        vout.nValue = value

    @staticmethod
    def getVoutScriptPubKey(vout) -> bytes:
        return vout.scriptPubKey

    @staticmethod
    def setVoutScriptPubKey(vout, script: bytes) -> None:
        vout.scriptPubKey = script

    @staticmethod
    def setTxLockTime(tx, locktime: int) -> None:
        tx.nLockTime = locktime

    def __init__(self, network, **kwargs):
        self.setDefaults()
        self._network = network
        # Keyed by height, the median time past of a block only changes in a reorg
        self._mtp_at_height_cache = {}
        self._mx_wallet = threading.Lock()
        coin_settings = kwargs.get("coin_settings", {})
        swap_client = kwargs.get("swap_client")
        base_altruistic = (
            swap_client.getBaseAltruistic() if swap_client else DEFAULT_ALTRUISTIC
        )
        self._altruistic = coin_settings.get("altruistic", base_altruistic)
        self._min_amount_setting = coin_settings.get("min_amount")
        self._core_version = None  # Set in getDaemonVersion()

    def interface_type(self) -> int:
        # coin_type() returns the base coin type, interface_type() returns the coin+balance type.
        return self.coin_type()

    def max_batched_lock_outputs(self):
        # Max swap lock outputs payable in one publishBLockTxs tx; None means unbounded.
        return None

    def fundBLockTx(
        self,
        Kbs: bytes,
        output_amount: int,
        feerate: int,
        bid_id: bytes = None,
        cursor=None,
    ) -> tuple[bytes, int] | None:
        """The signed, unpublished lock tx and its lock output, None when the
        wallet builds and sends it in one call (publishBLockTx)."""
        return None

    def fundBLockTxs(
        self, locks, feerate: int, bid_id: bytes = None, cursor=None
    ) -> bytes | None:
        """The signed, unpublished tx paying every lock, None when the wallet
        builds and sends it in one call (publishBLockTxs)."""
        return None

    def getSpendableOutputs(self):
        # Trusted, unlocked outputs, or None when the coin cannot preselect inputs.
        return None

    @staticmethod
    def est_tx_input_vsize() -> int:
        return 0

    @staticmethod
    def feeForVSize(fee_rate: int, vsize: int) -> int:
        return ceil(fee_rate * vsize / 1000)

    def getSplitTxFees(self) -> tuple[int, int, int]:
        return 0, 0, 0

    def setDefaults(self):
        self._unknown_wallet_seed = True
        self._restore_height = None

    def make_int(self, amount_in: int, r: int = 0) -> int:
        return make_int(amount_in, self.exp(), r=r)

    def format_amount(self, amount_in, conv_int=False, r=0):
        amount_int = make_int(amount_in, self.exp(), r=r) if conv_int else amount_in
        return format_amount(amount_int, self.exp())

    def max_money(self) -> int:
        return 21000000 * self.COIN()

    def money_range(self, sats: int) -> bool:
        return sats >= 0 and sats <= self.max_money()

    def coin_name(self) -> str:
        coin_chainparams = chainparams[self.coin_type()]
        if "display_name" in coin_chainparams:
            return coin_chainparams["display_name"]
        return coin_chainparams["name"].capitalize()

    def ticker(self) -> str:
        ticker = chainparams[self.coin_type()]["ticker"]
        if self._network == "testnet":
            ticker = "t" + ticker
        elif self._network == "regtest":
            ticker = "rt" + ticker
        return ticker

    def getExchangeTicker(self, exchange_name: str) -> str:
        return chainparams[self.coin_type()]["ticker"]

    def getExchangeName(self, exchange_name: str) -> str:
        return chainparams[self.coin_type()]["name"]

    def ticker_mainnet(self) -> str:
        ticker = chainparams[self.coin_type()]["ticker"]
        return ticker

    def display_ticker(self) -> str:
        return chainparams[self.coin_type()].get(
            "display_ticker", self.ticker_mainnet()
        )

    def min_amount(self) -> int:
        if self._min_amount_setting is not None:
            return self.make_int(self._min_amount_setting)
        return chainparams[self.coin_type()][self._network]["min_amount"]

    def max_amount(self) -> int:
        return chainparams[self.coin_type()][self._network]["max_amount"]

    @staticmethod
    def feeOutputsNeedViewKey() -> bool:
        """Whether a fee output in this coin is found only with its address's view key."""
        return False

    def checkFeeDest(self, address: str, view_key: str) -> bytes:
        """The output script a fee paid to address has; raises for an address
        fee outputs can't pay, or a view_key the coin doesn't take."""
        ensure(view_key == "", "takes no view_key")
        return self.getFeeDestForAddress(address)

    def dust_amount(self) -> int:
        return 1000

    def setWalletSeedWarning(self, value: bool) -> None:
        self._unknown_wallet_seed = value

    def setWalletRestoreHeight(self, value: int) -> None:
        self._restore_height = value

    def knownWalletSeed(self) -> bool:
        return not self._unknown_wallet_seed

    def seenTxB(self, kbv, Kbs, cb_swap_value: int, restore_height: int) -> bool:
        # findTxB finds the lock in the pool, or once mined for coins that watch blocks
        return False

    def chainparams(self):
        return chainparams[self.coin_type()]

    def chainparams_network(self):
        return chainparams[self.coin_type()][self._network]

    def has_segwit(self) -> bool:
        return chainparams[self.coin_type()].get("has_segwit", True)

    def use_p2shp2wsh(self) -> bool:
        # p2sh-p2wsh
        return False

    def is_transient_error(self, ex) -> bool:
        if isinstance(ex, TemporaryError):
            return True
        if isinstance(ex, socks.ProxyError):
            return True
        str_error: str = str(ex).lower()
        if "not enough unlocked money" in str_error:
            return True
        if "no unlocked balance" in str_error:
            return True
        if "tx not possible" in str_error:
            return True
        if "transaction was rejected by daemon" in str_error:
            return True
        if "invalid unlocked_balance" in str_error:
            return True
        if "daemon is busy" in str_error:
            return True
        if "timed out" in str_error:
            return True
        if "request-sent" in str_error:
            return True
        return False

    def setConfTarget(self, new_conf_target: int) -> None:
        ensure(
            new_conf_target >= 1 and new_conf_target < 33, "Invalid conf_target value"
        )
        self._conf_target = new_conf_target

    def getConfTarget(self) -> int:
        return self._conf_target

    def walletRestoreHeight(self) -> int:
        return self._restore_height

    def get_connection_type(self):
        return self._connection_type

    def using_segwit(self) -> bool:
        # Using btc native segwit
        return self._use_segwit

    def use_tx_vsize(self) -> bool:
        return self._use_segwit

    def getLockTxSwapOutputValue(self, bid, xmr_swap) -> int:
        return bid.amount

    def getLockRefundTxSwapOutputValue(self, bid, xmr_swap) -> int:
        return xmr_swap.a_swap_refund_value

    def getLockRefundTxSwapOutput(self, xmr_swap) -> int:
        # Only one prevout exists
        return 0

    def checkWallets(self) -> int:
        return 1

    def altruistic(self) -> bool:
        return self._altruistic

    def walletCanFundLock(
        self, value: int, feerate: int, lock_script: bytes | None = None, fee_outputs=()
    ) -> bool:
        # Without a funding dry run, the balance against a one input lock tx
        fee: int = self.feeForVSize(feerate, self.est_lock_tx_vsize())
        fees: int = sum(fee_out.nValue for fee_out in fee_outputs)
        return self.getSpendableBalance() >= value + fees + fee

    def canSendMercyTx(self) -> bool:
        # Whether a standalone mercy tx spending the swipe's payout can be built.
        # A coin that can't must not fall back to putting the keyshare on the
        # swipe, that publishes it while the swipe can still be replaced.
        return False

    def swipePaysKey(self) -> bool:
        # Whether the swipe pays the swap's KA_SWIPE key.  Where it pays a wallet
        # address instead, the wallet signs the mercy tx.
        return True

    def mercySpendImportsKey(self) -> bool:
        # Whether prepareMercySpend leaves the wallet able to spend the swipe
        # payout on its own.  Where it does not, the payout is only recoverable
        # by a tx signed with the key here.
        return False

    def prepareMercySpend(self, key: bytes, rescan_from: int) -> None:
        # Called before building the mercy tx, for coins that can only spend the
        # swipe payout through the wallet.  Nothing to do where the mercy tx is
        # signed with the key directly.
        pass

    def getMercyWatchVouts(self, swipe_txid_hex: str, swipe_tx=None) -> list[int]:
        # Which outputs of the swipe a mercy tx could spend.  The leader has to
        # watch each one, it can't tell which the swiper will use.
        return [0]

    def getMercyPrevout(self, swipe_txid_hex: str, swipe_tx=None) -> int:
        # The swiper's side of getMercyWatchVouts: the one output the mercy tx
        # spends, and which must stay locked until it is sent.
        return 0

    def lockOutput(self, txid_hex: str, vout: int, bid_id=None, cursor=None) -> None:
        # Keep an output out of coin selection.  Locks are not durable, callers
        # must re-assert them for as long as the output must stay unspent.
        self._log.debug(f"lockOutput not implemented for {self.coin_name()}")

    def unlockOutput(self, txid_hex: str, vout: int, cursor=None) -> None:
        pass

    def getRedeemFeeRate(self):
        """Rate per kB a redeem will pay, when the offer's committed rate does
        not size it. None leaves the caller on the committed rate."""
        return None


class AdaptorSigInterface:
    def getP2WPKHDummyWitness(self, verifying: bool = True) -> list[bytes]:
        # 72 bytes overestimates by 1. Core uses 71-byte low-R signatures
        return [bytes(71 if verifying else 72), bytes(33)]

    def getScriptLockTxDummyWitness(self, script: bytes) -> list[bytes]:
        return [b"", bytes(72), bytes(72), bytes(len(script))]

    def getScriptLockRefundSpendTxDummyWitness(self, script: bytes) -> list[bytes]:
        return [b"", bytes(72), bytes(72), bytes((1,)), bytes(len(script))]

    def getScriptLockRefundSwipeTxDummyWitness(self, script: bytes) -> list[bytes]:
        return [bytes(72), b"", bytes(len(script))]

    def getLockRefundTxFee(self, locked_coin: int, tx_lock_refund_bytes: bytes) -> int:
        # The lock refund tx spends the lock tx output to its own single output
        tx_lock_refund = self.loadTx(tx_lock_refund_bytes)
        ensure(len(tx_lock_refund.vout) == 1, "Lock refund tx doesn't have one output")
        fee_paid: int = locked_coin - self.getVoutValue(tx_lock_refund.vout[0])
        ensure(fee_paid > 0, "Zero or negative lock refund tx fee")
        return fee_paid

    def getLockRefundVout(self, lock_refund_tx_data: bytes, vbkv: bytes) -> int:
        return 0

    def haveSignedLockRefundTx(self, xmr_swap) -> bool:
        if xmr_swap.a_lock_refund_tx is None:
            return False
        if (
            xmr_swap.al_lock_refund_tx_sig is None
            or xmr_swap.af_lock_refund_tx_sig is None
        ):
            return False

        return (
            len(xmr_swap.al_lock_refund_tx_sig) > 0
            and len(xmr_swap.af_lock_refund_tx_sig) > 0
        )


class Secp256k1Interface(CoinInterface, AdaptorSigInterface):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)

    @staticmethod
    def curve_type():
        return Curves.secp256k1

    def getNewRandomKey(self) -> bytes:
        return i2b(getSecretInt())

    def getPubkey(self, privkey: bytes) -> bytes:
        return PublicKey.from_secret(privkey).format()

    def pkh(self, pubkey: bytes) -> bytes:
        return hash160(pubkey)

    def verifyKey(self, k: bytes) -> bool:
        i = b2i(k)
        return i < ep.o and i > 0

    def verifyPubkey(self, pubkey_bytes: bytes) -> bool:
        return verify_secp256k1_point(pubkey_bytes)

    def isValidAddressHash(self, address_hash: bytes) -> bool:
        if len(address_hash) == 20:
            return True

    def decodeSwapDest(self, address: str) -> bytes:
        return self.decodeAddress(address)

    def bumpTxCPFP(
        self, tx: bytes, urgent: bool = False, agreed_rate: int | None = None
    ) -> tuple | None:
        return None

    def getMedianTimePastAtHeight(self, height: int) -> int | None:
        # BIP68 measures time based relative locks from the median time past of the
        # block before the one containing the output being spent, not its header time
        if height < 0:
            return None
        cached = self._mtp_at_height_cache.get(height, None)
        if cached is not None:
            return cached
        mtp = self._getMedianTimePastAtHeight(height)
        if mtp is not None:
            if len(self._mtp_at_height_cache) >= self._max_mtp_cache_entries:
                self._mtp_at_height_cache.pop(next(iter(self._mtp_at_height_cache)))
            self._mtp_at_height_cache[height] = mtp
        return mtp

    def _getMedianTimePastAtHeight(self, height: int) -> int | None:
        try:
            return self.getBlockHeaderFromHeight(height)["mediantime"]
        except Exception as e:
            self._log.warning(f"getMedianTimePastAtHeight failed: {e}")
            return None

    def csvLockRemaining(
        self,
        lock_type: int,
        encoded_sequence: int,
        parent_block_height: int | None,
        parent_block_time: int | None,
        chain_height: int | None = None,
        chain_mtp: int | None = None,
        coin_mtp: int | None = None,
    ) -> int | None:
        # Blocks or seconds until the lock matures, None if it can't be determined
        if parent_block_height is None or parent_block_height < 1:
            return None
        lock_value: int = self.decodeSequence(encoded_sequence)
        if lock_type == TxLockTypes.SEQUENCE_LOCK_BLOCKS:
            if chain_height is None:
                chain_height = self.getChainHeight()
            if chain_height is None:
                return None
            return (parent_block_height + lock_value) - (chain_height + 1)
        if lock_type == TxLockTypes.SEQUENCE_LOCK_TIME:
            if parent_block_time is None or parent_block_time < 1:
                return None
            if coin_mtp is None:
                coin_mtp = self.getMedianTimePastAtHeight(
                    max(parent_block_height - 1, 0)
                )
            if coin_mtp is None:
                return None
            if chain_mtp is None:
                chain_mtp = self.getChainMedianTime()
            if chain_mtp is None:
                return None
            return (coin_mtp + lock_value) - chain_mtp
        raise ValueError(f"Unknown lock type {lock_type}")

    def verifySig(self, pubkey: bytes, signed_hash: bytes, sig: bytes) -> bool:
        pubkey = PublicKey(pubkey)
        return pubkey.verify(sig, signed_hash, hasher=None)

    def sumKeys(self, ka: bytes, kb: bytes) -> bytes:
        return PrivateKey(ka).add(kb).secret

    def sumPubkeys(self, Ka: bytes, Kb: bytes) -> bytes:
        return PublicKey.combine_keys([PublicKey(Ka), PublicKey(Kb)]).format()
