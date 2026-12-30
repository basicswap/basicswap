# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Veylorah (VEY).

Veylorah runs FCMP++ with Carrot addressing from fork version 17. The coin b
lock works unchanged on it: a wallet restored with generate_from_keys from a
spend key and a view key keeps the legacy key hierarchy, Carrot pays its
address with ordinary outputs, a view-only wallet finds them and a wallet with
the summed spend key spends them in an FCMP++ transaction.

From fork version 19 the chain also carries post-quantum payments in a pool of
their own. Swaps never use that pool. A withdrawal from it pays an ordinary
output that wallets find like any other, but it is refused as a coin b lock:
the protocol's lock is the locking party's own transfer, and the daemon's
JSON decoding of a withdrawal shows no inputs or outputs.
"""

import json

from basicswap.chainparams import Coins
from basicswap.interface.vey.chainparams import VEY_COIN
from basicswap.interface.xmr.xmr import FeeOutputsError, XMRInterface
from basicswap.util import TemporaryError

# Transaction version of a post-quantum payment or withdrawal (src/pq/pq_config.h)
VEY_PQ_TX_VERSION = 3


class VEYInterface(XMRInterface):

    @staticmethod
    def coin_type():
        return Coins.VEY

    @staticmethod
    def ticker_str() -> int:
        return Coins.VEY.name

    @staticmethod
    def COIN():
        return VEY_COIN

    @staticmethod
    def exp() -> int:
        return 12

    @staticmethod
    def depth_spendable() -> int:
        # CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE
        return 10

    @staticmethod
    def max_tx_inputs() -> int:
        # FCMP_PLUS_PLUS_MAX_INPUTS
        return 128

    @staticmethod
    def est_lock_tx_vsize() -> int:
        # FCMP++ transaction, one input and two outputs: about 5200 bytes,
        # a second input adds to the membership proof.
        return 8000

    @staticmethod
    def xmr_swap_b_lock_spend_tx_vsize() -> int:
        # FCMP++ sweep of the one lock output: 4570 to 5211 bytes
        return 5300

    def getTxVersion(self, txid: bytes) -> int | None:
        """Version of tx txid as the daemon decodes it, None if unknown."""
        try:
            rv = self.rpc2(
                "get_transactions",
                {"txs_hashes": [txid.hex()], "decode_as_json": True},
            )
        except ValueError as e:
            raise TemporaryError(f"Could not ask for tx {txid.hex()}: {e}")
        txs = rv.get("txs", [])
        if len(txs) != 1 or not txs[0].get("as_json"):
            return None
        return json.loads(txs[0]["as_json"]).get("version")

    def isLockTransferAccepted(self, transfer: dict) -> bool:
        version = self.getTxVersion(bytes.fromhex(transfer["tx_hash"]))
        if version == VEY_PQ_TX_VERSION:
            self._log.warning(
                "Coin b lock txn {} is a post-quantum pool withdrawal, ignored.".format(
                    transfer["tx_hash"]
                )
            )
            return False
        return True

    def txFeeOutputIndexes(self, txid: bytes, fee_outputs) -> list[int]:
        # Carrot outputs can't be found with the pre-Carrot derivation
        # util_xmr.owned_outputs implements.
        if len(fee_outputs) > 0:
            raise FeeOutputsError(
                f"{self.coin_name()} can't check fee outputs of Carrot transactions"
            )
        return []
