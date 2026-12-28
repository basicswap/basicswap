# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

from basicswap.interface.btc.btc import BTCInterface
from basicswap.chainparams import Coins


class SHBCInterface(BTCInterface):
    """Shbeeb Coin: a Bitcoin Core 32 fork (SegWit, CSV, CLTV and Taproot active
    from block 1) with a different proof of work. Transactions and scripts are
    unchanged from Bitcoin, so the Bitcoin interface is used as is."""

    @staticmethod
    def coin_type():
        return Coins.SHBC
