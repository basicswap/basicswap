# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

from basicswap.chainparams import Coins
from basicswap.interface.tec.chainparams import TEC_COIN
from basicswap.interface.xmr.xmr import XMRInterface


class TECInterface(XMRInterface):

    @staticmethod
    def coin_type():
        return Coins.TEC

    @staticmethod
    def ticker_str() -> int:
        return Coins.TEC.name

    @staticmethod
    def COIN():
        return TEC_COIN

    @staticmethod
    def exp() -> int:
        return 11

    @staticmethod
    def depth_spendable() -> int:
        # Monero uses 10 blocks (20 minutes at a 120s target). At TEC's 30s
        # target 10 blocks is 5 minutes, which is too shallow for a chain with
        # a few miners, so require 20 blocks: 10 minutes at target, and twice
        # the depth against a reorganise. Keep in step with blocks_confirmed
        # in core.py.
        return 20

    @staticmethod
    def max_tx_inputs() -> int:
        return 100
