# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

from basicswap.interface.btc.btc import BTCInterface
from basicswap.chainparams import Coins


class XCLInterface(BTCInterface):
    """Project Excelsior (XCL), a Litecoin Core 0.21 based scrypt coin.

    MWEB never activates on XCL (mainnet or regtest), so transactions are plain
    segwit transactions and the BTC interface is used as is.
    """

    @staticmethod
    def coin_type():
        return Coins.XCL

    def supportsTaproot(self) -> bool:
        return False
