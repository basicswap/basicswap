# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

from basicswap.chainparams import Coins
from basicswap.interface.btc.btc import BTCInterface
from basicswap.interface.bxl.difficulty import EASED_HEIGHT, HeaderRules
from basicswap.interface.electrum_blockchain import HeaderNet

KNOWN_HASHES = {
    2099: "00000000000348a0ecc40272e7ac8dcf8597ae2cd4554232af1ded4e136ed30f",
    8000: "00000000000020975dc46998e31c88ab2433ef846a7bf1f0d6c2eef86298e4eb",
}


class BXLInterface(BTCInterface):
    """Used through an Electrum server: the BXL node has no wallet."""

    @staticmethod
    def coin_type():
        return Coins.BXL

    @staticmethod
    def retargetInterval() -> int | None:
        return None

    def max_money(self) -> int:
        return 210240000 * self.COIN()

    def supportsTaproot(self) -> bool:
        return False

    def _electrumHeaderNet(self) -> HeaderNet:
        # The rules replace the retarget parameters
        return HeaderNet(
            genesis=self.chainparams_network()["genesis_hash"],
            checkpoints=[],
            testnet=self._network != "mainnet",
            max_target=0,
            first_target=0,
            target_timespan=0,
            rules=HeaderRules(
                known_hashes=KNOWN_HASHES,
                eased_height=EASED_HEIGHT if self._network == "mainnet" else None,
            ),
        )
