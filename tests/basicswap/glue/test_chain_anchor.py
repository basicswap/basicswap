# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import unittest

from basicswap.glue.server import CHAIN_ANCHOR_OFFSET, chainAnchorHeight
from basicswap.interface.btc.btc import BTCInterface
from basicswap.interface.ltc.ltc import LTCInterface
from basicswap.interface.part.part import PARTInterface


class TestChainAnchor(unittest.TestCase):

    def test_anchor_starts_the_last_full_period(self):
        for ci in (BTCInterface, LTCInterface):
            for chain in ("mainnet", "testnet"):
                interval = ci.retargetInterval()
                self.assertEqual(chainAnchorHeight(interval, chain, 968177), 967680)
                self.assertEqual(chainAnchorHeight(interval, chain, 967691), 967680)
                self.assertEqual(chainAnchorHeight(interval, chain, 967690), 965664)

    def test_anchor_leaves_a_median_time_window(self):
        for tip_height in range(967680, 967680 + 2 * 2016, 7):
            anchor_height = chainAnchorHeight(2016, "mainnet", tip_height)
            self.assertEqual(anchor_height % 2016, 0)
            self.assertGreaterEqual(tip_height - anchor_height, CHAIN_ANCHOR_OFFSET)
            self.assertLess(tip_height - anchor_height, CHAIN_ANCHOR_OFFSET + 2016)

    def test_other_coins_and_regtest_keep_the_offset(self):
        self.assertIsNone(PARTInterface.retargetInterval())
        self.assertEqual(chainAnchorHeight(None, "mainnet", 5000), 4989)
        self.assertEqual(chainAnchorHeight(2016, "regtest", 5000), 4989)
        self.assertEqual(chainAnchorHeight(2016, "regtest", 5), 0)


if __name__ == "__main__":
    unittest.main()
