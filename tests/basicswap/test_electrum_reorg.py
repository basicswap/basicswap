# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import logging
import unittest
from types import SimpleNamespace

from basicswap.interface.btc.btc import BTCInterface


class TestElectrumReorg(unittest.TestCase):
    def test_moved_tx_found_again(self):
        """A lock tx cached at height 182 was mined again at 185 after a reorg."""
        txid = "11" * 32
        addr = "addr"
        moved = {"txid": txid, "height": 185}
        cached = {}
        ci = BTCInterface.__new__(BTCInterface)
        ci._log = logging.getLogger("test_electrum_reorg")
        ci._bid_watch = []
        backend = SimpleNamespace(
            getTransaction=lambda txid: {"txid": txid, "height": 185},
            getAddressHistory=lambda addr: [moved],
        )
        wm = SimpleNamespace(
            getCachedTxConfirmations=lambda coin, txid: (1, 182),
            cacheTxConfirmations=lambda coin, txid, confirmations, height: cached.update(
                {txid: height}
            ),
        )
        ci.getBackend = lambda: backend
        ci.getWalletManager = lambda: wm
        ci.getChainHeight = lambda: 187
        ci.importWatchOnlyAddress = lambda *args: None
        ci._verifyTxMerkleElectrum = lambda b, txid, height: (
            True if height == 185 else None
        )
        rv = ci._getLockTxHeightElectrum(bytes.fromhex(txid), addr, 1, 0)
        self.assertEqual((rv["height"], rv["depth"]), (185, 3))
        self.assertEqual(cached, {txid: 185})


if __name__ == "__main__":
    unittest.main()
