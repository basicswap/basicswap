# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

from basicswap.util import COIN

params = {
    "name": "dash",
    "ticker": "DASH",
    "rate_ids": {
        "coingecko.com": "dash",
        "kraken.com": "DASHUSD",
        "kucoin.com": "DASH-USDT",
        "hyperliquid.xyz": "DASH",
        # "mexc.com": "DASHUSDT",  # delisted 2026-11-13
        # "coinlore.com": "8",  # no per-coin timestamp, used only where CoinPaprika is unreliable
        "coinpaprika.com": "dash-dash",
        # "neroswap.com": N/A  # not listed on neroswap
    },
    "message_magic": "DarkCoin Signed Message:\n",
    "blocks_target": 150,
    "decimal_places": 8,
    "has_csv": True,
    "has_segwit": False,
    "mainnet": {
        "rpcport": 9998,
        "pubkey_address": 76,
        "script_address": 16,
        "key_prefix": 204,
        "hrp": "",
        "bip44": 5,
        "min_amount": COIN // 100,  # 0.01
        "max_amount": 10000000 * COIN,
    },
    "testnet": {
        "rpcport": 19998,
        "pubkey_address": 140,
        "script_address": 19,
        "key_prefix": 239,
        "hrp": "",
        "bip44": 1,
        "min_amount": COIN // 100,
        "max_amount": 10000000 * COIN,
    },
    "regtest": {
        "rpcport": 18332,
        "pubkey_address": 140,
        "script_address": 19,
        "key_prefix": 239,
        "hrp": "",
        "bip44": 1,
        "min_amount": COIN // 100,
        "max_amount": 10000000 * COIN,
    },
}
