# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

from basicswap.util import COIN

params = {
    "name": "navio",
    "ticker": "NAV",
    "rate_ids": {
        "coingecko.com": "nav-coin",
        # "kraken.com": N/A  # not listed on Kraken
        # "kucoin.com": N/A  # not listed on KuCoin
        # "mexc.com": N/A  # not listed on MEXC
        # "coinlore.com": "34",  # zero volume, far off other sources
        "coinpaprika.com": "nav-navcoin",
        # "neroswap.com": N/A  # not listed on neroswap
    },
    "message_magic": "Navcoin Signed Message:\n",
    "blocks_target": 30,
    "decimal_places": 8,
    "has_csv": True,
    "has_segwit": True,
    "has_multiwallet": False,
    "mainnet": {
        "rpcport": 44444,
        "pubkey_address": 0,
        "script_address": 5,
        "key_prefix": 128,
        "hrp": "",
        "blsct_hrp": "nav",
        "bip44": 130,
        "min_amount": 100000,
        "max_amount": 10000000 * COIN,
    },
    "testnet": {
        "name": "testnet7",
        "rpcport": 44445,
        "pubkey_address": 111,
        "script_address": 196,
        "key_prefix": 239,
        "hrp": "",
        "blsct_hrp": "tnv",
        "bip44": 1,
        "min_amount": 100000,
        "max_amount": 10000000 * COIN,
    },
    "regtest": {
        "rpcport": 44446,
        "pubkey_address": 111,
        "script_address": 196,
        "key_prefix": 239,
        "hrp": "",
        "blsct_hrp": "rnv",
        "bip44": 1,
        "min_amount": 100000,
        "max_amount": 10000000 * COIN,
    },
}
