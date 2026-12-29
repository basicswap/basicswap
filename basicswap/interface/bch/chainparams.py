# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

from basicswap.util import COIN

params = {
    "name": "bitcoincash",
    "ticker": "BCH",
    "rate_ids": {
        "coingecko.com": "bitcoin-cash",
        "kraken.com": "BCHUSD",
        "kucoin.com": "BCH-USDT",
        "hyperliquid.xyz": "BCH",
        "mexc.com": "BCHUSDT",
        # "coinlore.com": "2321",  # no per-coin timestamp, used only where CoinPaprika is unreliable
        "coinpaprika.com": "bch-bitcoin-cash",
        "neroswap.com": "BCH",
    },
    "display_name": "Bitcoin Cash",
    "message_magic": "Bitcoin Signed Message:\n",
    "blocks_target": 60 * 10,
    "swap_lock_seconds": 4 * 60 * 60,
    "decimal_places": 8,
    "has_cltv": True,
    "has_csv": True,
    "has_segwit": False,
    "cli_binname": "bitcoin-cli",
    "core_binname": "bitcoind",
    "mainnet": {
        "rpcport": 8332,
        "pubkey_address": 0,
        "script_address": 5,
        "key_prefix": 128,
        "hrp": "bitcoincash",
        "bip44": 0,
        "min_amount": COIN // 1000,  # 0.001
        "max_amount": 10000000 * COIN,
    },
    "testnet": {
        "rpcport": 18332,
        "pubkey_address": 111,
        "script_address": 196,
        "key_prefix": 239,
        "hrp": "bchtest",
        "bip44": 1,
        "min_amount": COIN // 1000,
        "max_amount": 10000000 * COIN,
        "name": "testnet3",
    },
    "regtest": {
        "rpcport": 18443,
        "pubkey_address": 111,
        "script_address": 196,
        "key_prefix": 239,
        "hrp": "bchreg",
        "bip44": 1,
        "min_amount": COIN // 1000,
        "max_amount": 10000000 * COIN,
    },
}
