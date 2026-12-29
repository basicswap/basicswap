# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

from basicswap.util import COIN

params = {
    "name": "bitcoin",
    "ticker": "BTC",
    "rate_ids": {
        "coingecko.com": "bitcoin",
        "kraken.com": "XXBTZUSD",
        "kucoin.com": "BTC-USDT",
        "hyperliquid.xyz": "BTC",
        "mexc.com": "BTCUSDT",
        # "coinlore.com": "90",  # no per-coin timestamp, used only where CoinPaprika is unreliable
        "coinpaprika.com": "btc-bitcoin",
        "neroswap.com": "BTC",
    },
    "message_magic": "Bitcoin Signed Message:\n",
    "blocks_target": 60 * 10,
    "swap_lock_seconds": 4 * 60 * 60,
    "decimal_places": 8,
    "mainnet": {
        "rpcport": 8332,
        "pubkey_address": 0,
        "script_address": 5,
        "key_prefix": 128,
        "hrp": "bc",
        "bip44": 0,
        "min_amount": COIN // 2000,  # 0.0005
        "max_amount": 10000000 * COIN,
        "ext_public_key_prefix": 0x0488B21E,
        "ext_secret_key_prefix": 0x0488ADE4,
        "genesis_hash": "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
    },
    "testnet": {
        "rpcport": 18332,
        "pubkey_address": 111,
        "script_address": 196,
        "key_prefix": 239,
        "hrp": "tb",
        "bip44": 1,
        "min_amount": COIN // 2000,
        "max_amount": 10000000 * COIN,
        "name": "testnet3",
        "ext_public_key_prefix": 0x043587CF,
        "ext_secret_key_prefix": 0x04358394,
        "genesis_hash": "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943",
    },
    "regtest": {
        "rpcport": 18443,
        "pubkey_address": 111,
        "script_address": 196,
        "key_prefix": 239,
        "hrp": "bcrt",
        "bip44": 1,
        "min_amount": 100000,
        "max_amount": 10000000 * COIN,
        "ext_public_key_prefix": 0x043587CF,
        "ext_secret_key_prefix": 0x04358394,
        "genesis_hash": "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
    },
}
