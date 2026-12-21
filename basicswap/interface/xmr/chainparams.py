# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.


XMR_COIN = 10**12


params = {
    "name": "monero",
    "ticker": "XMR",
    "rate_ids": {
        "coingecko.com": "monero",
        "kraken.com": "XXMRZUSD",
        # "kucoin.com": "XMR-USDT",  # delisted
        "hyperliquid.xyz": "XMR",
        # "mexc.com": "XMRUSDT",  # delisted 2026-11-13
        # "coinlore.com": "28",  # no per-coin timestamp, used only where CoinPaprika is unreliable
        "coinpaprika.com": "xmr-monero",
        "neroswap.com": "XMR",
    },
    "client": "xmr",
    "blocks_target": 60 * 2,
    "decimal_places": 12,
    "mainnet": {
        "rpcport": 18081,
        "walletrpcport": 18082,
        "min_amount": XMR_COIN // 1000,  # 0.001
        "max_amount": 10000000 * XMR_COIN,
        "address_prefix": 18,
        "subaddress_prefix": 42,
    },
    "testnet": {
        "rpcport": 28081,
        "walletrpcport": 28082,
        "min_amount": XMR_COIN // 1000,
        "max_amount": 10000000 * XMR_COIN,
        "address_prefix": 53,
        "subaddress_prefix": 63,
    },
    "regtest": {
        "rpcport": 18081,
        "walletrpcport": 18082,
        "min_amount": XMR_COIN // 1000,
        "max_amount": 10000000 * XMR_COIN,
        "address_prefix": 18,
        "subaddress_prefix": 42,
    },
}
