# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

from basicswap.util import COIN

params = {
    "name": "projectxcl",
    "ticker": "XCL",
    "display_name": "Project Excelsior",
    "rate_ids": {},  # Not traded on any rate source yet
    "message_magic": "Projectxcl Signed Message:\n",
    "blocks_target": 60 * 1,
    "decimal_places": 8,
    "mainnet": {
        "rpcport": 9332,
        "pubkey_address": 75,
        "script_address": 28,
        "script_address2": 50,
        "key_prefix": 176,
        "hrp": "xcl",
        "bip44": 9332,  # SLIP-0044
        "min_amount": COIN // 100,  # 0.01
        "max_amount": 10000000 * COIN,
        "ext_public_key_prefix": 0x0488B21E,
        "ext_secret_key_prefix": 0x0488ADE4,
        "genesis_hash": "94e01e42b72f879cb8db253ce2d74b749c338e73e428aff2bf6dd75db6ddf316",
    },
    "testnet": {
        "rpcport": 19332,
        "pubkey_address": 137,
        "script_address": 87,
        "script_address2": 58,
        "key_prefix": 239,
        "hrp": "txcl",
        "bip44": 1,
        "min_amount": COIN // 100,
        "max_amount": 10000000 * COIN,
        "name": "testnet4",
        "ext_public_key_prefix": 0x043587CF,
        "ext_secret_key_prefix": 0x04358394,
        "genesis_hash": "94e01e42b72f879cb8db253ce2d74b749c338e73e428aff2bf6dd75db6ddf316",
    },
    "regtest": {
        "rpcport": 19443,
        "pubkey_address": 111,
        "script_address": 196,
        "script_address2": 58,
        "key_prefix": 239,
        "hrp": "rxcl",
        "bip44": 1,
        "min_amount": 100000,
        "max_amount": 10000000 * COIN,
        "ext_public_key_prefix": 0x043587CF,
        "ext_secret_key_prefix": 0x04358394,
        "genesis_hash": "565d4e308034dcb99c5288d3b8ae667fa064922339820c078273808ae66c2e8f",  # XCL Core >= 0.21.7.3
    },
}
