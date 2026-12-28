# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

from basicswap.util import COIN

# https://github.com/shbeebsloan-cyber/shbeeb-chain/blob/main/src/kernel/chainparams.cpp
params = {
    "name": "shbeeb",
    "ticker": "SHBC",
    "rate_ids": {},  # not yet listed on any price source
    "message_magic": "Bitcoin Signed Message:\n",
    "blocks_target": 60 * 2,
    "decimal_places": 8,
    "mainnet": {
        "rpcport": 9732,
        "pubkey_address": 63,
        "script_address": 125,
        "key_prefix": 191,
        "hrp": "shb",
        "bip44": 9733,
        "min_amount": 100000,
        "max_amount": 10000000 * COIN,
        "ext_public_key_prefix": 0x0488B21E,
        "ext_secret_key_prefix": 0x0488ADE4,
    },
    "testnet": {
        "rpcport": 19732,
        "pubkey_address": 111,
        "script_address": 196,
        "key_prefix": 239,
        "hrp": "tshb",
        "bip44": 1,
        "min_amount": 100000,
        "max_amount": 10000000 * COIN,
        "name": "testnet4",
        "ext_public_key_prefix": 0x043587CF,
        "ext_secret_key_prefix": 0x04358394,
    },
    "regtest": {
        "rpcport": 19743,
        "pubkey_address": 111,
        "script_address": 196,
        "key_prefix": 239,
        "hrp": "shbrt",
        "bip44": 1,
        "min_amount": 100000,
        "max_amount": 10000000 * COIN,
        "ext_public_key_prefix": 0x043587CF,
        "ext_secret_key_prefix": 0x04358394,
    },
}
