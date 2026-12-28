# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

from basicswap.util import COIN

params = {
    "name": "bdlxs",
    "ticker": "BXL",
    "display_name": "BDLXS",
    "rate_ids": {},
    "message_magic": "BDLXS Signed Message:\n",
    "blocks_target": 60 * 1,
    "decimal_places": 8,
    "mainnet": {
        "rpcport": 39736,
        "pubkey_address": 53,
        "script_address": 73,
        "key_prefix": 181,
        "hrp": "bxl",
        "bip44": 4347980,  # "BXL", not in SLIP-0044 yet
        "min_amount": COIN // 100,
        "max_amount": 10000000 * COIN,
        "ext_public_key_prefix": 0x0488B21E,
        "ext_secret_key_prefix": 0x0488ADE4,
        "genesis_hash": "00000000bc5af3eaeb3645bd8112dfcd58c3b6ef57817a5adf18a9829cdd267e",
    },
    "testnet": {
        "rpcport": 59736,
        "pubkey_address": 111,
        "script_address": 196,
        "key_prefix": 239,
        "hrp": "tbxl",
        "bip44": 1,
        "min_amount": COIN // 100,
        "max_amount": 10000000 * COIN,
        "ext_public_key_prefix": 0x043587CF,
        "ext_secret_key_prefix": 0x04358394,
        "genesis_hash": "0000e3187bbdd124de237ec6120fa7c10eaa595485662027180366b73083f2fa",
    },
    "regtest": {
        "rpcport": 49736,
        "pubkey_address": 111,
        "script_address": 196,
        "key_prefix": 239,
        "hrp": "rbxl",
        "bip44": 1,
        "min_amount": 100000,
        "max_amount": 10000000 * COIN,
        "ext_public_key_prefix": 0x043587CF,
        "ext_secret_key_prefix": 0x04358394,
        "genesis_hash": "25e5a5f0eceb1de561f1423a51aec14807fbc54fb6d9521ac2ad6729c2290ce8",
    },
}
