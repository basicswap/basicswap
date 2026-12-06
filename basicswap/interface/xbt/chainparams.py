# -*- coding: utf-8 -*-

# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Bitcoin Blake2b shares Bitcoin's address encodings and pre-fork history."""

from basicswap.util import COIN

FORK_HEIGHT = 961640
XBT_FORK_HASH = "0000000000000050c1e5f69672f459293be14f46e5a494e7a8c8541396f18eeb"

params = {
    "name": "bitcoinblake2b",
    "display_name": "Bitcoin Blake2b",
    "ticker": "XBT",
    "rate_ids": {"coinpaprika.com": "btcb2-bitcoin-blake2b"},
    "core_binname": "bitcoind",
    "cli_binname": "bitcoin-cli",
    "message_magic": "Bitcoin Signed Message:\n",
    "blocks_target": 60 * 10,
    "decimal_places": 8,
    "has_segwit": True,
    "mainnet": {
        "rpcport": 29332,
        "pubkey_address": 0,
        "script_address": 5,
        "key_prefix": 128,
        "hrp": "bc",
        "bip44": 0,
        "min_amount": 100000,
        "max_amount": 10000000 * COIN,
        "ext_public_key_prefix": 0x0488B21E,
        "ext_secret_key_prefix": 0x0488ADE4,
        "genesis_hash": "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
    },
    "testnet": {
        "rpcport": 29333,
        "pubkey_address": 111,
        "script_address": 196,
        "key_prefix": 239,
        "hrp": "tb",
        "bip44": 1,
        "min_amount": 100000,
        "max_amount": 10000000 * COIN,
        "name": "testnet4",
        "chain_arg": "testnet4",
        "ext_public_key_prefix": 0x043587CF,
        "ext_secret_key_prefix": 0x04358394,
        "genesis_hash": "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
    },
    "regtest": {
        "rpcport": 29443,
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
