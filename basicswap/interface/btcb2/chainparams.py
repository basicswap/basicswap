# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Bitcoin Blake2b shares Bitcoin's address encodings and pre-fork history."""

from basicswap.interface.btc.chainparams import params as bitcoin

FORK_HEIGHT = 961640
BTCB2_FORK_HASH = "0000000000000050c1e5f69672f459293be14f46e5a494e7a8c8541396f18eeb"

params = {
    "name": "bitcoinblake2b",
    "display_name": "Bitcoin Blake2b",
    "ticker": "BTCB2",
    "rate_ids": {"xbt.live": "BTCB2"},
    "core_binname": "bitcoind",
    "cli_binname": "bitcoin-cli",
    "message_magic": "Bitcoin Signed Message:\n",
    "blocks_target": 60 * 10,
    "swap_lock_seconds": 4 * 60 * 60,
    "decimal_places": 8,
    "has_segwit": True,
    "mainnet": {**bitcoin["mainnet"], "rpcport": 29332, "fork_height": FORK_HEIGHT},
    "testnet": {
        **bitcoin["testnet"],
        "rpcport": 29333,
        "fork_height": 150308,
        "name": "testnet4",
        "chain_arg": "testnet4",
        "genesis_hash": "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
    },
    "regtest": {**bitcoin["regtest"], "rpcport": 29443},
}
