# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

# Values read from TecnoCoin's src/cryptonote_config.h at v17 (ea6739b) and
# from the project README. See NOTES.md for the source lines.

TEC_COIN = 10**11


params = {
    "name": "tecnocoin",
    "ticker": "TEC",
    # No price source. TEC has no listing and no market price, and no exchange
    # in the oracle list quotes it, so offers must be priced by hand.
    "rate_ids": {},
    "client": "tec",
    # 30 second block target (DIFFICULTY_TARGET_V2 30).
    "blocks_target": 30,
    "decimal_places": 11,
    "mainnet": {
        # P2P 22580, RPC 22581, ZMQ 22582 in cryptonote_config.h.
        "rpcport": 22581,
        # Not a TecnoCoin default: Monero's wallet RPC default is 18083 and
        # TecnoCoin leaves it alone. 22583 keeps the family together and does
        # not collide with a local Monero install. Override with TEC_WALLET_RPC_PORT.
        "walletrpcport": 22583,
        "min_amount": 100000000,  # 0.001 TEC
        # 1,000 TEC per swap. Deliberately far below Wownero's 10,000,000: the
        # chain is mined by a handful of machines and reorganises cheaply, so a
        # single swap should not be worth attacking. Raise only with evidence
        # that the hashrate is distributed. See NOTES.md.
        "max_amount": 1000 * TEC_COIN,
        "address_prefix": 156,
        "subaddress_prefix": 158,
    },
    "testnet": {
        "rpcport": 28081,
        "walletrpcport": 28083,
        "min_amount": 100000000,
        "max_amount": 1000 * TEC_COIN,
        "address_prefix": 53,
        "subaddress_prefix": 63,
    },
    "regtest": {
        "rpcport": 28081,
        "walletrpcport": 28083,
        "min_amount": 100000000,
        "max_amount": 1000 * TEC_COIN,
        "address_prefix": 53,
        "subaddress_prefix": 63,
    },
}
