# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.


# Atomic units: CRYPTONOTE_DISPLAY_DECIMAL_POINT 12, COIN 10^12 (src/cryptonote_config.h)
VEY_COIN = 10**12


params = {
    "name": "veylorah",
    "ticker": "VEY",
    "rate_ids": {
        # No market listings yet.
    },
    "client": "vey",
    "blocks_target": 60 * 2,
    "decimal_places": 12,
    # The Linux release runs its executables through wrappers in bin/ that load the
    # bundled libraries, the Windows and macOS releases keep the executables in bin/.
    "core_binname": "bin/veylorahd",
    "wallet_binname": "bin/veylorah-wallet-rpc",
    "mainnet": {
        "rpcport": 58081,
        "walletrpcport": 58088,
        "min_amount": VEY_COIN // 10,
        "max_amount": 1000000 * VEY_COIN,
        "address_prefix": 124,
        "subaddress_prefix": 126,
    },
    "testnet": {
        "rpcport": 48081,
        "walletrpcport": 48088,
        "min_amount": VEY_COIN // 10,
        "max_amount": 1000000 * VEY_COIN,
        "address_prefix": 121,
        "subaddress_prefix": 123,
    },
    "regtest": {
        # A regtest chain uses the mainnet address prefixes
        "rpcport": 38581,
        "walletrpcport": 38588,
        "min_amount": 100000000,
        "max_amount": 1000000 * VEY_COIN,
        "address_prefix": 124,
        "subaddress_prefix": 126,
    },
}
