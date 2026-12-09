# BTCB2 Notes

Bitcoin Blake2b (BTCB2) can use a Knots full node over RPC or a light wallet over Electrum.
It supports adaptor-signature swaps with BTC, LTC and XMR, and contract-escrow swaps
with native ETH and USDC on Arc (`USDC_ARC`). Either side can make the offer.

If you previously tested an XBT or BTCB2 build, finish pending swaps and revoke
open offers on the original build. Keep that build and its data directory for
access to the original wallets. This revision uses coin ID 22. Editing the ID
in an old configuration does not migrate its wallet keys or swap records.
Test with a peer running the same revision. To set up a fresh BTC/BTCB2
installation, choose a new, empty data directory:

```sh
basicswap-prepare --datadir=/path/to/new-test-data --withcoins=bitcoin,bitcoinblake2b
```

If your existing BasicSwap installation has never had Bitcoin Blake2b
configured, stop BasicSwap and add the coin to its usual data directory:

```sh
basicswap-prepare --datadir=/path/to/your/basicswap-data --addcoin=bitcoinblake2b
```

To use a BTCB2 light wallet, add `--btcb2-mode=electrum` to either command.
The default mainnet TLS servers are `electrum.lazarus-xbt.xyz:50002` and
`pool.paperclip-xbt.xyz:50002`. To use your own Electrum or Fulcrum server,
add `--btcb2-electrum-server=HOST:PORT:s` (use `:t` for a plaintext connection).
Regtest requires an explicit server. Testnet4 uses Knots RPC.

For an encrypted installation, supply the existing wallet password as described
in the [install guide](../install.md). Run `basicswap-run` with the same
`--datadir` you passed to `basicswap-prepare` and let the BTCB2 wallet sync
before funding the wallet. BTC and BTCB2 share
address formats, so check the network in the sending wallet before depositing.

BTCB2 uses the [XBT.live USD price](https://xbt.live/api/price) for its order-book
price tile and inferred swap rates. You can toggle XBT.live under Settings > General > Charts Configuration.
