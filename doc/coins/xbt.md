# XBT Notes

Add the Knots wallet with `basicswap-prepare --addcoin=bitcoinblake2b`. Use `--xbt-mode=electrum` for a light wallet. Mainnet and regtest support either mode. Testnet4 requires Knots. On regtest, mine the first XBT block and point the wallet at an indexer serving that chain, for example `--xbt-electrum-server=127.0.0.1:50100:t`.

## Electrum compatibility

BTC and XBT share mainnet history through block 961,639. The XBT client verifies block 961,640 on each connection to identify the fork. At activation the serialized header grows from 80 to 164 bytes and the difficulty changes mid-period. The header store therefore needs the XBT record size and work rules to verify branches and transaction inclusion. Deployed indexers negotiate different versions in the Electrum 1.4–1.8 range. Some return one concatenated hex string and others return a list of headers. Both encodings go through the same fork and proof-of-work checks, including batches that cross activation. [Knots header format](https://github.com/bitcoinknots/bitcoin/blob/b4c8f9f4aa5715c98d0d550fc1395c2cc7a416f1/src/primitives/block.h)

Some XBT indexers keep answering wallet requests after header notifications stop. The wallet periodically asks each connected indexer for its current height and header, so it can discover a newer chain even when the secondary sends no notifications. A different header at the same height triggers a branch check. The wallet verifies the secondary’s chain before switching to it.

The wallet requires a verified XBT tip to enter a swap and checks again before funding the first lock, including when BTC funds that lock. An unresolved equal-work fork delays new funding. For a swap already in recovery, the wallet checks the required confirmation depth or timelock before broadcasting the signed refund, refund spend, or refund swipe. The first refund spend reveals an adaptor secret, so the wallet also checks that the primary’s latest reported tip and the parent’s inclusion proof agree on a chain with enough confirmations. If the primary cannot relay the transaction, the wallet can send the same signed bytes through another connected indexer that passed the XBT fork check.

Before switching wallet modes or sweeping the Electrum balance, finish any active XBT swaps. A sweep checks the destination daemon’s XBT fork before requesting an address because BTC and XBT share address formats.

Fund both wallets with coins split onto the intended chain. XBT wallet signatures use `ALL|UNIFIED`, which commits to all input amounts and scripts. Knots can also accept ordinary BTC signatures spending an unsplit pre-fork output. [Knots signature rules](https://github.com/bitcoinknots/bitcoin/blob/b4c8f9f4aa5715c98d0d550fc1395c2cc7a416f1/src/script/interpreter.cpp)

When XBT is the second lock, allow at least 9,000 seconds of encoded first-lock delay with the default settings, plus time for confirmation. XBT uses coin ID 23 on the network. Before switching from an earlier test build, finish pending swaps, revoke open offers and back up the complete data directory. For a standalone installation, use a fresh data directory. Retain the original build and data directory for earlier wallets and swap recovery.
