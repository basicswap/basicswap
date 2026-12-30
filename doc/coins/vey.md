# VEY Notes

As at: v0.20.0.0

Veylorah (VEY) swaps like XMR and WOW: it is the scriptless side of an
adaptor signature swap against a coin with scripts (BTC, LTC, BCH, PART, ...).

- Atomic unit 10^-12 VEY, 120 second blocks, outputs spendable after 10 blocks.
- FCMP++ and Carrot are active from block 24000 (fork version 17). The coin b
  lock is a wallet restored with `generate_from_keys` from the summed spend key
  shares and the shared view key. That keeps the pre-Carrot key hierarchy, which
  Carrot still pays with ordinary outputs: the view-only wallet finds the lock
  and the summed key spends it in an FCMP++ transaction (up to 128 inputs).
- From block 32410 (fork version 19) the chain also has post-quantum payments in
  a separate pool (`pq_*` wallet commands). Swaps do not use that pool. A
  withdrawal from it that pays a lock address is not accepted as the coin b
  lock transaction; the swap times out and refunds as it would with no lock.
- Fee outputs on the VEY side of a swap are not supported: Carrot outputs can't be
  found with the pre-Carrot derivation `util_xmr.owned_outputs` uses.
- Veylorah does not publish signed release hashes yet. `basicswap-prepare`
  checks the downloaded archive against the SHA-256 pinned in
  `basicswap/interface/vey/core.py` and against the `.sha256` file published with
  the release.
- The release archives keep the executables in `bin/`; on Linux those are
  wrappers that run `libexec/` with the libraries in `lib/`, so the whole tree is
  extracted and the binaries are run as `bin/veylorahd` and
  `bin/veylorah-wallet-rpc`.
- Release builds of `veylorahd` refuse `--regtest`. The regtest test
  (`tests/basicswap/extended/test_vey.py`) needs `VEYD` pointing at a regtest
  capable daemon built from the same source (`veylorah_regtest_daemon`, a
  `-DBUILD_TESTS=ON` target). The wallet needs `--regtest` (or `regtest=1`)
  on a regtest chain, as post-quantum frames carry a per-network tag.
- Wallet operations are slower than on XMR: opening, closing or restoring a
  wallet with `generate_from_keys` takes 2 to 9 seconds, and a lock or sweep
  transaction is about 5.2 kB. The both-refund regtest tests use a longer
  coin a lock (80 blocks) so that coin b is locked before coin a is refunded.
- `veylorah-wallet-rpc` v0.20.0.0 with `--rpc-login` can leave the second
  (authenticated) request of a digest exchange unanswered while it refreshes
  new blocks. The calls time out and are retried, so swaps slow down. Set
  `VEY_DISABLE_RPC_LOGIN=true` to run `test_vey.py` without the login until a
  fixed wallet-rpc is released.
