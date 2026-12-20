0.19.7
==============

**Upgrading**
- Every downloaded package is now checked against pinned hashes.
  Before only the final dependencies were pinned by hash in `requirements.txt`.
  Now all the build tools for those packages are also pinned.
  The build dependencies get installed first, and the later installs
  run with `--no-build-isolation` so that they build with the known versions.
  To upgrade from source:

      pip3 install -r requirements-build.txt --require-hashes && pip3 install -r requirements.txt --require-hashes --no-build-isolation && pip3 install --no-build-isolation .

- Pinning the build tools makes builds reproducible, and ensures all code that runs
  during the install comes from a known hash-checked version.

**Networks**
- Mainnet nodes whose settings have no `networks` list yet enable Nostr alongside SMSG.
- When SMSG proof of work is above 16x, bids and multinet sends use Nostr or SimpleX, where
  both nodes have one active.
- Swap messages are sent ahead of queued offers.
- Nostr offer events expire with their offer.  Before, a short offer stayed on the relays
  for up to an hour and was replayed to every node that connected.
- The network an offer or bid arrived on is recorded correctly; before, all were recorded
  as SMSG.  So a bid on an offer that arrived only on Nostr goes over Nostr, and a reverse
  bid is answered on one network, like a forward bid.
- The networks an offer is sent on are recorded.
- An offer or bid whose `message_nets` lists a network this node doesn't know is no longer
  refused; the unknown name is skipped.
- Unreachable host and network errors are treated as temporary.

**Adaptor-sig swaps**
- The confirmation allowance is n + 2*sqrt(n) blocks for n confirmations, instead of 3x
  every block.  It keeps about a 5% chance of running over at any confirmation count.
- Offers whose refund lock is too short for the follower to see coin A's lock confirm and
  still send coin B are refused, on posting and when received.  The new offer page's
  minimum lock hours follow it.
- A coin A lock, a refund spend or a swipe that is already mined when it is republished is
  treated as sent, instead of erroring the bid.
- The mercy tx, or with altruistic mode off a sweep to the wallet, is queued from where
  the swipe actually pays, so turning altruistic mode off mid-swap no longer leaves a
  payout unrecovered.
- On bids against rate-checked AMM offers, a coin B lock (forward bids) or a release
  (reverse bids) that arrives later than a grace after our own lock confirmed (at least 10
  minutes) is no longer acted on unconditionally: the release or redeem holds while the
  market has moved against us by more than the offer's drift, and gives up at the existing
  margin.
- A reverse bid's taker can finish after the offer expires.
- Bitcoin: unconfirmed redeem and refund-spend txs are fee bumped by CPFP, with the child's
  fee capped and the parent's fee read locally.
- Bid activation: a bid's queued actions wait until it activates, a failed activation
  leaves the bid as it was, script watches start at the bid's chain B start height, and the
  scan start is marked by height, so activation works while a node is still syncing.
- An action deleted while queued, as abandoning a swap deletes its actions, is skipped.

**EVM swaps**
- The XMR side has 1 hour to send its lock by default (`evm_xmr_lock_wait`, was 2 hours),
  and the early refund can be bumped from a margin before its deadline.
- The same late-completion checks as adaptor-sig swaps apply to rate-checked EVM-XMR
  offers.  The XMR side tracks its own lock as the EVM side does.
- A slow RPC request no longer undoes a failover to another endpoint.

**Electrum**
- A connected spare server is used when the primary won't redial, instead of dialling
  every other server while calls fail.
- The tip is polled when a server stops pushing headers, and a server replying with an
  invalid height is dropped.
- Verbose tx replies are no longer needed for refund, swipe and participate heights or for
  prefunded bids.
- Inputs are signed from the raw previous tx only.
- Pending utxos are keyed by every input.
- Peers are discovered through the configured backend, Tor included.

**Offers, AMM and auto-accept**
- The AMM's default contract lock is 4 hours, was 24.
- Auto-accept checks a bid's rate against the market and holds bids the offer's drift
  would refuse; delayed bids are checked again once prices arrive.  The AMM stores the
  rate check with its auto-accept offers.
- The auto-accept settings show without `debug_ui`.
- API and AMM bids reuse the address last used with the same maker.
- The AMM reads `min_bid_amount` for balance bidding, and an `amount_step` under 0.001 is
  accepted.
- Smart Buy bids on known-only offers from makers that know this node, and shows progress
  while loading plans.
- Offers for unknown coins are ignored without a traceback.
- The identities page is split into makers and takers, ranked, with their live offers.
  The maker icon is coloured by this node's swap record with them, and a timed-out swap no
  longer counts as failed.

**Wallets and UI**
- Litecoin MWEB: unconfirmed MWEB change shows as pending in the plain wallet, only
  confirmed change is offered for conversion, and the MWEB entry is disabled for Electrum
  LTC.
- Monero and EVM wallet balances are no longer shown as zero while the wallets are locked.
- Failed lite wallet sweeps are retried, and switching a wallet's mode or sweeping is
  refused during a swap.
- `basicswap-prepare` keeps a coin's wallet mode across `--disablecoin` and `--addcoin`,
  refuses `--<coin>-mode` values that do nothing, and `--enabletor`/`--disabletor` work
  again for coins without an onion port set.
- Prices from sources without a 24h change show n/a instead of 0.00%.
- The UI uses a secure websocket when served over https.
- Tooltips no longer leak memory on long-open pages.

**Daemon updates**
- Dash Core 24.0.7, and
- Monero 0.18.5.5.


0.19.6
==============

**SMSG**
- Messages between nodes at the new protocol version use SMSG 2.3, if Particl
  Core is version 27.2.7 or newer.
- BasicSwap builds its SMSG messages itself.  A background thread computes their proof of
  work and sends them from a queue kept in the database, so a send survives a restart.
- The proof of work tries up to 10,000,000 nonces, decodes targets as Particl does, and is
  carried by copies forwarded to Nostr and SimpleX.
- `smsg_max_send_work` (default 127) caps the work a free message may need, and is set in
  particld at startup.  Messages sent through a portal into SMSG are hashed to the
  portal's difficulty, within that cap and twice particld's own.
- `smsg_pow_without_smsg` set to false skips the proof of work for messages that don't
  go to SMSG.
- SMSG payload version 1, the paths for a particld too old for payload version 2, and the
  `smsg_add_to_outbox` setting are removed.
- Connection requests are accepted only for this node's own offers, and routes without
  links expire.
- A new database on a Particl wallet that already has the SMSG keys account reuses that
  account, instead of failing on the first SMSG address.

**Secret-hash swaps**
- The seller redeems the participate txn only with a margin left before its refund
  unlocks, and offers and accepts check that the lock leaves room for it.
- The secret is read from the redeem's scriptSig bytes.
- A failed initiate txn redeem is tried again while the txn is unspent.
- For the buyer, a participate txn spend without the secret counts as a refund only when
  it is the node's own refund txn, and a redeemed or refunded participate txn no longer
  falls back to confirmed.

**Adaptor-sig swaps**
- Lock tx b's output index is updated when its txid changes.
- Particl blind lock tx b and its spend pay the swap's fee rate.
- Abandoning a bid needs debug mode once a lock tx exists, and the abandon texts say
  nothing is refunded.

**EVM swaps**
- Bids and accepts wait while the network fee is above the coin's maximum fee per gas.
- The gas drip sends what the claim must hold, with room for the base fee to rise for four
  full blocks before the claim, and the refund reserve is priced at the configured fee cap.
- The early refund keeps to the fee cap until its last two margins before the deadline.
- RPC replies without a chain id or result, or with short `eth_call` data, are retried
  instead of failing the swap, and responses are read up to 8 MB.
- Smart Buy sizes the EVM pair's redeem fee for coins other than Monero.
- The fee preview for XMR-EVM offers is fixed, and the lock period minimum follows
  `min_sequence_lock_seconds`.

**Electrum**
- Server heights and scripthash statuses are checked, and a server sending bad ones is
  dropped.
- Fee estimates above `high_feerate` or that aren't numbers are refused, and estimates
  below the hard minimum are raised to it.  After an error reply the cached rate is used,
  otherwise the action is retried later.
- A lock tx that can't be read is not found this pass, instead of being taken as a lock
  tx with no output.
- Litecoin MWEB integrating txs are parsed correctly.

**Offers and AMM**
- Coins have their own minimum offer amounts: 0.0005 BTC; 0.01 LTC, DASH and DCR; 1 PART,
  PIVX, NMC, FIRO, DOGE and WOW.  XMR, BCH, ETH, USDC and USDT keep theirs.  Offers below
  a minimum are refused, those received from other nodes included.  `createoffers` skips
  a template whose amount is below its coin's minimum and raises a smaller `amount_step`
  to it.
- `min_amount` in a coin's `chainclients` settings, in whole coins, replaces its minimum.
- A revoked offer is marked revoked locally straight away, so revoking works on Nostr and
  SimpleX too.
- Editing an offer's auto-accept strategy and archiving an offer work again.
- Auto-accept counts a known identity's swaps in both roles.
- Each AMM offer template sends its offers from one SMSG address: `createoffers` creates it
  on the template's first post and saves it in the template (`"address": "static"`, the
  new default).  A template saved with `"auto"` keeps a new address per offer; one without
  an `address` key becomes static.
- Bids reuse the address last used with the same maker.  The offer page preselects it, and
  a new address can still be chosen, in bulk and multi bids too.
- `/identities` lists known identities by successful swaps, `/identities/mine` this node's
  own addresses, and an identity's page lists the interactions with it.
- Delayed auto-accept bids, and bids still being received, are capped per offer and per
  sender.  At an offer's cap, a known bidder's bid takes the place of an unknown
  address's waiting bid.
- The AMM revokes and reposts an offer whose rate drifts from its template by more than
  `revoke_drift_percent` (default the larger of `ratetweakpercent` and 1, 0 for the
  static, only and minrate modes).  `rate_max_age_seconds` (60-3600, default 120) sets the
  oldest price it uses.  The add and edit offer dialogs are split into steps and use each
  coin's minimum amount.
- Prices are fetched on demand when stale and the background fetch pauses after 15
  minutes without a price read.
- Price requests over Tor time out after 15 seconds instead of 5.

**Security and robustness**
- BasicSwap refuses to start with coincurve older than 21.0.6.
- A bid's `proof_address` longer than 128 characters is refused.
- UI websocket clients get send queues and a cap (`ws_max_clients`), and HTTP headers
  are capped.
- Nostr relays get a handshake limit, are dropped on an oversized frame and send from
  their own queues; event pubkeys are length checked.
- RPC calls get a total deadline of twice their timeout.
- Kept RPC connections are closed when their thread exits and before a daemon is stopped,
  so Litecoin Core no longer waits up to 30 seconds for them to time out when it stops.
- A clearsigned hash file with an unescaped dash line in its signed text is refused.
- Pages shown before login carry no swap, offer or bid counts.
- Message event log rows, and received bids that were never accepted, are pruned.
- Each expiry step runs on its own, so one failing no longer stops the others.
- `basicswap-prepare` imports a signer's key again when the keyring lacks one of its
  listed keys.

**Daemon updates**
- Particl Core 27.2.7.2,
- Bitcoin Core 31.3 (legacy 29.5), and
- Dash Core 24.0.5.


0.19.5
==============

- Update secp256k1 and coincurve dependencies.


0.19.4
==============

**EVM swaps**
- A new swap type trades Ethereum (ETH), USDT0 on Stable and USDC on Arc against Monero or
  any other non-EVM coin.  The EVM side locks its coin in a contract: SwapCreator on
  Ethereum, a per-swap escrow address from SwapFactory on Stable and Arc.  The other coin
  follows with its lock, as coin B does in an adaptor-sig swap.
- EVM coins connect to an external JSON-RPC node, with no core to download.
  `basicswap-prepare --withcoins=ethereum` (or `--addcoin=`; also `stable` and `arc`) sets
  a coin up with default public nodes and failover, and `ETH_RPC_URL`, `STABLE_RPC_URL` or
  `ARC_RPC_URL` points it at another node.  The settings page takes the RPC URL, automatic
  node selection and a maximum fee per gas.
- `basicswap-prepare` prints each EVM account's private key when it sets the coin up, for
  import into an EVM wallet such as MetaMask.
- Minimum amounts are 0.005 ETH, 1 USDT0 and 1 USDC.  A lock counts after 4 confirmations
  on Ethereum, 2 on Stable and 1 on Arc.
- Offers, bids and accepts check the follower coin's balance, including its lock fee.
- The bid page shows the confirmations of an EVM swap's txs.

**Adaptor-sig swaps**
- Particl blind and anon coin B locks are found however many txs pay the lock address,
  and an output of another type paying it is skipped instead of failing the lookup.
- A reverse bid accepted later by auto-accept is sized from its own side.
- A bid at an offer's minimum is no longer trimmed below it to match the rate.

**Monero**
- Offers are posted and bids accepted only when both coins' wallets are ready, Monero and
  Wownero included.
- A `get_address` timeout no longer reopens the wallet, and a wallet that fails to open
  for a moment is no longer created again.

**Fees**
- A per-coin "Offer Fee Rate Increase (%)" setting raises the coin's fee rate in offers
  from the form, the API and the AMM.
- Electrum fee estimates keep their fraction.  When the server has no estimate, the last
  one is used, otherwise the action is retried later, instead of falling back to 1 sat/vB.
- A reverse offer's lock chain fee rate no longer falls back to the default after a
  `fee_from_conf` error.

**Offers and AMM**
- A coin's minimum and maximum amounts are inclusive, and `/json/coins` returns them.
- `createoffers` uses each coin's minimum instead of a fixed 0.001, and caps an offer at
  each coin's maximum, skipping one that can't fit.
- `fixed_total` templates count the fills of revoked offers, so they stop reposting once
  sold out.
- Smart Buy plans again when an offer in the book is revoked.
- For an offer from Monero or Wownero, the AMM keeps the lock tx fee the offer is checked
  against in reserve.  `/json/offerfeeestimate` returns that fee when given an `amount`.

**SMSG**
- Offer and bid receiving addresses that nothing live uses are disabled in batches, so
  particld's key count stops growing and unlocking the wallet scans less.
- Receive flags are checked against particld at startup, since a crash undoes the changes
  particld made since it started.
- Disabling an address no longer adds a missing key back.

**Tor**
- Startup waits for Tor before setting up the coins, so the Monero remote daemon check
  goes through it.
- The Tor page creates an onion service for the web UI, API and WebSocket ports, with
  client keys required by default.  Each key is shown once, as a QR code.  A client
  password must be set first.

**UI**
- The adaptor-sig bid page is redesigned.
- After a wrong password the unlock page takes a new form token, so the next try works
  without a reload.

**Rates**
- Hyperliquid mark prices are added.
- KuCoin is no longer used for XMR, nor MEXC for XMR and DASH (delisted).

**Logging**
- The log file is written as UTF-8.
- Message errors log a short message id, and protocol refusals and temporary API errors
  log without a traceback.

**Fixes**
- Decred's lookup of a confirmed tx by hash reads the wallet tx, not its first output.

**Docker**
- The venv, git data and caches are kept out of the Docker build context.

**basicswap-prepare (0.19.3 -> 4)**
- `--upgradecores`, which `bsx-update` runs, skips EVM coins instead of failing.
- `--addcoin` of an EVM coin turned off with `--disablecoin` enables it again as an EVM
  coin, instead of as a managed daemon.

**Upgrade notes**
- The database is upgraded to version 43 on the first start, adding the EVM swap tables.
- The adaptor-sig and secret-hash protocols are unchanged, so swaps with 0.19.2 work as
  before.  EVM swaps are protocol version 1 and need both sides on at least 0.19.3.


0.19.2
==============

**Adaptor-sig swaps**
- Coin B key share proofs on secp256k1 coins and the leader's `kal_sig` sign a hash that
  includes the key itself and the offer or bid.
- A failed coin B lock publish is retried with the same signed tx, never with newly funded
  inputs, so a publish that reached the node before failing can't pay the lock twice.  The
  signed tx is recorded before its first publish, and its inputs are locked again after a
  restart.
- Past the coin B lock margin, a recorded lock is never published again: it is tracked if
  the wallet already has it, otherwise it is dropped and its inputs unlocked.  A lock
  shared by several bids counts as too late once any bid it pays is, or has left the
  locked state.
- A coin B lock publish with no answer, or a wallet lookup that fails, is retried instead
  of erroring the bid.
- The follower sends coin B only while the coin A lock is still `blocks_confirmed` deep,
  and the leader releases coin A only while the coin B lock is still in the chain and that
  deep.
- When several outputs pay a lock address, the lock lookup takes the one with the agreed
  amount, and a watched script adopts an output only with the agreed amount.
- Lock and lock refund scripts must be byte for byte the ones this node builds,
  and Decred swap outputs must use script version 0.
- Bids activated at startup retry on a temporary error instead of erroring, and startup
  waits for Electrum headers to sync first.
- The lock spend fee is estimated from the lock refund tx's fee, and on Bitcoin Cash as
  the covenant's flat mining fee.
- On Bitcoin Cash and Decred, a lost coin B lock tx is found again by rescanning chain B.
- A failed swap with nothing to recover ends in its own state, "Failed, nothing to
  recover", and no longer counts as in progress.
- A reverse bid follows the later of two accepts, and a bid's `pkaf` is checked as a chain
  A key.
- The bid page shows the error on a failed coin B lock publish.

**Secret-hash swaps**
- The buyer finds the secret in a redeem by its hash, not its position.
- The initiate tx and its refund are saved before the initiate tx is published.  A retried
  accept publishes the saved tx again and sends the accept, also when the offer has since
  been disabled or the bid has expired, and an unanswered publish is retried.

**Monero**
- Settings page has a button to clean up old swap wallet caches.
- `max_lock_amount` reaches the cached wallet info.

**Litecoin**
- MWEB outputs held in the plain wallet are left out of its spendable balance and coin
  selection.
- A tx that integrates MWEB funds is read correctly, and one with an MWEB body is refused.

**Fees**
- Every fee computed from a rate rounds up.
- Fee estimates are cached for 60 seconds and the relay fee is cached.  Fee rates are no
  longer checked for inactive offers.

**Settings and logging**
- New configs are written with `debug` off.
- A new `log_level` setting, `debug` or `info`, sets the log level and whether tracebacks
  are logged, and can be changed from the settings page.  Without it, the level follows
  `debug` as before.  New configs log at `debug`.
- Abandoning a bid no longer needs debug mode.  The button still shows only with the debug
  UI on.
- `safe_logs` refuses debug logs, not only debug mode.
- Log categories can be switched at runtime through `/json/logging`, and new installs
  leave `net` off.
- Daemon startup is polled every second, up to `startup_timeout` (default 600 seconds).
  `startup_tries` and `startup_delay` are still honoured.

**Fixes**
- Processed SMSG messages are marked read, so they are no longer processed again at every
  start.
- A balance check no longer uses up a wallet change address.
- The auto-accept balance check adds up the amounts of the bids in flight.
- Prices are fetched again when the rate sources change.
- `/json/offers/<id>` finds an offer whatever its state.
- Firo's rescan finds outputs paying P2PKH addresses.
- Watched txs on a coin with a spent index are looked up on that coin's daemon, not
  Particl's.
- A watched Particl blind coin B lock tx stays out of the wallet's coin selection.
- `--forcedbupgrade` works from the command line.
- An idle websocket client is pinged instead of dropped.
- Dash wallets are created to load when the node starts.

**Performance**
- Daemon RPC connections are kept alive per thread.  The connection pool is removed.
- JSON responses are gzipped when the client accepts it.

**Security / hardening**
- `basicswap-prepare` matches a release hash only inside the signed text of an
  inline-signed hash file (Firo, Bitcoin Cash, Monero, Wownero) and verifies only that
  text.  The Bitcoin fastsync snapshot hash is checked the same way.
- An Electrum header chunk below the last checkpoint must be complete.

**Docker**
- The production swapclient is built from a local `basicswap.zip` when one is beside the
  Dockerfile, otherwise from the pinned commit.
- The production cores log to stdout only, within the compose files' log limits.

**Daemon updates**
- Bitcoin Cash Node  v29.1.0 -> v29.2.0
- Dash  v23.1.8 -> v24.0.0
- Wownero  v0.11.3.0 -> v0.11.6.0, downloaded from GitHub, with jwinterm as a signer.

**Upgrade notes**
- The adaptor-sig protocol version is raised to 8, and the minimum accepted version with
  it.  This release won't take adaptor-sig offers or bids from 0.19.1 and earlier, and an
  offer posted before upgrading takes no bids.  Swaps already in progress finish on the old protocol.
  Secret-hash swaps are unchanged.
- Dash v24.0.0 is a hard fork, expected on November 28.  Update the cores before then with
  `basicswap-prepare --upgradecores`, see [doc/upgrade.md](upgrade.md).
- Debug mode is turned off once on the first start, as it accepts refund locks as short as
  60 seconds instead of 2 hours.  The log level stays as it was, and abandoning a bid no
  longer needs debug mode.  To turn it back on, set `"debug": true` in `basicswap.json`.
- The data upgrade to version 11 runs on the first start, and re-checks bids an earlier
  version left at "Failed".  The database stays at version 42.


0.19.1
==============

**Bitcoin Core 31.1**
- New installs use Bitcoin Core 31.1 by default.
- Existing installs stay on Bitcoin Core 29.4 by default.
- To move a legacy install to 31.1, run `--upgradecores --uselatest=bitcoin`.
  See [doc/upgrade.md](upgrade.md#legacy-bitcoin-wallets).
- Core 30 and later can't load the legacy wallet.

**Swaps**
- The coin A lock refunds to a fresh address for each bid, and swap addresses a bid never
  paid go back to the pool, so a restored wallet's gap limit still covers them.
- A bid checks that the wallet can send the bid's amount, not the whole offer's.
- Each swap destination is paid as the script its address means, and the witness version
  is checked wherever an address is decoded.  Forward and reverse swaps accept the same
  destinations.
- Secret-hash redeems, adaptor-sig lock spends and the leader's lock refund spend are
  rebroadcast until they confirm.
- The bid page shows the depth of each swap tx, and the log notes when the coin B lock
  spend confirms.

**Secret-hash swaps**
- A participant refuses an initiate tx whose refund unlocks too soon, and sizes its margin
  from each coin's confirmation time instead of a fixed 30 minutes.
- A seller's bid no longer times out once the initiate tx is sent.
- The initiate and participate tx block times are fetched again until they're set, so one
  failed lookup no longer stalls the margin and refund checks.

**Adaptor-sig swaps**
- Coin B isn't locked too close to the timeout: the margin leaves time for coin B to
  confirm, and an abandoned coin B lock is no longer queued again.
- An accept that arrives after the bid expires is refused, checked when it arrives, and
  leaders accept with a margin so their accept arrives in time.
- The coin A lock's block time is fetched again until it's set, and the lock refund's
  block info is refreshed when a reorg moves it.
- An unsynced coin B chain waits for sync instead of reporting the coin B lock missing or
  logging a lost daemon connection.  Transient coin B errors no longer count towards the
  check and action caps.
- The mercy tx is signed against the swipe key's own hash.
- A self-bid on a reverse offer keeps its intent accept and its accept apart.

**Monero**
- Max bidding works: input sizes come from the wallet, capped at 100 inputs, and lock fees
  and the bid max are sized for whatever inputs the wallet picks.
- The coin B lock is retried when the wallet answers "tx not possible" or "not enough
  unlocked money".
- The coin B lock spend is tracked through the daemon and rebuilt when the daemon rejects
  it.  It counts as confirmed at `blocks_confirmed`, one block sooner than before, and the
  bid page no longer counts one confirmation too many for Monero and Wownero.
- A reverse swap's refund goes to the wallet's main address, as a forward swap's does.
- The wallet is closed when locked, and locked after its first password is set.  Routine
  lookups no longer run a blocking `refresh`.
- `basicswap-prepare` keeps `trusted_daemon` when enabling or disabling Tor.

**Electrum**
- Heights, depths and merkle proofs are checked against a header chain synced from
  checkpoints, spend watchers verify merkle proofs before acting, and a tx whose id isn't
  the one requested is refused.
- A server that sends invalid txids is dropped and blacklisted.  Responses, tx parsing and
  peer discovery are bounded, and discovered peers are only reached on public addresses.
- Settings has a Kept Connected value: how many Electrum servers stay connected.
- The server pushes balance updates, and the total counts unconfirmed funds.  A failed
  balance or history lookup raises instead of reading as zero.
- Addresses with history are marked used and the address pool extends past them, so a
  restored wallet doesn't hand out emptied addresses.  The lowest unused index goes out
  first, change is claimed only when its tx is kept, and the deposit address is handed out
  as in the other wallets.
- A lock can be funded from the wallet's own unconfirmed change.
- Headers sync on their own thread, a dead server fails calls fast instead of stalling the
  update loop, and address subscriptions are pipelined.
- A tx the chain already has isn't broadcast again.

**Smart Buy**
- Spend-max plans are sized in the backend from the wallet's inputs, replacing the page's
  fixed 0.1% reserve, and no longer leave 1 atomic unit unfilled.
- Checking for a leg's prefunded tx no longer uses it up, which left its inputs locked.
- Electrum split locks are assigned to the right bids.

**Wallets**
- Withdrawals accept bech32m (taproot) and uppercase bech32 addresses.
- Wallet pages show new balances once the background update stores them, and a receive in
  the mempool is announced without waiting for a block.
- Setting or changing the wallet password is more robust: unlocking no longer fails when
  the Monero wallet can't be opened, and a failed change leaves the lock state right.
- Particl addresses starting with `Pw1` are no longer read as bech32, which made revokes of
  those offers fail.  Particl fee estimates use the right input size.

**Security / hardening**
- The HTTP server gives the request line and headers 30 seconds, limits post sizes and
  handlers (the large post budget needs verified basic auth), refuses a body shorter than
  its content-length, and bounds websocket handshakes.
- Form tokens stay off pre-login pages and are required for every AMM control, a form
  submitted twice from the same page is refused, pages can't be framed, and browsers don't
  sniff content types.  Untrusted text is escaped in the wallet, discovery, identity, rate
  and AMM views and in the notification history.
- The AMM API token only authorizes the requests the AMM script sends.
- Offer replays with a changed TTL, future-dated messages and spoofed early revokes are
  refused, and Nostr and SimpleX messages may be up to 2 minutes ahead.  Seen ids, queues,
  connect requests, portals, split chunks and SimpleX frames are bounded, and the portal
  difficulty cap follows Particl's SMSG difficulty.
- Proof of funds fails closed when a balance lookup errors, caps and checks its outpoints,
  and counts only the signer's unique outputs for Firo and Decred.
- URL reads are capped, bounded as a whole by the caller's timeout, and only reach vetted
  public addresses.  NAT64 addresses are judged by the IPv4 address they carry.
- Seeds, passwords and RPC credentials are kept out of the logs.  `basicswap-prepare`
  prompts for the Particl mnemonic and UI password when their flags have no value,
  generates Monero and Wownero wallet RPC passwords for new installs, and fails when a
  wallet can't be encrypted.  The dcrwallet password goes over stdin, and its stored copy
  is cleared before the wallet is locked.
- Fastsync archives are checked member by member on Python without the tar data filter.
  SimpleX starts without a shell on Windows and checks SMP server addresses.
- The update check only accepts a numeric tag.
- The unfinished p2p listener is removed, and the unused Electrum fee bump code is
  disabled.
- [doc/notes.md](notes.md) warns against exposing BasicSwap beyond loopback.

**Fixes**
- Outbound onion connections work where torcontrol overrides the SOCKS port.
- `basicswap-prepare --disablenetwork` no longer starts Tor.
- `basicswap-prepare` downloads the right cores on ARM Macs, and Decred's ARM builds.
- A daemon that fails to start logs why.
- Bitcoin Cash wallet txs are looked up through the wallet RPC.
- SimpleX direct chats are addressed by contact id, so a route whose chat dropped out of
  the 20 most recent can still send and close.
- The `--trustremotenode` help line is corrected.

**Docker**
- The production swapclient is built from a pinned commit, the daemons and Tor run as uid
  1000 instead of root, and the core and wallet daemons get ten minutes to shut down.
- `example.env` no longer ships RPC passwords, and an RPC user with an empty password is
  refused.
- Files BasicSwap creates are readable by their owner only.
- The non-production setup (`docker/docker-compose.yml`) tags its images
  `i_swapclient_dev` and `i_tor_dev`.  Both setups used `i_swapclient` and `i_tor`, so
  on a host that built both, `docker compose up` could start the other setup's image.  The
  first `docker compose up` after updating builds the new images.

**Daemon updates**
- Bitcoin Core  v29.4 -> v31.1
- Monero  v0.18.5.1 -> v0.18.5.4
- Firo  v0.14.18.1 -> v0.14.18.2
- Decred  v2.1.6 -> v2.1.7
- SimpleX Chat  v7.0.0 -> v7.0.3
- Navcoin support, already disabled, is removed.

**Upgrade notes**
- The database will upgrade to version 42 on the first start.
- A Bitcoin install prepared before Bitcoin Core 30 must migrate its legacy wallet to move
  to 31.1, see [doc/upgrade.md](upgrade.md#legacy-bitcoin-wallets).  With the production
  Docker setup, migrate before rebuilding the bitcoin container, see "Migrate a legacy
  Bitcoin wallet" in [docker/production/notes.md](../docker/production/notes.md).
- The AMM API token is refused for any other request, with "Not allowed for the AMM
  token".  Scripts that used it for other calls need the UI's authentication.
- The docker production `example.env` leaves the RPC passwords empty, and `basicswap-prepare`
  refuses an empty one: set random passwords.


0.19.0
==============

**Smart Buy (beta)**
- New Smart Buy page.  Enter an amount to pay or to receive, and BasicSwap finds the
  cheapest way to fill it from the open offers, split over at most the number of bids you
  choose.
- Cap the price against the market rate or the best offer, set how long each bid may wait,
  or pick the offers yourself.
- The bids page groups a Smart Buy's bids together, and the History tab lists past Smart
  Buys.
- Each bid funds its lock from its own coins, so bids placed together don't compete for the
  same wallet outputs.
- Bids placed together send their coin B locks in one transaction, and secret-hash bids
  that share a secret settle in one transaction.  A bid waits a bounded time for the rest
  of its group, then goes without the stragglers.
- API: `POST /json/bids/plan` finds a fill without placing anything, and
  `POST /json/bids/bulk` places its bids.  Bid listings include `plan_id` and
  `plan_target`.

**Networks**
- Nostr can carry offers and swap messages, alongside or instead of SMSG and SimpleX.  Add
  it under Settings, Networks, or with `basicswap-prepare --addnetwork=nostr`
  (`NOSTR_RELAYS` and `NOSTR_POW_TARGET` override the defaults).  Each swap signs with its
  own key pair, relays are reached through Tor when Tor is enabled, and plaintext `ws://`
  relays used without a proxy are logged as a warning.  See [doc/nostr.md](nostr.md).
- More than one message network can be enabled at once.  `basicswap-prepare --addnetwork`
  no longer disables the others, and `--disablenetwork` won't disable the last one.
- Settings has a Networks tab: enable or disable each network, and set the Nostr relays and
  PoW target, the SimpleX server, port and group link, and network bridging.
- SimpleX moves to SimpleX Chat v7.  The group link defaults to the official BasicSwap
  group, and changing it switches groups at the next restart.  Sends retry while
  simplex-chat is unreachable instead of failing the bid.  See
  [doc/simplex.md](simplex.md).
- `/json/networks` lists the message networks and whether each is enabled and active.

**Fixes**
- Monero and Wownero redeem fees are estimated at the rate the wallet will pay, and reverse
  offers use the right fee rate.  This corrects the redeem fee on the offers page and the
  costs Smart Buy compares.
- An offerer that retries an adaptor-sig accept re-sends the accept it built the first time
  instead of building a new one, for reverse bids too.  A rebuilt accept carried a new lock
  transaction and proof, so the bidder and offerer could end up on different accepts and
  the swap failed.
- The split messages that carry a Monero-family swap's proofs now name the message they
  complete, so the parts of two accepts for one bid can't be mixed.
- A bidder still receiving an accept takes a later one for the same bid, instead of
  refusing it.  From offerers on earlier versions, whose parts don't name their message,
  it only switches to an accept sent a second or more later.
- `basicswap-prepare` reads `SIMPLEX_SERVER_ADDRESS` from the `SIMPLEX_CHAT_VERSION`
  environment variable.

**Daemon updates**
- Firo  v0.14.18.0 -> v0.14.18.1
- SimpleX Chat  v6.3.5 -> v7.0.0

**GUI**
- GUI bumped to v4.1.0.

**Upgrade notes**
- The database is upgraded to version 40 on the first start.
- SimpleX Chat 7.0.0's signed release manifest lists only the Ubuntu x86_64 build, so
  prepare can't verify the download on other platforms.  Place a binary at
  `bin/simplex/simplex-chat` and add the network with `--nocores`, see
  [doc/simplex.md](simplex.md).
- Nodes already running SimpleX record their configured group link as joined at the first
  start, so change the group link only after that restart.


0.18.10
==============

**Rates**
- CoinGecko's API has changed, see
  [CoinGecko API authentication](https://docs.coingecko.com/v3.0.1/reference/authentication).
- BasicSwap no longer ships a CoinGecko API key.
  - Add your own under Settings, Charts Configuration,
    and set CoinGecko Plan to Demo or Pro to match it.
  - See [doc/notes.md](notes.md#coingecko-steps-for-user).
  - Without a key, prices come from the other oracles and price charts stay empty.
- Kraken, KuCoin, MEXC, CoinLore, CoinPaprika and neroswap back up CoinGecko.  They are
  tried in that order, and each coin takes its rate from the first enabled oracle that has
  a fresh one.  Each oracle can be turned off under Settings, Oracles.
- A rate older than 15 minutes is ignored when the oracle reports its age (CoinGecko,
  CoinPaprika and neroswap).
- An oracle that returns a rate limit backs off on its own, and the others carry on.

**Security / hardening**
- The CoinGecko API key is sent in a request header instead of the URL.

**Fixes**
- When one transaction pays more than one watched script, each one is found.  The scan
  could skip a script after processing the one before it.
- A Decred lock tx output past output 1 is found when the tx is in the wallet.  Only
  outputs 0 and 1 were checked, so the lock tx could go unseen.
- New databases store text columns as TEXT.  SQLite gave the old STRING type numeric
  affinity.  Existing databases keep their old column types.

**Daemon updates**
- Particl Core  v27.2.5 -> v27.2.6

**Upgrade notes**
- `/json/rates` and `/json/rateslist` return `oracle` and `oracle_error` in place of
  `coingecko` and `coingecko_error`.  Scripts that read the old keys need updating,
  including createoffers.py from earlier releases.
- All oracles are enabled by default.  The AMM prices offers from whichever oracle supplies
  the rate, which can be a single exchange's last trade when CoinGecko has none.  Turn off
  any oracle you don't want the AMM to rely on.


0.18.9
==============

**Fixes**
- The websocket server no longer logs an "SSL failed" warning about the key and cert
  paths, or a traceback, when a client fails the TLS handshake.

**Daemon updates**
- Particl Core  v27.2.4 -> v27.2.5


0.18.8
==============

**Fixes**
- When a swap fails and the follower swipes the chain A lock refund output, the follower's
  coin is no longer left on the swap key if no mercy tx is sent.  When the
  node gives up on the mercy tx, or altruistic is turned off, the payout is now swept to
  the wallet in a tx that carries no keyshare.  Particl blind imports the key into the
  wallet instead.  BCH, and swipes built before 0.18.7, were never affected.
- If that sweep fails, or the swipe tx hasn't confirmed yet, the bid logs a warning that
  points to the debug page.

**Security / hardening**
- The websocket server rejects frames larger than 4 MiB, limits the length of handshake
  lines and the number of headers, and drops a client that disconnects without a close
  frame.
- A wallet seed that would give an invalid BIP32 master key is rejected instead of used.

**UI**
- The debug page can sweep a bid's swipe payout by bid ID.  It recovers payouts the
  automatic sweep misses.  It refuses while a mercy tx is still to be sent.

**Upgrade note**
- 0.18.7 was tagged without its version bump.


0.18.7
==============

**Security / hardening**
- The swipe tx pays a key derived for the swap instead of an address from the wallet's
  pool, on coins that send a mercy tx.  The wallet can no longer select the swipe payout
  for another tx before the mercy tx has spent it, and the mercy tx now also moves the coin
  into the wallet.  BCH is unchanged: its covenant pays the swipe to a wallet address, which
  stays locked until the mercy tx spends it.

**Fixes**
- Electrum-backed wallets can spend their own unconfirmed change, as a full node wallet
  does.  Funding a tx soon after another one no longer fails for lack of confirmed UTXOs.
- The inputs of a prefunded bid are unlocked when the bid expires.
- When accepting an adaptor-sig bid fails after the lock tx has been funded, its inputs
  are unlocked.  The accepted state and its message links are saved together, so a
  failure leaves no partly accepted bid behind.
- A failed `smsgsend` with no response logs the real error.  In debug mode it raised an
  unrelated error that hid the cause.

**UI**
- A Monero or Wownero wallet that can't be reached no longer shows a balance of 0 on the
  wallet page.  The last known balance stays until the wallet responds.
- Pending balances no longer flicker, and each badge only updates for its own coin.

**Daemon updates**
- Litecoin 0.21.5.7 -> 0.21.5.8


0.18.6
==============

**Fixes**
- Monero RPC through Tor: every call opens its own SOCKS connection.  Threads were sharing
  one cached connection, which produced "Request-sent", "Idle" and broken socket errors.
- `allowed_hosts` entries in host:port form, e.g. `my.onion:12700`, are accepted by the
  Origin check.  Only bare hosts and full origins matched before, so a POST from such a
  host was rejected as cross-origin.
- The login and unlock pages show the server's actual rejection reason.  A Host or Origin
  rejection was reported as "Invalid password".
- The `electrum_poll_interval` chain client setting is applied.  It was never copied from
  the config, so the default was always used.
- Block target times corrected for BCH, Firo and Litecoin, and added for Monero and
  Wownero.
- The compatibility path that searched the swipe tx for a mercy output is removed.  0.18.5
  already refuses adaptor-sig swaps with peers below protocol version 6, so an old-style
  mercy output can no longer arrive.
- Connections to the websocket port that are not a websocket handshake (port scans, TLS
  hellos, plain HTTP) are closed instead of raising a traceback in the handler thread.

**Settings**
- New setting `check_electrum_legacy_funds`, off by default.  When on, electrum-backed BTC
  and LTC wallets query the balance of legacy addresses left from a full node wallet
  migration and show a banner if any hold funds.  The check runs with the full scans only.
- `check_updates_seconds` defaults to 4 hours, down from 1 day, and can be set from the
  settings page.
  - `check_updates_seconds` sets how often BasicSwap checks for a newer release on GitHub.

**UI**
- Mobile menu items are aligned.

**Daemon updates**
- Litecoin 0.21.5.6 -> 0.21.5.7


0.18.5
==============

**Security / hardening**
- The mercy keyshare is sent in a transaction of its own instead of as an extra output on
  the swipe tx. The mercy tx is only sent once the swipe tx has confirmed.
- The node gives up watching for a mercy tx after a bounded number of blocks and records
  why, rather than leaving the bid waiting for a tx that will never arrive.
- Sending a mercy is enabled by default again, reversing the temporary opt-in of 0.18.4.
  One setting now controls the default for every coin.

**Fixes**
- Price lookups no longer spam a rate-limited source.  The backoff is shorter and every
  caller now respects it.

**Database**
- New setting `expire_unused_offers`, on by default, removes expired offers that never
  received a bid.  Offers that carry bid history are left to `expire_db_records`, which is
  unchanged and still off by default.
- The expiry prune runs as set-based deletes in batches, with a cap on the work done per
  pass so a large backlog drains over several main loop cycles rather than holding the
  database lock for the whole run.
- Old coinhistory and coinvolume rows are trimmed.
- Indices added on `bids.offer_id`, `xmr_offers.offer_id` and
  `message_network_links(linked_type, linked_id)`.

**UI**
- The bid debug header is only shown in debug UI mode.

**Daemon updates**
- Firo 0.14.17.2 -> 0.14.18.0

**Upgrade note**
- The adaptor-sig protocol version is raised to 6, and the minimum accepted version with
  it.  This release will not accept adaptor-sig offers or bids from 0.18.4 and earlier.
  Secret-hash swaps are unchanged.
- `expire_unused_offers` defaults to on, so expired offers with no bids are removed on the
  first expiry pass after upgrading.  Set it to false before starting if you want to keep
  them.


0.18.4
==============

**Security / hardening**
- Mercy outputs are temporarily opt-in.  When a swap fails and the follower swipes the
  chain A lock refund output, a mercy output reveals the follower's chain B keyshare so
  that the leader can still recover their coin.  Sending one is no longer automatic and
  must be enabled explicitly.

**Fixes**
- Bids CSV export: the from and to amount and coin columns were written in the opposite
  order to their headers.

**UI**
- The settings page shows whether mercy outputs are enabled for each coin.

**Dependencies**
- pyzmq 27.1.0 -> 27.2.0


0.18.3
==============

**Security / hardening**
- Adaptor-sig swaps: the chain A lock spend tx now pays a higher absolute fee than the
  pre-refund tx.  Both spend the same lock output, so a leader could let the follower
  broadcast the lock spend tx and then replace it with the pre-refund tx by RBF once the
  timelock matured, taking both legs.  The pre-refund tx pays to a p2wsh output and was
  the larger of the two, so at the agreed rate it paid the larger fee; Bitcoin Core v29.1
  lowered the incremental relay fee to 100 sat/kvB, which brought the replacement within
  reach.
- Adaptor-sig swaps: the lock refund script now carries a one block sequence lock on its
  2 of 2 branch.  Without it the pre-refund tx and the refund spend tx could be submitted
  together as a package that outpaid the lock spend tx, reaching the same replacement by
  another route.
- Adaptor-sig swaps: BIP68 relative time locks are measured from the median time past of
  the block before the one holding the lock tx, as consensus does, rather than from that
  block's header time.  The header time runs ahead of the median time past, so the margins
  that gate releasing the lock secret and publishing the lock spend tx could read the
  refund timelock as further away than it was.
- The chain median time no longer falls back to the last value fetched when the daemon or
  Electrum server cannot be reached.  A stale value overstates the time remaining on a
  refund timelock by the length of the outage, in the direction that lets those margins
  pass when they should hold.
- Fee rate verification allows 10 sat/kvB above the agreed rate rather than 20.

**Upgrade note**
- The adaptor-sig protocol version is raised to 5, and the minimum accepted version with
  it.  This release will not accept adaptor-sig offers or bids from 0.18.2 and earlier.
  Secret-hash swaps are unchanged.
- Adaptor-sig swaps already in progress when the node is upgraded keep verifying the lock
  spend tx fee under the previous rule, so upgrading mid-swap does not strand them.


0.18.2
==============

**Security / hardening**
- Adaptor-sig swaps: don't publish the chain A lock spend tx when the refund timelock is
  close to expiring.
- Default the `min_relay_fee` setting to 0.00001 for Bitcoin.  Bitcoin Core lowered its own
  `-minrelaytxfee` default from 1000 to 100 sat/kvB in v29.1, so this is the more
  conservative of the two: offers below 1000 sat/kvB are refused even where the node would
  relay them.


0.18.1
==============

**Security / hardening**
- Adaptor-sig swaps: don't send the chain A lock release secret when the refund timelock
  is close to expiring.  Releasing late leaves the follower's lock spend tx and the
  leader's refund tx able to reach the mempool at the same time.  The margin is set by
  `sc_lock_release_min_margin`, one hour by default.
- Raise the default minimum sequence lock to two hours, so that an offer at the minimum
  lock value still leaves room to release the secret ahead of the margin above.

**Refactors**
- Remove the temporary repair for invalid lock tx A refund tx sighash types.


0.18.0
==============

**Security / hardening**
- Secret-hash contracts: reject scripts with trailing opcodes.
- Adaptor-sig swaps: transaction fee verification no longer accepts a rate slightly below the one
  agreed in the offer.  The comparison allowed 19 sat/kvB of leeway in either direction.
  Fees are now rounded up when building transactions, so a transaction always meets the
  rate it was built for.
- Fee validation: apply a relay-fee floor on Electrum connections, where there is no daemon
  to query for one, and apply the floor to a configured `low_feerate` as well.
- Electrum: pin server TLS certificates.
- Electrum: server entries use TLS unless explicitly downgraded with a `:t` marker; the
  port no longer implies the transport.  An unmarked entry is treated as plaintext only for
  .onion, LAN and loopback hosts, which authenticate the endpoint by other means.
- Electrum: require confirmed UTXOs when funding swap transactions.
- Decred: generate passwords with `secrets` rather than `random`.

**Fixes**
- Password verification rejected valid hashes when the salt contained "60".
- Bids: fix subfee bids on PART blind.
- Bids: clamp to the offer rate when the bid amount is omitted.  A partial bid on a
  fixed-rate offer took the offer's full amount for the other side.
- Offers: fix early revoke of an in-flight offer.
- Queued actions: a failed spend check no longer blocks the queue.
- Guard against a missing bid in processFoundScript.

**Electrum**
- Select coins from every signable address.
- Serialise socket reads and writes.
- Fix connection churn.

**AMM**
- Fix rate poisoning: modes that derive a rate from the orderbook now require `minrate` to
  be greater than zero, so a manipulated orderbook cannot pull an offer's rate down without
  a floor.
- Fix a KeyError caused by a max_rate/maxrate template key mismatch.  Configurations are
  standardised on `max_rate` and legacy `maxrate` entries are migrated.

**Daemon updates**
- Decred bumped to v2.1.6 [mandatory]
- Firo bumped to v0.14.17.2 [mandatory]
- Dash bumped to v23.1.8
- Bitcoin Cash bumped to v29.1.0

**Prepare**
- Fix Bitcoin Cash 29.1.0 prepare on macOS, which changed its release asset names.

**Other**
- coincurve raised to v04.

**Upgrade note**
- Fee verification is stricter in both directions: transactions are built with the fee
  rounded up, and a rate below the one agreed in the offer is rejected.  Peers on earlier
  versions round the fee to nearest when building, which lands a satoshi low roughly half
  the time, so swaps against them can fail fee verification.
- Electrum server entries without a transport marker are now TLS.  Existing plaintext
  entries that are not .onion, LAN or loopback need an explicit `:t` marker added.
- AMM templates using `maxrate` are migrated to `max_rate` automatically.  Templates using
  an orderbook-derived rate mode are skipped unless `minrate` is set above zero.


0.17.9
==============

**Security / hardening**
- Adaptor-sig swaps: check the bid state sooner.  A failed check no longer persists the message.
- Swap timeouts: measure the lock transaction timeout from the bid's last state change
  rather than from its expiry, so a bidder's chosen bid validity period can no longer
  extend how long the other side waits.
- Offers: block count based lock types are rejected outside regtest.

**Fixes**
- The default and maximum for `sc_lock_tx_timeout` and `sc_lock_tx_mempool_timeout` were
  transposed, so both were clamped to the maximum instead of using the intended default.
- Reduced the default and minimum lock transaction timeout to 20 minutes, so a stalled
  counterparty is abandoned sooner.
- Automation: fix the cumulative bid value cap on reversed offers.  It compared totals in
  one chain's units against the offer amount in the other's, so the cap never triggered.
- Queued actions: retry bid acceptance after a transient error instead of erroring the bid.
- Treat socket errors, and timeouts other than read timeouts, as transient.

**Daemon updates**
- Litecoin bumped to v0.21.5.6.
  - This release contains important security fixes.
    - Please make sure to upgrade ASAP.

**Upgrade note**
- The lock transaction timeout now defaults to 20 minutes rather than several hours.  Bids
  waiting on a counterparty's lock transaction will time out considerably sooner; raise
  `sc_lock_tx_timeout` if you need the previous behaviour.


0.17.8
==============

**Security / hardening**
- BCH swaps: bind the covenant's signature-check public key to the pubkeys agreed during
  the bid.
- BCH swaps: verify the exact covenant fee.  The covenant requires the spent value minus
  the output value to equal the script's mining fee exactly, but the redeem and
  refund-spend transactions were built from a fee *rate*.  With any non-default fee rate
  both exit paths were unbroadcastable once the lock transaction was on chain.
- BCH swaps: bind the covenant mining fee to the fee rate agreed in the offer.

**Fixes**
- BCH: fix the fee rate at 1000 sat/kB, so the covenant's absolute fee is stable across
  nodes rather than depending on the local fee estimate.

**Refactors**
- Range-check decoded transaction output values in the lock, refund and spend verifiers
  for Bitcoin-derived coins, Bitcoin Cash and Decred.
- Documented the absolute-fee convention on the BCH interface.


0.17.7
==============

**Security / hardening**
- Adaptor-sig swaps: verify the hashtype byte on signatures received from a peer.
  A counterparty could relabel an otherwise valid signature so that it passed local
  verification but was rejected by the node, leaving the coin A lock unspendable.
  Affects the script-coin side of adaptor-sig swaps for Bitcoin-derived
  coins; Bitcoin Cash is not affected.

**Fixes**
- Adaptor-sig swaps: automatically repair a coin A lock refund tx whose signatures carry a
  mislabelled hashtype, so swaps affected by the above can refund without manual recovery.
- AMM: reserve estimated transaction fees when sizing offers. New `fee_reserve_mult`
  option (default 4); templates are skipped while a fee estimate is unavailable.
- AMM: account for in-flight amounts when reposting `fixed_total` and `one_time`
  templates, so a repost is not sized above what the wallet can still fund.
- AMM: fetch wallet balances once per coin per loop instead of once per template.
- Bids: reject bids made on, and bids received for, revoked or otherwise inactive offers.

**Refactors**
- Replaced `assert` with `ensure` throughout.
- Adaptor-sig swaps: check the keyshare recovered from a counterparty's on-chain witness
  against the pubkey agreed during the bid, so a bad recovery is reported by cause
  instead of surfacing later as an unexplained chain B spend failure.

**Other**
- Build: bump `actions/setup-python` from 6 to 7.


0.17.6
==============

**Security / hardening**
- Offer revokes: refuse to broadcast revokes for missing, expired, or inactive offers.
- Offer revokes: drop incoming revokes for provably expired offer ids (timestamp embedded
  in the offer id; max 48 h TTL) before any database access or logging.
- Offer revokes: verify revoke signatures against the sender address before storing
  revokes for unknown offers, so junk revokes cannot evict pending entries.
- Auth: session heartbeat to prevent static timeout on idle tabs.
- Auth: login redirects back to the previous page via cookie after re-authentication.
- AMM: GUI uses auth token instead of storing plaintext password.

**Fixes**
- Offer revokes: deduplicate repeat revokes and reduce log spam; expand pending-revoke
  cache (48 → 1000).
- Offers: fix standing offers with a non-zero reserve floor stalling indefinitely.
- Offers: check wallet floor once per coin instead of per offer.
- Adaptor-sig swaps: don't attempt to refund the coin-B side when the lock tx doesn't exist.
- Automation: respect `max_concurrent_bids` on accepted reverse-ads offers.
- Litecoin: use BTC's `unlockWallet` for plain LTC; shared seed unlock for MWEB to avoid drift.
- Monero: treat "not enough money" as transient (retry instead of fail).
- Wownero: use XMR's `openWallet` optimization.
- Startup: fix UI unlocking with partial wallet unlock.
- Electrum wallets: skip deposit address regeneration when wallet ownership cannot be verified.
- Auth: don't send login attempts to an offline server; show server status on lock screens.
- Auth: live reload auth config on bad login attempt.
- AMM: track templates by id instead of name; auto-migrate missing ids.
- AMM: hide inactive offer pill when an active offer exists for the same template.
- AMM: fix `createoffers.py` standalone usage when imported from the basicswap package.

**GUI**
- Wallet: show Electrum transaction history.
- Wallet: page-scoped tx history loading (don't fetch all coins at once).
- Wallet: filter tx history by swap / MWEB / blind / anon / spark type.
- Auth: shared login/unlock template (`auth_base.html`).
- Settings: client auth configuration UI.
- AMM: remove clientauth setting from AMM GUI (moved to main settings).

**Tests**
- Added `test_revoke_offer.py` (revoke send/receive, expired guard, signature validation, dedup).
- Added `test_createoffers_state.py` (AMM id tracking state).
- Extended `test_amm_config_api.py`.


0.17.5
==============

**Security / hardening**
- Adaptor-sig swaps: ignore replayed coin-A lock-signature messages and gate the coin-A lock send.
- Adaptor-sig swaps: re-create a purged coin-B lock action after a restart.
- Adaptor-sig swaps: verify and record the received lock-release esig even when
  the bid is in an error state.

**Fixes**
- Networking: classify socks/proxy errors as transient so they retry instead of failing.
- Sub-fee bids:
  - Fix an off-by-one when verifying the sub-fee-bid fee;
  - Disable the "Send Bid" button while a sub-fee bid is processing.
  - Fix regression where electrum UTXOS were locked when creating prefunded tx instead of bid.
- Electrum: use the scrypt hash for the Litecoin PoW check.
- SMSG: add a timeout and page through results for bulk message reads.
- DB: set `state_time` for HTLC swaps.
- Decred: Fix prefunded transactions and the prepare / mercy tx.
- AMM: fix autostart when `htmlhost` is `0.0.0.0`.

**Refactors**
- offers: Bypass legacy limit for standing/fixed/onetime offers.

**Daemon updates**
- Bitcoin bumped to v29.4.
  - Added alternative PGP key
- Dash bumped to v23.1.7.
- Monero bumped to v0.18.5.1.

**Tests / CI**
- Added Dash, Dogecoin, Firo, Namecoin and Decred coverage to CI.
- Extra coin tests now run only on pull requests; added a manual `workflow_dispatch` trigger,
  coin-pair options, and a dedicated `test_electrum.py` workflow.


0.17.4
==============

**Security / hardening**
- Particl blind swaps: verify the lock-tx-spend output pays the expected address.

**Electrum**
- Confirmations are now Merkle-verified against the block header.
- Watch-only (keyless) balances are no longer included in spendable wallet balances.

**Fixes**
- Config: a string `allowed_hosts` value is normalised to a single-element list rather than
  being iterated per character.
- Added an `unsafe_allow_any_host_without_auth` override to run with `"*"` in `allowed_hosts`
  without `client_auth_hash` set.
- AMM: fixed the AMM UI connection under Docker when `htmlhost` is set to `0.0.0.0`.
- Active-swap loops: snapshot `swaps_in_progress` before iterating.
- Queued swap actions now retry on transient daemon/RPC errors instead of failing the
  action outright.
- Particl blind swaps: attach the mercy output on the lock-refund swipe tx

**Tests / CI**
- CI runs the `test_coins` suite for Particl blind and Particl anon (in addition to plain
  Particl) when `interfaces/part` changes.
- CI pytest suites now exit early on the first failure.
- Added tests for Merkle proofs, Electrum median time, adversarial Electrum responses,
  transient-action retries and Electrum watch-only balances.


0.17.3
==============

**Security / hardening**
- Web UI: added a Host-header allowlist to defend against DNS-rebinding attacks.
  Requests whose `Host` header is not `localhost` / `127.0.0.1` / `::1` (or a
  configured host) are now rejected. A new `allowed_hosts` setting lists additional
  hostnames/origins for LAN, mDNS or reverse-proxy access; loopback access — including
  Docker with the port published to localhost — needs no configuration.
- Web UI: the cross-origin (CSRF) check now validates the request `Origin`/`Referer` as a
  full origin (scheme + host + port) against the allowed origins.
- Web UI: the WebSocket server now validates the handshake `Origin`, closing a cross-site
  WebSocket hijack. Browsers cannot spoof `Origin`.
- `allowed_hosts` entries may be a bare host (matches any scheme/port on that host) or a
  full `scheme://host[:port]` origin (exact match, for reverse proxies). `"*"` disables
  only the Host-header check and requires `client_auth_hash` to be set; the Origin/CSRF and
  WebSocket origin checks remain enforced.
- Adaptor-sig swaps: constrain which bid states accept the lock-release,
  coin-A-lock-signature and lock-spend P2P messages, and reject messages for
  revoked/inactive offers. Prevents a hostile or replayed peer message from mutating a
  finished/terminal bid or resurrecting it into an active swap.

**Fixes**
- GUI: the header "Bids" link navigates to the correct page.
- Electrum: use .onion servers only when Tor is enabled.

**AMM**
- Remove a redundant fixed-total offers check.
- Offers: correct the fixed-total budget calculation for reverse adaptor-sig swaps.

**Tests**
- Unit tests for the Host allowlist, same-origin and WebSocket origin checks.
- Added Particl blind/anon coverage to `test_coins.py`.


0.17.2
==============

**Security / hardening**
- Adaptor-sig swaps: track the coin A lock refund tx to `blocks_confirmed` depth before
  publishing the lock refund spend tx. The refund spend reveals the leader's key share
  to the counterparty; publishing it while the refund tx is still unconfirmed could let
  a released follower recover that share and race both legs of the swap.
- Adaptor-sig swaps: wait for the coin B lock tx to reach spendable depth before the
  follower broadcasts a chain B lock refund recovery spend (`recoverXmrBidCoinBLockTx`),
  matching the existing gate on the leader redeem path.
- Particl spent-index watcher: skip spends reported by `getspentinfo` until they have a
  known block height, matching the Electrum feeder's confirmed-only behaviour.

**Fixes**
- BCH adaptor-sig swaps: re-arm the mercy-tx watched script when reloading in-progress
  bids after a restart. The watch was only kept in memory and could be lost in the
  pre-refund state, so a mercy tx arriving after restart might go unnoticed.
- Create Offer: align manual single-offer contract-lock presets with AMM (quick-pick
  4/8/12/24 h, default 24 h, max 24 h; was 12/24/48/72 h with default 32 h).
- AMM edit UI: remove a stray lock-time option that did not belong on the template
  edit form.

**AMM**
- Send offer revoke messages as POST (was GET).
- Revoke standing offers when an in-flight or completed swap changes the offer's
  effective availability (fixed-total / standing logic).
- AMM tables: send a revoke when disabling an offer from the GUI, so the network copy
  is withdrawn immediately instead of waiting for the next automation cycle.

**GUI**
- Bid page: live updates over WebSocket (`bid_changed` events) so swap progress
  refreshes without manual reload.
- Bid page: clearer human-readable state descriptions for adaptor-sig and secret-hash
  swaps, including confirmation-depth context where relevant.
- Bid page: show a green status indicator while a bid is actively progressing.

**Tests**
- BTC→XMR: regression test that the leader does not publish the lock refund spend
  while the lock refund tx is unconfirmed.
- BCH→XMR: regression test that the mercy-tx watch is re-armed after reload.


0.17.1
==============

**Security / hardening**
- BTC/LTC adaptor-sig swaps no longer classify unrecognised spends of the chain A lock tx
  as refunds. Only exact matches against the precomputed spend/refund txids are accepted
  (the prevout fallback remains for BCH, where txids are malleable), preventing a malicious
  Electrum server from forcing a false pre-refund state.
- Electrum fee estimates exceeding the configured high_feerate are rejected at the source
  and fall back to the default rate. The fee-rate ceiling is also enforced when combining
  non-segwit prevouts. Prevents fee-inflation griefing by a malicious Electrum server.
- Act on Electrum-reported spends only once confirmed, matching full-node behaviour.
- Auto-migrate imported private keys still stored in the legacy XOR format to AEAD
  (ChaCha20-Poly1305) on first access.
- Validate and rate-limit Simplex connection request invitations before passing to /connect.
- Only dispatch route links belonging to the connected route on Simplex contact-connected events.

**Fixes**
- Fix crash in spendBLockTx when the Electrum backend fails to return the chain B lock tx
  or the expected output is missing; getBLockTxo now fails closed with a clear error
  instead of raising UnboundLocalError.
- Keep the BCH mercy tx watch alive when an unrelated tx pays the watched script.
- Don't attempt queued actions while the system is locked.

**AMM (v0.5.1)**
- Fix duplicate offers.
- Fix template save regression that blocked editing, disabling, deleting, and adding
  templates when any standing offer had min_coin_from_amt of 0.
- Restore min_coin_from_amt = 0 as a valid wallet floor for standing offers
  (0 = no reserve, sell until the wallet is empty). Only negative values are rejected.
- Saving the config from the form now validates the whole file first and reports all
  failing templates instead of only the first.
- The page keeps a backup of the config before add/edit/enable/disable/delete and
  restores it if the server rejects the save, keeping the screen in sync with what is
  actually saved.
- Edit form no longer drops a stored minimum balance of 0; editing a template preserves
  fields that are not shown in the form.
- AMM start wizard no longer requires a positive minimum balance on all enabled offers.
- Allow duplicate template names; restore the default offer name.
- Remove duplicate template name rejection from the AMM add/edit UI.
- Remove duplicate name checks when creating offer/bid templates via the API.
- Remove duplicate name validation from validate_amm_config() for offers and bids.
- Pre-fill new template modal with "Unnamed Offer" again instead of an empty name.
- Update test: duplicate names are allowed
  - aligned with createoffers.py, which renames name → name_2, etc. on load.

**GUI**
- Offer page: searchable send-from address dropdown (by label or address), limited to
  the 50 most recent addresses to prevent the browser hanging with large address lists.
  The currently selected address is always included.
- Wallet page: fix buttons and the type-to svg.

**Prepare**
- Uses a separate gpg homedir (DATADIR/gnupg) so imported PGP pubkeys stay isolated when not
  running in docker.
- PGP pubkeys are imported before verifying signatures
  - Avoids "Signature made by unknown key." warnings.

**Tests / CI**
- Run BCH/LTC CI tests only when coin-specific code changes
- Add test_amm_config_api to CI.


0.17.0
==============

- Updated DB (v37)
- GUI bumped to v4.0.0.
  - Live table updates via WebSocket (+ new_offer, offer_revoked, offer_expired, swaps, bids).
  - Template validation (client + server).
  - UI badges: offer mode, running offers/bids, exhausted, fixed-total progress, stale/revoked/expired.
  - Updated enable/disable toggle (green/red), save via API.
  - Update footer design.
  - Fix header counter desk/mobile.
  - GUI: Create Offer redesign
    - Market rate comparison and estimated network fee.
    - Added: Failed publishes keep your data so you can retry from review and correct your offer settings.
    - Better alerts (success/error/default).
    - Table of competing offers.
    - Offer modes:
      - One-time: fills once, then auto-closes (new default for manually created offers).
      - Fixed total: repeats until a cumulative total_to_sell is reached, then closes.
      - Standing: repeats continuously, skipping new offers while the wallet would drop below a reserve floor (min_coin_from_amt). Default for AMM templates.

- AMM updates:
  - Added version. (v0.5.0)
  - AMM/New offer page: per-offer budget and fill tracking so an offer can't be filled more times than intended.
  - JSON APIs: POST /amm/config, GET /amm/state (runtime + bid runtime).
  - Script persists fill progress across restarts / backend aggregates live fills across reposts.

- feat: set a destination address for reversed (adaptor-sig) swaps.New: 3-step flow: Trade → Terms → Review, plus a dedicated success page after published.

**Security**
This release hardens the local web UI against a malicious page in the user's
browser and against untrusted callers.
- Enable Jinja2 autoescape in templates.
- Add a CSRF token to forms.
- Block cross-origin POST requests.
- Require POST for state-changing JSON endpoints.
- Restrict the URL scheme allowed for js_readurl.
- Prevent path traversal in /static file serving.
- Harden the shutdown token, debug_ind, and session cookie.
- Restrict wallet seed export to local or authenticated callers.
- Encrypt imported Electrum-wallet private keys with AEAD (ChaCha20-Poly1305, per-record
  random nonce, domain-separated master-derived key). Decryption stays backward compatible
  with the legacy format.

**Fixes**
- interface/bch: use lock_time_1 for the lock-refund-tx input nSequence.
- fix: bind BCH covenant timelocks to the offer.
- fix: use the bip44 path for the wallet seedid in descriptor mode.
- fix: clamp the Electrum fee estimate for withdrawals.
- fix: ensure bid_rate is positive.
- fix: lock prefunded bid tx inputs, and add lock_unspent to _fundTxElectrum.
- http: use the correct application/json header.

**Startup / unlock robustness**
- Require all wallets to unlock before unlocking the system.
- Don't treat an RPC timeout as a missing seed during unlock; retry getWalletSeedID with
  exponential backoff and raise on persistent failure instead of wrongly running
  sethdseed/encryptwallet on an existing, still-locked wallet.
- Skip checkAndNotifyBalanceChange while the system is locked.
- Extend the getnetworkinfo timeout so slow daemons don't stop basicswap on startup.

**AMM**
- Skip templates with inactive coins instead of killing the AMM.
- Don't autostart the AMM while the system is locked.
- Add contract lock time to the GUI and script; remove a stray lock time option.

**Refactors**
- xmr: only open_wallet when a wallet change is expected.
- Keep coin specific code more contained to interface folders:
  - Move chainparams into each coin's folder and migrate interface/contrib into the coin dirs.
  - Untangle bin/prepare.py.
- Consolidate linter config and remove unused code.

**Tests**
- Add all coins to test_xmr_persistent.py.
- Add new test_coins.py which works for any coin pair.
- CI: split into a matrix and run jobs concurrently.
- test_offer.py (Selenium test).
- New tests covering AMM offer tracking, test_amm_config_api.py.


0.16.6
==============

- feat: ui add skip fee checks checkbox when placing bids
- build: add alternative dash release signer

**Fixes**
- fix: Improve Part anon and blind scriptless lock tx detection and spending
- fix: Add more limits to split messages
- fix: Check if offer matches reverse state for incoming messages
- fix: solve BCH regression not finding refund txns.
  - Add haveSignedLockRefundTx
- Firo spark withdraw fix
- Prevent reused receive addresses and fix the gap-limit calculation in the Electrum HD wallet.
  - Previously an address could be handed out again even after it had already been used,
    and the gap-limit check looked at the total derivation index instead of the run of
    trailing unused addresses, so address reuse could trigger at the wrong time.
  - This adds an ever_used flag to wallet addresses (with a DB migration for existing wallets),
    only recycles addresses that were never used, and bases the gap-limit decision on the number
    of unused addresses at the end of the chain. Addresses are marked used when they're handed out or first receive funds.
- amm: dialog fixes
  - amm: ensure swap type auto-updates
  - amm: dont silently change the coin_to when both coins are the same

**Refactors**
- swaps: only enforce secret hash if both coins are same type
- refactor: ease validateFeeRate limits
- refactor: use gettxout in getLockTxHeight() when possible
- refactor: log event for invalid ptx seen
- refactor: log event for invalid lock tx a
- refactor: check pending transfers before sending xmr lock tx
- refactor: reduce log clutter
  - Show xmr_b_half_privatekey_remote debug message only when it's expected to be there.

**Updates**
- dash: Bump to 23.1.4 mandatory
- particl: Bump to 27.2.4


0.16.5
==============

- Updated docker base images to Debian Trixie.
- By default reject secret hash type offers where the coin pair could use adaptor sig swap.
  - override with "strict_swap_type" setting.
- Verify follower's script chain lock refund tx sig.


0.16.4
==============

- Security: Always require the initiate tx output index and value for secret hash swaps.
  - Strengthens the 0.16.3 fix: the amount check can no longer be skipped when the output value is unavailable; the swap is now rejected (fails closed) instead of proceeding.
- Security: Also double check the participate tx output amount for secret hash swaps.
- Raise minimum Python version to 3.11.


0.16.3
==============

- Automatic fee validation.
  - Prevent sending bids to offers
  - Reject received offers, and
  - Prevent sending offers where the chain feerates are out of range.
  - Valid feerate range is the node's estimated feerate for confirmation in 24 blocks to 4x the estimated feerate.
    - The minimum feerate confirmation can be adjusted with the "low_fee_conf_target" setting.
    - If "low_feerate" is set above 0 it is used instead of the dynamic feerate with "low_fee_conf_target".
    - The maximum feerate multiplier can be adjusted with the "high_estimated_feerate_multiplier" setting.
    - If "high_estimated_feerate_multiplier" is set below 1.0 the max feerate can be set with the "high_feerate" setting.
- New setting "startup_delay":
  - Adjusts the time waited for coin daemons to start between "startup_tries".
  - Valid as a base setting and can be overridden per coin with chainclients settings.
- Add subfee bids.
  - Enables a user to create a bid specifying the amount before the lock tx fee.
    - Currently only works when the coin to is not XMR like.
- Set Adaptor sig bid type as default where possible.
- UI:
  - offer page:
    - Fixed feerate from other chain displayed for reversed swaps.
    - Added warning text for fee above 1.2 x local estimate.
    - Added subfee bid option.
- Increase DCR fee estimate by 1 byte.
- Waits for the refund and refund spend txn locks to expire before trying to submit them.
- Fixed bug where initiate tx amount was not checked for secret hash swaps.


0.14.5
==============

- ui: Fixed incorrect swap direction shown on active swaps page.
- ui: Fixed incorrect amounts shown on active swaps page for reverse swaps.
- cores: Firo  v0.14.14.1
  - Required for hardfork on 2025-05-28.
- Allow starting with a subset of configured coins.
  - New `--withcoin` and `--withoutcoin` options for basicswap-run.
- Timeout waiting for mutex on shutdown.
  - Waits a maximum of 5 seconds for any processing to complete.


0.14.2
==============

- BCH support.
- Mercy outputs on swipe txns of BTC descended coins.
  - Disable by setting 'altruistic' to false in basicswap.json
- Removed sqlalchemy.
- Incoming expired offers no longer raise an error.


0.13.2
==============

- Remove protobuf and protoc dependencies.
- Include mnemonic dependency directly.


0.13.1
==============

- coins: Add Decred.


0.13.0
==============

- GUI v3.0
- Bid and offer states change when expired.
- bid amounts are specified directly and not constructed from rate.
- Breaks compatibility with prior versions.
- Added enabled_chart_coins setting for which coins to show on the offers page.
  - Blank/unset for active coins.
  - All for all known coins.
  - Comma separated list of coin tickers to show.
- basicswap-run will rewrite litecoin.conf file to add config required to run Litecoin 0.21.3 in pruned mode.
- On new offers page a blank amount-from is auto-filled from amount-to and rate.


0.12.7
==============

- basicswap-prepare
  - Sets --usetorproxy automatically when tor is enabled on existing installs for commands that access the network.
    - Disable with --notorproxy
  - Switch the LTC download URL to github (works over Tor)
  - Sets `wshost` to match `htmlhost` by default
- doc: Simplify docker tor install notes.
- Basicswap will set monero-wallet-rpc proxy when Tor is enabled if the host ip setting (`rpchost`) for the monerod instance is not a private ip.
  - Works for automatically selected daemons too.
  - Override with a `use_tor` parameter in the Monero section of basicswap.json.
- Basicswap sets monero-wallet-rpc `--trusted-daemon` if the host ip setting for the monerod instance is a private ip.
  - Override with the `trusted_daemon` parameter in the Monero section of basicswap.json.
    - Defaults to auto.
      - Override in basicswap-prepare with `--trustremotenode`
- Add settings in basicswap.json to set Monero rpc timeouts
  - `rpctimeout`, `walletrpctimeout` and `walletrpctimeoutlong` in the Monero section of basicswap.json.
  - `wallet_update_timeout` in basicswap.json to set how long the wallet ui page waits for an rpc response.
- ui: Renamed unconfirmed balance to pending and include immature balance in pending.
- Fixed LTC create utxo.
- ui: Changed 'Subtract Fee' option to 'Sweep All' on XMR wallet page.
- ui: Added An Estimate Fee button on XMR wallet page.
- ui: Added a Force Refresh button on XMR wallet page.
  - get_balance (if called) at the end of withdrawCoin is correct, subsequent get_balance calls return old balance for a while.


0.12.6
==============

- ui: Display count of locked UTXOs on wallet page.
  - Only shows if locked UTXOs is > 0


0.12.5
==============

- Unlock wallets logs an error when failing to unlock a wallet.
- Fixed bug where failed unlock prevents processing incoming smsg messages.


0.12.4
==============

- LTC creates a new wallet to hold MWEB balance.
  - MWEB wallet should be be automatically created at startup or when unlocked if system is encrypted.


0.12.3
==============

- New basicswap-run parameter startonlycoin.
  - If set basicswap-run will only start the specified coin daemon/s.


0.12.2
==============

- Updated coincurve and libsecp256k1 versions.
  - Avoids needing secp256k1_generator_const_g as it's not accessible from a dll.
- Fix missing ripemd160 on some systems.


0.12.1
==============

- Firo and Navcoin send utxo outpoints with proof of funds address+sig.
  - Avoids missing scantxoutset command
  - Firo Bids will be incompatible with older versions.
  - Bids for other coins should still work between versions.
- Firo uses workarounds for missing getblock verbosity and rescanblockchain
- Coins without segwit can be used in reverse adaptor sig swaps.


0.11.68
==============

- Temporarily disabled Navcoin.
  - Untested on mainnet.
- Fixed bug where requesting a new XMR subaddress would return an old one.


0.11.67
==============

- Added support for p2sh-p2wsh coins
- Added Navcoin
- Fixed Particl fee estimation in secret hash swaps.
- Raised adaptor signature swap protocol version to 2
  - Not backwards compatible with previous versions.


0.11.66
==============

- Fixed bugs in getLinkedMessageId and validateSwapType.


0.11.65
==============

- smsg: Outbox messages are removed when expired.
- Fixed BTC witness size estimation.
- Added option to remove Offers and bids from the database automatically one week
  after they expire if they have no active bids.
  - Controlled by new settings: expire_db_records and expire_db_records_after
- ui: Show ITX and PTX status for adaptor sig type swaps.


0.11.64
==============

- protocol: Added reversed Adaptor sig protocol.
  - Runs the adaptor-sig protocol with leader and follower swapped to
    enable offers from no-script coins to script coins.

- Raised adaptor signature swap protocol version
  - Not backwards compatible with previous versions.


0.11.63
==============

- cores: Raised Particl and Monero daemon version.
- ui: Add debug option to remove expired offers, bids and transactions.
- ui: The abandon bid button is hidden if not in debug mode.
  - Abandoning a bid stops all processing.


0.11.62
==============

- ui: Persistent filters
- ui: Show only active bid and offer counts
- protocol: Require signature for chain B key half for same chain adaptor signature swaps.
  - Adaptor signature swaps are not backwards compatible with previous versions.


0.11.61
==============

- GUI 2.0


0.11.60
==============

- Accepted bids will timeout if the peer does not respond within an hour after the bid expires.
- Ensure messages are always sent from and to the expected addresses.
- ui: Add pagination and filters to smsgaddresses page.
- Removed dependency on particl-tx.
- Updated btcfastsync urls and signatures, added --skipbtcfastsyncchecks option to basicswap-prepare
  - If --skipbtcfastsyncchecks is set the script will use any file with a name matching the
    BITCOIN_FASTSYNC_FILE env var in the datadir without checking it's size or signature.


0.11.59
==============

- Added total_bids_value_multiplier option to automation strategies.
  - System won't automatically accept a bid for an offer if the sum of the values of all completed
    and in-porgress bids and the candidate bid exceeds total_bids_value_multiplier times the offer value.
  - default is 1.0.
- ui: The rpc page can send commands over http.
  - Must manually specify the argument types bsij for (bool, string, int, json).
- Removed error message for unprocessed revoke messages.
  - Some nodes won't have all messages.
- Started test framework for scripts.
- api: Can abandon bids.
- If wallets are encrypted the system will only load in-progress bids when unlocked rather than at startup.
- Can set overrides for automation strategies per identity.
- ui: Bids on expired offers won't show as available.
- api: getcoinseed shows seed id.
- ui: Can edit automation strategy data.
- ui: Fix pagination clearing filters
- Added restrict_unknown_seed_wallets option.
  - Set to false to disable unknown seed warnings.
- ui: Can edit offer automation strategy.


0.11.54
==============

- If the XMR daemon is busy the wallet can fail a transfer, later sending the tx unknown to bsx.
  - Check for existing transfers before trying to send the chain b lock tx.
  - Check for transfers in XMR_SWAP_SCRIPT_COIN_LOCKED state when bid is sent.
  - Continually try refund noscript lock tx in XMR_SWAP_FAILED state.
- showLockTransfers will attempt to create a wallet if none exists.
- tests:
  - Add B_LOCK_TX_MISSED_SEND debug event and test.
- Store the Dash wallet password in memory for use in upgradetohd
- Remove false positive warning.  Check for unlock_time transfer is not unlocked.
- ui:
  - Add 'Remote Key Half' to Show More Info section (with debug_ui on)
- api:
  - An unknown path will return an error instead of the default/index data.


0.0.32
==============

- Experimental tor integration


0.0.31
==============

- XMR swaps: Coin to balance is checked before sending a bid.
- Use getblockhashafter command in getWalletRestoreHeight where possible.
  - Avoids rpc Errno 49 issue
  - Reuse rpc connection when getblockhashafter is not available.


0.0.30
==============

- Core launch log messages are written to disk.
- Fixed bug when manually redeeming noscript lock tx with invalid amount.


0.0.29
==============

- Use unique key path per key type.
  - Incompatible with previous versions.
- XMR swaps: Can manually spend chain B lock tx if both keys are known.


0.0.28
==============

- Set working dir to datadir for daemons.
- Remove requests module dependency by implementing HTTP digest authentication client.
  - Reduces log messages
- New 'debug_ui' mode, locktime can be specified in minutes.
  - Must also reduce the 'min_sequence_lock_seconds' setting.


0.0.27
==============

- Track failed and successful swaps by address.
- Added rate lookup helper when creating offer.
- Prevent old shutdown link from shutting down a new session.
- ui: Connected XMR wallet to rpc page.
- Separate chain to generate smsg addresses.
- ui: Display XMR subaddress on wallets page.


0.0.26
==============

- Added protocol version to order and bid messages.
- Moved chain start heights to bid.
- Avoid scantxoutset for decred style swaps.
- xmr: spend chain B lock tx will look for existing spends.
- xmrswaps:
  - Setting state to 'Script tx redeemed' will trigger an attempt to redeem the scriptless lock tx.
  - Node will wait for the chain B lock tx to reach a spendable depth before attempting to spend.
- ui: Sort settings page by coin name.
- ui, xmr: List of candidate remote XMR daemon urls can be set through the http ui.


0.0.25
==============

- Fix extra 33 bytes in lock spend fee calculation.
- XMR swaps use watchonly addresses to save the lock tx to the wallet
  - Instead of scantxoutset.
- Add missing check of leader's lock refund tx signature result.
- Blind part -> XMR swaps are possible:
  - The sha256 hash of the chain b view private key is used as the nonce for transactions requiring cooperation to sign.
  - Follower sends a public key in xmr_swap.dest_af.
  - Verify the rangeproofs and commitments of blinded pre-shared txns.
- Add explicit tests for all paths of:
  - PARTct -> XMR
  - BTC -> XMR
  - LTC -> XMR


0.0.24
==============

- Can swap Particl Anon outputs in place of XMR


0.0.23
==============

- Enables private offers.


0.0.22
==============

- Improved wallets page
  - Consistent wallet order.
  - Separated RPC calls into threads.


0.0.21
==============

- Raised Particl and Monero daemon versions.
- Display shared address on bid page if show more info is enabled.
- Added View Lock Wallet Transfers button to bid page.


0.0.6
==============

- Experimental support for XMR swaps
  - Single direction only, scriptless -> XMR.
