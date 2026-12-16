# Glue Server

Settings for the glue server itself, in the `glue_server` section of
`basicswap.json`.

## TLS

A production glue must be reached over `wss://`.  Without `tls_cert` and
`tls_key` it serves plain `ws://`, and its startup line says so
(`Starting glue server at ws://...`).  Either give it a certificate:

```json
"glue_server": {
  "host": "<address>",
  "port": <glue port>,
  "tls_cert": "<path to the certificate>",
  "tls_key": "<path to the key>"
}
```

or put a TLS proxy in front of it: bind `host` to an address only the proxy
reaches, list the proxy in `trusted_proxies`, and have it pass the websocket
upgrade and `X-Real-IP`.

- Every message is smsg encrypted to its recipient and signed, so plain
  `ws://` exposes no swap content and lets no one alter a message.  It does
  expose who uses the glue, when and how much, and anyone on the path can
  drop or delay messages.
- Apps connect to whatever glue URL they are given, `ws://` included, on
  every network.
- The glue does not check the proof of work on incoming smsg messages (its
  difficulty applies only to what it sends), and it accepts any `Origin`.
  Neither is a defence here: misbehaviour scores and bans, per client key
  and per address, limit spam, and every message is signed.  An IPv6
  address counts as its /64 (`address_ipv6_prefix`), for the address ban and
  for `max_connections_per_address`, since one host can hold the whole
  prefix.

## Client Records

Each client key the glue has seen has a row in `glue_clients`: its
misbehaviour score and ban, when it was first and last seen, and its request
and swap counts.  Keys cost nothing, so a row is deleted once its client has
not been seen for `client_retention_days`, whatever its history.  The
default is 60; 0 keeps every row.

```json
"glue_server": {
  "client_retention_days": 60
}
```

- A client is seen at its handshake, when it is scored for misbehaving, and
  at least once a day while it stays connected.  Websocket pings never reach
  the glue, so they count only through the connection.
- The requests and swaps stay.  The counts go with the row, so a client that
  returns starts again from zero; they are only displayed.

## Coin Prices

The glue sends each client its coins' USD prices at the handshake and every
minute, and prices its own offers from the same figures.  basicswap keeps only the latest rate it fetched, and a thin market
(PART's USD price follows one exchange) can move that a long way on one small
trade.  So the glue samples the rates once a minute and uses the mean of the
last `price_average_minutes`.  The default is 30; 0 uses the latest rate.

```json
"glue_server": {
  "price_average_minutes": 30
}
```

- A coin is priced only while its latest rate is at most 15 minutes old, as
  without averaging.
- The samples are kept in memory, so after a restart the mean covers only the
  time since.
- The app compares the glue's prices with its own reference, which is not
  averaged, and notes a difference over 5%.

## Pay-in Fee Rates

A pay-in request spends its whole deposit, so the app prices the lock tx at
its own fee rate and the glue's own offer has to take that rate.  The glue
refuses a rate below a tenth of its own estimate or above ten times it
(capped at the maximum fee rate).  For the coins in `relay_fee_floor` the
lower bound drops to the node's relay fee (`getnetworkinfo`), when that is
lower.  The default is `["PART"]`: basicswap prices Particl at its
`override_feerate` of 0.002 PART/kB, while the app, whose electrum server has
no Particl estimate, prices it at the relay fee.

```json
"glue_server": {
  "relay_fee_floor": ["PART"]
}
```

An empty list keeps the tenth for every coin.

## Monero Requests

A request to sell XMR carries no utxos.  The app proves its deposit instead
with a Monero reserve proof over the request, in `ownership_proof`, and the
deposit's address in `address_from`.  The glue checks it with its own
monero-wallet-rpc's `check_reserve_proof`: the proof must be good, nothing in
it spent, and its total at least the request's `amount_from`.  A request with
only one of the two fields is refused.

A request with neither is refused too, unless `reserve_proof` is off, which
accepts XMR requests from apps set to send no proof (`reserve_proof: false` in
the app's XMR settings):

```json
"glue_server": {
  "reserve_proof": false
}
```

## Swipes

A glue that follows pushes the client's lock refund once lock time 1 has
passed, and swipes it once lock time 2 has passed if the client has not spent
it, as basicswap does.  By default it swipes even when it never sent lock
tx b, because it refused so near lock time 1 or the send failed.  With
`swipe_only_with_lock_b` on, such a swap ends at lock time 2 without a swipe,
counted as refunded, and the client can spend its refund whenever it returns.

```json
"glue_server": {
  "swipe_only_with_lock_b": true
}
```

## Lock Tx A That Can No Longer Confirm

A glue that follows watches the inputs of the client's lock tx a.  When a block
spends one of them in any other transaction, lock tx a can no longer confirm,
and the glue abandons the swap if lock tx a is neither recorded nor on chain,
the mempool included.  There is no time limit: a signed swap whose lock tx a
never appears stays open until then, or until the client reports it ended.  An
abandoned swap counts nothing against the client.
