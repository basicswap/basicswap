# Nostr Message Network

BasicSwap can use the [Nostr](https://nostr.com) protocol as a message
transport, alongside or instead of SMSG and SimpleX.

Swap and bid payloads stay encrypted with the SMSG format regardless of
the transport.  A relay that only forwards events sees the outer Nostr
metadata (signing pubkey, timing and size), not the inner ciphertext.
Offers are different: they are encrypted to the shared network key, so
any BasicSwap node — and anyone else who has that key — can read them.

## How it works

- Messages are published as Nostr events of kind `4859` to all configured
  relays, signed with BIP-340 keys that are not linked to any wallet key.
- Offers and other broadcasts are signed with the node's persistent
  `private_key`.  Each swap negotiates a direct message route with a
  fresh key pair generated for that route (exchanged in the CONNECT_REQ
  handshake and stored with the route).  Separate route keys reduce
  identity linkage to the node key and to other swaps, but they do not
  prevent a relay from correlating messages on the same connection or
  by timing.  The ACK echoes the requester's route key and must be
  signed by the key it announces, so a stored ACK replayed by a relay
  can't activate a later route.  A bidder that lost its route can send a
  new key: a CONNECT_REQ from the same address replaces the offerer's
  stored key only if it was sent later than the request that set it, so
  a replayed old request is rejected.
- A bid waits in state "Connect request sent" until the ACK arrives.
  If the ACK is lost the CONNECT_REQ is retransmitted by the update loop
  with the same route key, backing off from 30s to 10 minutes for up to
  6 sends (`connect_req_retry_seconds`, `connect_req_max_attempts`).
  This retransmit is driven from the database and survives a restart.
- Sending never waits on relays.  Events are queued in memory and
  published by a background thread: while no relay is connected they are
  held, and they are resent (10s backing off to 5 minutes) until a relay
  accepts them or the message expires.  Queued events are lost on
  restart.  Only a full queue (256 events) fails a send.
- Inbound events are gated before signature verification: relay
  messages over 72 KiB are dropped, each relay is limited to a burst of
  2000 events refilling at 20/s, and at most 5000 verified events are
  queued for processing.  Drop counters are shown per relay on the
  Settings -> Networks tab.
- The node key can be replaced at any time with "Regenerate Key" on the
  Settings -> Networks tab (restart required).  Existing routes keep
  their own keys, so in-progress swaps are not affected.
- Every BSX event is tagged `["t", "bsx"]` (offers, handshake, and swap
  messages).  Payloads stay encrypted to the recipient's smsg address.
- Events carry a NIP-40 `expiration` tag matching the SMSG TTL, so relays
  can prune them automatically.
- Optionally, outgoing events can commit NIP-13 proof of work
  (`pow_target` setting, 0-12 bits) for relays that require it.
  Mining runs on the send path, so higher targets delay outgoing
  messages.  Leave at `0` unless a relay demands it.  `pow_target` only
  affects what you send; it never filters what you receive.
- `min_incoming_pow` (0-12 bits, default `0`) is a separate anti-spam
  admission policy: incoming events with less committed work are dropped
  before signature verification.  Peers do not mine by default, so any
  value above `0` excludes their offers, bids and swap messages.  The
  size, rate and queue limits below apply regardless of this setting.
- A relay that answers a subscription with `CLOSED` (NIP-01) is shown
  as "Connected, not subscribed" with the relay's reason.  Transient
  closes are retried with a new REQ, backing off from 5s to 5 minutes;
  `auth-required`, `restricted` and `invalid` reasons are not retried
  and stay visible in the relay status.  Other relays are unaffected.

## Enabling

A mainnet node without a `networks` setting enables Nostr alongside SMSG
on its next start, with the default relays and a new key, and saves that
to `basicswap.json`.  Disable it on the Settings → Networks tab or with
`--disablenetwork=nostr`; nodes with a `networks` setting are left as they
are.

From Settings → Networks, use **Add Nostr**, or:

```
basicswap-prepare --datadir=~/coinswaps --addnetwork=nostr
```

Environment variables read by prepare:

- `NOSTR_RELAYS`: Comma separated relay urls.
  Default: `wss://relay.primal.net,wss://relay.damus.io,wss://relay.snort.social,wss://relay.nostr.net,wss://nostr.data.haus`
- `NOSTR_POW_TARGET`: NIP-13 difficulty bits for outgoing events,
  default `0`, max `12`.

Running `--addnetwork=nostr` again keeps the existing relays, PoW target
and key; set `NOSTR_RELAYS` or `NOSTR_POW_TARGET` to replace those values.

This adds a section to `basicswap.json`:

```json
{
    "networks": [
        {
            "type": "nostr",
            "relays": ["wss://relay.damus.io", "wss://relay.primal.net"],
            "private_key": "<32 byte hex key>",
            "pow_target": 0,
            "min_incoming_pow": 0,
            "enabled": true
        }
    ]
}
```

Multiple networks can be enabled at the same time.

Networks can also be enabled/disabled and configured from the
Settings -> Networks tab in the UI, and inspected through the
`/json/networks` API endpoint.

Nodes running multiple networks can optionally relay messages between
them for other nodes by setting the top-level `"bridge_networks": true`
setting (also available as "Network Bridging" on the Settings -> Networks
tab).  This is not required to send and receive on multiple networks
yourself, only to help nodes on disjoint networks reach each other.

Every message carries the proof of work SMSG requires, also when it goes
out only on Nostr or Simplex, so that a portal can carry it into SMSG.  A
node can skip that work for messages that go to SMSG neither directly nor
through a portal by setting the top-level `"smsg_pow_without_smsg": false`.
It is `true` by default.

To disable:

```
basicswap-prepare --datadir=~/coinswaps --disablenetwork=nostr
```

If Tor is enabled for BasicSwap, relay connections are routed through the
same Tor SOCKS proxy as the rest of BasicSwap.

Use `wss://` relays.  Plain `ws://` relays without Tor expose your Nostr
pubkey and message timing on the wire (payloads stay encrypted); a
warning is logged at startup and shown in the settings tab.

## Tests

Unit and integration tests (no external infrastructure):

```
export PYTHONPATH=$(pwd)
pytest -v tests/basicswap/test_nostr.py
```

The tests run against an in-process mini relay
(`tests/basicswap/util/nostr_relay.py`).

### Regtest swap tests

Full BTC↔XMR regtest swaps over Nostr (3 nodes, in-process relay):

```
export PYTHONPATH=$(pwd)
pytest -v -s tests/basicswap/extended/test_nostr.py
```

Nostr ↔ SMSG bridge swaps:

```
pytest -v -s tests/basicswap/extended/test_multinet_nostr.py
```

All three networks (SMSG + SimpleX + Nostr) — requires SimpleX SMP server
and `simplex-chat` binary (see `tests/basicswap/extended/test_simplex.py`):

```
pytest -v -s tests/basicswap/extended/test_multinet_all.py
```

Or use the regtest runner (copies coin binaries to `/tmp/test_basicswap_bin`):

```
scripts/run_nostr_regtest_tests.sh
RUN_MULTINET_ALL=1 scripts/run_nostr_regtest_tests.sh   # include SimpleX tests
```

For multi-node integration tests in `test_persistent.py` based suites, set
`TEST_MESSAGE_NETWORKS=nostr` (or e.g. `smsg,nostr`) and optionally
`TEST_MESSAGE_NETWORKS_BRIDGE=smsg` to attach bridged networks.  Point
`NOSTR_TEST_RELAYS` at a reachable relay (defaults to `ws://127.0.0.1:8765`).
