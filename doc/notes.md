
## Monero remote private node without ssh tunneling

Example connecting a basicswap instance running on a local node to a private
remote monero node running at 192.168.1.9 with rpc username and password:
test_user:test_pwd

Set the following in basicswap.json:

In chainclients.monero:
- connection_type - rpc
- manage_daemon - false
- manage_wallet_daemon - true
- rpchost - ip of remote monero node (example: 192.168.1.9)
- rpcport - rpcport that monero is listening on remote node (18089)
- rpcuser - test_user
- rpcpassword - test_pwd


Edit monerod.conf on the remote node:

    rpc-login=test_user:test_pwd
    rpc-restricted-bind-port=18089
    rpc-restricted-bind-ip=0.0.0.0

Remember to open port 18089 in the remote machine's firewall if necessary.

You can debug the connection using curl (from the local node)

    curl http://node.ip.addr.here:18089/json_rpc -u test_user:test_pwd --digest -d '{"jsonrpc":"2.0","id":"0","method":"get_info"}' -H 'Content-Type: application/json'


## Monero remote private node with ssh tunneling

Example connecting to a private remote monero node over ssh:

Set the following in basicswap.json:

In chainclients.monero:
- connection_type - rpc
- manage_daemon - false
- manage_wallet_daemon - true
- rpchost - localhost
- rpcport - rpcport that monero is listening on remote node (18089)

Edit monerod.conf on the remote node:

    rpc-restricted-bind-port=18089

On the remote machine open an ssh tunnel to BSX:

    ssh -N -R 18089:localhost:18089 user@LOCAL_BSX_IP

Or, on the BSX host machine create a tunnel to the node:

    ssh -N -L 18089:localhost:18089 user@REMOTE_NODE_IP



## SSH Tunnel to Remote BasicSwap Node

BasicSwap is not designed to run on the open web.  Anyone who can reach its UI or API
controls the wallets, including withdrawals.  Keep the UI and websocket ports on loopback,
as the defaults do ('htmlhost' and 'wshost' 127.0.0.1; the Docker setups publish them to
the host's 127.0.0.1 only), never expose them to the internet or any network you don't
fully trust, and use an ssh tunnel (below) to reach a node on another machine.

If you host it on another interface anyway, on a network you trust, set a UI password
first with `basicswap-prepare --client-auth-password`.  It can be configured to
host on an external interface:

If not using docker by changing 'htmlhost' and 'wshost' in basicswap.json
For docker change 'HTML_PORT' and 'WS_PORT' in the .env file in the same dir as docker-compose.yml

When reaching the UI by a LAN IP, hostname or reverse-proxy domain (rather than
localhost/127.0.0.1), add it to the 'allowed_hosts' list in basicswap.json, e.g.
`"allowed_hosts": ["192.168.1.50", "https://swap.example.com"]`. This guards against DNS-rebinding
(Host header) and cross-site (Origin) attacks. localhost/127.0.0.1/::1 on the configured html port
are always allowed, so Docker installs that publish the port to localhost need no change. Entry
formats:
- a bare host (`192.168.1.50`, `swap.example.com`) allows that host on any scheme/port;
- an entry with a scheme (`https://swap.example.com`) is matched as an exact origin — use this for a
  reverse proxy so the browser's `https://…` Origin is accepted.

Setting `"allowed_hosts": ["*"]` disables only the Host-header (DNS-rebinding) check — the
Origin/CSRF check stays enforced, so a reverse-proxy origin must still be listed
(`["*", "https://swap.example.com"]`). `"*"` requires 'client_auth_hash' to be set; BasicSwap
refuses to start with '*' and no 'client_auth_hash'.

A better solution is to use ssh to forward the required ports from the machine running bascswap to the client.

    ssh -N -L 5555:localhost:12700 -L 11700:localhost:11700 BASICSWAP_HOST

Run from the client machine (not running basicswap) will forward the basicswap ui on port 12700 to port 5555
on the local machine and also the websocket port at 11700.
The ui port on the client machine can be anything but the websocket port must match 'wsport' in basicswap.json.


## Installing on Windows Natively

This is not a supported installation method!

Install prerequisites:
- https://gitforwindows.org/
- https://www.python.org/downloads/windows/


In the start menu find Git / Git Bash
Right click Git Bash -> More -> run as administrator


Create and activate a venv

    python -m venv c:\bsx_venv
    c:/bsx_venv/scripts/activate

Install basicswap

    git clone https://github.com/basicswap/basicswap.git
    cd basicswap
    pip3 install -r requirements-build.txt --require-hashes && pip3 install -r requirements.txt --require-hashes --no-build-isolation && pip3 install --no-build-isolation .


Test:

    basicswap-prepare.exe --help


## Use a Different Python Version

[uv](https://github.com/astral-sh/uv) can create a virtual environment for a different version of Python (and consequently SQLite).

Run:

    curl -LsSf https://astral.sh/uv/install.sh | sh
    source $HOME/.local/bin/env
    uv venv -p 3.10 "$SWAP_DATADIR/venv" --seed

Instead of:

    python3 -m venv "$SWAP_DATADIR/venv"


## Private Offers

To send a private offer:
 1. Recipient creates a new address to receive offers on.
 2. Recipient sends the pubkey for the newly created address to the offerer.
 3. Offerer imports the recipient's pubkey.
 4. Offerer sends a new offer to the recipients key instead of the public network.

Nodes will ignore offers sent on keys other than the network key or keys created for offer-receiving.


## Coin reindexing

    export COINDATA_PATH=/var/data/coinswaps
    cd $COINDATA_PATH/bin/firo
    ./firod -reindex -datadir=$COINDATA_PATH/firo -nodebuglogfile -printtoconsole > /tmp/firo.log

Observe progress with

    tail -f /tmp/firo.log


Alternatively --extracoinopts can be used with --startonlycoin

    docker-compose run --rm swapclient \
        basicswap-run --datadir=/coindata --startonlycoin=litecoin --extracoinopts="-reindex"


## Start a subset of the configured coins using docker

    docker compose run --rm --service-ports swapclient basicswap-run -datadir=/coindata -withcoins=monero



## CoinGecko Steps for user

Price and chart data need your own CoinGecko API key. BasicSwap does not include one. A request with no key is rejected, so prices stay empty until a key is set.

1. Create a key at [CoinGecko API pricing](https://www.coingecko.com/en/api/pricing).
   - Demo: choose Create Free Account, then open the Developer Dashboard, API Keys, and add a key.
   - Pro: use the key from a paid CoinGecko API plan.
2. In BasicSwap open Settings, then Charts Configuration.
3. Set CoinGecko Plan to Demo or Pro so it matches that key.
4. Paste the key into CoinGecko API Key.
5. Click Apply Changes.

The next price fetch uses the new key. One free Demo key is enough for a single node. Do not share it. A shared key runs out of its monthly allowance.


## FAQ

### How can I double check my backup words / mnemonic phrase

There's no way to get the words used during the install process as
BSX doesn't store the mnemonic words.

If you have the mnemonic words and want to double check if they're correct you can decode the mnemonic and compare the key ids.

For example, if the words are:
"abandon baby cabbage dad eager fabric gadget habit ice kangaroo lab absorb"

In the rpc console:
http://127.0.0.1:12700/rpc

Select Particl and input `extkey` to get the current root_key_id

    extkey
    [
      {
        "type": "Loose",
        "label": "Master Key - bip44 derived.",
        "path": "m/44h/1h",
        "key_type": "Master",
        "current_master": "true",
        "root_key_id": "xDALBKsFzxtkDPm6yoatAgNfRwavZTEheC",
        "id": "xHRmcdjD2kssaM5ZY8Cyzj8XWJsBweydyP",
        ...
      },
      {
        "type": "Account",
        "label": "Default Account",
        "root_key_id": "xHRmcdjD2kssaM5ZY8Cyzj8XWJsBweydyP",
        "path": "m/0h",
        ...
      }
    ]

Get the extkeys the mnemonic decodes to with `mnemonic decode` (Never share the keys!)

    mnemonic decode "" "abandon baby cabbage dad eager fabric gadget habit ice kangaroo lab absorb"
      "master": "tprv8ZgxMBicQKsPeK5mCpvMsd1cwyT1JZsrBN82XkoYuZY1EVK7EwDaiL9sDfqUU5SntTfbRfnRedFWjg5xkDG5i3iwd3yP7neX5F2dtdCojk4",
      "derived": "xparFhz8oNupLZBVCLZCDpXnaLf2H9uWxvZEmPQm2Hdsv5YZympmJZYXjbuvE1rRK4o8TMsbbpCWrbQbNvt7CZCeDULrgeQMi536vTuxvuXpWqN",

The master key should match the root_key_id of the "Master Key - bip44 derived." loose key from `extkey`

    extkey tprv8ZgxMBicQKsPeK5mCpvMsd1cwyT1JZsrBN82XkoYuZY1EVK7EwDaiL9sDfqUU5SntTfbRfnRedFWjg5xkDG5i3iwd3yP7neX5F2dtdCojk4
    "id": "xDALBKsFzxtkDPm6yoatAgNfRwavZTEheC",

And/or the derived key should match the account key root_key_id from `extkey`:

    extkey xparFhz8oNupLZBVCLZCDpXnaLf2H9uWxvZEmPQm2Hdsv5YZympmJZYXjbuvE1rRK4o8TMsbbpCWrbQbNvt7CZCeDULrgeQMi536vTuxvuXpWqN
    "id": "xHRmcdjD2kssaM5ZY8Cyzj8XWJsBweydyP",





## TODO

Features still required (of many):
 - Cached addresses must be regenerated after use.
 - Option to lookup data from public explorers / nodes.
 - Ability to swap coin-types without running nodes for all coin-types
 - More swap protocols
 - Manual method to set wallet seeds from particl mnemonic
    - prepare script tries to load seeds automatically, btc versions < 0.21 require a fully synced chain
