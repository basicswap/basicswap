#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2025-2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""
electrs-ltc: https://github.com/rust-litecoin/electrs-ltc
electrumx: https://github.com/spesmilo/electrumx

export ELECTRUMX_SRC_DIR="~/tmp/electrumx"
export ELECTRS_BIN_LTC="~/tmp/electrs-ltc/target/release"
export EXTRA_CONFIG_JSON=$(cat <<EOF | jq -c @json
{
  "btc0":["txindex=1","rpcworkqueue=1100"],
  "ltc0":["txindex=1","rpcworkqueue=1100"]
}
EOF
)
pytest -v -s tests/basicswap/glue/test_glueserver.py

# Run persistent test (loops until ctrl+c, not collected by pytest)
python tests/basicswap/glue/test_glueserver.py TestPersistent.test_persistent
"""

import copy
import hashlib
import json
import logging
import os
import random
import re
import select
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
import types
import unittest

from coincurve import PublicKey
from coincurve.ed25519 import ed25519_add, ed25519_get_pubkey

from basicswap.contrib.test_framework import segwit_addr
from basicswap.contrib.test_framework.descriptors import descsum_create
from basicswap.contrib.test_framework.script import CScript, OP_CHECKSIG
from basicswap.interface.base import Curves
from basicswap.interface.xmr.xmr import XMRTxOut, ed25519_l
from basicswap.util.address import (
    decodeAddress,
    encodeAddress,
    pubkeyToAddress,
    toWIF,
)
from basicswap.util.crypto import hash160
from basicswap.util.daemon import Daemon
from basicswap.util.extkey import ExtKeyPair
from basicswap.util_xmr import (
    encode_address,
    hash_to_scalar,
    scalarmult,
    scalarmult_base,
)
from basicswap.basicswap import (
    BidStates,
    SwapTypes,
    TxLockTypes,
)
from basicswap.basicswap_util import (
    ADAPTOR_SIG_LOCK_SPEND_FEE_BUFFER,
    ActionTypes,
    DebugTypes,
    EventLogTypes,
    TxTypes,
)
from basicswap.chainparams import chainparams, Coins, Fiat, getCoinIdFromName
from basicswap.rpc import (
    Jsonrpc,
)
from basicswap.rpc_xmr import callrpc_xmr
from basicswap.util import (
    b2i,
    i2b,
    TemporaryError,
)
from basicswap.glue.messages_npb import FeeLock, FeeParty, unpackFeeOutputs
from basicswap.glue.server import (
    GlueServerModes,
    SwapBridgeStates,
    SwapRequestStates,
    build_lock_a,
    lookup_utxos,
)
from basicswap.db import Concepts, SwapTx
from basicswap.glue.db import (
    GlueOffer,
    GlueSwapBridge,
    GlueSwapOffer,
    GlueSwapRequest,
    OfferKinds,
)
from tests.basicswap.util.common import (
    TEST_HTTP_PORT,
    make_boolean,
    read_json_api,
    stopDaemons,
    wait_for_bid,
    wait_for_event,
    wait_for_offer,
)
from tests.basicswap.util.common import make_rpc_func
from tests.basicswap.util.nostr_relay import MiniNostrRelay
from tests.basicswap.test_xmr import (
    BaseTest,
    NUM_NODES,
    NUM_XMR_NODES,
    RESET_TEST,
    TEST_DIR,
    XMR_BASE_RPC_PORT,
    callnoderpc,
    test_delay_event,
)
from tests.basicswap.util.common import callrpc_cli, waitForRPC
from tests.basicswap.glue.electrum_proxy import (
    HONEST,
    LIE_ANCHOR,
    LIE_MODIFIER,
    WITHHOLD,
    ElectrumProxy,
)
from basicswap.bin.run import startDaemon
from basicswap.interface.firo.contrib.mininode import set_regtest as firoSetRegtest

# The module, not its Test class: pytest would otherwise collect that class here too
from tests.basicswap.extended import test_firo

logger = logging.getLogger()
logger.level = logging.DEBUG
if not len(logger.handlers):
    logger.addHandler(logging.StreamHandler(sys.stdout))


NUM_MBSX_INSTANCES = int(os.getenv("NUM_MBSX_INSTANCES", 1))
NUM_ELECTRUM_SERVERS = int(os.getenv("NUM_ELECTRUM_SERVERS", 2))
TEST_COIN_FROM = getCoinIdFromName(os.getenv("TEST_COIN_FROM", "litecoin"))
TEST_COIN_TO = getCoinIdFromName(os.getenv("TEST_COIN_TO", "bitcoin"))
RIG_COINS = (TEST_COIN_FROM, TEST_COIN_TO)
TEST_CHARGE_TX = os.getenv("TEST_CHARGE_TX", "")
TEST_KILLED_CLIENTS = make_boolean(os.getenv("TEST_KILLED_CLIENTS", True))
XMR_LOOPS_PER_BLOCK = int(os.getenv("XMR_LOOPS_PER_BLOCK", 3))
SEND_DEBUG_UTXOS = make_boolean(os.getenv("SEND_DEBUG_UTXOS", False))
MBSX_TEST_RPC = make_boolean(os.getenv("MBSX_TEST_RPC", True))
# Connect the coin_to client over ssl://.  Electrs serves no tls, so ltc stays
# on tcp either way and a run exercises both transports at once.
MBSX_ELECTRUM_SSL = make_boolean(os.getenv("MBSX_ELECTRUM_SSL", True))
# The bridge over wss://: the glue serves a self-signed cert and the module
# pins it on first connect.
MBSX_GLUE_SSL = make_boolean(os.getenv("MBSX_GLUE_SSL", True))
# The bridge over Nostr, through an in-process relay on loopback
MBSX_GLUE_NOSTR = make_boolean(os.getenv("MBSX_GLUE_NOSTR", False))
# BTC and LTC fees pay a P2WSH of the fee key's CHECKSIG script instead of its P2WPKH
FEE_ADDRESS_P2WSH = make_boolean(os.getenv("FEE_ADDRESS_P2WSH", False))
# XMR fees pay subaddress 0/1 of the fee wallet instead of its standard address
FEE_ADDRESS_XMR_SUBADDRESS = make_boolean(
    os.getenv("FEE_ADDRESS_XMR_SUBADDRESS", False)
)
# Swaps pay out to this address type instead of the receiving wallet's new address:
# p2pkh or p2sh for BTC, LTC, PART and FIRO, p2sh-p2wpkh or p2wsh for BTC and LTC,
# standard for XMR, whose new addresses are subaddresses
RECEIVE_ADDRESS_TYPE = os.getenv("RECEIVE_ADDRESS_TYPE", "")
# Pay-ins refund, and swaps return their change, to this address type: as above
REFUND_ADDRESS_TYPE = os.getenv("REFUND_ADDRESS_TYPE", "")
# Run BSXStandalone under valgrind.  Set to a tool name, or to 1 for massif.
MBSX_VALGRIND = os.getenv("MBSX_VALGRIND", "")
# Run the browser core under node in place of BSXStandalone: mbsx-wasp's core
# directory, built with core/build.sh test.
MBSX_NODE_CORE = os.getenv("MBSX_NODE_CORE", "")
MBSX_CWD = MBSX_NODE_CORE or "/tmp/mbsx_build"
if MBSX_VALGRIND:
    TEST_KILLED_CLIENTS = False
RPC_WAIT_ITERATIONS = 200 if MBSX_VALGRIND else 30
SWAP_POLL_ITERATIONS = 400
SWAPS_AT_ONCE = int(os.getenv("SWAPS_AT_ONCE", 3))

# Seconds a module runs between kills, and seconds it stays dead.  A swap only
# advances while it is up, so downtime starves a test rather than failing it.
NECROMANCY_MIN_UPTIME = int(os.getenv("NECROMANCY_MIN_UPTIME", 20))
NECROMANCY_MAX_UPTIME = int(os.getenv("NECROMANCY_MAX_UPTIME", 120))
NECROMANCY_MIN_DOWNTIME = int(os.getenv("NECROMANCY_MIN_DOWNTIME", 10))
NECROMANCY_MAX_DOWNTIME = int(os.getenv("NECROMANCY_MAX_DOWNTIME", 60))

# Holds the necromancy thread off while set; revives still happen.
pause_necromancy = threading.Event()

SWAP_FEE_SHARES = [
    {"desc": "nexus", "bps": 50, "clients": ["nexus"]},
    {"desc": "bsx", "bps": 50},
]


CHARGE_TXS = {
    "": (None,),
    "lock": ("lock_a", "lock_b"),
    "spend": ("lock_a_spend", "lock_b_spend"),
    "both": ("lock_a", "lock_b", "lock_a_spend", "lock_b_spend"),
}[TEST_CHARGE_TX]


def chargedFees(fee: dict) -> list:
    """The fee once per tx TEST_CHARGE_TX names: only the one whose tx is in its
    coin applies, so a swap either way round pays it.  A view-key coin's fee
    takes no lock B spend, which the config refuses."""
    return [
        fee if tx is None else dict(fee, charge_tx=tx)
        for tx in CHARGE_TXS
        if not (tx == "lock_b_spend" and "view_key" in fee)
    ]


def appFeeTx(
    coin_send: Coins, bridged: bool, app_leads: bool, receive_view_key: bool = False
) -> FeeLock | None:
    """The tx the rig's rules charge the app on, or none.  TEST_COIN_FROM's
    rule goes first, then TEST_COIN_TO's: a fee in the coin the app sends is in
    its own lock, one in the coin it receives in its own lock B spend or a lock
    A spend the glue builds."""
    if app_leads:
        own = FeeLock.LOCK_A if None in CHARGE_TXS or "lock_a" in CHARGE_TXS else None
        spend = (
            FeeLock.LOCK_B_SPEND
            if "lock_b_spend" in CHARGE_TXS and not receive_view_key
            else None
        )
    else:
        own = FeeLock.LOCK_B if None in CHARGE_TXS or "lock_b" in CHARGE_TXS else None
        spend = (
            FeeLock.LOCK_A_SPEND
            if "lock_a_spend" in CHARGE_TXS and not bridged
            else None
        )
    first, second = (own, spend) if coin_send == TEST_COIN_FROM else (spend, own)
    return first if first is not None else second


def clientFeeShares(client: str) -> list:
    return [fee for fee in SWAP_FEE_SHARES if client in fee.get("clients", [client])]


def feeClients(fee: dict) -> dict:
    return {"clients": fee["clients"]} if "clients" in fee else {}


def xmrFeeKeys(desc: str) -> tuple[bytes, bytes]:
    key_spend: bytes = i2b(b2i(hashlib.sha256(desc.encode()).digest()) % ed25519_l)
    key_view: bytes = i2b(b2i(hashlib.sha256(key_spend).digest()) % ed25519_l)
    return key_view, key_spend


def feeSecret(desc: str) -> bytes:
    return hashlib.sha256(desc.encode()).digest()


def feeWitnessScript(desc: str) -> bytes:
    return bytes(
        CScript([PublicKey.from_secret(feeSecret(desc)).format(), OP_CHECKSIG])
    )


def feeDescriptor(coin: Coins, wif: str) -> str:
    """The checksummed output descriptor of coinFeeAddress for coin, its key as wif."""
    if coin not in (Coins.BTC, Coins.LTC):
        return descsum_create(f"pkh({wif})")
    return descsum_create(f"wsh(pk({wif}))" if FEE_ADDRESS_P2WSH else f"wpkh({wif})")


def xmrSubaddress(
    key_view: bytes, key_spend: bytes, prefix: int, major: int = 0, minor: int = 1
) -> str:
    """Subaddress major/minor of the wallet with these keys, big endian as xmrFeeKeys gives them."""
    a: bytes = key_view[::-1]
    m: bytes = hash_to_scalar(
        b"SubAddr\x00" + a + major.to_bytes(4, "little") + minor.to_bytes(4, "little")
    )
    spend: bytes = ed25519_add(ed25519_get_pubkey(key_spend), scalarmult_base(m))
    return encode_address(scalarmult(a, spend), spend, prefix)


def coinFeeViewKey(coin: Coins, desc: str) -> dict:
    if coin != Coins.XMR:
        return {}
    key_view, _ = xmrFeeKeys(desc)
    return {"view_key": key_view[::-1].hex()}


def receiveAddress(ci) -> str:
    """Where a swap receiving ci's coin pays out, of type RECEIVE_ADDRESS_TYPE."""
    return rigAddress(ci, RECEIVE_ADDRESS_TYPE)


def refundAddress(ci) -> str:
    """Where a pay-in in ci's coin refunds, of type REFUND_ADDRESS_TYPE."""
    return rigAddress(ci, REFUND_ADDRESS_TYPE)


def rigAddress(ci, kind: str) -> str:
    """An address in ci's coin of type kind, ci's wallet's new address for none."""
    if kind == "":
        return ci.getNewAddress(True)
    if kind == "standard" and ci.curve_type() == Curves.ed25519:
        return ci.getMainWalletAddress()
    params = chainparams[ci.coin_type()]["regtest"]
    segwit: bool = ci.coin_type() in (Coins.BTC, Coins.LTC)
    pubkey: bytes = ci.getPubkey(ci.getNewRandomKey())
    pk_script = bytes(CScript([pubkey, OP_CHECKSIG]))
    if kind == "p2pkh":
        return pubkeyToAddress(params["pubkey_address"], pubkey)
    if kind == "p2wsh" and segwit:
        return segwit_addr.encode_segwit_address(
            params["hrp"], 0, hashlib.sha256(pk_script).digest()
        )
    if kind == "p2sh" or (kind == "p2sh-p2wpkh" and segwit):
        redeem = pk_script if kind == "p2sh" else bytes([0, 20]) + hash160(pubkey)
        # Litecoin's wallets show P2SH with its second prefix
        prefix: int = params.get("script_address2", params["script_address"])
        return encodeAddress(bytes([prefix]) + hash160(redeem))
    raise ValueError(f"Address type {kind} has no {ci.coin_name()} address")


def coinFeeAddress(coin: Coins, desc: str) -> str:
    params = chainparams[coin]["regtest"]
    if coin == Coins.XMR:
        key_view, key_spend = xmrFeeKeys(desc)
        if FEE_ADDRESS_XMR_SUBADDRESS:
            return xmrSubaddress(key_view, key_spend, params["subaddress_prefix"])
        return encode_address(
            ed25519_get_pubkey(key_view),
            ed25519_get_pubkey(key_spend),
            params["address_prefix"],
        )
    pubkey = PublicKey.from_secret(feeSecret(desc)).format()
    if coin in (Coins.BTC, Coins.LTC):
        program = (
            hashlib.sha256(feeWitnessScript(desc)).digest()
            if FEE_ADDRESS_P2WSH
            else hash160(pubkey)
        )
        return segwit_addr.encode_segwit_address(params["hrp"], 0, program)
    return pubkeyToAddress(params["pubkey_address"], pubkey)


def appFeeRule(coin: Coins, coin_other: Coins) -> dict:
    return {
        "pair": [Coins(coin).name, Coins(coin_other).name],
        "priority": 0,
        "payer": ["app"],
        "fees": [
            charged
            for fee in SWAP_FEE_SHARES
            for charged in chargedFees(
                {
                    "charge_on": Coins(coin).name,
                    "bps": fee["bps"],
                    "desc": fee["desc"],
                    "address": coinFeeAddress(coin, fee["desc"]),
                    **coinFeeViewKey(coin, fee["desc"]),
                    **feeClients(fee),
                }
            )
        ],
    }


SWAP_FEES = {
    "small": {"collapse": True, "raise_max_bps": 100},
    "pairs": [
        {
            "pair": [Coins(TEST_COIN_FROM).name, "*"],
            "priority": 10,
            "payer": ["lock_builder"],
            "fees": [
                charged
                for fee in SWAP_FEE_SHARES
                for charged in chargedFees(
                    {
                        "charge_on": Coins(TEST_COIN_FROM).name,
                        "bps": fee["bps"],
                        "desc": fee["desc"],
                        "address": coinFeeAddress(TEST_COIN_FROM, fee["desc"]),
                        **coinFeeViewKey(TEST_COIN_FROM, fee["desc"]),
                        **feeClients(fee),
                    }
                )
            ],
        },
        appFeeRule(TEST_COIN_TO, TEST_COIN_FROM),
    ],
}


COIN_SERVICES_PORT = {
    Coins.PART: 50007,
    Coins.BTC: 50001,
    Coins.FIRO: 50010,
}
# Served by electrs in place of electrumx
ELECTRS_SERVICES_PORT = {
    Coins.LTC: 50004,
}


def electrumServicesPort(coin: Coins) -> int | None:
    return COIN_SERVICES_PORT.get(coin, ELECTRS_SERVICES_PORT.get(coin))


def makeSelfSignedCert(cert_dir: str) -> None:
    if os.path.exists(os.path.join(cert_dir, "certfile.crt")):
        return
    os.makedirs(cert_dir, exist_ok=True)
    subprocess.check_output(
        [
            "openssl",
            "req",
            "-nodes",
            "-new",
            "-x509",
            "-keyout",
            os.path.join(cert_dir, "keyfile.key"),
            "-out",
            os.path.join(cert_dir, "certfile.crt"),
            "-subj",
            '/C=CA/ST=Quebec/L=Montreal/O="Poutine LLC"/OU=devops/CN=*.poutine.net\n',
        ],
        text=True,
    )


def electrumxSSLPort(services_port: int) -> int:
    return services_port + 1


def electrumProxyPort(services_port: int, offset: int) -> int:
    return services_port + offset


def electrumRelayPort(services_port: int, n: int) -> int:
    return 51000 + (services_port - 50000) * 10 + n


def electrumProxyUrls(services_port: int, host: str = "127.0.0.1") -> list[str]:
    return [
        f"tcp://{host}:{electrumRelayPort(services_port, n)}"
        for n in range(1, NUM_ELECTRUM_SERVERS)
    ]


def electrumxUrl(services_port: int) -> str:
    if MBSX_ELECTRUM_SSL:
        return f"ssl://127.0.0.1:{electrumxSSLPort(services_port)}"
    return f"tcp://127.0.0.1:{services_port}"


def coinSettings(coin: Coins, urls: list[str] | None = None) -> dict:
    """The app's config.json entry for coin, at the rig's servers."""
    if coin == Coins.XMR:
        return {
            "enabled": True,
            "monerod": [
                {"url": f"http://127.0.0.1:{XMR_BASE_RPC_PORT + i}"}
                for i in range(NUM_XMR_NODES)
            ],
        }
    if coin in ELECTRS_SERVICES_PORT:
        port = ELECTRS_SERVICES_PORT[coin]
        return {
            "enabled": True,
            "electrumx": [
                {"url": url, "haveverbosetx": False}
                for url in [f"tcp://127.0.0.1:{port}", *electrumProxyUrls(port)]
            ],
        }
    port = COIN_SERVICES_PORT[coin]
    if urls is None:
        urls = [electrumxUrl(port), *electrumProxyUrls(port)]
    return {"enabled": True, "electrumx": [{"url": url} for url in urls]}


def waitForLogLine(
    log_path: str, pattern: str, wait_for: int = 120, accept=None
) -> re.Match:
    regex = re.compile(pattern)
    for _ in range(wait_for):
        if test_delay_event.is_set():
            raise ValueError("Test stopped.")
        with open(log_path, errors="replace") as fp:
            for line in fp:
                match = regex.search(line)
                if match and (accept is None or accept(match)):
                    return match
        test_delay_event.wait(1)
    raise ValueError(f"No line matching {pattern!r} in {log_path}")


def waitForPort(port: int, name: str, wait_for: int = 60, host="127.0.0.1") -> None:
    """Wait for a server to accept connections, and say which one did not.

    An indexer can be busy indexing with its listening socket dead - electrs logs
    one line and carries on - which from the module's side is indistinguishable
    from a swap that will not progress.
    """
    for i in range(wait_for):
        if test_delay_event.is_set():
            raise ValueError("Test stopped.")
        with socket.socket() as sock:
            sock.settimeout(2)
            if sock.connect_ex((host, port)) == 0:
                logger.info(f"{name} is listening on {port}")
                return
        test_delay_event.wait(1)
    raise ValueError(f"{name} is not listening on {port}")


def calltestrpc(rpc_port, method, params=[], host="127.0.0.1"):
    try:
        url = f"http://{host}:{rpc_port}/"
        x = Jsonrpc(url)
        v = x.json_request(method, params)
        x.close()
        r = json.loads(v.decode("utf-8"))
    except Exception as ex:
        raise ValueError(f"RPC server error: {ex}, method: {method}")

    if "error" in r and r["error"] is not None:
        raise ValueError(f"RPC method {method}, error: " + str(r["error"]))

    return r["result"]


# Not FAILED_SWIPED_SENDING_MERCY: the swipe happened but the keyshare is still
# to go out, so anything checked after it would race the send.
SWIPED_STATES = (
    "FAILED_SWIPED",
    "FAILED_SWIPED_USED_MERCY",
    "FAILED_SWIPED_USING_MERCY",
    "FAILED_SWIPED_MERCY_UNUSED",
)


def isSwipedState(state: str) -> bool:
    return state in SWIPED_STATES


def scriptPkh(script_hex: str) -> bytes | None:
    script = bytes.fromhex(script_hex)
    if len(script) == 22 and script[:2] == bytes((0x00, 0x14)):
        return script[2:]
    if (
        len(script) == 25
        and script[:3] == bytes((0x76, 0xA9, 0x14))
        and script[23:] == bytes((0x88, 0xAC))
    ):
        return script[3:23]
    return None


def scriptAddresses(script_pubkey: dict) -> list[str]:
    # Core 22 and later give "address", older nodes an "addresses" list
    if "address" in script_pubkey:
        return [script_pubkey["address"]]
    return script_pubkey.get("addresses", [])


def walletKey(ci, address: str) -> bytes:
    """The node wallet's key for address; a descriptor wallet has no dumpprivkey."""
    if not ci.rpc_wallet("getwalletinfo").get("descriptors", False):
        return ci.decodeKey(ci.rpc_wallet("dumpprivkey", [address]))
    info = ci.rpc_wallet("getaddressinfo", [address])
    path: str = info["hdkeypath"].split("/", 1)[1]
    pubkey = bytes.fromhex(info["pubkey"])
    for descriptor in ci.rpc_wallet("listdescriptors", [True])["descriptors"]:
        for ext_key in re.findall(r"[tx]prv[1-9A-HJ-NP-Za-km-z]+", descriptor["desc"]):
            ek = ExtKeyPair()
            ek.decode(decodeAddress(ext_key)[4:])
            key: bytes = ek.derive_path(path)._key
            if ci.getPubkey(key) == pubkey:
                return key
    raise ValueError(f"{ci.ticker()} wallet holds no key for {address}")


def flatten_mem_stats(stats) -> dict:
    """getmemstats as one flat dict, so successive samples can be diffed."""
    rows = {}
    # proc comes from /proc/self/status, so it is still meaningful when malloc has
    # been replaced and the alloc figures all read zero.
    for k, v in stats.get("proc", {}).items():
        rows[f"proc.{k}"] = int(v)
    for k, v in stats.get("alloc", {}).items():
        rows[f"alloc.{k}"] = int(v)
    for k in ("watched_scripts", "watched_txns", "headers_requested"):
        rows[k] = int(stats.get(k, 0))
    for ticker, coin in sorted(stats.get("coins", {}).items()):
        for k in ("block_index", "block_header_requests", "pending_headers"):
            rows[f"{ticker}.{k}"] = int(coin.get(k, 0))
        for server in coin.get("electrum", []):
            host = server.get("host", "?")
            rows[f"{ticker}.{host}.requests"] = int(server.get("requests", 0))
            rows[f"{ticker}.{host}.responses"] = int(server.get("responses", 0))
    return rows


def wait_for_swap_request(delay_event, swap_client, request_id, wait_for=30):
    logging.info(f"wait_for_swap_request: {request_id.hex()}")
    for i in range(wait_for):
        if delay_event.is_set():
            raise ValueError("Test stopped.")

        cursor = swap_client.openDB()
        try:
            swap_request = swap_client.queryOne(
                GlueSwapRequest, cursor, {"request_id": request_id}
            )
            if swap_request:
                return
        finally:
            swap_client.closeDB(cursor)

        delay_event.wait(1)
    raise ValueError("wait_for_swap_request timed out.")


def start_test(test_name: str):
    logger.info(test_name)
    if test_delay_event.is_set():
        raise RuntimeError("Test cancelled")


# USD per coin, standing in for what the coingecko fetcher would have written.
# Round values so an amount derived from one is exact in the other.
TEST_FIAT_RATES = {
    Coins.LTC: 100.0,
    Coins.BTC: 100000.0,
    Coins.PART: 0.25,
    Coins.FIRO: 1.0,
    Coins.XMR: 200.0,
}

# Well inside lookupFiatRates' saved_ttl, so a row is never read as expired
# during a long test.
PRICE_FEED_INTERVAL: int = 60


class Test(BaseTest):
    __test__ = True
    addresses_to: dict = {}
    necromancy_thread = None
    necromancy_min_downtime: int = NECROMANCY_MIN_DOWNTIME
    necromancy_max_downtime: int = NECROMANCY_MAX_DOWNTIME
    price_thread = None
    nostr_relay = None
    num_mbsx_instances: int = NUM_MBSX_INSTANCES
    rig_coins = RIG_COINS
    start_ltc_nodes = Coins.LTC in RIG_COINS
    start_xmr_nodes = Coins.XMR in RIG_COINS
    start_firo_nodes = Coins.FIRO in RIG_COINS
    firo_daemons = []
    firo_addr = None
    coin_from = TEST_COIN_FROM
    coin_to = TEST_COIN_TO
    # The name the apps give the glue, which picks the fees they pay
    client = "nexus"
    remote_test_port: int = 31311
    daemons = []
    mbsx_daemon_paths = []
    mbsx_daemons = []
    electrum_proxies = {}
    coins_loop_delay = 1.0
    coins_loops = 0
    part_split_outputs = 200
    part_staking_nodes = NUM_NODES

    extra_wait_time: int = 120 if TEST_KILLED_CLIENTS else 0
    mbsx_path: str = "/tmp/mbsx_build/BSXStandalone"

    @classmethod
    def preparePartStakeSources(cls):
        rpc = make_rpc_func(1)
        stealth_address = rpc("getnewstealthaddress")
        ct_txid = rpc(
            "sendtypeto",
            ["part", "blind", [{"address": stealth_address, "amount": 100}]],
        )
        anon_funding_txid = rpc(
            "sendtypeto",
            ["part", "anon", [{"address": stealth_address, "amount": 200}] * 30],
        )
        logging.info(f"PART CT tx {ct_txid}, anon funding tx {anon_funding_txid}")
        # Every real input takes ring size distinct anon indexes, and the last index is never drawn
        anon_outputs = [{"address": rpc("getnewaddress"), "amount": 1000}]
        last_error = None
        for _ in range(60):
            try:
                anon_input_txid = rpc(
                    "sendtypeto", ["anon", "part", anon_outputs, "", "", 3]
                )
                break
            except Exception as e:
                last_error = e
                test_delay_event.wait(1)
        else:
            raise ValueError(f"PART anon spend failed: {last_error}")
        logging.info(f"PART anon input tx {anon_input_txid}")

    @classmethod
    def addElectrumxDaemon(cls, coin_name: str, node_rpc_port: int, services_port: int):
        coin_type: Coins = getCoinIdFromName(coin_name)
        ticker: str = chainparams[coin_type]["ticker"].upper()

        logger.info(f"Starting Electrumx for {ticker}")

        ELECTRUMX_SRC_DIR = os.getenv(f"ELECTRUMX_SRC_DIR_{ticker}")
        if ELECTRUMX_SRC_DIR is None:
            ELECTRUMX_SRC_DIR = os.getenv("ELECTRUMX_SRC_DIR")
        if ELECTRUMX_SRC_DIR is None:
            raise ValueError("Please set ELECTRUMX_SRC_DIR")
        ELECTRUMX_SRC_DIR = os.path.expanduser(ELECTRUMX_SRC_DIR)
        ELECTRUMX_VENV = os.getenv(
            "ELECTRUMX_VENV", os.path.join(ELECTRUMX_SRC_DIR, "venv")
        )
        ELECTRUMX_DATADIR = os.getenv(
            f"ELECTRUMX_DATADIR_{ticker}",
            os.path.join(TEST_DIR, f"electrumx_{ticker.lower()}"),
        )

        if os.path.isdir(ELECTRUMX_DATADIR):
            if RESET_TEST:
                logger.info("Removing " + ELECTRUMX_DATADIR)
                shutil.rmtree(ELECTRUMX_DATADIR)
        if not os.path.exists(ELECTRUMX_DATADIR):
            os.makedirs(os.path.join(ELECTRUMX_DATADIR, "db"))
            with open(os.path.join(ELECTRUMX_DATADIR, "banner"), "w") as fp:
                fp.write("TEST BANNER")
            makeSelfSignedCert(ELECTRUMX_DATADIR)

        electrumx_env = {
            "COIN": coin_name.capitalize(),
            "NET": "regtest",
            "LOG_LEVEL": "debug",
            "SERVICES": f"tcp://:{services_port},ssl://:{electrumxSSLPort(services_port)},rpc://:{services_port + 2}",
            "CACHE_MB": "400",
            "DAEMON_URL": f"http://test0:test_pass0@127.0.0.1:{node_rpc_port}",
            "DB_DIRECTORY": f"{ELECTRUMX_DATADIR}/db",
            "SSL_CERTFILE": f"{ELECTRUMX_DATADIR}/certfile.crt",
            "SSL_KEYFILE": f"{ELECTRUMX_DATADIR}/keyfile.key",
            "BANNER_FILE": f"{ELECTRUMX_DATADIR}/banner",
            "DAEMON_POLL_INTERVAL_BLOCKS": "500",
            "DAEMON_POLL_INTERVAL_MEMPOOL": "300",
            "LOG_FORMAT": "%(asctime)s %(levelname)s:%(name)s:%(message)s",
            # Regtest mines about a block a second, which the default cost limits throttle
            "COST_SOFT_LIMIT": "100000",
            "COST_HARD_LIMIT": "1000000",
        }
        stdout_dest = open(f"{ELECTRUMX_DATADIR}/electrumx.log", "w")
        stderr_dest = stdout_dest
        cls.daemons.append(
            Daemon(
                subprocess.Popen(
                    [
                        os.path.join(ELECTRUMX_VENV, "bin", "python"),
                        os.path.join(ELECTRUMX_SRC_DIR, "electrumx_server"),
                    ],
                    shell=False,
                    stdin=subprocess.PIPE,
                    stdout=stdout_dest,
                    stderr=stderr_dest,
                    cwd=ELECTRUMX_SRC_DIR,
                    env=electrumx_env,
                ),
                [
                    stdout_dest,
                ],
                f"electrumx_{ticker.lower()}",
            )
        )
        waitForPort(services_port, f"electrumx {ticker}")
        # Its own thread per service, so a failed ssl bind leaves the tcp one up
        # and the log reading healthy.
        waitForPort(electrumxSSLPort(services_port), f"electrumx {ticker} ssl")

    @classmethod
    def addElectrsDaemon(
        cls,
        coin_name: str,
        node_rpc_port: int,
        services_port: int,
        rest_port: int,
        node_datadir: str,
    ):
        coin_type: Coins = getCoinIdFromName(coin_name)
        ticker: str = chainparams[coin_type]["ticker"].upper()

        logger.info(f"Starting Electrs for {ticker}")

        ELECTRS_BIN = os.getenv(f"ELECTRS_BIN_{ticker}")
        if ELECTRS_BIN is None:
            ELECTRS_BIN = os.getenv("ELECTRS_BIN")
        if ELECTRS_BIN is None:
            raise ValueError("Please set ELECTRS_BIN")
        ELECTRS_BIN = os.path.expanduser(ELECTRS_BIN)

        ELECTRS_DATADIR = os.getenv(
            f"ELECTRS_DATADIR_{ticker}",
            os.path.join(TEST_DIR, f"electrs_{ticker.lower()}"),
        )

        if os.path.isdir(ELECTRS_DATADIR):
            if RESET_TEST:
                logger.info("Removing " + ELECTRS_DATADIR)
                shutil.rmtree(ELECTRS_DATADIR)
        if not os.path.exists(ELECTRS_DATADIR):
            os.makedirs(os.path.join(ELECTRS_DATADIR, "db"))

        args = [
            ELECTRS_BIN,
            "--network",
            "regtest",
            "--daemon-dir",
            node_datadir,
            "--daemon-rpc-addr",
            f"127.0.0.1:{node_rpc_port}",
            "--cookie",
            "test0:test_pass0",
            "--electrum-rpc-addr",
            f"127.0.0.1:{services_port}",
            "--http-addr",
            f"127.0.0.1:{rest_port}",
            "--db-dir",
            os.path.join(ELECTRS_DATADIR, "db"),
            "--jsonrpc-import",
            "--timestamp",
            "-vvv",
        ]

        stdout_dest = open(f"{ELECTRS_DATADIR}/electrs.log", "w")
        stderr_dest = stdout_dest
        cls.daemons.append(
            Daemon(
                subprocess.Popen(
                    args,
                    shell=False,
                    stdin=subprocess.PIPE,
                    stdout=stdout_dest,
                    stderr=stderr_dest,
                    cwd=ELECTRS_DATADIR,
                ),
                [
                    stdout_dest,
                ],
                f"electrs_{ticker.lower()}",
            )
        )
        waitForPort(services_port, f"electrs {ticker} electrum")
        waitForPort(rest_port, f"electrs {ticker} rest")

    @classmethod
    def stopElectrumProxies(cls) -> None:
        for proxy in cls.electrum_proxies.values():
            proxy.stop()
        cls.electrum_proxies.clear()

    @classmethod
    def startCoinElectrum(cls, coin: Coins) -> None:
        if coin == Coins.LTC:
            cls.addElectrsDaemon(
                "litecoin",
                35792,
                ELECTRS_SERVICES_PORT[coin],
                3002,
                os.path.join(TEST_DIR, "ltc_0"),
            )
        elif coin == Coins.PART:
            cls.addElectrumxDaemon("particl", 19792, COIN_SERVICES_PORT[coin])
        elif coin == Coins.BTC:
            cls.addElectrumxDaemon("bitcoin", 32792, COIN_SERVICES_PORT[coin])
        elif coin == Coins.FIRO:
            cls.addElectrumxDaemon(
                "firo", test_firo.FIRO_BASE_RPC_PORT, COIN_SERVICES_PORT[coin]
            )

    @classmethod
    def startElectrumServices(cls) -> None:
        for coin in cls.rig_coins:
            cls.startCoinElectrum(coin)
        cls.startElectrumProxies(
            [
                port
                for port in map(electrumServicesPort, cls.rig_coins)
                if port is not None
            ]
        )

    @classmethod
    def startElectrumProxies(cls, services_ports) -> None:
        # tearDownClass does not run when setUpClass raises
        cls.stopElectrumProxies()
        for services_port in services_ports:
            for n in range(1, NUM_ELECTRUM_SERVERS):
                port = electrumRelayPort(services_port, n)
                proxy = ElectrumProxy(port, services_port)
                try:
                    proxy.start()
                except OSError as e:
                    raise OSError(
                        e.errno, f"electrum relay {port}: {e.strerror}"
                    ) from e
                cls.electrum_proxies[(services_port, n)] = proxy

    @classmethod
    def mbsxArgs(cls, mbsx_id: int, mbsx_data_path: str) -> list[str]:
        if MBSX_NODE_CORE:
            return [
                "node",
                os.path.join(MBSX_NODE_CORE, "test", "node-core.mjs"),
                "--datadir",
                mbsx_data_path,
                "--proxy-port",
                str(9101 + mbsx_id),
            ]
        return [cls.mbsx_path, "--datadir", mbsx_data_path]

    @classmethod
    def addMBSXDaemon(
        cls,
        mbsx_id: int,
        coin_to_urls: list[str] | None = None,
        register: bool = True,
        max_electrum_servers: int | None = None,
        extra_config: dict | None = None,
        extra_args: list[str] | None = None,
        stdin_data: str | None = None,
    ):
        mbsx_data_path: str = os.path.join(TEST_DIR, f"mbsx_{mbsx_id}")
        if os.path.isdir(mbsx_data_path):
            if RESET_TEST or not register:
                logger.info("Removing " + mbsx_data_path)
                shutil.rmtree(mbsx_data_path)
        if not os.path.exists(mbsx_data_path):
            os.makedirs(mbsx_data_path)
        mbsx_config_path: str = os.path.join(mbsx_data_path, "config.json")
        mbsx_config = {
            "debug": True,
            "chain": "regtest",
            "client": cls.client,
            "bridge_host": "wss://127.0.0.1:9002" if MBSX_GLUE_SSL else "127.0.0.1",
            "bridge_pubkey": "0349fcd0a8e2d7e9472e757d34758f61d1980097326dd7823bfd00072717518a49",
            "debug_rpc_port": 31311 + mbsx_id,
            "check_update_seconds": 3,
            "resend_msg_seconds": 10,
            "electrum_poll_seconds": 6,
            "view_key_info_refresh_seconds": 6,
            "view_key_tip_refresh_seconds": 2,
            "max_electrum_servers": max_electrum_servers or NUM_ELECTRUM_SERVERS,
            "coins": {
                Coins(coin).name.lower(): coinSettings(
                    coin, coin_to_urls if coin == TEST_COIN_TO else None
                )
                for coin in cls.rig_coins
            },
        }
        if MBSX_GLUE_NOSTR:
            mbsx_config["bridge_transport"] = "nostr"
            mbsx_config["nostr_relays"] = [cls.nostr_relay.url()]
        mbsx_config.update(extra_config or {})
        with open(mbsx_config_path, "w") as fp:
            json.dump(mbsx_config, fp, indent=4)

        args = cls.mbsxArgs(mbsx_id, mbsx_data_path) + (extra_args or [])
        if MBSX_VALGRIND:
            tool: str = "massif" if MBSX_VALGRIND == "1" else MBSX_VALGRIND
            valgrind_args = [
                "valgrind",
                f"--tool={tool}",
                "--error-limit=no",
                "--num-callers=30",
            ]
            if tool == "massif":
                # Snapshots are taken by instructions executed unless told
                # otherwise, which says nothing useful about a daemon that
                # spends each loop asleep.
                valgrind_args += [
                    "--time-unit=ms",
                    "--detailed-freq=5",
                    "--max-snapshots=200",
                    f"--massif-out-file={mbsx_data_path}/massif.out",
                ]
            elif tool == "memcheck":
                valgrind_args += [
                    "--leak-check=full",
                    "--show-leak-kinds=definite,indirect",
                    "--track-origins=yes",
                    f"--log-file={mbsx_data_path}/memcheck.log",
                ]
            logger.info(f"Running BSXStandalone under valgrind --tool={tool}")
            args = valgrind_args + args

        stdout_dest = open(os.path.join(mbsx_data_path, "BSXStandalone.log"), "w")
        stderr_dest = stdout_dest

        logger.info(f"Starting BSXStandalone {mbsx_id}")

        daemon = Daemon(
            subprocess.Popen(
                args,
                shell=False,
                stdin=subprocess.PIPE,
                stdout=stdout_dest,
                stderr=stderr_dest,
                cwd=MBSX_CWD,
            ),
            [
                stdout_dest,
            ],
            f"BSXStandalone {mbsx_id}",
        )
        if stdin_data is not None:
            daemon.handle.stdin.write((stdin_data + "\n").encode())
            daemon.handle.stdin.flush()
        if register:
            cls.mbsx_daemon_paths.append(mbsx_data_path)
            cls.mbsx_daemons.append(daemon)
        return daemon, mbsx_data_path

    @classmethod
    def setUpClass(cls):
        if MBSX_GLUE_NOSTR:
            cls.nostr_relay = MiniNostrRelay()
            cls.nostr_relay.start()
        super(Test, cls).setUpClass()

        cls.startElectrumServices()

        for i in range(cls.num_mbsx_instances):
            cls.addMBSXDaemon(i)

        # Written once before anything runs, so the first handshake already
        # carries prices rather than waiting out an interval.
        cls.writeFiatRates()
        cls.price_thread = threading.Thread(target=cls.feedPrices, args=(cls,))
        cls.price_thread.start()

        if TEST_KILLED_CLIENTS:
            necromancy_thread = threading.Thread(target=cls.necromancy, args=(cls,))
            necromancy_thread.start()

        if cls.num_mbsx_instances < 1:
            pass
            # cls.waitForLiteNodeRpc(cls)
            # rv = calltestrpc(cls.remote_test_port, "reset")

    @classmethod
    def tearDownClass(cls):
        logger.info("Finalising Test")
        super().tearDownClass()

        if cls.price_thread:
            try:
                cls.price_thread.join()
            except Exception:
                logging.info("Failed to join price_thread")
        if cls.necromancy_thread:
            try:
                cls.necromancy_thread.join()
            except Exception:
                logging.info("Failed to join necromancy_thread")
        stopDaemons(cls.mbsx_daemons)
        cls.stopElectrumProxies()
        stopDaemons(cls.daemons)
        stopDaemons(cls.firo_daemons)
        if cls.nostr_relay is not None:
            cls.nostr_relay.stop()
        cls.firo_daemons.clear()

    @classmethod
    def swapFees(cls) -> dict:
        return SWAP_FEES

    @classmethod
    def addCoinSettings(cls, settings, datadir, node_id):
        # The real fetcher would price a regtest coin at its mainnet rate, off a
        # network call that may not happen at all - so a run's derived amounts
        # would differ by the day.  feedPrices writes fixed rates instead.
        settings["fetchpricesthread"] = False
        if node_id == 0:
            glue_settings = {
                "host": "127.0.0.1",
                "port": 9002,
                "server_key": "e0fad00eaca13bcb0d773663e11ac190184d36a17103d727d2f5d26004502e92",
                "swap_fees": cls.swapFees(),
            }
            if MBSX_GLUE_SSL:
                glue_dir = os.path.join(TEST_DIR, "glue")
                makeSelfSignedCert(glue_dir)
                glue_settings["tls_cert"] = os.path.join(glue_dir, "certfile.crt")
                glue_settings["tls_key"] = os.path.join(glue_dir, "keyfile.key")
            if MBSX_GLUE_NOSTR:
                glue_settings["nostr"] = {
                    "enabled": True,
                    "relays": [cls.nostr_relay.url()],
                }
            settings["glue_server"] = glue_settings
        if cls.start_firo_nodes:
            settings["chainclients"]["firo"] = {
                "connection_type": "rpc",
                "manage_daemon": False,
                "rpcport": test_firo.FIRO_BASE_RPC_PORT + node_id,
                "rpcuser": "test" + str(node_id),
                "rpcpassword": "test_pass" + str(node_id),
                "datadir": os.path.join(datadir, "firo_" + str(node_id)),
                "bindir": test_firo.FIRO_BINDIR,
                "use_csv": False,
                "use_segwit": False,
                # Regtest nodes start estimating fees at different times, so fix one window for all
                "low_estimated_feerate_multiplier": 0.0,
                "high_estimated_feerate_multiplier": 0.0,
                # The app prices at the relay fee while its electrum has no regtest estimate
                "override_feerate": 0.00001,
            }

    @classmethod
    def prepareExtraDataDir(cls, i):
        if not cls.restore_instance:
            config_filename: str = os.path.join(
                TEST_DIR, "part_" + str(i), "particl.conf"
            )
            with open(config_filename, "a") as fp:
                fp.write("minstakeinterval=2\n")
        if cls.start_firo_nodes:
            cls.prepareFiroNode(i)

    @classmethod
    def prepareFiroNode(cls, i):
        extra_opts = []
        if not cls.restore_instance:
            extra_opts.append(f"-hdseed={test_firo.Test.firo_seeds[i]}")
            data_dir = test_firo.prepareDataDir(
                TEST_DIR,
                i,
                "firo.conf",
                "firo_",
                base_p2p_port=test_firo.FIRO_BASE_PORT,
                base_rpc_port=test_firo.FIRO_BASE_RPC_PORT,
            )
            if os.path.exists(os.path.join(test_firo.FIRO_BINDIR, "firo-wallet")):
                callrpc_cli(
                    test_firo.FIRO_BINDIR,
                    data_dir,
                    "regtest",
                    "-wallet=bsx_wallet create",
                    "firo-wallet",
                )
        cls.firo_daemons.append(
            startDaemon(
                os.path.join(TEST_DIR, "firo_" + str(i)),
                test_firo.FIRO_BINDIR,
                test_firo.FIROD,
                opts=extra_opts,
            )
        )
        logging.info("Started %s %d", test_firo.FIROD, cls.firo_daemons[-1].handle.pid)
        waitForRPC(
            make_rpc_func(i, base_rpc_port=test_firo.FIRO_BASE_RPC_PORT),
            test_delay_event,
        )

    @classmethod
    def addPIDInfo(cls, sc, i):
        super().addPIDInfo(sc, i)
        if cls.start_firo_nodes:
            sc.setDaemon(Coins.FIRO, cls.firo_daemons[i])

    @classmethod
    def coins_loop(cls):
        # An XMR block every few loops, nearer the module's update tick than BaseTest's one a loop
        xmr_addr = cls.xmr_addr
        if cls.coins_loops % XMR_LOOPS_PER_BLOCK != 0:
            cls.xmr_addr = None
        cls.coins_loops += 1
        try:
            super().coins_loop()
        finally:
            cls.xmr_addr = xmr_addr
        if cls.start_firo_nodes and cls.firo_addr is not None:
            callnoderpc(
                0,
                "generatetoaddress",
                [1, cls.firo_addr],
                base_rpc_port=test_firo.FIRO_BASE_RPC_PORT,
            )

    @classmethod
    def prepareFiroCoins(cls):
        # Basicswap's own Firo block code reads the MTP/ProgPoW switch times, regtest never crosses them
        firoSetRegtest()
        rpc_port = test_firo.FIRO_BASE_RPC_PORT
        if cls.restore_instance:
            void_pubkey = cls.getRandomPubkey()
            cls.firo_addr = (
                cls.swap_clients[0].ci(Coins.FIRO).pubkey_to_address(void_pubkey)
            )
            return
        cls.firo_addr = callnoderpc(
            0, "getnewaddress", ["mining_addr"], base_rpc_port=rpc_port
        )
        logging.info(f"Mining 400 Firo blocks to {cls.firo_addr}")
        callnoderpc(
            0, "generatetoaddress", [400, cls.firo_addr], base_rpc_port=rpc_port
        )
        firo_addr1 = callnoderpc(
            1, "getnewaddress", ["initial addr"], base_rpc_port=rpc_port
        )
        for _ in range(5):
            callnoderpc(0, "sendtoaddress", [firo_addr1, 1000], base_rpc_port=rpc_port)
        # Block rewards go to nowhere from here, so wallet amounts stay constant
        void_pubkey = cls.getRandomPubkey()
        cls.firo_addr = (
            cls.swap_clients[0].ci(Coins.FIRO).pubkey_to_address(void_pubkey)
        )
        chain_height = callnoderpc(0, "getblockcount", base_rpc_port=rpc_port)
        # CLTV (bip65) activates at 1351 on Firo regtest
        num_blocks = 1352 - chain_height
        logging.info(f"Mining {num_blocks} Firo blocks to {cls.firo_addr}")
        callnoderpc(
            0, "generatetoaddress", [num_blocks, cls.firo_addr], base_rpc_port=rpc_port
        )

    @classmethod
    def prepareExtraCoins(cls):
        if not cls.restore_instance:
            cls.importFeeKeys()
        if cls.start_firo_nodes:
            cls.prepareFiroCoins()
        if cls.start_xmr_nodes:
            cls.prepareXmrCoins()

    @classmethod
    def importFeeKeys(cls) -> None:
        """The glue's wallet holds the coin_from fee addresses of SWAP_FEES."""
        ci = cls.swap_clients[0].ci(TEST_COIN_FROM)
        if ci.curve_type() == Curves.ed25519:
            return
        key_prefix: int = chainparams[TEST_COIN_FROM]["regtest"]["key_prefix"]
        descriptors: bool = ci.rpc_wallet("getwalletinfo").get("descriptors", False)
        wsh: bool = FEE_ADDRESS_P2WSH and TEST_COIN_FROM in (Coins.BTC, Coins.LTC)
        for fee in SWAP_FEE_SHARES:
            wif: str = toWIF(key_prefix, feeSecret(fee["desc"]))
            request = {"desc": feeDescriptor(TEST_COIN_FROM, wif), "timestamp": "now"}
            if descriptors:
                ci.rpc_wallet("importdescriptors", [[request]])
            elif wsh:
                # A legacy wallet owns a key's pkh and wpkh outputs once it holds
                # the key, but a wsh output only once it also has the script.
                imported = ci.rpc_wallet("importmulti", [[request]])
                assert imported[0]["success"] is True, imported
            else:
                ci.rpc_wallet("importprivkey", [wif])
            address: str = coinFeeAddress(TEST_COIN_FROM, fee["desc"])
            assert ci.rpc_wallet("getaddressinfo", [address])["ismine"] is True

    @classmethod
    def prepareXmrCoins(cls):
        if cls.restore_instance:
            return
        # The glue sells XMR from swap client 0, and BaseTest mines only to client 1
        xmr_addr0 = cls.callxmrnodewallet(cls, 0, "get_address")["address"]
        num_blocks = 100
        logging.info(f"Mining {num_blocks} Monero blocks to {xmr_addr0}")
        callrpc_xmr(
            XMR_BASE_RPC_PORT + 1,
            "generateblocks",
            {"wallet_address": xmr_addr0, "amount_of_blocks": num_blocks},
        )

    @classmethod
    def writeFiatRates(cls) -> None:
        """The rows _fetchPricesAndVolumeBackground would have written.

        Update-then-insert, matching the fetcher: lookupFiatRates selects on
        last_updated, so refreshing an existing row is what keeps it valid.
        """
        now: int = int(time.time())
        update_query = """UPDATE coinrates SET rate=:rate, last_updated=:last_updated
            WHERE currency_from = :currency_from AND currency_to = :currency_to
            AND source = :rate_source"""
        insert_query = """INSERT INTO coinrates(currency_from, currency_to, rate, source, last_updated)
            VALUES(:currency_from, :currency_to, :rate, :rate_source, :last_updated)"""

        for swap_client in cls.swap_clients:
            cursor = swap_client.openDB()
            try:
                for coin, rate in TEST_FIAT_RATES.items():
                    parameters = {
                        "currency_from": int(coin),
                        "currency_to": int(Fiat.USD),
                        "rate": rate,
                        # The source lookupFiatRates defaults to, or the rows
                        # are written where nothing reads them.
                        "rate_source": "coingecko.com",
                        "last_updated": now,
                    }
                    cursor.execute(update_query, parameters)
                    if cursor.rowcount < 1:
                        cursor.execute(insert_query, parameters)
            finally:
                swap_client.closeDB(cursor)

    def feedPrices(self):
        last_written: int = 0
        while not test_delay_event.is_set():
            now: int = int(time.time())
            if now - last_written >= PRICE_FEED_INTERVAL:
                try:
                    self.writeFiatRates()
                    last_written = now
                except Exception as e:
                    logging.warning(f"writeFiatRates failed: {e}")
            test_delay_event.wait(1)

    def necromancy(self):
        min_kill_delay: int = NECROMANCY_MIN_UPTIME
        max_kill_delay: int = NECROMANCY_MAX_UPTIME
        next_kill_time: int = int(time.time()) + random.randint(
            min_kill_delay, max_kill_delay
        )

        resurrect_times = []
        while not test_delay_event.is_set():
            now: int = time.time()

            try:
                if now >= next_kill_time and pause_necromancy.is_set():
                    next_kill_time = now + random.randint(
                        self.necromancy_min_downtime, self.necromancy_max_downtime
                    )
                if now >= next_kill_time:
                    if len(self.mbsx_daemons) < 1:
                        kill_index = -1
                    else:
                        kill_index: int = random.randint(0, len(self.mbsx_daemons) - 1)
                        kill_daemon = self.mbsx_daemons[kill_index]
                    revive_delay: int = random.randint(
                        self.necromancy_min_downtime, self.necromancy_max_downtime
                    )

                    if kill_index < 0:
                        # Nothing to do
                        pass
                    elif kill_daemon.running is False:
                        logger.warning(
                            f"Not killing MBSX process {kill_index}, pid: {kill_daemon.handle.pid}, already dead"
                        )
                    else:
                        logger.info(
                            f"Killing MBSX process {kill_index}, pid: {kill_daemon.handle.pid}, reviving in {revive_delay} seconds"
                        )
                        kill_daemon.handle.kill()
                        kill_daemon.running = False

                        resurrect_after: int = now + revive_delay
                        resurrect_times.append(
                            (resurrect_after, self.mbsx_daemon_paths[kill_index])
                        )
                    next_kill_time = (
                        now
                        + revive_delay
                        + random.randint(min_kill_delay, max_kill_delay)
                    )

                for i in range(len(resurrect_times) - 1, -1, -1):
                    resurrect_time, mbsx_datadir = resurrect_times[i]
                    if now >= resurrect_time:
                        revive_index: int = self.mbsx_daemon_paths.index(mbsx_datadir)
                        logger.info(f"Resurrecting MBSX process {revive_index}")
                        opened_file = self.mbsx_daemons[revive_index].files[0]

                        args = self.mbsxArgs(revive_index, mbsx_datadir)
                        self.mbsx_daemons[revive_index].handle = subprocess.Popen(
                            args,
                            shell=False,
                            stdin=subprocess.PIPE,
                            stdout=opened_file,
                            stderr=opened_file,
                            cwd=MBSX_CWD,
                        )
                        self.mbsx_daemons[revive_index].running = True
                        del resurrect_times[i]
            except Exception as e:
                logging.info(f"Necromancy error {e}")
                traceback.print_exc()

            test_delay_event.wait(1.0)

    def waitForLiteNodeRpc(self, port: int | None = None):
        port = self.remote_test_port if port is None else port
        for i in range(RPC_WAIT_ITERATIONS):
            test_delay_event.wait(3.0)
            if test_delay_event.is_set():
                break
            try:
                rv = calltestrpc(port, "getinfo")
                if rv["connected"] is True:
                    return
            except Exception as e:
                logger.warning(f"calltestrpc {e}")
        if test_delay_event.is_set():
            raise RuntimeError("Test cancelled")
        raise RuntimeError("Timed out")

    def waitForLiteNodeRpcChainHeight(self, coin_ticker: str, chain_height: int):
        for i in range(RPC_WAIT_ITERATIONS):
            test_delay_event.wait(3.0)
            if test_delay_event.is_set():
                break
            try:
                rv = calltestrpc(self.remote_test_port, "getinfo")
                # int(): the app returns 64 bit values as strings, the standalone
                # as json numbers, and this waits on either.
                if int(rv["coins"][coin_ticker]["chain_height"]) >= chain_height:
                    return
            except Exception as e:
                logger.warning(f"calltestrpc {e}")
        if test_delay_event.is_set():
            raise RuntimeError("Test cancelled")
        raise RuntimeError("Timed out")

    def getClientCounts(self) -> dict:
        # Summed over clients, the glue server is on node 0
        rv = read_json_api(TEST_HTTP_PORT + 0, "glue/clients")
        totals = {
            "num_successful_swaps": 0,
            "num_missing_fees": 0,
            "num_failed_refunded": 0,
            "num_failed_swiped_gain": 0,
            "num_failed_swiped_loss": 0,
            "num_failed_swiped_mercy": 0,
            "num_failed_error": 0,
        }
        for client in rv["clients"]:
            for name in totals:
                totals[name] += client[name] or 0
        return totals

    def waitForBridgeEnded(self, request_id: bytes, wait_for: int = 120) -> None:
        swap_client = self.swap_clients[0]
        logging.info(f"waitForBridgeEnded: {request_id.hex()}")
        for i in range(wait_for):
            if test_delay_event.is_set():
                raise ValueError("Test stopped.")
            cursor = swap_client.openDB()
            try:
                swap_bridge = swap_client.queryOne(
                    GlueSwapBridge, cursor, {"request_id": request_id}
                )
                if swap_bridge.state == SwapBridgeStates.ENDED:
                    swap_request = swap_client.queryOne(
                        GlueSwapRequest, cursor, {"request_id": request_id}
                    )
                    swaps = swap_client.glue_server.unfinishedSwaps(
                        swap_request.client_pkh, cursor
                    )
                    assert all(
                        offer.request_id != request_id for _, offer in swaps
                    ), "swap recovery returns an ended bridged swap"
                    return
            finally:
                swap_client.closeDB(cursor, commit=False)
            test_delay_event.wait(1)
        raise ValueError("waitForBridgeEnded timed out.")

    def waitForClientCount(self, name: str, expect: int, wait_for=120):
        # An outcome counter moves when the swap is settled, which for a mercy tx
        # is well after the swipe that triggered it: the keyshare is held back
        # until the swipe confirms.
        logging.info(f"wait_for_client_count: {name} {expect}")
        last = None
        for i in range(wait_for):
            if test_delay_event.is_set():
                raise ValueError("Test stopped.")
            try:
                last = self.getClientCounts()[name]
                if last == expect:
                    return
            except Exception as e:
                logging.warning(f"getClientCounts {e}")
            test_delay_event.wait(2)
        raise ValueError(
            f"waitForClientCount timed out: {name} is {last}, expected {expect}"
        )

    def getGlueSwap(self, swap_id: str) -> dict:
        # The glue server is on node 0, and for a pushed swap its bid_id is the
        # module's swap id.
        return read_json_api(TEST_HTTP_PORT + 0, f"glue/swap/{swap_id}")

    def logGlueSwap(self, swap_id: str) -> None:
        """The glue server's view of a swap, beside the module's own.

        The two halves fail independently - a module stalled on a debug flag looks
        identical whether or not the glue server is making progress.
        """
        try:
            rv = self.getGlueSwap(swap_id)
        except Exception as e:
            logging.warning(f"getGlueSwap {e}")
            return
        if rv.get("error", None):
            logging.info(f"[gs] {swap_id} {rv['error']}")
            return
        txids = {k: v for k, v in rv.get("txids", {}).items() if v}
        logging.info(f"[gs] state {rv['state']} txids {txids}")
        for event in rv.get("events", []):
            logging.info(f"[gs]   {event['event_type']}: {event['describe']}")

    def waitForSwapTxState(
        self, swap_id: str, tx_type: str, tx_state: str, wait_for=120
    ):
        logging.info(f"wait_for_swap_tx_state: {swap_id} {tx_type} {tx_state}")
        for i in range(wait_for):
            if test_delay_event.is_set():
                raise ValueError("Test stopped.")
            try:
                rv = calltestrpc(
                    self.remote_test_port, "getswapinfo", {"swap_id": swap_id}
                )
                for event in rv.get("events", []):
                    if (
                        event.get("event_type", "") == "TX_STATE_CHANGED"
                        and event.get("event_data", "") == tx_type
                        and event.get("event_sub_type", "") == tx_state
                    ):
                        return event
            except Exception as e:
                logging.warning(f"getswapinfo {e}")
            test_delay_event.wait(2)
        raise ValueError(f"waitForSwapTxState timed out: {tx_type} {tx_state}")

    def waitForModuleSwapEvent(self, swap_id: str, event_type: str, wait_for=120):
        logging.info(f"wait_for_module_swap_event: {swap_id} {event_type}")
        for i in range(wait_for):
            if test_delay_event.is_set():
                raise ValueError("Test stopped.")
            try:
                rv = calltestrpc(
                    self.remote_test_port, "getswapinfo", {"swap_id": swap_id}
                )
                for event in rv.get("events", []):
                    if event.get("event_type", "") == event_type:
                        return event
            except Exception as e:
                logging.warning(f"getswapinfo {e}")
            test_delay_event.wait(2)
        raise ValueError(f"waitForModuleSwapEvent timed out: {event_type}")

    def waitForGlueSwapEvent(self, swap_id: str, event_type: str, wait_for=60):
        logging.info(f"wait_for_glue_swap_event: {swap_id} {event_type}")
        for i in range(wait_for):
            if test_delay_event.is_set():
                raise ValueError("Test stopped.")
            try:
                rv = self.getGlueSwap(swap_id)
                for event in rv.get("events", []):
                    if event["event_type"] == event_type:
                        return event
            except Exception as e:
                logging.warning(f"getGlueSwap {e}")
            test_delay_event.wait(2)
        raise ValueError(f"waitForGlueSwapEvent timed out: {event_type}")

    def send_utxos(
        self, ci_from, amount: int = 0, force: bool = False, taken: set | None = None
    ):
        """taken holds the outpoints handed out already: skipped, and added to."""
        send_utxos = []
        send_keys = []
        total: int = 0
        utxos = ci_from.listUtxos()
        for u in utxos:
            if u.get("spendable", False) is False:
                continue
            if "address" not in u:
                continue
            if "vout" not in u:
                continue
            if taken is not None:
                outpoint: str = f"{u['txid']}:{u['vout']}"
                if outpoint in taken:
                    continue
                taken.add(outpoint)

            value: int = ci_from.make_int(u["amount"])
            op = ci_from.outpointType()(b2i(bytes.fromhex(u["txid"])), u["vout"])
            txo = ci_from.txoType()(value, bytes.fromhex(u["scriptPubKey"]))

            send_utxos.append((op.serialize() + txo.serialize()).hex())
            total += value

            send_keys.append(walletKey(ci_from, u["address"]).hex())
            if len(send_utxos) >= 2 and total >= amount:
                break

        if total < amount:
            raise ValueError(
                f"send_utxos: {ci_from.ticker()} has {total} of {amount} required"
            )

        if SEND_DEBUG_UTXOS or force:
            calltestrpc(
                self.remote_test_port,
                "setprevouts",
                {
                    "coin": ci_from.ticker(),
                    "outputs": send_utxos,
                    "output_keys": send_keys,
                },
            )
        return send_utxos, send_keys

    def raiseOnRejectedOffer(self, request_id: bytes) -> None:
        swap_client = self.swap_clients[0]
        cursor = swap_client.openDB()
        try:
            swap_bridge = swap_client.queryOne(
                GlueSwapBridge, cursor, {"request_id": request_id}
            )
        finally:
            swap_client.closeDB(cursor)
        if swap_bridge and swap_bridge.state == SwapBridgeStates.OFFER_REJECTED:
            raise RuntimeError("The module rejected the bridged offer")

    def bridgedBidId(self, bridged_offer_id: bytes):
        swap_client = self.swap_clients[0]
        cursor = swap_client.openDB()
        try:
            row = swap_client.queryOne(
                GlueOffer, cursor, {"offer_id": bridged_offer_id}
            )
        finally:
            swap_client.closeDB(cursor, commit=False)
        return row.bid_id if row else None

    def postNetworkOffer(self, swap_client, *args, **kwargs) -> bytes:
        """postOffer, tried again while the offerer's wallet catches up with the chain."""
        end = time.time() + 120
        while True:
            try:
                return swap_client.postOffer(*args, **kwargs)
            except TemporaryError as e:
                if time.time() >= end:
                    raise
                logger.info(f"postOffer {e}, trying again")
            if test_delay_event.wait(2.0):
                raise RuntimeError("Test cancelled")

    def acceptOffer(
        self,
        request_id_hex: str,
        offer_id_hex: str | None = None,
        timeout: int = 180,
        port: int | None = None,
    ) -> None:
        """Accept the named offer on the request, or its private offer if none."""
        port = self.remote_test_port if port is None else port
        end = time.time() + timeout
        while time.time() < end:
            if test_delay_event.wait(2.0):
                raise RuntimeError("Test cancelled")
            try:
                rv = calltestrpc(
                    port,
                    "getrequestinfo",
                    {"request_id": request_id_hex},
                )
                for offer in rv.get("offers", []):
                    if offer["id"] == offer_id_hex or (
                        offer_id_hex is None and offer["kind"] == "PRIVATE"
                    ):
                        break
                else:
                    continue
                if not offer["accepted"]:
                    calltestrpc(
                        port,
                        "acceptoffer",
                        {"offer_id": offer["id"]},
                    )
                logger.info(f"accepted {offer['kind'].lower()} offer {offer['id']}")
                return
            except Exception as e:
                logger.warning(f"acceptOffer {e}")
        raise RuntimeError("Timed out accepting the offer")

    def acceptPrivateOffer(
        self, request_id_hex: str, timeout: int = 180, port: int | None = None
    ) -> str:
        """Accept the request's private offer and return the swap it brings."""
        port = self.remote_test_port if port is None else port
        self.acceptOffer(request_id_hex, timeout=timeout, port=port)
        end = time.time() + timeout
        while time.time() < end:
            if test_delay_event.wait(2.0):
                raise RuntimeError("Test cancelled")
            try:
                rv = calltestrpc(
                    port,
                    "getrequestinfo",
                    {"request_id": request_id_hex},
                )
                if len(rv["swapids"]) > 0:
                    return rv["swapids"][0]
            except Exception as e:
                logger.warning(f"acceptPrivateOffer {e}")
        raise RuntimeError("Timed out waiting for the private swap")

    def acceptBridgedOffer(
        self, request_id_hex: str, bridged_offer_id: bytes, timeout: int = 180
    ) -> bytes:
        """Accept a bridged offer and return the bid it produces.

        Nothing is bid until this answers, which is the point of the bridged
        offer: the accept comes first.
        """
        self.acceptOffer(request_id_hex, bridged_offer_id.hex(), timeout=timeout)
        end = time.time() + timeout
        while time.time() < end:
            if test_delay_event.wait(2.0):
                raise RuntimeError("Test cancelled")
            bid_id = self.bridgedBidId(bridged_offer_id)
            if bid_id:
                return bid_id
        raise RuntimeError("Timed out waiting for the bridged bid")

    def revokeNetworkOffers(self, id_offerer: int) -> None:
        """A request gets only the best few network offers, so earlier tests' are revoked."""
        offerer = self.swap_clients[id_offerer]
        offer_ids = {
            offer.offer_id
            for offer in offerer.listOffers(sent=True, filters={"active": "active"})
        }
        for offer_id in offer_ids:
            offerer.revokeOffer(offer_id)
        for _ in range(60):
            listed = {
                offer.offer_id
                for offer in self.swap_clients[0].listOffers(
                    filters={"active": "active"}
                )
            }
            if not offer_ids & listed:
                return
            if test_delay_event.wait(1.0):
                raise RuntimeError("Test cancelled")
        raise RuntimeError("The glue still lists revoked network offers")

    def waitForBridgedOffer(self, request_id: bytes, offer_id: bytes) -> bytes:
        """The bridged offer BRIDGE mode sent the request for a network offer."""
        swap_client = self.swap_clients[0]
        for _ in range(30):
            cursor = swap_client.openDB()
            try:
                row = swap_client.queryOne(
                    GlueOffer,
                    cursor,
                    {"request_id": request_id, "bsx_offer_id": offer_id},
                )
            finally:
                swap_client.closeDB(cursor, commit=False)
            if row is not None:
                return row.offer_id
            if test_delay_event.wait(1.0):
                raise RuntimeError("Test cancelled")
        raise RuntimeError(f"No bridged offer of {offer_id.hex()} was sent")

    def waitForModuleOffer(
        self, request_id_hex: str, offer_id: bytes, timeout: int = 120
    ) -> None:
        end = time.time() + timeout
        while time.time() < end:
            try:
                rv = calltestrpc(
                    self.remote_test_port,
                    "getrequestinfo",
                    {"request_id": request_id_hex},
                )
                if any(
                    o["id"] == offer_id.hex() and o["state"] == "RECEIVED"
                    for o in rv["offers"]
                ):
                    return
            except Exception as e:
                logger.warning(f"calltestrpc {e}")
            if test_delay_event.wait(2.0):
                raise RuntimeError("Test cancelled")
        raise RuntimeError(f"The module never kept offer {offer_id.hex()}")

    def dryLockA(self, ci, outpoints: bytes, amount: int, fee_outputs, fee_rate: int):
        """Lock tx a as the glue builds it, or None where the inputs can't pay its fee."""
        glue_server = self.swap_clients[0].glue_server
        swap = GlueSwapOffer()
        swap.pkal = ci.getPubkey(ci.getNewRandomKey())
        swap.pkaf = ci.getPubkey(ci.getNewRandomKey())
        swap.dest_af = bytes(20)
        swap.vkbv = None
        lock_type, lock_time_1, lock_time_2 = glue_server.offerLockTerms()
        try:
            build_lock_a(
                self.swap_clients[0],
                glue_server,
                swap,
                ci,
                amount,
                outpoints,
                bytes(20),
                fee_rate,
                ci.getExpectedSequence(lock_type, lock_time_1),
                ci.getExpectedSequence(lock_type, lock_time_2),
                fee_outputs=fee_outputs,
            )
        except ValueError as e:
            if str(e) != "Input value too low for fee":
                raise
            return None
        return ci.loadTx(swap.a_lock_tx)

    def exactUtxos(self, ci, groups: list[list[int]]) -> list[tuple[list, list]]:
        """Each value in its own new p2wpkh output, and each group's request outputs and keys."""
        addresses = [[ci.getNewAddress(True) for _ in values] for values in groups]
        txid: str = ci.rpc_wallet(
            "sendmany",
            [
                "",
                {
                    address: ci.format_amount(value)
                    for group, values in zip(addresses, groups)
                    for address, value in zip(group, values)
                },
            ],
        )
        for _ in range(60):
            if ci.rpc_wallet("gettransaction", [txid])["confirmations"] > 0:
                break
            if test_delay_event.wait(1.0):
                raise RuntimeError("Test cancelled")
        else:
            raise RuntimeError(f"Funding tx {txid} never confirmed")
        tx = ci.loadTx(bytes.fromhex(ci.rpc_wallet("gettransaction", [txid])["hex"]))
        rv = []
        for group, values in zip(addresses, groups):
            outputs, keys = [], []
            for address, value in zip(group, values):
                script: bytes = ci.getDestForAddress(address)
                n = next(
                    i for i, txo in enumerate(tx.vout) if txo.scriptPubKey == script
                )
                assert tx.vout[n].nValue == value
                op = ci.outpointType()(b2i(bytes.fromhex(txid)), n)
                outputs.append((op.serialize() + tx.vout[n].serialize()).hex())
                keys.append(walletKey(ci, address).hex())
            rv.append((outputs, keys))
        return rv

    def moduleSwapInfo(
        self, swap_id: str, wait_for: int = 120, port: int | None = None
    ) -> dict:
        port = self.remote_test_port if port is None else port
        for _ in range(wait_for):
            try:
                return calltestrpc(port, "getswapinfo", {"swap_id": swap_id})
            except Exception as e:
                logger.warning(f"getswapinfo {e}")
            if test_delay_event.wait(1.0):
                raise RuntimeError("Test cancelled")
        raise RuntimeError(f"The module never answered getswapinfo for {swap_id}")

    def swapTxid(self, swap_id: str, tx_type: str, port: int | None = None) -> str:
        """The txid the module logged for its swap's one tx of this type."""
        port = self.remote_test_port if port is None else port
        rv = self.moduleSwapInfo(swap_id, port=port)
        events = [
            event
            for event in rv.get("events", [])
            if event.get("event_type") == "TX_STATE_CHANGED"
            and event.get("event_data") == tx_type
            and "linked_id" in event
        ]
        txids = {
            event["linked_id"]
            for event in events
            if event.get("event_sub_type") == "CONFIRMED"
        } or {event["linked_id"] for event in events}
        assert len(txids) == 1, f"swap {swap_id} {tx_type}: {txids}"
        return txids.pop()

    def checkSpend(
        self,
        ci,
        txid: str,
        value_in: int,
        fee_rate: int,
        pays=None,
        premium=0,
        fees=(),
    ) -> int:
        """txid spends value_in into one output, then fees, less only a fee at
        fee_rate.

        premium is what the tx may pay above its own size at that rate.
        Returns what that output holds."""
        tx = ci.rpc("getrawtransaction", [txid, True])
        spent: int = 0
        for txin in tx["vin"]:
            prev = ci.rpc("getrawtransaction", [txin["txid"], True])
            spent += ci.make_int(prev["vout"][txin["vout"]]["value"])
        assert spent == value_in, f"{txid} spends {spent}, not {value_in}"
        assert len(tx["vout"]) == 1 + len(fees), f"{txid} has {len(tx['vout'])} outputs"
        for fee, txo in zip(fees, tx["vout"][1:]):
            assert (ci.make_int(txo["value"]), txo["scriptPubKey"]["hex"]) == (
                fee.amount,
                ci.getDestForAddress(fee.address).hex(),
            ), f"{txid} output {txo['n']} is not {fee.amount} to {fee.address}"
        output = tx["vout"][0]
        if pays is not None:
            assert pays(output["scriptPubKey"]), f"{txid} pays {output['scriptPubKey']}"
        value: int = ci.make_int(output["value"])
        tx_fee: int = spent - value - sum(fee.amount for fee in fees)
        vsize: int = tx["vsize"] if "vsize" in tx else tx["size"]
        # A few vbytes of slack: fees are priced on a dummy witness
        assert (
            0 < tx_fee <= fee_rate * (vsize + 10) // 1000 + 1 + premium
        ), f"{txid} leaves {tx_fee} at {fee_rate} sat/kvB over {vsize} vbytes"
        return value

    def checkViewKeySpend(self, ci, txid: str, value_in: int, address: str) -> None:
        """txid pays address, of client 0's wallet, value_in less only its fee."""
        tx_id: bytes = bytes.fromhex(txid)
        fee_and_size = ci.getTxFeeAndSize(tx_id)
        assert fee_and_size is not None, f"{txid} not found"
        fee, size = fee_and_size
        fee_per_byte, _, mask = ci.getSendFeeEstimate()
        # A sweep has two outputs, so its weight is its size
        assert (
            0 < fee <= fee_per_byte * size + mask
        ), f"{txid} pays {fee} over {size} bytes at {fee_per_byte} a byte"
        view_key: str = self.callxmrnodewallet(
            0, "query_key", {"key_type": "view_key"}
        )["key"]
        paid = XMRTxOut(value_in - fee, ci.getDestForAddress(address))
        error = ci.txFeeOutputsError(tx_id, [(paid, view_key)])
        assert error is None, f"{txid}: {error}"

    def waitForDeposit(self, address: str, state, timeout: int = 600) -> dict:
        """The app's pay-in at address, once it reaches state."""
        states = {state} if isinstance(state, str) else set(state)
        end = time.time() + timeout
        seen = None
        while time.time() < end:
            try:
                deposits = calltestrpc(self.remote_test_port, "listdeposits", {})[
                    "deposits"
                ]
            except Exception as ex:
                logger.warning(f"listdeposits {ex}")
                deposits = []
            for deposit in deposits:
                if deposit["address"] != address:
                    continue
                if deposit["state"] != seen:
                    seen = deposit["state"]
                    logger.info(f"deposit {address} {seen}")
                if seen in states:
                    return deposit
            if test_delay_event.wait(2.0):
                raise RuntimeError("Test cancelled")
        raise RuntimeError(
            f"Timed out waiting for deposit {address} in state {states}, last {seen}"
        )

    def glueRequest(self, request_id: bytes):
        """The request as the glue server stored it."""
        swap_client = self.swap_clients[0]
        for _ in range(30):
            cursor = swap_client.openDB()
            try:
                row = swap_client.queryOne(
                    GlueSwapRequest, cursor, {"request_id": request_id}
                )
            finally:
                swap_client.closeDB(cursor, commit=False)
            if row is not None:
                return row
            if test_delay_event.wait(1.0):
                raise RuntimeError("Test cancelled")
        raise RuntimeError(f"Glue never stored request {request_id.hex()}")

    def offerKinds(self, request_id: bytes) -> list:
        sc = self.swap_clients[0]
        cursor = sc.openDB()
        try:
            return [
                offer.kind
                for offer in sc.query(GlueOffer, cursor, {"request_id": request_id})
            ]
        finally:
            sc.closeDB(cursor, commit=False)

    def checkPayInFees(self, request_id: bytes) -> None:
        """The tx appFeeTx names, as the chain has it, carries the fees the
        offer stated: lock tx a when the app leads, lock tx b when it follows,
        or the spend it receives, the lock A spend or its own lock B spend,
        whose fees the glue checks too."""
        sc = self.swap_clients[0]
        cursor = sc.openDB()
        try:
            offer = sc.queryOne(
                GlueOffer,
                cursor,
                {"request_id": request_id},
                query_suffix=" AND swap_id IS NOT NULL",
            )
            invalid: int = sc.countEvents(
                Concepts.BID, offer.swap_id, EventLogTypes.SWAP_FEES_INVALID, cursor
            )
        finally:
            sc.closeDB(cursor, commit=False)
        assert invalid == 0
        request = self.glueRequest(request_id)
        pay_coin = Coins(request.coin_from)
        app_leads: bool = offer.coin_from == int(pay_coin)
        fee_tx = appFeeTx(
            pay_coin,
            offer.kind == OfferKinds.BRIDGED,
            app_leads,
            sc.ci(offer.coin_to).curve_type() == Curves.ed25519,
        )
        if fee_tx == FeeLock.LOCK_A_SPEND:
            pay_coin = Coins(offer.coin_from)
            value: int = offer.amount_from
        elif fee_tx == FeeLock.LOCK_B_SPEND:
            pay_coin = Coins(offer.coin_to)
            value = offer.amount_to
        elif offer.kind == OfferKinds.BRIDGED:
            value = request.amount_from
        else:
            value = offer.amount_from if app_leads else offer.amount_to
        ci_pay = sc.ci(pay_coin)
        fees = unpackFeeOutputs(offer.fee_outputs or bytes())
        assert [(o.payer, o.lock, o.coin, o.amount) for o in fees] == [
            (FeeParty.APP, fee_tx, int(pay_coin), value * fee["bps"] // 10000)
            for fee in clientFeeShares(self.client)
            if fee_tx is not None
        ]
        if fee_tx is None:
            logger.info("no pay-in fees under TEST_CHARGE_TX")
            return
        if (
            fee_tx in (FeeLock.LOCK_A_SPEND, FeeLock.LOCK_B_SPEND)
            and self.moduleSwapInfo(offer.swap_id.hex())["state"] != "COMPLETED"
        ):
            spend: str = "lock A" if fee_tx == FeeLock.LOCK_A_SPEND else "lock B"
            logger.info(f"the {spend} spend's fees went unpaid with the spend")
            return
        lock_txid: str = self.swapTxid(
            offer.swap_id.hex(),
            {
                FeeLock.LOCK_A: "Lock A",
                FeeLock.LOCK_B: "Lock B",
                FeeLock.LOCK_A_SPEND: "Lock A Spend",
                FeeLock.LOCK_B_SPEND: "Lock B Spend",
            }[fee_tx],
        )
        if ci_pay.curve_type() == Curves.ed25519:
            paid = []
            for fee in fees:
                dest: bytes = ci_pay.getDestForAddress(fee.address)
                paid.append(
                    (
                        XMRTxOut(fee.amount, dest),
                        sc.glue_server.feeViewKey(ci_pay, dest),
                    )
                )
            error = ci_pay.txFeeOutputsError(bytes.fromhex(lock_txid), paid)
            assert error is None, error
        else:
            lock_tx = ci_pay.loadTx(
                bytes.fromhex(ci_pay.rpc("getrawtransaction", [lock_txid]))
            )
            outputs = [(txo.nValue, txo.scriptPubKey) for txo in lock_tx.vout]
            for fee in fees:
                assert (fee.amount, ci_pay.getDestForAddress(fee.address)) in outputs
        if fee_tx == FeeLock.LOCK_B_SPEND:
            self.waitForGlueLockTxBSpendCheck(offer.swap_id, lock_txid)
        logger.info(
            f"pay-in fees in {fee_tx.name} {lock_txid}: "
            f"{[fee.amount for fee in fees]} {pay_coin.name}"
        )

    def waitForGlueLockTxBSpendCheck(self, swap_id: bytes, spend_txid: str) -> None:
        sc = self.swap_clients[0]
        for i in range(60):
            cursor = sc.openDB()
            try:
                lock_tx_b = sc.queryOne(
                    SwapTx,
                    cursor,
                    {"bid_id": swap_id, "tx_type": TxTypes.XMR_SWAP_B_LOCK},
                )
                invalid: int = sc.countEvents(
                    Concepts.BID, swap_id, EventLogTypes.SWAP_FEES_INVALID, cursor
                )
            finally:
                sc.closeDB(cursor, commit=False)
            if lock_tx_b is not None and lock_tx_b.spend_txid is not None:
                break
            test_delay_event.wait(1)
        assert lock_tx_b is not None and lock_tx_b.spend_txid is not None
        assert lock_tx_b.spend_txid.hex() == spend_txid
        assert invalid == 0

    def waitForSwapState(
        self,
        request_id_hex: str,
        state,
        timeout: int = 3600,
        accept: bool = True,
        port: int | None = None,
    ):
        """Accept the private offer, then wait for the swap to reach state.

        `state` may be several, for a transition the module passes through
        faster than this polls.

        Accepting is an rpc call rather than a tap.  The ui half exists to
        exercise the code that builds a swap; driving every later step through it
        would only add ways for the test to fail that say nothing about the
        module.

        `accept=False` when the ui accepted the offer: the module signs what it
        accepted on its own.
        """
        port = self.remote_test_port if port is None else port
        states = {state} if isinstance(state, str) else set(state)
        if accept:
            self.acceptPrivateOffer(request_id_hex, port=port)
        end = time.time() + timeout
        seen = {}
        delay: float = 0.0

        while time.time() < end:
            if test_delay_event.wait(delay):
                raise RuntimeError("Test cancelled")
            delay = 3.0
            try:
                request = calltestrpc(
                    port,
                    "getrequestinfo",
                    {"request_id": request_id_hex},
                )
            except Exception as ex:
                logger.warning(f"getrequestinfo {ex}")
                continue

            for swap_id in request.get("swapids", []):
                try:
                    swap = calltestrpc(port, "getswapinfo", {"swap_id": swap_id})
                except Exception as ex:
                    logger.warning(f"getswapinfo {ex}")
                    continue

                if seen.get(swap_id) != swap["state"]:
                    seen[swap_id] = swap["state"]
                    logger.info(f"swap {swap_id} {swap['state']}")
                if swap["state"] in states:
                    return swap

        raise RuntimeError(f"Timed out waiting for a swap in state {states}")

    def runSwapsAtOnce(self, request_ids: list[str]) -> list[dict]:
        """Accept every request's offer before waiting on any, so the swaps run
        side by side, then see each through to the chain."""
        swap_ids = [self.acceptPrivateOffer(request_id) for request_id in request_ids]
        for swap_id in swap_ids:
            state: str = self.moduleSwapInfo(swap_id)["state"]
            assert state != "COMPLETED", f"swap {swap_id} ended before the last began"
        swaps = [
            self.waitForSwapState(request_id, "COMPLETED", accept=False)
            for request_id in request_ids
        ]
        for request_id, swap in zip(request_ids, swaps):
            self.checkAppOnChain(
                request_id, swap["id"], counterparty=self.swap_clients[0]
            )
        return swaps

    def acceptedOffer(self, request_id: bytes):
        swap_client = self.swap_clients[0]
        cursor = swap_client.openDB()
        try:
            offers = [
                offer
                for offer in swap_client.query(
                    GlueOffer, cursor, {"request_id": request_id}
                )
                if offer.accepted_at
            ]
        finally:
            swap_client.closeDB(cursor, commit=False)
        assert len(offers) == 1, f"{len(offers)} accepted offers on {request_id.hex()}"
        return offers[0]

    def checkAppOnChain(
        self,
        request_id_hex: str,
        swap_id: str,
        counterparty=None,
        port: int | None = None,
    ) -> None:
        """What the swap's end state says the app got, as the chain shows it.

        counterparty, where given, is the swap client whose wallet takes lock tx a.
        """
        port = self.remote_test_port if port is None else port
        info = self.moduleSwapInfo(swap_id, port=port)
        coin_from, coin_to = Coins[info["coin_from"]], Coins[info["coin_to"]]
        ci_from = self.swap_clients[0].ci(coin_from)
        ci_to = self.swap_clients[0].ci(coin_to)
        amount_from: int = ci_from.make_int(info["amount_from"])
        amount_to: int = ci_to.make_int(info["amount_to"])
        leads: bool = info["initiating"]
        offer = self.acceptedOffer(bytes.fromhex(request_id_hex))
        address_to = self.addresses_to.get(request_id_hex)

        def to_change(script_pubkey: dict) -> bool:
            # A key hash is encoded for whichever chain pays it, a script paid as it is
            if len(offer.change_script) == 20:
                return scriptPkh(script_pubkey["hex"]) == offer.change_script
            return script_pubkey["hex"] == offer.change_script.hex()

        def to_app(script_pubkey: dict) -> bool:
            if address_to is not None:
                return address_to in scriptAddresses(script_pubkey)
            if len(offer.coin_to_dest) == 20:
                return scriptPkh(script_pubkey["hex"]) == offer.coin_to_dest
            return script_pubkey["hex"] == offer.coin_to_dest.hex()

        # Priced off the lock refund tx, 12 vbytes bigger, plus a buffer to outbid it
        lock_spend_premium: int = (
            info["fee_rate_from"] * 20 // 1000 + ADAPTOR_SIG_LOCK_SPEND_FEE_BUFFER
        )
        state: str = info["state"]
        if state == "COMPLETED":
            if leads and ci_to.curve_type() == Curves.ed25519:
                self.checkViewKeySpend(
                    ci_to,
                    self.swapTxid(swap_id, "Lock B Spend", port=port),
                    amount_to,
                    address_to,
                )
            elif leads:
                self.checkSpend(
                    ci_to,
                    self.swapTxid(swap_id, "Lock B Spend", port=port),
                    amount_to,
                    info["fee_rate_to"],
                    to_app,
                    fees=[
                        fee
                        for fee in unpackFeeOutputs(offer.fee_outputs or bytes())
                        if fee.lock == FeeLock.LOCK_B_SPEND
                    ],
                )
            else:
                self.checkSpend(
                    ci_from,
                    self.swapTxid(swap_id, "Lock A Spend", port=port),
                    amount_from,
                    info["fee_rate_from"],
                    to_app,
                    lock_spend_premium,
                    [
                        fee
                        for fee in unpackFeeOutputs(offer.fee_outputs or bytes())
                        if fee.lock == FeeLock.LOCK_A_SPEND
                    ],
                )
            if counterparty is not None and leads:
                wallet = counterparty.ci(coin_from)
                self.checkSpend(
                    ci_from,
                    self.swapTxid(swap_id, "Lock A Spend", port=port),
                    amount_from,
                    info["fee_rate_from"],
                    lambda script_pubkey: any(
                        wallet.rpc_wallet("getaddressinfo", [address])["ismine"]
                        for address in scriptAddresses(script_pubkey)
                    ),
                    lock_spend_premium,
                )
        elif state == "FAILED_REFUNDED" and leads:
            refund: int = self.checkSpend(
                ci_from,
                self.swapTxid(swap_id, "Lock A pre-Refund", port=port),
                amount_from,
                info["fee_rate_from"],
            )
            self.checkSpend(
                ci_from,
                self.swapTxid(swap_id, "Lock A Refund Spend", port=port),
                refund,
                info["fee_rate_from"],
                to_change,
            )
        elif state in ("FAILED_REFUNDED", "FAILED_SWIPED_USED_MERCY"):
            if ci_to.curve_type() == Curves.ed25519:
                assert (
                    leads
                ), f"No chain check for a follower's lock tx b refund in {state}"
                self.checkViewKeySpend(
                    ci_to,
                    self.swapTxid(swap_id, "Lock B Refund", port=port),
                    amount_to,
                    address_to,
                )
            else:
                self.checkSpend(
                    ci_to,
                    self.swapTxid(swap_id, "Lock B Refund", port=port),
                    amount_to,
                    info["fee_rate_to"],
                    to_change,
                )
        else:
            raise AssertionError(f"No chain check for a swap in {state}")

    def waitForServerRequestState(self, request_id: bytes, state, timeout: int = 60):
        """Wait for the glue server's own record of a request to reach `state`."""
        swap_client = self.swap_clients[0]
        end = time.time() + timeout
        seen = None
        while time.time() < end:
            cursor = swap_client.openDB()
            try:
                row = swap_client.queryOne(
                    GlueSwapRequest, cursor, {"request_id": request_id}
                )
            finally:
                swap_client.closeDB(cursor)
            seen = None if row is None else row.state
            if seen == state:
                return
            if test_delay_event.wait(3.0):
                raise RuntimeError("Test cancelled")
        raise RuntimeError(
            f"The server's request {request_id.hex()} never reached {state}, last {seen}"
        )

    def setNecromancyDowntime(self, min_downtime: int, max_downtime: int) -> None:
        cls = type(self)
        self.addCleanup(
            setattr, cls, "necromancy_min_downtime", cls.necromancy_min_downtime
        )
        self.addCleanup(
            setattr, cls, "necromancy_max_downtime", cls.necromancy_max_downtime
        )
        cls.necromancy_min_downtime = min_downtime
        cls.necromancy_max_downtime = max_downtime

    def revokeOpenRequest(self, request_id_hex: str, port: int | None = None) -> None:
        # An open request keeps its inputs from backing the next test's request
        port = self.remote_test_port if port is None else port
        pause_necromancy.set()
        try:
            revoked: bool = False
            for i in range(90):
                try:
                    rv = calltestrpc(
                        port,
                        "getrequestinfo",
                        {"request_id": request_id_hex},
                    )
                    if rv["state"] in ("SENT", "OFFER_RECEIVED"):
                        calltestrpc(
                            port,
                            "revokerequest",
                            {"request_id": request_id_hex},
                        )
                        revoked = True
                    break
                except Exception as e:
                    logger.warning(f"calltestrpc {e}")
                    test_delay_event.wait(1.0)
        finally:
            pause_necromancy.clear()
        if revoked:
            logger.info(f"Revoked open request {request_id_hex}")
            self.waitForServerRequestState(
                bytes.fromhex(request_id_hex), SwapRequestStates.REVOKED
            )

    def initSwapRequest(
        self, params, bridged: bool = False, port: int | None = None
    ) -> str:
        port = self.remote_test_port if port is None else port
        if not TEST_KILLED_CLIENTS:
            rv = calltestrpc(port, "initswap", params)
            self.addCleanup(self.revokeOpenRequest, rv["request_id"], port=port)
            self.addresses_to[rv["request_id"]] = params["address_to"]
            return rv["request_id"]

        # The request -> offer exchange has no resend, so hold the necromancy
        # thread off until the offer arrives.  A bridged offer is sent by this
        # thread itself after this returns, so only the request leg is held.
        pause_necromancy.set()
        logger.info("Necromancy paused for a swap request")
        try:
            rv = None
            for i in range(90):
                try:
                    rv = calltestrpc(port, "initswap", params)
                    break
                except Exception as e:
                    logger.warning(f"calltestrpc {e}")
                    test_delay_event.wait(1.0)
            request_id = rv["request_id"]
            self.addCleanup(self.revokeOpenRequest, request_id, port=port)
            self.addresses_to[request_id] = params["address_to"]
            if bridged:
                wait_for_swap_request(
                    test_delay_event,
                    self.swap_clients[0],
                    bytes.fromhex(request_id),
                    wait_for=90,
                )
                return request_id
            self.waitForOffer(request_id, port=port)
            return request_id
        finally:
            pause_necromancy.clear()
            logger.info("Necromancy resumed")

    def waitForOffer(self, request_id: str, port: int | None = None) -> None:
        port = self.remote_test_port if port is None else port
        for i in range(90):
            test_delay_event.wait(1.0)
            if test_delay_event.is_set():
                break
            try:
                rv = calltestrpc(
                    port,
                    "getrequestinfo",
                    {"request_id": request_id},
                )
                if len(rv.get("offers", [])) > 0:
                    break
            except Exception as e:
                logger.warning(f"calltestrpc {e}")

    def payFromWallet(self, ci, address: str, amount: str) -> str:
        if ci.curve_type() == Curves.ed25519:
            return ci.withdrawCoin(amount, address, False)
        return ci.rpc_wallet("sendtoaddress", [address, amount])

    def payIn(self, ci_pay, params) -> dict:
        """A deposit for params, paid from ci_pay's wallet, once the module has
        requested its swap and the offer has arrived."""
        # As initSwapRequest: the request -> offer exchange has no resend
        pause_necromancy.set()
        logger.info("Necromancy paused for a pay-in request")
        try:
            created = None
            for i in range(90):
                try:
                    created = calltestrpc(
                        self.remote_test_port, "createdeposit", params
                    )
                    break
                except Exception as e:
                    logger.warning(f"calltestrpc {e}")
                    test_delay_event.wait(1.0)
            address: str = created["address"]
            listed = self.waitForDeposit(address, "WAITING")
            assert listed["amount_due"] == created["amount_due"]
            self.payFromWallet(ci_pay, address, created["amount_due"])
            deposit = self.waitForDeposit(address, "REQUESTED")
            self.addresses_to[deposit["request_id"]] = params["address_to"]
            self.waitForOffer(deposit["request_id"])
            return deposit
        finally:
            pause_necromancy.clear()
            logger.info("Necromancy resumed")

    def test_00_broadcast_error_messages(self):
        # processBroadcastTx treats these daemon reject reasons, matched
        # case-insensitively, as a broadcast that already made it out.  A server
        # or daemon changing the text must fail here, not as a stalled swap.
        logger.info("---------- Test electrum broadcast error messages")
        pinned = (
            "txn-already-in-mempool",
            "txn-already-known",
            "already in block chain",
            "already in utxo set",
        )

        def electrum_broadcast(port, raw_hex):
            with socket.create_connection(("127.0.0.1", port), timeout=20) as s:
                requests = (
                    {
                        "jsonrpc": "2.0",
                        "id": 0,
                        "method": "server.version",
                        "params": ["test_glueserver", "1.4"],
                    },
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "blockchain.transaction.broadcast",
                        "params": [raw_hex],
                    },
                )
                for request in requests:
                    s.sendall((json.dumps(request) + "\n").encode())
                buf = b""
                while True:
                    data = s.recv(8192)
                    if not data:
                        break
                    buf += data
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        msg = json.loads(line)
                        # The server can interleave its own messages
                        if msg.get("id") == 1:
                            return msg
            raise ValueError("No broadcast reply")

        def assert_known(ticker, txid, reply):
            # A rebroadcast of a tx the daemon holds may also simply succeed
            error = reply.get("error")
            if error is None:
                assert (
                    reply.get("result") == txid
                ), f"{ticker} unexpected reply: {reply}"
                logger.info(f"{ticker} rebroadcast accepted")
                return
            message = (
                error.get("message", "") if isinstance(error, dict) else str(error)
            )
            logger.info(f"{ticker} broadcast error string: {message}")
            assert any(
                p in message.lower() for p in pinned
            ), f"{ticker} unrecognised broadcast error: {message}"

        for coin in (self.coin_to, self.coin_from):
            port = electrumServicesPort(coin)
            if port is None:
                continue
            ci = self.swap_clients[0].ci(coin)

            # Rebroadcasts at random depths, sampling the mempool window
            for i in range(2):
                addr = ci.rpc_wallet("getnewaddress")
                txid = ci.rpc_wallet("sendtoaddress", [addr, 1.0])
                raw_hex = ci.rpc("getrawtransaction", [txid])
                test_delay_event.wait(random.uniform(0.0, 5.0))
                assert_known(ci.ticker(), txid, electrum_broadcast(port, raw_hex))

            # A rebroadcast after confirmation, so the in-chain variant is
            # always exercised
            addr = ci.rpc_wallet("getnewaddress")
            txid = ci.rpc_wallet("sendtoaddress", [addr, 1.0])
            tx = None
            for i in range(60):
                tx = ci.rpc("getrawtransaction", [txid, True])
                if tx.get("confirmations", 0) > 0:
                    break
                test_delay_event.wait(1.0)
            assert tx.get("confirmations", 0) > 0, f"{ci.ticker()} tx did not confirm"
            reply = electrum_broadcast(port, tx["hex"])
            assert (
                reply.get("error") is not None
            ), f"{ci.ticker()} confirmed rebroadcast did not error: {reply}"
            assert_known(ci.ticker(), txid, reply)

    def test_01_glue(self):
        start_test("---------- Test assisted swap with glue server")

        swap_clients = self.swap_clients

        coin_from = self.coin_from
        coin_to = self.coin_to

        swap_clients[0].glue_server._mode = GlueServerModes.TEST
        ci_from = swap_clients[0].ci(coin_from)
        ci_to = swap_clients[0].ci(coin_to)

        amt_from = ci_from.make_int(random.uniform(0.1, 2.0), r=1)
        amt_to = ci_to.make_int(random.uniform(0.2, 20.0), r=1)

        self.waitForLiteNodeRpc()
        send_utxos, send_keys = self.send_utxos(ci_from, amt_from)
        counts_before = self.getClientCounts()

        swap_clients[0].glue_server.clearDebugCases()

        request_id = self.initSwapRequest(
            {
                "coin_from": int(coin_from),
                "coin_to": int(coin_to),
                "outputs": send_utxos,
                "output_keys": send_keys,
                "amount_from": amt_from,
                "amount_to": amt_to,
                "address_to": receiveAddress(ci_to),
            },
        )
        self.acceptPrivateOffer(request_id)

        completed = None
        for i in range(SWAP_POLL_ITERATIONS):
            test_delay_event.wait(3.0)
            if test_delay_event.is_set():
                break
            try:
                rv = calltestrpc(self.remote_test_port, "getinfo")
                rv = calltestrpc(
                    self.remote_test_port, "getrequestinfo", {"request_id": request_id}
                )
                for swap_id in rv["swapids"]:
                    rv = calltestrpc(
                        self.remote_test_port, "getswapinfo", {"swap_id": swap_id}
                    )
                    if rv["state"] == "COMPLETED":
                        counts_after = self.getClientCounts()
                        assert (
                            counts_after["num_successful_swaps"]
                            == counts_before["num_successful_swaps"] + 1
                        )
                        # What stops the leader resending SwapSign. Not asserted
                        # with necromancy on: a client killed for the moment the
                        # ack is sent gets another only if it resends first, and
                        # the state can leave ACCEPTED before the resend is due.
                        if not TEST_KILLED_CLIENTS:
                            assert any(
                                event["event_type"] == "ACK_RECEIVED"
                                for event in rv.get("events", [])
                            ), f"SwapSign was never acked for swap {swap_id}"
                        completed = swap_id
                        break
                if completed:
                    break
            except Exception as e:
                logger.warning(f"calltestrpc {e}")

        if completed:
            self.checkAppOnChain(request_id, completed, counterparty=swap_clients[0])
            return
        if test_delay_event.is_set():
            raise RuntimeError("Test cancelled")
        raise RuntimeError("Timed out")

    def test_02_leader_recover_a_lock_tx(self):
        start_test("---------- Test assisted swap both refund with glue server")

        swap_clients = self.swap_clients

        coin_from = self.coin_from
        coin_to = self.coin_to

        swap_clients[0].glue_server._mode = GlueServerModes.TEST
        swap_clients[0].glue_server.setDebugCase(DebugTypes.SHORT_LOCK_TX_A_LOCK)
        ci_from = swap_clients[0].ci(coin_from)
        ci_to = swap_clients[0].ci(coin_to)

        amt_from = ci_from.make_int(random.uniform(0.1, 2.0), r=1)
        amt_to = ci_to.make_int(random.uniform(0.2, 20.0), r=1)

        self.waitForLiteNodeRpc()

        send_utxos, send_keys = self.send_utxos(ci_from, amt_from)
        counts_before = self.getClientCounts()

        request_id = self.initSwapRequest(
            {
                "coin_from": int(coin_from),
                "coin_to": int(coin_to),
                "outputs": send_utxos,
                "output_keys": send_keys,
                "amount_from": amt_from,
                "amount_to": amt_to,
                "address_to": receiveAddress(ci_to),
            },
        )
        # The glue reads it only when sending lock B, after lock A confirms
        swap_clients[0].glue_server.setSwapDebugInd(
            bytes.fromhex(self.acceptPrivateOffer(request_id)),
            DebugTypes.CREATE_INVALID_COIN_B_LOCK,
        )
        refunded_swap_id = None

        for i in range(SWAP_POLL_ITERATIONS):
            test_delay_event.wait(3.0)
            if test_delay_event.is_set():
                break
            try:
                rv = calltestrpc(
                    self.remote_test_port, "getrequestinfo", {"request_id": request_id}
                )
                for swap_id in rv["swapids"]:
                    rv = calltestrpc(
                        self.remote_test_port, "getswapinfo", {"swap_id": swap_id}
                    )
                    if rv["state"] == "FAILED_REFUNDED":
                        refunded_swap_id = swap_id
                        break
                if refunded_swap_id:
                    break
            except Exception as e:
                logger.warning(f"calltestrpc {e}")

        if test_delay_event.is_set():
            raise RuntimeError("Test cancelled")
        if refunded_swap_id is None:
            raise RuntimeError("Timed out")

        # Counted on deactivate, which for a refund is once chain b is recovered.
        self.waitForGlueSwapEvent(
            refunded_swap_id, "LOCK_TX_B_REFUND_TX_PUBLISHED", wait_for=120
        )
        counts_after = self.getClientCounts()
        assert (
            counts_after["num_failed_refunded"]
            == counts_before["num_failed_refunded"] + 1
        )
        swap_clients[0].glue_server.clearDebugCases()
        self.checkAppOnChain(request_id, refunded_swap_id)

    def test_03_follower_recover_a_lock_tx(self):
        start_test(
            "---------- Test assisted swap lock tx a refund swiped and mercy tx with glue server"
        )

        swap_clients = self.swap_clients

        coin_from = self.coin_from
        coin_to = self.coin_to

        swap_clients[0].glue_server._mode = GlueServerModes.TEST
        swap_clients[0].glue_server.setDebugCase(DebugTypes.SHORT_SEQUENCE_LOCKS)
        ci_from = swap_clients[0].ci(coin_from)
        ci_to = swap_clients[0].ci(coin_to)

        amt_from = ci_from.make_int(random.uniform(0.1, 2.0), r=1)
        amt_to = ci_to.make_int(random.uniform(0.2, 20.0), r=1)

        self.waitForLiteNodeRpc()

        send_utxos, send_keys = self.send_utxos(ci_from, amt_from)
        counts_before = self.getClientCounts()

        request_id = self.initSwapRequest(
            {
                "coin_from": int(coin_from),
                "coin_to": int(coin_to),
                "outputs": send_utxos,
                "output_keys": send_keys,
                "amount_from": amt_from,
                "amount_to": amt_to,
                "address_to": receiveAddress(ci_to),
            },
        )

        for flag in (
            DebugTypes.WAIT_FOR_COIN_B_LOCK_BEFORE_PREREFUND,
            DebugTypes.DROP_SWAP_RELEASE_MSG,
            DebugTypes.BID_DONT_SPEND_COIN_A_LOCK_REFUND2,
        ):
            calltestrpc(
                self.remote_test_port,
                "setdebugflag",
                {"request_id": request_id, "flag": int(flag)},
            )
        self.acceptPrivateOffer(request_id)

        swiped_swap_id = None
        for i in range(SWAP_POLL_ITERATIONS):
            test_delay_event.wait(3.0)
            if test_delay_event.is_set():
                break
            try:
                rv = calltestrpc(
                    self.remote_test_port, "getrequestinfo", {"request_id": request_id}
                )
                for swap_id in rv["swapids"]:
                    rv = calltestrpc(
                        self.remote_test_port, "getswapinfo", {"swap_id": swap_id}
                    )
                    self.logGlueSwap(swap_id)
                    if isSwipedState(rv["state"]):
                        swiped_swap_id = swap_id
                        break
                if swiped_swap_id:
                    break
            except Exception as e:
                logger.warning(f"calltestrpc {e}")

        if test_delay_event.is_set():
            raise RuntimeError("Test cancelled")
        if swiped_swap_id is None:
            raise RuntimeError("Timed out")

        self.waitForGlueSwapEvent(
            swiped_swap_id, "LOCK_TX_A_REFUND_SWIPE_TX_PUBLISHED", wait_for=120
        )

        # The keyshare is held back until the swipe confirms, so it goes out well
        # after the swipe that triggered it - and only then is the swap settled.
        self.waitForGlueSwapEvent(swiped_swap_id, "MERCY_TX_PUBLISHED", wait_for=180)
        self.waitForModuleSwapEvent(swiped_swap_id, "MERCY_TX_FOUND", wait_for=180)
        self.waitForClientCount(
            "num_failed_swiped_mercy", counts_before["num_failed_swiped_mercy"] + 1
        )

        # The keyshare arrives in a tx of its own, so the swiped side can take
        # the chain b coins it would otherwise have lost.
        self.waitForSwapTxState(swiped_swap_id, "Lock B Refund", "CONFIRMED")
        rv = calltestrpc(
            self.remote_test_port, "getswapinfo", {"swap_id": swiped_swap_id}
        )
        assert rv["state"] == "FAILED_SWIPED_USED_MERCY"
        self.checkAppOnChain(request_id, swiped_swap_id)

    def test_04_bridge(self):
        start_test("---------- Test glue server bridged swap")

        swap_clients = self.swap_clients

        coin_from = self.coin_from
        coin_to = self.coin_to

        swap_clients[0].glue_server.clearDebugCases()
        swap_clients[0].glue_server._mode = GlueServerModes.BRIDGE
        ci_from = swap_clients[0].ci(coin_from)
        ci_to = swap_clients[0].ci(coin_to)

        id_offerer = 1
        self.revokeNetworkOffers(id_offerer)
        lock_value = 24 * 60 * 60

        amt_from = ci_from.make_int(random.uniform(0.1, 2.0), r=1)
        amt_to = ci_to.make_int(random.uniform(0.2, 20.0), r=1)

        self.prepare_balance(coin_to, 100.0, 1800 + id_offerer, 1800)

        # Add swap to match
        offer_id = self.postNetworkOffer(
            swap_clients[id_offerer],
            coin_to,
            coin_from,
            amt_to * 2,
            0,
            amt_to // 4,
            SwapTypes.XMR_SWAP,
            lock_type=TxLockTypes.SEQUENCE_LOCK_TIME,
            lock_value=lock_value,
            extra_options={
                "amount_negotiable": True,
                "amount_to": amt_from * 2,
                "automation_id": 1,
            },
        )
        logger.info(f"offer_id {offer_id.hex()}")
        self.waitForLiteNodeRpc()
        wait_for_offer(test_delay_event, swap_clients[0], offer_id)

        send_utxos, send_keys = self.send_utxos(ci_from, amt_from)
        counts_before = self.getClientCounts()

        request_id_hex = self.initSwapRequest(
            {
                "coin_from": int(coin_from),
                "coin_to": int(coin_to),
                "outputs": send_utxos,
                "output_keys": send_keys,
                "amount_from": amt_from,
                "amount_to": amt_to,
                "address_to": receiveAddress(ci_to),
            },
            bridged=True,
        )
        request_id = bytes.fromhex(request_id_hex)

        wait_for_swap_request(test_delay_event, swap_clients[0], request_id)
        rv = calltestrpc(
            self.remote_test_port,
            "getrequestinfo",
            {"request_id": request_id_hex},
        )

        self.waitForLiteNodeRpcChainHeight(self.coin_to.name, ci_to.getChainHeight())

        bridged_offer_id = self.waitForBridgedOffer(request_id, offer_id)
        # The module signs what it accepted, so the poll loop below only watches.
        bid_id = self.acceptBridgedOffer(request_id_hex, bridged_offer_id)
        logger.info(f"bid_id {bid_id.hex()}")

        max_iterations: int = SWAP_POLL_ITERATIONS
        for i in range(max_iterations):
            test_delay_event.wait(3.0)
            if test_delay_event.is_set():
                raise RuntimeError("Test cancelled")
            self.raiseOnRejectedOffer(request_id)
            if i >= max_iterations - 1:
                raise RuntimeError("Timed out")
            try:
                rv = calltestrpc(
                    self.remote_test_port,
                    "getrequestinfo",
                    {"request_id": request_id_hex},
                )

                if len(rv["swapids"]) > 0:
                    swap_id = rv["swapids"][0]
                    rv = calltestrpc(
                        self.remote_test_port, "getswapinfo", {"swap_id": swap_id}
                    )
                    if rv["state"] == "COMPLETED":
                        break
            except Exception as e:
                logger.warning(f"calltestrpc {e}")

        wait_for_bid(
            test_delay_event,
            swap_clients[id_offerer],
            bid_id,
            BidStates.SWAP_COMPLETED,
            sent=False,
            wait_for=(self.extra_wait_time + 30),
        )
        cursor = swap_clients[0].openDB()
        try:
            swap_bridge = swap_clients[0].queryOne(
                GlueSwapBridge, cursor, {"request_id": request_id}
            )
        finally:
            swap_clients[0].closeDB(cursor, commit=False)
        assert swap_bridge.state in (
            SwapBridgeStates.SIGNED,
            SwapBridgeStates.ENDED,
        ), swap_bridge.state
        self.waitForBridgeEnded(request_id)

        counts_after = self.getClientCounts()
        assert (
            counts_after["num_successful_swaps"]
            == counts_before["num_successful_swaps"] + 1
        )
        self.checkAppOnChain(
            request_id_hex, swap_id, counterparty=swap_clients[id_offerer]
        )

    def test_05_bridge_refund(self):
        start_test("---------- Test glue server bridged swap refund")

        swap_clients = self.swap_clients

        coin_from = self.coin_from
        coin_to = self.coin_to

        swap_clients[0].glue_server._mode = GlueServerModes.BRIDGE
        ci_from = swap_clients[0].ci(coin_from)
        ci_to = swap_clients[0].ci(coin_to)

        id_offerer = 1
        self.revokeNetworkOffers(id_offerer)
        # Leading a reverse bid, the app must be back within lock time 2 to spend the refund
        reverse_bid: bool = swap_clients[id_offerer].is_reverse_ads_bid(
            coin_to, coin_from
        )
        lock_value = 36 if reverse_bid else 12
        if reverse_bid:
            self.setNecromancyDowntime(5, 10)

        amt_from = ci_from.make_int(random.uniform(0.1, 2.0), r=1)
        amt_to = ci_to.make_int(random.uniform(0.2, 20.0), r=1)

        self.prepare_balance(coin_to, 100.0, 1800 + id_offerer, 1800)

        # Add swap to match
        offer_id = self.postNetworkOffer(
            swap_clients[id_offerer],
            coin_to,
            coin_from,
            amt_to * 2,
            0,
            amt_to // 4,
            SwapTypes.XMR_SWAP,
            lock_type=TxLockTypes.SEQUENCE_LOCK_BLOCKS,
            lock_value=lock_value,
            extra_options={"amount_negotiable": True, "amount_to": amt_from * 2},
        )
        logger.info(f"offer_id {offer_id.hex()}")
        self.waitForLiteNodeRpc()
        wait_for_offer(test_delay_event, swap_clients[0], offer_id)

        send_utxos, send_keys = self.send_utxos(ci_from, amt_from)

        request_id_hex = self.initSwapRequest(
            {
                "coin_from": int(coin_from),
                "coin_to": int(coin_to),
                "outputs": send_utxos,
                "output_keys": send_keys,
                "amount_from": amt_from,
                "amount_to": amt_to,
                "address_to": receiveAddress(ci_to),
            },
            bridged=True,
        )
        request_id = bytes.fromhex(request_id_hex)
        rv = calltestrpc(
            self.remote_test_port,
            "setdebugflag",
            {
                "request_id": request_id_hex,
                "flag": int(DebugTypes.WAIT_FOR_COIN_B_LOCK_BEFORE_PREREFUND),
            },
        )
        if reverse_bid:
            calltestrpc(
                self.remote_test_port,
                "setdebugflag",
                {
                    "request_id": request_id_hex,
                    "flag": int(DebugTypes.DROP_SWAP_RELEASE_MSG),
                },
            )

        wait_for_swap_request(test_delay_event, swap_clients[0], request_id)

        bridged_offer_id = self.waitForBridgedOffer(request_id, offer_id)
        # The module signs what it accepted, so the poll loop below only watches.
        bid_id = self.acceptBridgedOffer(request_id_hex, bridged_offer_id)
        logger.info(f"bid_id {bid_id.hex()}")

        wait_for_bid(
            test_delay_event,
            swap_clients[id_offerer],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )
        swap_clients[id_offerer].setBidDebugInd(
            bid_id, DebugTypes.WAIT_FOR_COIN_B_LOCK_BEFORE_PREREFUND, False
        )
        if not reverse_bid:
            swap_clients[id_offerer].setBidDebugInd(
                bid_id, DebugTypes.DONT_RELEASE_COIN_A_LOCK
            )

        swap_clients[id_offerer].acceptBid(bid_id)

        max_iterations: int = SWAP_POLL_ITERATIONS
        for i in range(max_iterations):
            test_delay_event.wait(3.0)
            if test_delay_event.is_set():
                raise RuntimeError("Test cancelled")
            self.raiseOnRejectedOffer(request_id)
            if i >= max_iterations - 1:
                raise RuntimeError("Timed out")
            try:
                rv = calltestrpc(
                    self.remote_test_port,
                    "getrequestinfo",
                    {"request_id": request_id_hex},
                )

                if len(rv["swapids"]) > 0:
                    swap_id = rv["swapids"][0]
                    rv = calltestrpc(
                        self.remote_test_port, "getswapinfo", {"swap_id": swap_id}
                    )

                    if rv["state"] == "FAILED_REFUNDED":
                        break
            except Exception as e:
                logger.warning(f"calltestrpc {e}")
        wait_for_bid(
            test_delay_event,
            swap_clients[id_offerer],
            bid_id,
            BidStates.XMR_SWAP_FAILED_REFUNDED,
            sent=False,
            wait_for=(self.extra_wait_time + 30),
        )
        self.checkAppOnChain(request_id_hex, swap_id)

    def test_06_bridge_swipe(self):
        start_test("---------- Test glue server bridged swap swipe (lock tx a) refund")

        swap_clients = self.swap_clients

        coin_from = self.coin_from
        coin_to = self.coin_to

        swap_clients[0].glue_server._mode = GlueServerModes.BRIDGE
        ci_from = swap_clients[0].ci(coin_from)
        ci_to = swap_clients[0].ci(coin_to)

        id_offerer = 1
        self.revokeNetworkOffers(id_offerer)
        lock_value = 12
        reverse_bid: bool = swap_clients[id_offerer].is_reverse_ads_bid(
            coin_to, coin_from
        )

        amt_from = ci_from.make_int(random.uniform(0.1, 2.0), r=1)
        amt_to = ci_to.make_int(random.uniform(0.2, 20.0), r=1)

        self.prepare_balance(coin_to, 100.0, 1800 + id_offerer, 1800)

        # Add swap to match
        offer_id = self.postNetworkOffer(
            swap_clients[id_offerer],
            coin_to,
            coin_from,
            amt_to * 2,
            0,
            amt_to // 4,
            SwapTypes.XMR_SWAP,
            lock_type=TxLockTypes.SEQUENCE_LOCK_BLOCKS,
            lock_value=lock_value,
            extra_options={"amount_negotiable": True, "amount_to": amt_from * 2},
        )
        logger.info(f"offer_id {offer_id.hex()}")
        self.waitForLiteNodeRpc()
        wait_for_offer(test_delay_event, swap_clients[0], offer_id)

        send_utxos, send_keys = self.send_utxos(ci_from, amt_from)

        request_id_hex = self.initSwapRequest(
            {
                "coin_from": int(coin_from),
                "coin_to": int(coin_to),
                "outputs": send_utxos,
                "output_keys": send_keys,
                "amount_from": amt_from,
                "amount_to": amt_to,
                "address_to": receiveAddress(ci_to),
            },
            bridged=True,
        )
        request_id = bytes.fromhex(request_id_hex)
        rv = calltestrpc(
            self.remote_test_port,
            "setdebugflag",
            {
                "request_id": request_id_hex,
                "flag": int(DebugTypes.WAIT_FOR_COIN_B_LOCK_BEFORE_PREREFUND),
            },
        )
        if reverse_bid:
            for flag in (
                DebugTypes.DROP_SWAP_RELEASE_MSG,
                DebugTypes.BID_DONT_SPEND_COIN_A_LOCK_REFUND2,
            ):
                calltestrpc(
                    self.remote_test_port,
                    "setdebugflag",
                    {"request_id": request_id_hex, "flag": int(flag)},
                )

        wait_for_swap_request(test_delay_event, swap_clients[0], request_id)

        bridged_offer_id = self.waitForBridgedOffer(request_id, offer_id)
        # The module signs what it accepted, so the poll loop below only watches.
        bid_id = self.acceptBridgedOffer(request_id_hex, bridged_offer_id)
        logger.info(f"bid_id {bid_id.hex()}")

        wait_for_bid(
            test_delay_event,
            swap_clients[id_offerer],
            bid_id,
            BidStates.BID_RECEIVED,
            wait_for=(self.extra_wait_time + 40),
        )
        swap_clients[id_offerer].setBidDebugInd(
            bid_id, DebugTypes.WAIT_FOR_COIN_B_LOCK_BEFORE_PREREFUND, False
        )
        if not reverse_bid:
            swap_clients[id_offerer].setBidDebugInd(
                bid_id, DebugTypes.BID_DONT_SPEND_COIN_A_LOCK_REFUND2, False
            )
            swap_clients[id_offerer].setBidDebugInd(
                bid_id, DebugTypes.DONT_RELEASE_COIN_A_LOCK
            )

        swap_clients[id_offerer].acceptBid(bid_id)

        # In reverse N swipes, and the app recovers chain b through the mercy tx
        swiped_states = ("FAILED_SWIPED_USED_MERCY",) if reverse_bid else SWIPED_STATES
        swiped_swap_id = None
        max_iterations: int = SWAP_POLL_ITERATIONS
        for i in range(max_iterations):
            test_delay_event.wait(3.0)
            if test_delay_event.is_set():
                raise RuntimeError("Test cancelled")
            self.raiseOnRejectedOffer(request_id)
            if i >= max_iterations - 1:
                raise RuntimeError("Timed out")
            try:
                rv = calltestrpc(
                    self.remote_test_port,
                    "getrequestinfo",
                    {"request_id": request_id_hex},
                )

                if len(rv["swapids"]) > 0:
                    swap_id = rv["swapids"][0]
                    rv = calltestrpc(
                        self.remote_test_port, "getswapinfo", {"swap_id": swap_id}
                    )
                    if rv["state"] in swiped_states:
                        swiped_swap_id = swap_id
                        break
                if swiped_swap_id:
                    break
            except Exception as e:
                logger.warning(f"calltestrpc {e}")

        if test_delay_event.is_set():
            raise RuntimeError("Test cancelled")
        if swiped_swap_id is None:
            raise RuntimeError("Timed out")

        if reverse_bid:
            wait_for_bid(
                test_delay_event,
                swap_clients[id_offerer],
                bid_id,
                BidStates.XMR_SWAP_FAILED_SWIPED,
                sent=False,
                wait_for=(self.extra_wait_time + 30),
            )
            self.checkAppOnChain(request_id_hex, swiped_swap_id)
            return

        # We swiped, so the counterparty only gets its chain b coins back if our
        # swipe carried a usable mercy keyshare.
        wait_for_event(
            test_delay_event,
            swap_clients[id_offerer],
            Concepts.BID,
            bid_id,
            EventLogTypes.LOCK_TX_B_SPEND_TX_PUBLISHED,
            wait_for=(self.extra_wait_time + 60),
        )
        wait_for_bid(
            test_delay_event,
            swap_clients[id_offerer],
            bid_id,
            # Swiped, so the swap failed; the keyshare only recovers chain b
            BidStates.XMR_SWAP_FAILED_SWIPED_USED_MERCY,
            sent=False,
            wait_for=(self.extra_wait_time + 30),
        )

    def test_07_bridge_terms_mismatch(self):
        start_test(
            "---------- Test glue server bridged offer showed a rate it did not deliver"
        )

        swap_clients = self.swap_clients

        coin_from = self.coin_from
        coin_to = self.coin_to

        swap_clients[0].glue_server.clearDebugCases()
        swap_clients[0].glue_server._mode = GlueServerModes.BRIDGE
        swap_clients[0].glue_server.setDebugCase(DebugTypes.DONT_ANSWER_SWAP_REQUESTS)
        self.addCleanup(swap_clients[0].glue_server.clearDebugCases)
        ci_from = swap_clients[0].ci(coin_from)
        ci_to = swap_clients[0].ci(coin_to)

        id_offerer = 1
        self.revokeNetworkOffers(id_offerer)
        lock_value = 24 * 60 * 60

        amt_from = ci_from.make_int(random.uniform(0.1, 2.0), r=1)
        amt_to = ci_to.make_int(random.uniform(0.2, 20.0), r=1)

        self.prepare_balance(coin_to, 100.0, 1800 + id_offerer, 1800)

        offer_id = self.postNetworkOffer(
            swap_clients[id_offerer],
            coin_to,
            coin_from,
            amt_to * 2,
            0,
            amt_to // 4,
            SwapTypes.XMR_SWAP,
            lock_type=TxLockTypes.SEQUENCE_LOCK_TIME,
            lock_value=lock_value,
            extra_options={
                "amount_negotiable": True,
                "amount_to": amt_from * 2,
                "automation_id": 1,
            },
        )
        logger.info(f"offer_id {offer_id.hex()}")
        self.waitForLiteNodeRpc()

        send_utxos, send_keys = self.send_utxos(ci_from, amt_from)

        request_id_hex = self.initSwapRequest(
            {
                "coin_from": int(coin_from),
                "coin_to": int(coin_to),
                "outputs": send_utxos,
                "output_keys": send_keys,
                "amount_from": amt_from,
                "amount_to": amt_to,
                "address_to": receiveAddress(ci_to),
            },
            bridged=True,
        )
        request_id = bytes.fromhex(request_id_hex)

        wait_for_swap_request(test_delay_event, swap_clients[0], request_id)
        wait_for_offer(test_delay_event, swap_clients[0], offer_id)
        self.waitForLiteNodeRpcChainHeight(self.coin_to.name, ci_to.getChainHeight())

        # Better than the offer will honour: above the floor, outside the rate drift
        glue_server = swap_clients[0].glue_server
        cursor = swap_clients[0].openDB()
        try:
            offer, xmr_offer = swap_clients[0].getXmrOffer(offer_id, cursor)
            swap_request = swap_clients[0].queryOne(
                GlueSwapRequest, cursor, {"request_id": request_id}
            )
        finally:
            swap_clients[0].closeDB(cursor, commit=False)

        shown = copy.copy(offer)
        shown.amount_to = (offer.amount_to * 90) // 100
        client = glue_server.getClientByPkh(swap_request.client_pkh)
        assert client is not None, "the node is not connected"
        bridged_offer_id = glue_server.sendBridgedOffer(
            client, swap_request, shown, xmr_offer
        )

        # The distortion must not have reached the offer the bid is placed on
        cursor = swap_clients[0].openDB()
        try:
            stored, _ = swap_clients[0].getXmrOffer(offer_id, cursor)
        finally:
            swap_clients[0].closeDB(cursor, commit=False)
        assert stored.amount_to == offer.amount_to, "the test distorted the real offer"

        bid_id = self.acceptBridgedOffer(request_id_hex, bridged_offer_id)
        logger.info(f"bid_id {bid_id.hex()}")

        swap = None
        for _ in range(200):
            test_delay_event.wait(3.0)
            if test_delay_event.is_set():
                raise RuntimeError("Test cancelled")
            try:
                rv = calltestrpc(
                    self.remote_test_port,
                    "getrequestinfo",
                    {"request_id": request_id_hex},
                )
                if len(rv["swapids"]) > 0:
                    swap = calltestrpc(
                        self.remote_test_port,
                        "getswapinfo",
                        {"swap_id": rv["swapids"][0]},
                    )
                    break
            except Exception as e:
                logger.warning(f"calltestrpc {e}")
        assert swap is not None, "no swap arrived for the request"

        # Not what the user accepted, so it is not signed
        assert swap["state"] == "REJECTED", f"unexpected swap state: {swap['state']}"
        reasons = [
            event for event in swap.get("events", []) if "accepted offer" in str(event)
        ]
        assert reasons, f"no reason logged: {swap.get('events')}"
        assert "rate" in str(reasons[0]), f"unexpected reason: {reasons[0]}"

        for _ in range(20):
            request = calltestrpc(
                self.remote_test_port, "getrequestinfo", {"request_id": request_id_hex}
            )
            if request["state"] == "REVOKED":
                break
            if test_delay_event.wait(2.0):
                raise RuntimeError("Test cancelled")
        assert request["state"] == "REVOKED", f"request {request['state']}"
        self.waitForServerRequestState(request_id, SwapRequestStates.REVOKED)
        rejected = next(
            o for o in request["offers"] if o["id"] == bridged_offer_id.hex()
        )
        assert rejected["state"] == "REJECTED", f"offer {rejected}"
        assert not rejected["accepted"], f"offer {rejected}"

        # The server is told, and records it against the bridge it made
        for _ in range(30):
            cursor = swap_clients[0].openDB()
            try:
                swap_bridge = swap_clients[0].queryOne(
                    GlueSwapBridge, cursor, {"request_id": request_id}
                )
            finally:
                swap_clients[0].closeDB(cursor, commit=False)
            if swap_bridge and swap_bridge.state == SwapBridgeStates.OFFER_REJECTED:
                break
            test_delay_event.wait(2.0)
        else:
            raise RuntimeError("the glue was never told the offer was refused")
        cursor = swap_clients[0].openDB()
        try:
            glue_offer = swap_clients[0].queryOne(
                GlueOffer, cursor, {"offer_id": bridged_offer_id}
            )
        finally:
            swap_clients[0].closeDB(cursor, commit=False)
        assert glue_offer.accepted_at is None, "the glue kept the refused accept"

        # The bid is left standing; the offerer refunds when it expires.

    def test_08_ca_certs(self):
        # 07 and 08 belong to test_nexus.py, which has device-only tests at those
        # numbers: the same number means the same test in both files.
        start_test("---------- Test the trust anchor store over the debug rpc")

        if not MBSX_ELECTRUM_SSL or self.coin_to not in COIN_SERVICES_PORT:
            self.skipTest(
                "coin_to has no electrumx server on ssl://, so there is none to anchor"
            )

        # A kill between the add and the connection would fail the test, not
        # the module.
        pause_necromancy.set()
        self.addCleanup(pause_necromancy.clear)
        self.waitForLiteNodeRpc()

        ticker = Coins(self.coin_to).name
        cert_path = os.path.join(
            TEST_DIR, f"electrumx_{ticker.lower()}", "certfile.crt"
        )
        with open(cert_path) as fp:
            pem = fp.read()
        # An anchor mbedtls will not accept fails at a connection rather than
        # here, so check the one thing that decides it before relying on it.
        assert "BEGIN CERTIFICATE" in pem

        port = electrumxSSLPort(COIN_SERVICES_PORT[self.coin_to])

        # Whatever earlier runs left behind, so the counts below mean something.
        for cert in calltestrpc(self.remote_test_port, "listcacerts")["certs"]:
            calltestrpc(self.remote_test_port, "removecacert", {"id": cert["id"]})
        assert calltestrpc(self.remote_test_port, "listcacerts")["certs"] == []

        calltestrpc(
            self.remote_test_port,
            "addcacert",
            {
                "label": "electrumx",
                "host": "127.0.0.1",
                "port": port,
                "pem": pem,
            },
        )
        certs = calltestrpc(self.remote_test_port, "listcacerts")["certs"]
        assert len(certs) == 1
        assert certs[0]["label"] == "electrumx"
        assert certs[0]["host"] == "127.0.0.1"
        assert int(certs[0]["port"]) == port
        # The listing carries no pem: it is for choosing what to remove, and the
        # certificates are kilobytes each.
        assert "pem" not in certs[0]

        cert_id = certs[0]["id"]
        calltestrpc(self.remote_test_port, "removecacert", {"id": cert_id})
        assert calltestrpc(self.remote_test_port, "listcacerts")["certs"] == []

        # An id that is not there is reported rather than passing silently.
        try:
            calltestrpc(self.remote_test_port, "removecacert", {"id": cert_id})
            raise AssertionError("Removing a missing certificate should fail")
        except ValueError as e:
            assert "no such certificate" in str(e).lower()

        # The chain must still be moving: adding and removing anchors reconnects
        # the clients that validate one, and must not disturb the others.
        rv = calltestrpc(self.remote_test_port, "getinfo")
        assert rv["connected"] is True

    def test_09_server_settings_sync(self):
        start_test("---------- Test the server settings are sent once per client")
        # A reconnecting module sends the hash of what it stored, so only the
        # first handshake carries the settings
        glue = self.swap_clients[0].glue_server
        assert len(glue.handshakes) > 0
        for pubkey, handshakes in glue.handshakes.items():
            sent = glue.server_settings_sent.get(pubkey, 0)
            logger.info(
                f"client {pubkey.hex()[:8]}: {handshakes} handshakes, settings sent {sent}"
            )
            assert sent == 1

    def requireElectrumServers(self, count: int) -> None:
        if NUM_ELECTRUM_SERVERS < count:
            raise ValueError(
                f"needs {count} electrum servers per coin, NUM_ELECTRUM_SERVERS is "
                f"{NUM_ELECTRUM_SERVERS}"
            )

    def skipUnlessStandalone(self) -> None:
        if not self.mbsx_daemon_paths:
            self.skipTest("needs a BSXStandalone to read and restart")
        if TEST_COIN_TO not in COIN_SERVICES_PORT:
            self.skipTest(f"{TEST_COIN_TO.name} has no electrumx in this rig")

    def startExtraMBSX(
        self,
        offset: int,
        coin_to_urls: list[str],
        max_electrum_servers: int | None = None,
    ):
        mbsx_id = self.num_mbsx_instances + offset
        daemon, path = self.addMBSXDaemon(
            mbsx_id,
            coin_to_urls,
            register=False,
            max_electrum_servers=max_electrum_servers,
        )
        self.addCleanup(stopDaemons, [daemon])
        return os.path.join(path, "BSXStandalone.log"), 31311 + mbsx_id

    def startLiar(self, mode: str, offset: int) -> ElectrumProxy:
        services_port = COIN_SERVICES_PORT[self.coin_to]
        liar = ElectrumProxy(
            electrumProxyPort(services_port, offset),
            services_port,
            mode,
            work=self.coin_to == Coins.BTC,
        )
        liar.start()
        self.addCleanup(liar.stop)
        return liar

    def test_15_pay_in(self):
        start_test("---------- Test pay-in from another wallet")
        swap_clients = self.swap_clients
        swap_clients[0].glue_server._mode = GlueServerModes.TEST
        swap_clients[0].glue_server.clearDebugCases()
        ci_pay = swap_clients[0].ci(self.coin_to)
        ci_buy = swap_clients[0].ci(self.coin_from)
        amount_pay: int = ci_pay.make_int(random.uniform(0.1, 2.0), r=1)
        amount_buy: int = ci_buy.make_int(random.uniform(0.2, 20.0), r=1)
        self.waitForLiteNodeRpc()
        counts_before = self.getClientCounts()

        deposit = self.payIn(
            ci_pay,
            {
                "coin_from": int(self.coin_to),
                "amount_from": amount_pay,
                "coin_to": int(self.coin_from),
                "min_amount_to": amount_buy,
                "address_to": receiveAddress(ci_buy),
                "refund_address": refundAddress(ci_pay),
            },
        )
        request = self.glueRequest(bytes.fromhex(deposit["request_id"]))
        assert request.spend_all == 1
        assert request.fee_rate_from > 0
        swap = self.waitForSwapState(deposit["request_id"], "COMPLETED")
        # The app follows, and funds lock tx b, when its coin can't hold lock tx a
        app_follows: bool = swap_clients[0].is_reverse_ads_bid(
            self.coin_to, self.coin_from
        )
        swap_fee_rate = swap["fee_rate_to"] if app_follows else swap["fee_rate_from"]
        assert int(swap_fee_rate) == request.fee_rate_from
        self.checkPayInFees(bytes.fromhex(deposit["request_id"]))
        assert self.offerKinds(bytes.fromhex(deposit["request_id"])) == [
            OfferKinds.PRIVATE
        ]
        self.waitForDeposit(deposit["address"], ("SPENT", "SWEEPING", "SWEPT"))
        self.checkAppOnChain(
            deposit["request_id"], swap["id"], counterparty=swap_clients[0]
        )
        self.waitForClientCount(
            "num_successful_swaps", counts_before["num_successful_swaps"] + 1
        )

    def test_30_electrum_servers_confirm_the_chain(self):
        start_test(
            "---------- Both electrum servers confirm the chain, and one is picked"
        )
        self.skipUnlessStandalone()
        self.requireElectrumServers(2)

        log_path = os.path.join(self.mbsx_daemon_paths[0], "BSXStandalone.log")
        count = NUM_ELECTRUM_SERVERS
        for coin in (self.coin_from, self.coin_to):
            waitForLogLine(
                log_path,
                rf"{coin.name} chain anchor \d+ confirmed by {count} electrum servers",
            )
            waitForLogLine(log_path, rf"{coin.name} electrum server \S+ in use")
        if self.coin_to == Coins.PART:
            commitment = waitForLogLine(
                log_path,
                rf"PART chain commitment set at height (\d+), confirmed by {count} electrum servers",
            )
            # From two above the anchor, a batch's checkpoint root is one the module folded
            waitForLogLine(
                log_path,
                r"PART stake verified (\d+) to \d+",
                accept=lambda match: int(match[1]) >= int(commitment[1]) + 2,
            )
        with open(log_path, errors="replace") as fp:
            known = sum(1 for line in fp if "Broadcast tx already known" in line)
        logger.info(f"Broadcasts the second server already knew: {known}")

    def test_31_a_lying_anchor_server(self):
        start_test(
            "---------- A server lying about the anchor block is refused and named"
        )
        self.skipUnlessStandalone()

        liar = self.startLiar(LIE_ANCHOR, 30)
        real = electrumxUrl(COIN_SERVICES_PORT[self.coin_to])
        log_path, rpc_port = self.startExtraMBSX(0, [real, liar.url])
        ticker = self.coin_to.name
        waitForLogLine(
            log_path,
            rf"{ticker} chain anchor \d+: electrum server {re.escape(liar.url)} has",
        )
        waitForLogLine(log_path, rf"{ticker} chain anchor \d+ refused")
        dispute = calltestrpc(rpc_port, "getinfo")["coins"][ticker]["anchor_dispute"]
        assert dispute["url"] == liar.url
        assert dispute["source"] == "glue"

    def test_32_a_lying_stake_commitment_server(self):
        start_test(
            "---------- A server lying about the stake modifier is refused and named"
        )
        self.skipUnlessStandalone()
        if self.coin_to != Coins.PART:
            self.skipTest("only PART's stake commitment is checked")

        liar = self.startLiar(LIE_MODIFIER, 40)
        real = electrumxUrl(COIN_SERVICES_PORT[self.coin_to])
        log_path, rpc_port = self.startExtraMBSX(1, [real, liar.url])
        match = waitForLogLine(
            log_path,
            rf"PART chain commitment at \d+: electrum server "
            rf"(?:{re.escape(liar.url)} has|\S+ can't confirm it)",
        )
        assert " has" in match.group(0), (
            "the PART electrumx gives no stake_modifier: point ELECTRUMX_SRC_DIR_PART at "
            "electrumx_part 1.16.1"
        )
        waitForLogLine(log_path, r"PART chain commitment at \d+ refused")
        dispute = calltestrpc(rpc_port, "getinfo")["coins"]["PART"]["anchor_dispute"]
        assert dispute["url"] == liar.url

    def test_33_a_withholding_server(self):
        start_test(
            "---------- A server that withholds its replies is dropped and failed over"
        )
        self.skipUnlessStandalone()

        withholder = self.startLiar(WITHHOLD, 50)
        real = electrumxUrl(COIN_SERVICES_PORT[self.coin_to])
        log_path, _ = self.startExtraMBSX(2, [withholder.url, real])
        ticker = self.coin_to.name
        waitForLogLine(
            log_path,
            rf"{ticker} chain anchor \d+ confirmed by one electrum server only",
            180,
        )
        waitForLogLine(
            log_path, rf"{ticker} electrum server {re.escape(real)} in use", 300
        )

    def test_34_a_down_server_is_replaced(self):
        start_test(
            "---------- An electrum server that goes down is replaced by an idle one"
        )
        self.skipUnlessStandalone()
        proxies = [self.startLiar(HONEST, offset) for offset in (60, 61, 62)]
        log_path, rpc_port = self.startExtraMBSX(
            3, [proxy.url for proxy in proxies], max_electrum_servers=2
        )
        ticker = self.coin_to.name

        def states() -> dict:
            info = calltestrpc(rpc_port, "getinfo")["coins"][ticker]
            return {s["url"]: s["state"] for s in info["electrum_servers"]}

        waitForLogLine(log_path, rf"{ticker} electrum server \S+ in use")
        before = states()
        active = [p for p in proxies if before[p.url] == "active"]
        idle = [p for p in proxies if before[p.url] == "idle"]
        assert len(active) == 2 and len(idle) == 1, before

        active[0].stop()
        waitForLogLine(
            log_path,
            rf"Electrum {ticker}: replacing {re.escape(active[0].url)} \(down\) "
            rf"with {re.escape(idle[0].url)}",
            wait_for=300,
        )
        after = states()
        assert after[idle[0].url] == "active", after
        assert after[active[0].url] == "cooldown", after
        assert after[active[1].url] == "active", after

    def test_35_bridged_offers_down_to_the_modules_floor(self):
        start_test(
            "---------- Bridge mode sends offers down to the floor the module keeps"
        )

        swap_clients = self.swap_clients
        coin_from = self.coin_from
        coin_to = self.coin_to
        glue_server = swap_clients[0].glue_server
        glue_server.clearDebugCases()
        glue_server._mode = GlueServerModes.BRIDGE
        ci_from = swap_clients[0].ci(coin_from)
        ci_to = swap_clients[0].ci(coin_to)
        pause_necromancy.set()
        self.addCleanup(pause_necromancy.clear)

        id_offerer = 1
        self.revokeNetworkOffers(id_offerer)
        amt_from = ci_from.make_int(1)
        min_amount_to = ci_to.make_int(0.01)
        floor = ci_to.make_int(0.008)

        self.prepare_balance(coin_to, 100.0, 1800 + id_offerer, 1800)
        offer_ids = {}
        for gives in (floor, floor - 1):
            offer_ids[gives] = self.postNetworkOffer(
                swap_clients[id_offerer],
                coin_to,
                coin_from,
                gives,
                0,
                gives // 4,
                SwapTypes.XMR_SWAP,
                lock_type=TxLockTypes.SEQUENCE_LOCK_TIME,
                lock_value=24 * 60 * 60,
                extra_options={"amount_negotiable": True, "amount_to": amt_from},
            )
        self.waitForLiteNodeRpc()
        for offer_id in offer_ids.values():
            wait_for_offer(test_delay_event, swap_clients[0], offer_id)

        send_utxos, send_keys = self.send_utxos(ci_from, amt_from)
        request_id_hex = self.initSwapRequest(
            {
                "coin_from": int(coin_from),
                "coin_to": int(coin_to),
                "outputs": send_utxos,
                "output_keys": send_keys,
                "amount_from": amt_from,
                "amount_to": min_amount_to,
                "address_to": receiveAddress(ci_to),
            },
            bridged=True,
        )
        pause_necromancy.set()
        request_id = bytes.fromhex(request_id_hex)
        wait_for_swap_request(test_delay_event, swap_clients[0], request_id)

        at_floor = self.waitForBridgedOffer(request_id, offer_ids[floor])
        self.waitForModuleOffer(request_id_hex, at_floor)
        cursor = swap_clients[0].openDB()
        try:
            sent = {
                row.bsx_offer_id
                for row in swap_clients[0].query(
                    GlueOffer, cursor, {"request_id": request_id}
                )
            }
        finally:
            swap_clients[0].closeDB(cursor, commit=False)
        assert sent == {offer_ids[floor]}, "bridge mode sent an offer under the floor"

        below = glue_server.sendNetworkOffer(offer_ids[floor - 1], request_id)
        # Sent after the one below, so once it is kept the one below was judged
        again = glue_server.sendNetworkOffer(offer_ids[floor], request_id)
        self.waitForModuleOffer(request_id_hex, again)
        rv = calltestrpc(
            self.remote_test_port, "getrequestinfo", {"request_id": request_id_hex}
        )
        assert below.hex() not in {
            o["id"] for o in rv["offers"]
        }, "the module kept an offer under its floor"

    def test_37_a_following_glue_sends_the_refund_the_app_does_not(self):
        start_test(
            "---------- Test a following glue sends the refund the app holds back"
        )

        swap_clients = self.swap_clients
        glue = swap_clients[0].glue_server
        coin_from = self.coin_from
        coin_to = self.coin_to
        ci_from = swap_clients[0].ci(coin_from)
        ci_to = swap_clients[0].ci(coin_to)

        glue._mode = GlueServerModes.TEST
        glue.setDebugCase(DebugTypes.SHORT_LOCK_TX_A_LOCK)
        glue.setDebugCase(DebugTypes.DONT_SEND_COIN_B_LOCK)
        self.addCleanup(glue.clearDebugCases)
        amt_from = ci_from.make_int(random.uniform(0.1, 2.0), r=1)
        amt_to = ci_to.make_int(random.uniform(0.2, 20.0), r=1)

        self.waitForLiteNodeRpc()
        send_utxos, send_keys = self.send_utxos(ci_from, amt_from)
        counts_before = self.getClientCounts()
        request_id = self.initSwapRequest(
            {
                "coin_from": int(coin_from),
                "coin_to": int(coin_to),
                "outputs": send_utxos,
                "output_keys": send_keys,
                "amount_from": amt_from,
                "amount_to": amt_to,
                "address_to": receiveAddress(ci_to),
            },
        )
        # The app holds its refund back until lock tx b, which the glue never sends
        calltestrpc(
            self.remote_test_port,
            "setdebugflag",
            {
                "request_id": request_id,
                "flag": int(DebugTypes.WAIT_FOR_COIN_B_LOCK_BEFORE_PREREFUND),
            },
        )
        swap_id: str = self.acceptPrivateOffer(request_id)
        self.waitForGlueSwapEvent(
            swap_id, "LOCK_TX_A_REFUND_TX_PUBLISHED", wait_for=150
        )

        for _ in range(SWAP_POLL_ITERATIONS):
            info = self.moduleSwapInfo(swap_id)
            if info["state"] == "FAILED_REFUNDED" or info["state"] in SWIPED_STATES:
                break
            if test_delay_event.wait(3.0):
                raise RuntimeError("Test cancelled")
        assert info["state"] == "FAILED_REFUNDED", f"The swap ended {info['state']}"
        assert any(
            "WAIT_FOR_COIN_B_LOCK_BEFORE_PREREFUND" in str(event)
            for event in info.get("events", [])
        ), "The app never held its refund back"
        self.waitForClientCount(
            "num_failed_refunded", counts_before["num_failed_refunded"] + 1
        )
        self.checkAppOnChain(request_id, swap_id)

    def test_38_node_wallets_sign_ownership_proofs_that_verify(self):
        start_test("---------- Test ownership proofs signed by each node wallet")
        commitment = hashlib.sha256(b"test_38").digest()
        coins = list(
            dict.fromkeys((self.coin_from, Coins.BTC, Coins.PART, self.coin_to))
        )
        for coin in coins:
            with self.subTest(coin=coin.name):
                ci = self.swap_clients[1].ci(coin)
                if ci.curve_type() == Curves.ed25519:
                    self.skipTest("its requests prove their funds with a reserve proof")
                amount: int = ci.make_int(1)
                proof = ci.getWalletOwnershipProof(amount, commitment)
                outpoints = ci.getOwnershipProofOutpoints(proof)
                utxo_map, value = lookup_utxos(ci, outpoints)
                assert value >= amount, f"{coin.name} proof covers {value} of {amount}"
                assert ci.verifyOwnershipProof(
                    proof, outpoints, utxo_map, commitment
                ), f"{coin.name} wallet proof doesn't verify"
                assert not ci.verifyOwnershipProof(
                    proof, outpoints, utxo_map, bytes(32)
                ), f"{coin.name} wallet proof verifies for another commitment"

    def test_36_lock_a_either_side_of_the_change_it_drops(self):
        start_test("---------- Lock tx a either side of the change the glue drops")
        if appFeeTx(self.coin_from, False, True) != FeeLock.LOCK_A:
            self.skipTest("TEST_CHARGE_TX charges nothing in lock tx a")

        swap_clients = self.swap_clients
        coin_from = self.coin_from
        coin_to = self.coin_to
        glue_server = swap_clients[0].glue_server
        glue_server.clearDebugCases()
        glue_server._mode = GlueServerModes.TEST
        ci_from = swap_clients[0].ci(coin_from)
        ci_to = swap_clients[0].ci(coin_to)

        # Whole sats per vbyte: the module then allows one sat over the most change dropped
        chain_settings = swap_clients[0].getChainClientSettings(coin_from)
        self.addCleanup(
            chain_settings.update,
            {"override_feerate": chain_settings.get("override_feerate")},
        )
        chain_settings["override_feerate"] = 0.0002
        fee_rate: int = ci_from.make_int(0.0002)

        amt_from = ci_from.make_int(1)
        amt_to = ci_to.make_int(0.5)
        offer = types.SimpleNamespace(
            coin_type_from=int(coin_from),
            coin_type_to=int(coin_to),
            amount_from=amt_from,
            amount_to=amt_to,
        )
        self.waitForLiteNodeRpc()
        app_pkh: bytes = next(
            c["liteclient"].client_pkh
            for c in list(glue_server.clients)
            if "liteclient" in c
        )
        glue_server.attachOfferFees(
            offer,
            types.SimpleNamespace(
                coin_from=coin_from, client=self.client, client_pkh=app_pkh
            ),
        )
        fee_outputs = glue_server.lockFeeOutputs(ci_from, offer, FeeLock.LOCK_A)
        assert len(fee_outputs) > 0
        fees_total: int = sum(txo.nValue for txo in fee_outputs)

        probe = [
            u
            for u in ci_from.listUtxos()
            if u.get("spendable", False)
            and "vout" in u
            and len(u.get("scriptPubKey", "")) == 44
            and u["scriptPubKey"].startswith("0014")
        ]
        probe.sort(key=lambda u: u["amount"], reverse=True)

        def least_change_kept(num_inputs: int) -> int:
            utxos = probe[:num_inputs]
            assert len(utxos) == num_inputs, "too few p2wpkh utxos to probe"
            outpoints = b"".join(
                ci_from.outpointType()(
                    b2i(bytes.fromhex(u["txid"])), u["vout"]
                ).serialize()
                for u in utxos
            )
            total: int = sum(ci_from.make_int(u["amount"]) for u in utxos)

            def kept(change: int) -> bool:
                tx = self.dryLockA(
                    ci_from,
                    outpoints,
                    total - fees_total - change,
                    fee_outputs,
                    fee_rate,
                )
                return tx is not None and len(tx.vout) == len(fee_outputs) + 2

            lo, hi = 0, 200_000
            assert total - fees_total - hi > amt_from
            assert not kept(lo) and kept(hi)
            while hi - lo > 1:
                mid = (lo + hi) // 2
                if kept(mid):
                    hi = mid
                else:
                    lo = mid
            return hi

        cases = []
        for num_inputs, keeps in ((1, False), (2, False), (3, False), (1, True)):
            change: int = least_change_kept(num_inputs) - (0 if keeps else 1)
            total: int = amt_from + fees_total + change
            values = [amt_from // (2 * num_inputs)] * (num_inputs - 1)
            values.append(total - sum(values))
            name = f"{num_inputs} input(s), {'least change kept' if keeps else 'most change dropped'}"
            cases.append((name, keeps, values))
        funded = self.exactUtxos(ci_from, [values for _, _, values in cases])

        swaps = {}
        for (name, keeps, _), (outputs, keys) in zip(cases, funded):
            outpoints = b"".join(bytes.fromhex(output)[:36] for output in outputs)
            expect = self.dryLockA(ci_from, outpoints, amt_from, fee_outputs, fee_rate)
            assert len(expect.vout) == len(fee_outputs) + (2 if keeps else 1), name
            request_id_hex = self.initSwapRequest(
                {
                    "coin_from": int(coin_from),
                    "coin_to": int(coin_to),
                    "outputs": outputs,
                    "output_keys": keys,
                    "amount_from": amt_from,
                    "amount_to": amt_to,
                    "address_to": receiveAddress(ci_to),
                },
            )
            swap_id = self.acceptPrivateOffer(request_id_hex)
            cursor = swap_clients[0].openDB()
            try:
                swap = swap_clients[0].queryOne(
                    GlueSwapOffer, cursor, {"request_id": bytes.fromhex(request_id_hex)}
                )
            finally:
                swap_clients[0].closeDB(cursor, commit=False)
            built = sorted(txo.nValue for txo in ci_from.loadTx(swap.a_lock_tx).vout)
            placed = sorted(txo.nValue for txo in expect.vout)
            assert built == placed, f"{name}: lock tx a {built}, placed {placed}"
            swaps[swap_id] = (name, swap.a_lock_tx_id, swap.a_lock_tx_vout)

        states = {}
        broadcast = set()
        accepted_at = time.time()
        for _ in range(SWAP_POLL_ITERATIONS):
            for swap_id, (_, lock_txid, lock_vout) in swaps.items():
                if ci_from.getTxOut(lock_txid, lock_vout) is not None:
                    broadcast.add(swap_id)
                elif swap_id not in broadcast:
                    # Spent, it is gone from the utxo set, but the node's txindex keeps it
                    try:
                        ci_from.rpc("getrawtransaction", [lock_txid.hex()])
                        broadcast.add(swap_id)
                    except Exception:
                        pass
                try:
                    states[swap_id] = calltestrpc(
                        self.remote_test_port, "getswapinfo", {"swap_id": swap_id}
                    )["state"]
                except Exception as e:
                    logger.warning(f"calltestrpc {e}")
            pending = [s for s in swaps if states.get(s) != "COMPLETED"]
            if not pending:
                return
            unsent = [swaps[s][0] for s in pending if s not in broadcast]
            if unsent and time.time() - accepted_at > 180:
                raise RuntimeError(f"Lock tx a never reached the node: {unsent}")
            if test_delay_event.wait(3.0):
                raise RuntimeError("Test cancelled")
        raise RuntimeError(
            "Not completed: "
            + ", ".join(f"{swaps[s][0]} {states.get(s)}" for s in pending)
        )

    def test_39_a_following_glue_sweeps_the_swipe_it_sends_no_mercy_for(self):
        start_test(
            "---------- Test a following glue sweeps the swipe payout it sends no mercy for"
        )

        swap_clients = self.swap_clients
        glue = swap_clients[0].glue_server
        coin_from = self.coin_from
        coin_to = self.coin_to
        ci_from = swap_clients[0].ci(coin_from)
        ci_to = swap_clients[0].ci(coin_to)

        glue._mode = GlueServerModes.TEST
        glue.setDebugCase(DebugTypes.SHORT_SEQUENCE_LOCKS)
        self.addCleanup(glue.clearDebugCases)
        # A mercy tx waits for the swipe to reach blocks_confirmed, so this passes first
        self.addCleanup(
            setattr,
            swap_clients[0],
            "_mercy_watch_timeout_blocks",
            swap_clients[0]._mercy_watch_timeout_blocks,
        )
        swap_clients[0]._mercy_watch_timeout_blocks = ci_from.blocks_confirmed
        amt_from = ci_from.make_int(random.uniform(0.1, 2.0), r=1)
        amt_to = ci_to.make_int(random.uniform(0.2, 20.0), r=1)

        self.waitForLiteNodeRpc()
        send_utxos, send_keys = self.send_utxos(ci_from, amt_from)
        counts_before = self.getClientCounts()
        request_id = self.initSwapRequest(
            {
                "coin_from": int(coin_from),
                "coin_to": int(coin_to),
                "outputs": send_utxos,
                "output_keys": send_keys,
                "amount_from": amt_from,
                "amount_to": amt_to,
                "address_to": receiveAddress(ci_to),
            },
        )
        for flag in (
            DebugTypes.WAIT_FOR_COIN_B_LOCK_BEFORE_PREREFUND,
            DebugTypes.DROP_SWAP_RELEASE_MSG,
            DebugTypes.BID_DONT_SPEND_COIN_A_LOCK_REFUND2,
        ):
            calltestrpc(
                self.remote_test_port,
                "setdebugflag",
                {"request_id": request_id, "flag": int(flag)},
            )
        swap_id: str = self.acceptPrivateOffer(request_id)

        self.waitForGlueSwapEvent(
            swap_id, "MERCY_TX_NOT_SENT", wait_for=SWAP_POLL_ITERATIONS * 2
        )
        glue_swap = self.getGlueSwap(swap_id)
        events = {event["event_type"]: event for event in glue_swap["events"]}
        assert "MERCY_TX_PUBLISHED" not in events
        assert events["MERCY_TX_NOT_SENT"]["event_msg"].endswith(" blocks passed")
        assert "SWIPE_PAYOUT_SWEPT" in events, events.get("SYSTEM_WARNING")
        sweep_txid: str = events["SWIPE_PAYOUT_SWEPT"]["event_msg"].removeprefix(
            "in tx "
        )
        self.waitForClientCount(
            "num_failed_swiped_gain", counts_before["num_failed_swiped_gain"] + 1
        )

        swipe_txid: str = glue_swap["txids"]["a_lock_refund_swipe"]
        sweep = ci_from.rpc("getrawtransaction", [sweep_txid, True])
        assert [(txin["txid"], txin["vout"]) for txin in sweep["vin"]] == [
            (swipe_txid, 0)
        ]
        swipe = ci_from.rpc("getrawtransaction", [swipe_txid, True])
        self.checkSpend(
            ci_from,
            sweep_txid,
            ci_from.make_int(swipe["vout"][0]["value"]),
            glue_swap["fee_rate_from"],
            lambda script_pubkey: any(
                ci_from.rpc_wallet("getaddressinfo", [address])["ismine"]
                for address in scriptAddresses(script_pubkey)
            ),
        )
        cursor = swap_clients[0].openDB()
        try:
            db_tx = swap_clients[0].queryOne(
                SwapTx,
                cursor,
                {"bid_id": bytes.fromhex(swap_id), "tx_type": TxTypes.SWIPE_SWEEP},
            )
        finally:
            swap_clients[0].closeDB(cursor, commit=False)
        assert db_tx is not None and db_tx.txid.hex() == sweep_txid

        for _ in range(SWAP_POLL_ITERATIONS):
            info = self.moduleSwapInfo(swap_id)
            if info["state"] in SWIPED_STATES:
                break
            if test_delay_event.wait(3.0):
                raise RuntimeError("Test cancelled")
        assert info["state"] == "FAILED_SWIPED", f"The swap ended {info['state']}"
        assert self.swapTxid(swap_id, "Mercy") == sweep_txid

    def test_40_a_restored_app_resumes_its_swap(self):
        start_test("---------- A swap resumes in an app restored from its phrase")
        if not self.mbsx_daemon_paths:
            self.skipTest("needs a BSXStandalone to restore")
        if MBSX_NODE_CORE:
            self.skipTest("the node core takes no restore arguments")
        swap_clients = self.swap_clients
        glue = swap_clients[0].glue_server
        glue._mode = GlueServerModes.TEST
        glue.clearDebugCases()
        ci_pay = swap_clients[0].ci(self.coin_to)
        ci_buy = swap_clients[0].ci(self.coin_from)
        amount_pay: int = ci_pay.make_int(random.uniform(0.1, 2.0), r=1)
        amount_buy: int = ci_buy.make_int(random.uniform(0.2, 20.0), r=1)
        # Held so the glue can't end the swap, which recovery would then leave out
        if swap_clients[0].is_reverse_ads_bid(self.coin_to, self.coin_from):
            hold, held, resume = (
                DebugTypes.DONT_RELEASE_COIN_A_LOCK,
                "NOSCRIPT_COIN_LOCKED",
                ActionTypes.SEND_GS_SWAP_RELEASE,
            )
        else:
            hold, held, resume = (
                DebugTypes.DONT_SEND_COIN_B_LOCK,
                "SCRIPT_COIN_LOCKED",
                ActionTypes.SEND_GS_SWAP_LOCK_TX_B,
            )
        glue.setDebugCase(hold)
        self.addCleanup(glue.clearDebugCases)

        mbsx_id: int = self.num_mbsx_instances + 3
        daemon, path = self.addMBSXDaemon(
            mbsx_id, register=False, extra_config={"store_mnemonic": True}
        )
        self.addCleanup(stopDaemons, [daemon])
        rig_port: int = self.remote_test_port
        self.remote_test_port = 31311 + mbsx_id
        try:
            self.waitForLiteNodeRpc()
            phrase = calltestrpc(self.remote_test_port, "getmnemonic")
            refund_address: str = refundAddress(ci_pay)
            deposit = self.payIn(
                ci_pay,
                {
                    "coin_from": int(self.coin_to),
                    "amount_from": amount_pay,
                    "coin_to": int(self.coin_from),
                    "min_amount_to": amount_buy,
                    "address_to": receiveAddress(ci_buy),
                    "refund_address": refund_address,
                },
            )
            request_id: str = deposit["request_id"]
            locked = self.waitForSwapState(request_id, held)
            stopDaemons([daemon])
            shutil.copy(
                os.path.join(path, "BSXStandalone.log"),
                os.path.join(TEST_DIR, f"mbsx_{mbsx_id}_before_restore.log"),
            )

            restored, _ = self.addMBSXDaemon(
                mbsx_id,
                register=False,
                extra_config={"store_mnemonic": True},
                extra_args=[
                    "--restore-date",
                    phrase["birthday"],
                    "--restore-refund",
                    f"{self.coin_to.name}={refund_address}",
                ],
                stdin_data=phrase["mnemonic"],
            )
            self.addCleanup(stopDaemons, [restored])
            glue.clearDebugCases()
            swap_clients[0].createAction(0, resume, bytes.fromhex(locked["id"]))
            swap = self.waitForSwapState(request_id, "COMPLETED", accept=False)
            assert swap["id"] == locked["id"]
            assert any(
                event["event_type"] == "SWAP_RECOVERED"
                for event in swap.get("events", [])
            ), f"swap {swap['id']} was not recovered"
            self.checkAppOnChain(request_id, swap["id"], counterparty=swap_clients[0])
        finally:
            self.remote_test_port = rig_port

    def test_41_swaps_run_at_once(self):
        start_test("---------- Several swaps run at once")
        swap_clients = self.swap_clients
        swap_clients[0].glue_server._mode = GlueServerModes.TEST
        swap_clients[0].glue_server.clearDebugCases()
        ci_from = swap_clients[0].ci(self.coin_from)
        ci_to = swap_clients[0].ci(self.coin_to)

        self.waitForLiteNodeRpc()
        counts_before = self.getClientCounts()
        taken: set = set()
        request_ids = []
        for _ in range(SWAPS_AT_ONCE):
            amt_from = ci_from.make_int(random.uniform(0.1, 2.0), r=1)
            send_utxos, send_keys = self.send_utxos(ci_from, amt_from, taken=taken)
            request_ids.append(
                self.initSwapRequest(
                    {
                        "coin_from": int(self.coin_from),
                        "coin_to": int(self.coin_to),
                        "outputs": send_utxos,
                        "output_keys": send_keys,
                        "amount_from": amt_from,
                        "amount_to": ci_to.make_int(random.uniform(0.2, 20.0), r=1),
                        "address_to": receiveAddress(ci_to),
                    },
                )
            )

        self.runSwapsAtOnce(request_ids)
        self.waitForClientCount(
            "num_successful_swaps",
            counts_before["num_successful_swaps"] + SWAPS_AT_ONCE,
        )


class TestPersistent(Test):
    __test__ = False
    mem_baseline = None
    mem_baseline_at = None

    def logMemStats(self):
        try:
            rows = flatten_mem_stats(calltestrpc(self.remote_test_port, "getmemstats"))
        except Exception as ex:
            logger.warning(f"getmemstats failed: {ex}")
            return

        now = time.time()
        if self.mem_baseline is None:
            self.mem_baseline = rows
            self.mem_baseline_at = now
            logger.info("Memory baseline:")
            for k, v in rows.items():
                logger.info(f"    {k:<44} {v:>14,}")
            return

        mins = (now - self.mem_baseline_at) / 60.0
        logger.info(f"Memory, {mins:.1f} min after baseline:")
        for k, v in rows.items():
            delta = v - self.mem_baseline.get(k, 0)
            rate = delta / mins if mins > 0 else 0.0
            logger.info(f"    {k:<44} {v:>14,} {delta:>+13,} {rate:>+11,.1f}/min")

    def test_persistent(self):
        swap_clients = self.swap_clients

        swap_clients[0].glue_server._mode = GlueServerModes.TEST
        swap_clients[0].glue_server.clearDebugCases()

        ci_ltc0 = swap_clients[0].ci(Coins.LTC)
        nexus_addr: str = "rltc1qkv02ntzrj3r3sdkq7yqdhwzejlj8ah32um6kzy"
        rv = ci_ltc0.rpc_wallet(
            "sendtoaddress", ["rltc1qkv02ntzrj3r3sdkq7yqdhwzejlj8ah32um6kzy", 100]
        )
        logger.info(f"sendtoaddress {nexus_addr} 100 {rv}")

        # self.waitForLiteNodeRpc()
        # self.send_utxos(swap_clients[0].ci(Coins.LTC))

        while not test_delay_event.is_set():
            logger.info(
                "Looping indefinitely, 's' + enter to send outputs, "
                "'m' + enter for memory stats, ctrl+c to exit."
            )
            readable, _, _ = select.select([sys.stdin], [], [], 10)
            if not readable:
                continue
            command = sys.stdin.readline()
            if command == "":
                # stdin is closed, keep looping without keyboard input
                test_delay_event.wait(10)
                continue
            if command.strip().lower() == "s":
                logger.info("Sending outputs")
                self.send_utxos(swap_clients[0].ci(Coins.LTC), force=True)
            elif command.strip().lower() == "m":
                self.logMemStats()


if __name__ == "__main__":
    unittest.main()
