# -*- coding: utf-8 -*-

# Copyright (c) 2025-2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import secrets
import struct
import threading
import traceback
from collections import OrderedDict, deque
from enum import IntEnum, auto
from io import BytesIO
from random import randint

from coincurve import PublicKey

from basicswap import __version__
from basicswap.basicswap_util import (
    ActionTypes,
    BidStates,
    DebugTypes,
    EventLogTypes,
    KeyTypes,
    MessageTypes as BSXMessageTypes,
    SwapTypes,
    TxLockTypes,
    TxStates,
    TxTypes,
    fiatTicker,
    isFinalBidState,
    strTxState,
    strTxType,
)
from basicswap.chainparams import Coins, Fiat, chainparams, getCoinIdFromTicker
from basicswap.glue.header_merkle import (
    HeaderMerkleCache,
    MerkleFrontier,
    RecentLeaves,
)
from basicswap.contrib.test_framework.messages import (
    COutPoint,
)
from basicswap.contrib.websocket_server import WebsocketServer
from basicswap.glue.nostr_link import NostrLink
from basicswap.network.bsx_network import networkTypeToID
from basicswap.db import Concepts, MessageLink, SwapTx, getOrderByStr, pack_state
from basicswap.glue.db import (
    GlueCachedMessage,
    GlueClient,
    GlueHeaderMerkle,
    GlueOffer,
    GlueSwapBridge,
    GlueSwapHistory,
    GlueSwapOffer,
    GlueSwapOutcomes,
    GlueSwapRequest,
    GlueSwapRequestKeyImage,
    GlueSwapRequestUtxo,
    OfferKinds,
    SwapHistoryKinds,
    upgradeDatabase,
)
from basicswap.glue.fees import (
    FeeRefused,
    matchFeeRules,
    parseFeeRules,
    resolveFees,
    rulesForClient,
    rulesForCoins,
)
from basicswap.glue.messages_npb import (
    Ack,
    BlockHeader,
    BridgeAccept,
    BridgedOffer,
    BridgedOfferRevoke,
    CoinPrices,
    FeeLock,
    FeeParty,
    Handshake,
    HeaderRoot,
    HeaderRootRequest,
    KeepAlive,
    MAX_CLIENT_NAME_BYTES,
    OffersEstimate,
    OffersEstimateRequest,
    MessageTypes,
    PrivateAccept,
    PrivateOffer,
    RequestRevoke,
    ServerSettings,
    SwapEnded,
    SwapLockSigs,
    SwapSign,
    SwapSetup,
    SwapRecovery,
    SwapRecoveryRequest,
    SwapRelease,
    SwapRequest,
    SETTINGS_VERSION_FEE_TX,
    packFeeOutputs,
    payloadId,
    unpackFeeOutputs,
)
from basicswap.glue.util import (
    AcceptRefused,
    AckCodes,
    RejectCodes,
    lockoutKey,
    rejectName,
)
from basicswap.messages_npb import (
    XmrBidLockReleaseMessage,
    XmrBidLockSpendTxMessage,
    XmrBidLockTxSigsMessage,
)
from basicswap.interface.base import Curves
from basicswap.types import WatchedTransaction
from basicswap.util import InactiveCoin, TemporaryError, ensure, make_int
from basicswap.util.crypto import hash160, sha256
from basicswap.util.integer import (
    decode_varint,
    encode_varint,
)
from basicswap.util.logging import BSXLogAdapter, LogCategories as LC
from basicswap.util.smsg import (
    SMSG_MIN_TTL,
    SMSG_VERSION_BOUND,
    smsgDecrypt,
    smsgEncrypt,
    smsgGetID,
)

MBSX_PROTOCOL_VERSION = 14
# Bridged offers name their network from this version on
PROTOCOL_BRIDGED_OFFER_NET = 14
MBSX_MIN_PROTOCOL_VERSION = 12
MAX_CLIENT_MISBEHAVING = 100
MAX_CONNECTIONS_PER_ADDRESS = 32
ADDRESS_IPV6_PREFIX = 64
MAX_REQUEST_BYTES = 1024
MAX_REQUEST_BYTES_PER_UTXO = 256
MAX_TRACKED_ADDRESSES = 10000
MAX_COUNTED_CLIENTS = 10000

# ChainParams::ChainTypes in the module
CHAIN_TYPES = {"mainnet": 1, "testnet": 2, "regtest": 3}

# Blocks below the tip a view-key chain (Monero) is anchored at, clear of tip reorgs
HOST_ANCHOR_DEPTH = 10

# The anchor must sit a full median time past window below the tip
CHAIN_ANCHOR_OFFSET = 11
HEADER_ROOT_MAX_AGE = 1 << 12
OFFERS_ESTIMATE_INTERVAL = 10
BRIDGED_OFFERS_PER_REQUEST = 3
# The app's swap setup expires with the bid, and a maker may take minutes to answer it
BRIDGED_BID_VALID_SECONDS = 30 * 60
# A bid posted for a bridged offer that will not become a swap
BID_NEVER_SWAPPED = (
    BidStates.BID_ABANDONED,
    BidStates.BID_ERROR,
    BidStates.BID_REJECTED,
)


def bridged_bid_dead(state: int, expire_at: int, now: int) -> bool:
    return (
        state in BID_NEVER_SWAPPED
        or state == BidStates.BID_EXPIRED
        or (
            (state < BidStates.BID_ACCEPTED or state == BidStates.BID_REQUEST_SENT)
            and expire_at <= now
        )
    )


# = BSXModule m_offer_rate_worse_bps: a bridged offer further below the floor is refused
BRIDGED_RATE_BAND_WORSE_BPS = 2000
MAX_ESTIMATE_WAIT_SECONDS = 24 * 60 * 60
# Every lock B spend watch ending at or before this time has been seen spent or counted missed
LOCK_B_SPEND_WATCHES_ENDED = "glue_lock_b_spend_watches_ended"
HEADER_MERKLE_BUILD_CHUNK = 1 << 17
ACCEPT_COLUMNS = (
    "pubkey_a",
    "pubkey_b",
    "kbs_dleag",
    "kbv",
    "utxos",
    "change_script",
    "coin_to_dest",
)


class LiteClientStates(IntEnum):
    UNINITIALISED = 1
    INITIALISED = 2


def scopeParams(client_pkhs, query_data: dict) -> str:
    """Bind each pkh as :scope_N and return the placeholder list for an IN clause."""
    names = []
    for i, client_pkh in enumerate(client_pkhs):
        names.append(f":scope_{i}")
        query_data[f"scope_{i}"] = client_pkh
    return ", ".join(names)


class SwapRequestStates(IntEnum):
    RECEIVED = 1
    EXPIRED = 2
    REVOKED = 3


class SwapBridgeStates(IntEnum):
    SENT_BID = 1
    OFFER_REJECTED = 2
    SIGNED = 3  # the node's sign was relayed, so its accept stays
    ENDED = 4


# deactivateSwap's outcomes are named for the client counters they increment
SWAP_OUTCOMES = {
    "num_successful_swaps": GlueSwapOutcomes.COMPLETED,
    "num_failed_refunded": GlueSwapOutcomes.REFUNDED,
    "num_failed_swiped_gain": GlueSwapOutcomes.SWIPED_GAIN,
    "num_failed_swiped_loss": GlueSwapOutcomes.SWIPED_LOSS,
    "num_failed_swiped_mercy": GlueSwapOutcomes.SWIPED_MERCY,
    "num_failed_error": GlueSwapOutcomes.ERROR,
    "abandoned": GlueSwapOutcomes.ABANDONED,
}


class LiteClient:
    __slots__ = (
        "client_id",
        "client_pubkey",
        "client_pkh",
        "client_protocol_version",
        "client",
        "coins",
        "server_settings_hash",
        "cached_resent",
        "state",
        "misbehaving",
        "message_queue",
        "drain_lock",
        "last_estimate_at",
    )

    def __init__(
        self,
        client_id: int,
        client_pubkey: bytes | None,
        client_protocol_version: int,
        client_pkh: bytes | None = None,
    ):
        self.client_id = client_id
        self.client_pubkey = client_pubkey
        self.client_pkh = hash160(client_pubkey) if client_pkh is None else client_pkh
        self.client_protocol_version = client_protocol_version
        self.client = ""
        self.coins = []
        self.server_settings_hash = bytes()
        self.cached_resent = False
        self.state = LiteClientStates.UNINITIALISED

        self.message_queue = deque()
        self.drain_lock = threading.Lock()
        self.last_estimate_at = 0


def countFor(counts: OrderedDict, key) -> None:
    counts[key] = counts.pop(key, 0) + 1
    if len(counts) > MAX_COUNTED_CLIENTS:
        counts.popitem(last=False)


def chainAnchorHeight(
    retarget_interval: int | None, chain: str, tip_height: int
) -> int:
    height: int = max(tip_height - CHAIN_ANCHOR_OFFSET, 0)
    if retarget_interval is None or chain == "regtest":
        return height
    return height - height % retarget_interval


def decode_handshake_coins(data: bytes) -> list[int]:
    coins: list[int] = []
    i: int = 0
    while i < len(data):
        coin_id, nb = decode_varint(data, i)
        if nb < 1:
            raise ValueError("Failed to decode coins array")
        if coin_id not in Coins:
            raise ValueError(f"Unknown coin {coin_id} in coins array")
        if coin_id in coins:
            raise ValueError(f"Coin {coin_id} repeated in coins array")
        coins.append(coin_id)
        i += nb
    return coins


def coin_handshake_data(self, swap_client, coin_id: int) -> bytes:
    try:
        ci = swap_client.ci(coin_id)
        coin_data: bytes = encode_varint(coin_id)

        if ci.curve_type() == Curves.ed25519:
            get_height = ci.getChainHeight(full_output=True)
            top: int = int(get_height["height"]) - 1
            anchor: int = max(0, top - HOST_ANCHOR_DEPTH)
            if anchor == top:
                anchor_hash = get_height["hash"]
            else:
                anchor_hash = ci.rpc("on_get_block_hash", [anchor])
            coin_data += encode_varint(anchor)
            coin_data += bytes.fromhex(anchor_hash)
            return coin_data

        best_blockhash: str = ci.getBestBlockHash()
        best_blockheader = ci.getBlockHeader(best_blockhash)

        anchor_height: int = chainAnchorHeight(
            ci.retargetInterval(), swap_client.chain, best_blockheader["height"]
        )
        anchor_blockheader = ci.getBlockHeaderFromHeight(anchor_height)
        anchor_blockheader_raw = ci.getRawBlockHeader(anchor_blockheader["hash"])
        coin_data += encode_varint(anchor_height)
        coin_data += bytes.fromhex(anchor_blockheader["chainwork"])[::-1]
        coin_data += bytes.fromhex(anchor_blockheader_raw)
        if anchor_height > 0:
            coin_data += bytes.fromhex(
                ci.getRawBlockHeader(anchor_blockheader["previousblockhash"])
            )
        return coin_data
    except InactiveCoin:
        self.log.warning(
            f"No handshake data for {Coins(coin_id).name}: coin is not active"
        )
    except Exception as e:
        self.log.warning(
            f"No handshake data for coin {coin_id}: {type(e).__name__}: {e}"
        )
    return bytes()


def agreeProtocolVersion(handshake) -> int | None:
    version: int = getattr(handshake, "version", 0)
    min_version: int = getattr(handshake, "min_version", 0)
    agreed: int = min(version, MBSX_PROTOCOL_VERSION)
    if agreed < max(min_version, MBSX_MIN_PROTOCOL_VERSION):
        return None
    return agreed


def process_new_liteclient(self, swap_client, client):

    liteclient = client["liteclient"]
    response_data = Handshake(init_all=False)
    response_data.version = liteclient.client_protocol_version
    response_data.min_version = MBSX_MIN_PROTOCOL_VERSION
    response_data.chain = CHAIN_TYPES.get(swap_client.chain, 0)
    response_data.coins = bytes()
    for coin_id in liteclient.coins:
        coin_data = self._coin_handshake_data.get(coin_id)
        if not coin_data:
            # An empty answer is a daemon that was down, not a coin with no chain
            coin_data = coin_handshake_data(self, swap_client, coin_id)
            if coin_data:
                self._coin_handshake_data[coin_id] = coin_data
        response_data.coins += coin_data

    response_data.coin_prices = self.buildCoinPrices(
        liteclient.coins, self.lookupCoinPrices(liteclient.coins)
    )

    settings = self.buildServerSettings(liteclient.coins, liteclient.client)
    if settings.hash() != liteclient.server_settings_hash:
        response_data.server_settings = settings.to_bytes()
        countFor(self.server_settings_sent, liteclient.client_pubkey)
        self.log.info(f"Sending server settings to client {liteclient.client_id}")

    payload = bytes((MessageTypes.GLUE_HANDSHAKE,)) + response_data.to_bytes()
    smsg = smsgEncrypt(
        self.server_key,
        liteclient.client_pubkey,
        payload,
        difficulty_target=0x2100FFFF,
        smsg_version=SMSG_VERSION_BOUND,
    )
    client["handler"].send_bytes(smsg)
    liteclient.state = LiteClientStates.INITIALISED

    # Deliver any messages missed while the client was disconnected, once a link
    if not liteclient.cached_resent:
        liteclient.cached_resent = True
        self.resendCachedMessages(client)


def read_bytes(s, n) -> bytes:
    rv = s.read(n)
    if len(rv) < n:
        raise ValueError("end")
    return rv


def orderBy(filters: dict, tiebreaker: str) -> str:
    order_by: str = getOrderByStr(filters)
    sort_dir: str = order_by.rsplit(" ", 1)[1]
    return f"{order_by}, {tiebreaker} {sort_dir}"


def parse_request_utxos(ci, utxos: bytes) -> list[COutPoint]:
    if ci.curve_type() == Curves.ed25519:
        if len(utxos) != 0:
            raise ValueError(f"Request utxos for {ci.ticker()}")
        return []
    if len(utxos) == 0 or len(utxos) % 36 != 0:
        raise ValueError(f"Malformed request utxos, length {len(utxos)}")
    outpoints = []
    seen = set()
    bio = BytesIO(utxos)
    for _ in range(len(utxos) // 36):
        outpoint = ci.outpointType()()
        outpoint.hash = int.from_bytes(read_bytes(bio, 32), "little")
        outpoint.n = int.from_bytes(read_bytes(bio, 4), "little")
        if (outpoint.hash, outpoint.n) in seen:
            raise ValueError("Duplicate request utxo")
        seen.add((outpoint.hash, outpoint.n))
        outpoints.append(outpoint)
    return outpoints


MAX_FEE_RATE = 0.01


def outpoint_key(prevout) -> tuple[bytes, int]:
    return prevout.hash.to_bytes(32, "big"), prevout.n


def request_outpoints(swap_client, request_id: bytes) -> set[tuple[bytes, int]]:
    cursor = swap_client.openDB()
    try:
        return set(
            cursor.execute(
                "SELECT txid, vout FROM glue_swap_request_utxos"
                " WHERE request_id = :request_id",
                {"request_id": request_id},
            ).fetchall()
        )
    finally:
        swap_client.closeDB(cursor, commit=False)


def refuse_inputs_in_use(
    glue_server,
    cursor,
    client,
    swap_request,
    outpoints: list,
    now: int,
    key_images=(),
    replace: bool = False,
) -> bool:
    if not glue_server.utxosInUse(
        cursor, swap_request.coin_from, outpoints, now
    ) and not glue_server.keyImagesInUse(
        cursor, swap_request.coin_from, key_images, now
    ):
        return False
    replaced = glue_server.replaceableRequests(
        cursor, swap_request, outpoints, key_images, now
    )
    if replaced:
        if replace:
            for request in replaced:
                glue_server.log.info(
                    f"Swap request {glue_server.log.id(swap_request.request_id)}"
                    f" replaces {glue_server.log.id(request.request_id)}"
                )
                glue_server.revokeRequest(request, cursor)
            swap_request.replacement = True
        return False
    glue_server.misbehaving(client, 5, "Inputs back an open request")
    glue_server.sendAck(
        client,
        swap_request.request_id,
        AckCodes.REJECTED,
        RejectCodes.INPUTS_IN_USE,
    )
    return True


class ClientFault(ValueError):
    def __init__(self, message: str, amount: int = 10):
        super().__init__(message)
        self.amount = amount


def lookup_utxos(ci, outpoints: list[COutPoint]) -> tuple[dict, int]:
    utxo_map = dict()
    utxos_value: int = 0
    for prevout in outpoints:
        txid: bytes = prevout.hash.to_bytes(32, "big")
        txo = ci.getTxOut(txid, prevout.n)
        if txo is None:
            raise ClientFault(f"UTXO not found in UTXO set {txid.hex()}.{prevout.n}", 5)
        utxo_map[prevout] = txo
        utxos_value += txo.nValue
    return utxo_map, utxos_value


def bridgedBidAmount(swap_request, offer) -> int:
    """What the request's node receives for its amount_from at the offer's rate."""
    return (swap_request.amount_from * offer.amount_from) // offer.amount_to


def process_swap_request(
    swap_client,
    glue_server,
    swap_request_id: bytes,
    swap_request_msg,
    client,
    received: bytes | None = None,
):
    now: int = swap_client.getTime()
    if swap_request_msg.expire_at and swap_request_msg.expire_at <= now:
        glue_server.log.info(
            f"Ignoring expired swap request {glue_server.log.id(swap_request_id)}"
        )
        return

    if len(swap_request_msg.utxos) > 36 * glue_server.max_request_utxos:
        glue_server.misbehaving(client, 10, "Too many utxos")
        return
    if swap_request_msg.amount_from <= 0 or swap_request_msg.min_amount_to <= 0:
        glue_server.misbehaving(client, 10, "Invalid amounts")
        return
    reject_code: int = glue_server.requestRejectCode(client)
    if reject_code:
        glue_server.sendAck(client, swap_request_id, AckCodes.REJECTED, reject_code)
        return

    ci_from = swap_client.ci(swap_request_msg.coin_type_from)
    utxos_from = parse_request_utxos(ci_from, swap_request_msg.utxos)

    expire_at: int = now + glue_server.swap_request_max_valid_seconds
    if swap_request_msg.expire_at:
        expire_at = min(expire_at, swap_request_msg.expire_at)

    liteclient = client["liteclient"]
    swap_request = GlueSwapRequest(
        state=SwapRequestStates.RECEIVED,
        expire_at=expire_at,
        request_id=swap_request_id,
        client_pkh=liteclient.client_pkh,
        client=liteclient.client,
        coin_from=swap_request_msg.coin_type_from,
        coin_to=swap_request_msg.coin_type_to,
        amount_from=swap_request_msg.amount_from,
        min_amount_to=swap_request_msg.min_amount_to,
        spend_all=swap_request_msg.spend_all != 0,
        fee_rate_from=swap_request_msg.fee_rate_from,
        request_msg=swap_request_msg.to_bytes(),
        request_received=received,
    )
    outpoints = [outpoint_key(prevout) for prevout in utxos_from]

    cursor = swap_client.openDB()
    try:
        if swap_client.queryOne(
            GlueSwapRequest, cursor, {"request_id": swap_request_id}
        ):
            glue_server.misbehaving(client, 5, "Duplicate swap request")
            return
        if refuse_inputs_in_use(
            glue_server, cursor, client, swap_request, outpoints, now
        ):
            return
    finally:
        swap_client.closeDB(cursor, commit=False)

    key_images: set[bytes] = set()
    if ci_from.curve_type() == Curves.ed25519:
        proof: bytes = getattr(swap_request_msg, "ownership_proof", b"")
        address: bytes = getattr(swap_request_msg, "address_from", b"")
        if len(proof) == 0 and len(address) == 0:
            if glue_server.reserve_proof:
                glue_server.misbehaving(client, 10, "No reserve proof")
                return
        elif (
            len(proof) == 0
            or len(address) == 0
            or not ci_from.verifyReserveProof(
                address.decode(),
                swap_request_msg.ownershipCommitment(
                    glue_server.ownershipPubkey()
                ).hex(),
                proof.decode(),
                swap_request.amount_from,
            )
        ):
            glue_server.misbehaving(client, 10, "Invalid reserve proof")
            return
        else:
            try:
                key_images = set(ci_from.reserveProofKeyImages(proof.decode()))
            except Exception as e:
                glue_server.misbehaving(client, 10, f"Unreadable reserve proof: {e}")
                return
    else:
        utxo_map, utxos_value = lookup_utxos(ci_from, utxos_from)

        if utxos_value < swap_request.amount_from:
            raise ClientFault("uxto value below swap value")

        if not ci_from.verifyOwnershipProof(
            swap_request_msg.ownership_proof,
            utxos_from,
            utxo_map,
            swap_request_msg.ownershipCommitment(glue_server.ownershipPubkey()),
        ):
            glue_server.misbehaving(client, 10, "Invalid ownership proof")
            return
        reject_code = glue_server.inputsRejectCode(
            client, swap_request_msg.coin_type_from, utxo_map
        )
        if reject_code:
            glue_server.sendAck(client, swap_request_id, AckCodes.REJECTED, reject_code)
            return

    cursor = swap_client.openDB()
    try:
        # Another client's request can take the inputs while the lookups run
        if refuse_inputs_in_use(
            glue_server,
            cursor,
            client,
            swap_request,
            outpoints,
            now,
            key_images,
            replace=True,
        ):
            return
        swap_client.add(swap_request, cursor)
        for key_image in key_images:
            swap_client.add(
                GlueSwapRequestKeyImage(
                    request_id=swap_request_id,
                    coin_type=swap_request.coin_from,
                    key_image=key_image,
                ),
                cursor,
            )
        for txid, vout in outpoints:
            swap_client.add(
                GlueSwapRequestUtxo(
                    request_id=swap_request_id,
                    coin_type=swap_request.coin_from,
                    txid=txid,
                    vout=vout,
                ),
                cursor,
            )
        glue_server.incrementClientCounter(
            swap_request.client_pkh, "num_requests", cursor
        )
    finally:
        swap_client.closeDB(cursor)

    glue_server.log.info(
        f"Received swap request: {glue_server.log.id(swap_request_id)} from client {glue_server.log.id(swap_request.client_pkh)}"
    )

    if glue_server.haveDebugCase(DebugTypes.DONT_ANSWER_SWAP_REQUESTS):
        glue_server.log.warning(
            f"Debug mode: Not answering swap request {glue_server.log.id(swap_request_id)}."
        )
        return
    glue_server.answerSwapRequest(swap_request, client)


def receivedForm(msg) -> bytes | None:
    """A client message as its smsg carried it, which the app can check as its own:
    the smsg time (8 bytes, big-endian), the sender's 65-byte signature over
    boundHash, and the payload with its type byte."""
    # A provider hub's relay carries the payload alone
    if msg.get("signature") is None:
        return None
    return msg["sent"].to_bytes(8, "big") + msg["signature"] + bytes.fromhex(msg["hex"])


def keep_received(swap_client, cursor, swap_id: bytes, column: str, received) -> None:
    swap = swap_client.queryOne(GlueSwapOffer, cursor, {"bid_id": swap_id})
    if swap is not None and getattr(swap, column) is None:
        setattr(swap, column, received)
        swap_client.updateDB(swap, cursor, ["bid_id"], [column])


def record_accept(swap_client, offer, accept) -> None:
    offer.accepted_at = swap_client.getTime()
    for column in ACCEPT_COLUMNS:
        setattr(offer, column, getattr(accept, column))


def build_lock_a(
    swap_client,
    glue_server,
    swap,
    ci_from,
    amount: int,
    utxos: bytes,
    change_script: bytes,
    fee_rate: int,
    lock_seq_1: int,
    lock_seq_2: int,
    lock_fee_rate: int | None = None,
    fee_outputs=(),
    spend_fee_outputs=(),
) -> bytes:
    """Lock tx a from the leader's utxos, with its refund, refund spend and lock
    spend. Returns the lock spend's payout, which the setup carries.

    Lock tx a pays lock_fee_rate when set, and the txs that follow it fee_rate."""
    lock_rate: int = fee_rate if lock_fee_rate is None else lock_fee_rate
    pi = swap_client.pi(SwapTypes.XMR_SWAP)
    utxos_from = parse_request_utxos(ci_from, utxos)
    utxo_map, utxos_value = lookup_utxos(ci_from, utxos_from)

    swap.a_lock_tx_script = pi.genScriptLockTxScript(ci_from, swap.pkal, swap.pkaf)

    a_lock_tx: bytes = ci_from.createSCLockTx(amount, swap.a_lock_tx_script)
    tx = ci_from.loadTx(
        a_lock_tx, allow_witness=False
    )  # tx has no inputs, requires allow_witness set to false

    # Mimic core wallet style so lock txns are harder to distinguish: rbf
    # sequences and an anti-fee-sniping locktime, held one block back so the
    # module can broadcast through a lagging node.
    tx.nLockTime = max(0, ci_from.getChainHeight() - 1)

    for prevout in utxos_from:
        txin = ci_from.txiType()(prevout, nSequence=0xFFFFFFFD)
        tx.vin.append(txin)

    for fee_out in fee_outputs:
        if fee_out.nValue < ci_from.outputDustThreshold(fee_out.scriptPubKey):
            raise ValueError(f"Swap fee output would be dust: {fee_out.nValue}")
    total_fees: int = sum(fee_out.nValue for fee_out in fee_outputs)

    change_amount = utxos_value - amount - total_fees
    if change_amount < 0:
        raise ValueError("Input value too low for swap fees")

    change_script_pk: bytes | None = ci_from.getScriptForSwapDest(change_script)
    if change_script_pk is None:
        raise ValueError("Unexpected change_script")
    change_out = ci_from.txoType()(change_amount, change_script_pk)

    # Insert the fees before the change, so change_n stays valid below
    for fee_out in fee_outputs:
        tx.vout.insert(randint(0, len(tx.vout)), fee_out)

    change_n: int = randint(0, len(tx.vout))
    tx.vout.insert(change_n, change_out)

    witness_bytes_len: int = 0
    dummy_witness_stack = []
    for txin in tx.vin:
        prev_txo = utxo_map[txin.prevout]
        dummy_witness_stack.append(
            ci_from.getScriptDummyWitness(prev_txo.scriptPubKey, verifying=False)
        )
    witness_bytes_len += ci_from.getWitnessStackSerialisedLength(dummy_witness_stack)

    vsize: int = ci_from.getTxVSize(tx, add_witness_bytes=witness_bytes_len)
    pay_fee: int = ci_from.feeForVSize(lock_rate, vsize)
    new_change_value = change_out.nValue - pay_fee

    change_out.nValue = new_change_value
    if new_change_value < max(
        ci_from.dust_amount(), ci_from.outputDustThreshold(change_script_pk)
    ):
        del tx.vout[change_n]
        vsize = ci_from.getTxVSize(tx, add_witness_bytes=witness_bytes_len)
        to_miners = change_amount - ci_from.feeForVSize(lock_rate, vsize)
        if to_miners < 0:
            raise ValueError("Input value too low for fee")

    return finish_lock_a(
        ci_from,
        swap,
        tx.serialize_with_witness(),
        fee_rate,
        lock_seq_1,
        lock_seq_2,
        change_script,
        spend_fee_outputs,
    )


def finish_lock_a(
    ci_from,
    swap,
    lock_tx: bytes,
    fee_rate: int,
    lock_seq_1: int,
    lock_seq_2: int,
    refund_pkh: bytes,
    spend_fee_outputs=(),
) -> bytes:
    """Lock tx a's refund, refund spend and lock spend. Returns the lock spend's
    payout, which the setup carries; spend_fee_outputs follow it, in the order
    the offer states them, and both sides build the spend that way.  The payout
    also pays for their bytes at fee_rate."""
    swap.a_lock_tx = lock_tx
    swap.a_lock_tx_id = ci_from.getTxid(swap.a_lock_tx)

    tx = ci_from.loadTx(swap.a_lock_tx)
    lock_script_dest = ci_from.getScriptDest(swap.a_lock_tx_script)
    swap.a_lock_tx_vout = next(
        (n for n, txo in enumerate(tx.vout) if txo.scriptPubKey == lock_script_dest),
        -1,
    )
    if swap.a_lock_tx_vout < 0:
        raise ValueError("Lock tx a output not found")

    # Before the lock spend tx: its fee is read off the refund tx, so that the
    # spend tx always pays more and cannot be replaced by it.
    (
        swap.a_lock_refund_tx,
        swap.a_lock_refund_tx_script,
        swap.a_swap_refund_value,
    ) = ci_from.createSCLockRefundTx(
        swap.a_lock_tx,
        swap.a_lock_tx_script,
        swap.pkal,
        swap.pkaf,
        lock_seq_1,
        lock_seq_2,
        fee_rate,
    )
    swap.a_lock_refund_tx_id = ci_from.getTxid(swap.a_lock_refund_tx)

    swap.a_lock_spend_tx = ci_from.createSCLockSpendTx(
        swap.a_lock_tx,
        swap.a_lock_tx_script,
        swap.dest_af,
        fee_rate,
        swap.vkbv,
        tx_lock_refund_bytes=swap.a_lock_refund_tx,
    )

    lock_spend_tx = ci_from.loadTx(swap.a_lock_spend_tx)
    if len(spend_fee_outputs) > 0:
        payout_vsize: int = ci_from.getTxVSize(lock_spend_tx)
        lock_spend_tx.vout.extend(spend_fee_outputs)
        outputs_fee: int = ci_from.feeForVSize(
            fee_rate, ci_from.getTxVSize(lock_spend_tx) - payout_vsize
        )
        lock_spend_tx.vout[0].nValue -= outputs_fee + sum(
            txo.nValue for txo in spend_fee_outputs
        )
        swap.a_lock_spend_tx = lock_spend_tx.serialize()
    lock_spend_tx_vout: bytes = lock_spend_tx.vout[0].serialize()

    swap.a_lock_refund_spend_tx = ci_from.createSCLockRefundSpendTx(
        swap.a_lock_refund_tx,
        swap.a_lock_refund_tx_script,
        refund_pkh,
        fee_rate,
        swap.vkbv,
    )
    swap.a_lock_refund_spend_tx_id = ci_from.getTxid(swap.a_lock_refund_spend_tx)
    return lock_spend_tx_vout


def push_swap_setup(swap_client, glue_server, swap_request, offer, accept, client):
    ci_from = swap_client.ci(offer.coin_from)
    ci_to = swap_client.ci(offer.coin_to)

    swap = GlueSwapOffer()
    swap.created_at: int = swap_client.getTime()
    cursor = swap_client.openDB()
    try:
        swap.contract_count = swap_client.getNewContractId(cursor)
    finally:
        swap_client.closeDB(cursor)
    leads: bool = offer.coin_from != swap_request.coin_from
    if leads:
        refusal = glue_server.reverseExposureRefusal(offer.coin_from, offer.amount_from)
        if refusal is not None:
            raise ValueError(refusal)
    swap.was_sent = not leads
    swap.was_received = leads
    swap.request_id = swap_request.request_id
    swap.coin_from = offer.coin_from
    swap.coin_to = offer.coin_to
    swap.amount_from = offer.amount_from
    swap.amount_to = offer.amount_to
    swap.expire_at = swap.created_at + glue_server.pushed_offer_valid_seconds
    swap.fee_rate_from = offer.fee_rate_from
    swap.fee_rate_to = offer.fee_rate_to
    swap.lock_type = offer.lock_type
    swap.lock_time_1 = offer.lock_time_1
    swap.lock_time_2 = offer.lock_time_2

    try:
        if leads:
            response_data = lead_swap_setup(
                swap_client,
                glue_server,
                swap,
                ci_from,
                ci_to,
                swap_request,
                accept,
                offer,
            )
        else:
            response_data = follow_swap_setup(
                swap_client,
                glue_server,
                swap,
                ci_from,
                ci_to,
                swap_request,
                accept,
                offer,
            )
        send_swap_setup(
            swap_client, glue_server, swap_request, offer, accept, swap, response_data
        )
    except Exception:
        if leads and swap.a_lock_tx is not None:
            ci_from.unlockInputs(swap.a_lock_tx)
        raise


def check_remote_keys(swap, ci_from, ci_to, remote_pkas: bytes, remote_pkbs: bytes):
    if not ci_from.verifyPubkey(remote_pkas):
        raise ValueError("Invalid coin a pubkey (for chain b key).")
    if not ci_to.verifyPubkey(remote_pkbs):
        raise ValueError("Invalid coin b pubkey.")
    if swap.pkbsl == swap.pkbsf:
        raise ValueError("Duplicate scriptless spend pubkey.")
    swap.pkbs = ci_to.sumPubkeys(swap.pkbsl, swap.pkbsf)


def set_view_keys(swap, ci_to, kbvl: bytes, kbvf: bytes) -> None:
    swap.vkbvl = kbvl
    swap.pkbvl = ci_to.getPubkey(kbvl)
    swap.vkbvf = kbvf
    swap.pkbvf = ci_to.getPubkey(kbvf)
    swap.vkbv = ci_to.sumKeys(kbvl, kbvf)
    ensure(ci_to.verifyKey(swap.vkbv), "Invalid key, vkbv")
    swap.pkbv = ci_to.sumPubkeys(swap.pkbvl, swap.pkbvf)


def dleag_msg32(proof: str, offer_id: bytes) -> bytes:
    # A private offer's DLEAG binds the prover's role and the offer, as its
    # secp256k1 key proof does
    return sha256(proof.encode() + offer_id)


def follow_swap_setup(
    swap_client, glue_server, swap, ci_from, ci_to, swap_request, accept, offer
) -> SwapSetup:
    kaf = swap_client.getPathKey(
        swap.coin_from,
        swap.coin_to,
        swap.created_at,
        swap.contract_count,
        KeyTypes.KAF,
    )
    for_ed25519: bool = ci_to.curve_type() == Curves.ed25519
    kbf = swap_client.getPathKey(
        swap.coin_from,
        swap.coin_to,
        swap.created_at,
        swap.contract_count,
        KeyTypes.KBSF,
        for_ed25519,
    )
    swap.pkal = accept.pubkey_a
    swap.pkbsl = accept.pubkey_b
    swap.pkaf = ci_from.getPubkey(kaf)
    swap.pkbsf = ci_to.getPubkey(kbf)
    swap.kbsl_dleag = accept.kbs_dleag

    if for_ed25519:
        # accept_refusal verified kbsl_dleag, and that it proves pkbsl
        swap.pkasl = swap.kbsl_dleag[0:33]
        msg32: bytes = dleag_msg32("proof kbsf owned for swap", offer.offer_id)
        swap.kbsf_dleag = ci_to.proveDLEAG(kbf, msg32)
        ensure(ci_to.verifyDLEAG(swap.kbsf_dleag, msg32), "kbsf invalid DLEAG proof")
        swap.pkasf = swap.kbsf_dleag[0:33]
        kbvf = swap_client.getPathKey(
            swap.coin_from,
            swap.coin_to,
            swap.created_at,
            swap.contract_count,
            KeyTypes.KBVF,
            for_ed25519,
        )
        set_view_keys(swap, ci_to, accept.kbv, kbvf)
    else:
        # accept_refusal checked that kbsl_dleag proves pkbsl
        swap.pkasl = swap.pkbsl
        swap.kbsf_dleag = ci_to.signKeyProof(
            kbf, "proof kbsf owned for swap", offer.offer_id
        )
        pk_proven = ci_to.verifyKeyProof(
            swap.kbsf_dleag, "proof kbsf owned for swap", offer.offer_id
        )
        ensure(pk_proven == swap.pkbsf, "kbsf proof pubkey mismatch")
        swap.pkasf = swap.pkbsf
    check_remote_keys(swap, ci_from, ci_to, swap.pkasl, swap.pkbsl)
    assert swap.pkasf == ci_from.getPubkey(kbf)

    address_out = swap_client.getReceiveAddressFromPool(
        swap.coin_from, swap_request.request_id, TxTypes.XMR_SWAP_A_LOCK
    )
    swap.dest_af = ci_from.decodeAddress(address_out)

    lock_spend_tx_vout: bytes = build_lock_a(
        swap_client,
        glue_server,
        swap,
        ci_from,
        swap.amount_from,
        accept.utxos,
        accept.change_script,
        swap.fee_rate_from,
        ci_from.getExpectedSequence(swap.lock_type, swap.lock_time_1),
        ci_from.getExpectedSequence(swap.lock_type, swap.lock_time_2),
        fee_outputs=glue_server.lockFeeOutputs(ci_from, offer, FeeLock.LOCK_A),
        spend_fee_outputs=glue_server.lockFeeOutputs(
            ci_from, offer, FeeLock.LOCK_A_SPEND, None
        ),
    )

    swap.af_lock_spend_sig = ci_from.signTx(
        kaf,
        swap.a_lock_spend_tx,
        0,
        swap.a_lock_tx_script,
        swap.amount_from,
    )

    swap.af_lock_refund_tx_sig = ci_from.signTx(
        kaf,
        swap.a_lock_refund_tx,
        0,
        swap.a_lock_tx_script,
        swap.amount_from,
    )
    swap.af_lock_refund_spend_tx_esig = ci_from.signTxOtVES(
        kaf,
        swap.pkasl,
        swap.a_lock_refund_spend_tx,
        0,
        swap.a_lock_refund_tx_script,
        swap.a_swap_refund_value,
    )
    response_data = SwapSetup(init_all=False)
    response_data.pubkey_a = swap.pkaf
    response_data.pubkey_b = swap.pkbsf
    response_data.kbs_dleag = swap.kbsf_dleag
    if for_ed25519:
        response_data.kbv = swap.vkbvf
    response_data.lock_tx_a_spend_vout = lock_spend_tx_vout
    # response_data.lock_tx_a_spend_sig_f = af_lock_spend_sig
    response_data.lock_tx_a_refund_sig_f = swap.af_lock_refund_tx_sig
    response_data.lock_tx_a_refund_spend_otves_f = swap.af_lock_refund_spend_tx_esig
    return response_data


def lead_swap_setup(
    swap_client, glue_server, swap, ci_from, ci_to, swap_request, accept, offer
) -> SwapSetup:
    """Lock tx a from this server's own wallet, when the app's coin can't hold it."""
    kal = swap_client.getPathKey(
        swap.coin_from,
        swap.coin_to,
        swap.created_at,
        swap.contract_count,
        KeyTypes.KAL,
    )
    for_ed25519: bool = ci_to.curve_type() == Curves.ed25519
    kbsl = swap_client.getPathKey(
        swap.coin_from,
        swap.coin_to,
        swap.created_at,
        swap.contract_count,
        KeyTypes.KBSL,
        for_ed25519,
    )
    swap.pkaf = accept.pubkey_a
    swap.pkbsf = accept.pubkey_b
    swap.pkal = ci_from.getPubkey(kal)
    swap.pkbsl = ci_to.getPubkey(kbsl)
    swap.kbsf_dleag = accept.kbs_dleag

    if for_ed25519:
        # accept_refusal verified kbsf_dleag, and that it proves pkbsf
        swap.pkasf = swap.kbsf_dleag[0:33]
        swap.kbsl_dleag = ci_to.proveDLEAG(
            kbsl, dleag_msg32("proof kbsl owned for swap", offer.offer_id)
        )
        swap.pkasl = swap.kbsl_dleag[0:33]
        kbvl = swap_client.getPathKey(
            swap.coin_from,
            swap.coin_to,
            swap.created_at,
            swap.contract_count,
            KeyTypes.KBVL,
            for_ed25519,
        )
        set_view_keys(swap, ci_to, kbvl, accept.kbv)
    else:
        # accept_refusal checked that kbsf_dleag proves pkbsf
        swap.pkasf = swap.pkbsf
        swap.kbsl_dleag = ci_to.signKeyProof(
            kbsl, "proof kbsl owned for swap", offer.offer_id
        )
        pk_proven = ci_to.verifyKeyProof(
            swap.kbsl_dleag, "proof kbsl owned for swap", offer.offer_id
        )
        ensure(pk_proven == swap.pkbsl, "kbsl proof pubkey mismatch")
        swap.pkasl = swap.pkbsl
    check_remote_keys(swap, ci_from, ci_to, swap.pkasf, swap.pkbsf)

    if not swap_client.isValidSwapDest(ci_from, accept.coin_to_dest):
        raise ValueError("Invalid coin_to_dest")
    swap.dest_af = accept.coin_to_dest
    refund_pkh: bytes = ci_from.decodeAddress(
        swap_client.getReceiveAddressFromPool(
            swap.coin_from, swap_request.request_id, TxTypes.XMR_SWAP_A_LOCK_REFUND
        )
    )

    pi = swap_client.pi(SwapTypes.XMR_SWAP)
    swap.a_lock_tx_script = pi.genScriptLockTxScript(ci_from, swap.pkal, swap.pkaf)
    lock_tx = ci_from.loadTx(
        ci_from.createSCLockTx(swap.amount_from, swap.a_lock_tx_script),
        allow_witness=False,
    )
    for fee_out in glue_server.lockFeeOutputs(
        ci_from, offer, FeeLock.LOCK_A, FeeParty.PROVIDER
    ):
        lock_tx.vout.insert(randint(0, len(lock_tx.vout)), fee_out)
    swap.a_lock_tx = ci_from.fundSCLockTx(lock_tx.serialize(), swap.fee_rate_from)
    lock_spend_tx_vout: bytes = finish_lock_a(
        ci_from,
        swap,
        swap.a_lock_tx,
        swap.fee_rate_from,
        ci_from.getExpectedSequence(swap.lock_type, swap.lock_time_1),
        ci_from.getExpectedSequence(swap.lock_type, swap.lock_time_2),
        refund_pkh,
        glue_server.lockFeeOutputs(ci_from, offer, FeeLock.LOCK_A_SPEND, None),
    )

    swap.al_lock_refund_tx_sig = ci_from.signTx(
        kal,
        swap.a_lock_refund_tx,
        0,
        swap.a_lock_tx_script,
        swap.amount_from,
    )
    response_data = SwapSetup(init_all=False)
    response_data.pubkey_a = swap.pkal
    response_data.pubkey_b = swap.pkbsl
    response_data.kbs_dleag = swap.kbsl_dleag
    if for_ed25519:
        response_data.kbv = swap.vkbvl
    response_data.lock_tx_a_spend_vout = lock_spend_tx_vout
    response_data.lock_tx_a_refund_sig_l = swap.al_lock_refund_tx_sig
    return response_data


def send_swap_setup(
    swap_client, glue_server, swap_request, offer, accept, swap, response_data
) -> None:
    response_data.protocol_version = glue_server.clientProtocolVersion(
        swap_request.client_pkh
    )
    response_data.swap_request_id = swap_request.request_id
    response_data.coin_type_from = swap.coin_from
    response_data.coin_type_to = swap.coin_to
    response_data.amount_from = swap.amount_from
    response_data.amount_to = swap.amount_to
    response_data.lock_type = swap.lock_type
    response_data.lock_time_1 = swap.lock_time_1
    response_data.lock_time_2 = swap.lock_time_2
    response_data.lock_tx_a = swap.a_lock_tx
    response_data.lock_tx_a_refund = swap.a_lock_refund_tx
    response_data.lock_tx_a_refund_spend = swap.a_lock_refund_spend_tx
    response_data.fee_rate_from = swap.fee_rate_from
    response_data.fee_rate_to = swap.fee_rate_to
    response_data.expire_at = swap.expire_at
    response_data.offer_id = offer.offer_id
    glue_server.signSwapSetup(response_data)

    payload = bytes((MessageTypes.GLUE_SWAP_SETUP,)) + response_data.to_bytes()
    smsg = glue_server.encryptToClient(
        swap_request.client_pkh, payload, smsg_ttl=glue_server.ttlUntil(swap.expire_at)
    )
    smsg_id: bytes = smsgGetID(smsg)
    swap_id: bytes = payloadId(MessageTypes.GLUE_SWAP_SETUP, smsg_id, payload[1:])
    swap.bid_id = swap_id
    # The block scan for lock tx a starts above this, so it is read before the node can send it
    swap.chain_a_height_start = swap_client.ci(swap.coin_from).getChainHeight()
    glue_server.log.info(
        f"Sending swap setup: {glue_server.log.id(swap_id)} for request: {glue_server.log.id(swap_request.request_id)}"
    )
    record_accept(swap_client, offer, accept)
    offer.swap_id = swap_id
    cursor = swap_client.openDB()
    try:
        if accept_inputs_taken(swap_client, cursor, swap_request, offer, accept):
            raise AcceptRefused(
                "its inputs back another accept of its request",
                RejectCodes.INPUTS_IN_USE,
            )
        swap_client.add(swap, cursor)
        cursor.execute(
            "UPDATE addresspool SET bid_id = :swap_id"
            " WHERE bid_id = :request_id AND tx_type IN (:a_lock, :a_lock_refund)",
            {
                "swap_id": swap_id,
                "request_id": swap_request.request_id,
                "a_lock": int(TxTypes.XMR_SWAP_A_LOCK),
                "a_lock_refund": int(TxTypes.XMR_SWAP_A_LOCK_REFUND),
            },
        )
        swap_client.add(offer, cursor, upsert=True)
        glue_server.advanceFeeTurn(offer, cursor)
        glue_server.cacheClientMessage(
            cursor,
            swap_request.client_pkh,
            smsg_id,
            MessageTypes.GLUE_SWAP_SETUP,
            smsg,
            swap.expire_at,
        )
        swap_client.addMessageLink(
            Concepts.BID, swap_id, MessageTypes.GLUE_SWAP_SETUP, smsg_id, cursor=cursor
        )
    finally:
        swap_client.closeDB(cursor)


def bridge_swap_sign_leader(
    swap_client,
    glue_server,
    swap_sign,
    client,
    cursor,
    swap_bridge,
    bid,
    xmr_swap,
    offer,
    received=None,
):
    if len(swap_sign.lock_tx_a_refund_sig_f) or len(
        swap_sign.lock_tx_a_refund_spend_otves_f
    ):
        raise ValueError("SwapSign message has wrong fields set")
    if bid.state != BidStates.BID_RECEIVED:
        glue_server.sendAck(client, swap_sign.swap_id)
        return

    ci_from = swap_client.ci(offer.coin_to)
    v = ci_from.verifyTxSig(
        xmr_swap.a_lock_refund_tx,
        swap_sign.lock_tx_a_refund_sig_l,
        xmr_swap.pkal,
        0,
        xmr_swap.a_lock_tx_script,
        ci_from.getLockTxSwapOutputValue(bid, xmr_swap),
    )
    ensure(v, "Invalid coin A lock refund tx leader sig")
    xmr_swap.al_lock_refund_tx_sig = swap_sign.lock_tx_a_refund_sig_l
    pk_proven = ci_from.verifyKeyProof(
        swap_sign.kal_sig, "proof key owned for swap", bid.bid_id
    )
    ensure(pk_proven == xmr_swap.pkal, "kal proof pubkey mismatch")
    xmr_swap.kal_sig = swap_sign.kal_sig
    ci_to = swap_client.ci(offer.coin_from)
    if ci_to.curve_type() == Curves.secp256k1:
        pk_proven = ci_to.verifyKeyProof(
            swap_sign.kbsl_dleag, "proof kbsl owned for swap", bid.bid_id
        )
        ensure(pk_proven == xmr_swap.pkbsl, "kbsl proof pubkey mismatch")
        xmr_swap.kbsl_dleag = swap_sign.kbsl_dleag

    swap_client.sendXmrBidAccept(
        bid, xmr_swap, offer, True, swap_client.ci(offer.coin_from), cursor
    )
    swap_bridge.setState(SwapBridgeStates.SIGNED, swap_client.getTime())
    swap_client.updateDB(
        swap_bridge, cursor, ["bid_id"], ["state", "state_time", "states"]
    )
    keep_received(swap_client, cursor, swap_sign.swap_id, "sign_received", received)
    glue_server.sendAck(client, swap_sign.swap_id)


def bridge_swap_sign(
    swap_client,
    glue_server,
    message_id,
    swap_sign,
    client,
    cursor,
    swap_bridge,
    received=None,
):
    bid, xmr_swap = swap_client.getXmrBid(swap_bridge.bid_id, cursor)
    ensure(bid and xmr_swap, f"Bid not found: {swap_client.log.id(swap_bridge.bid_id)}")
    offer, xmr_offer = swap_client.getXmrOffer(swap_bridge.offer_id, cursor)
    ensure(
        offer and xmr_offer,
        f"Adaptor-sig offer not found: {swap_client.log.id(swap_bridge.offer_id)}",
    )
    if swap_client.is_reverse_ads_bid(offer.coin_from, offer.coin_to):
        return bridge_swap_sign_leader(
            swap_client,
            glue_server,
            swap_sign,
            client,
            cursor,
            swap_bridge,
            bid,
            xmr_swap,
            offer,
            received,
        )

    if len(swap_sign.lock_tx_a_refund_sig_l):
        # glue_server.setSwapError()
        raise ValueError("SwapSign message has wrong fields set")

    ci_from = swap_client.ci(offer.coin_from)
    prevout_amount: int = bid.amount

    xmr_swap.af_lock_refund_tx_sig = swap_sign.lock_tx_a_refund_sig_f
    v = ci_from.verifyTxSig(
        xmr_swap.a_lock_refund_tx,
        xmr_swap.af_lock_refund_tx_sig,
        xmr_swap.pkaf,
        0,
        xmr_swap.a_lock_tx_script,
        prevout_amount,
    )
    ensure(v, "Invalid coin A lock refund tx follower sig")

    xmr_swap.af_lock_refund_spend_tx_esig = swap_sign.lock_tx_a_refund_spend_otves_f

    prevout_amount: int = ci_from.getLockRefundTxSwapOutputValue(bid, xmr_swap)
    v = ci_from.verifyTxOtVES(
        xmr_swap.a_lock_refund_spend_tx,
        xmr_swap.af_lock_refund_spend_tx_esig,
        xmr_swap.pkaf,
        xmr_swap.pkasl,
        0,
        xmr_swap.a_lock_refund_tx_script,
        prevout_amount,
    )
    ensure(v, "verifyTxOtVES failed for chain a lock tx leader esig")

    swap_client.updateDB(
        xmr_swap,
        cursor,
        [
            "bid_id",
        ],
        ["af_lock_refund_tx_sig", "af_lock_refund_spend_tx_esig"],
    )

    msg_buf = XmrBidLockTxSigsMessage(
        bid_msg_id=swap_bridge.bid_id,
        af_lock_refund_spend_tx_esig=swap_sign.lock_tx_a_refund_spend_otves_f,
        af_lock_refund_tx_sig=xmr_swap.af_lock_refund_tx_sig,
    )
    msg_bytes = msg_buf.to_bytes()
    payload_hex = (
        str.format("{:02x}", BSXMessageTypes.XMR_BID_TXN_SIGS_FL) + msg_bytes.hex()
    )

    msg_valid: int = swap_client.getActiveBidMsgValidTime()
    addr_send_from: str = bid.bid_addr
    addr_send_to: str = offer.addr_from
    coin_a_lock_tx_sigs_l_msg_id = swap_client.sendMessage(
        addr_send_from,
        addr_send_to,
        payload_hex,
        msg_valid,
        cursor,
        message_nets=bid.message_nets,
        header_signed=swap_client.headerSignedForPeers(offer, bid),
    )
    glue_server.log.info(
        f"Sent XMR_BID_TXN_SIGS_FL {swap_client.logIDM(coin_a_lock_tx_sigs_l_msg_id)} for bid {swap_client.log.id(swap_bridge.bid_id)}."
    )
    swap_bridge.setState(SwapBridgeStates.SIGNED, swap_client.getTime())
    swap_client.updateDB(
        swap_bridge, cursor, ["bid_id"], ["state", "state_time", "states"]
    )
    keep_received(swap_client, cursor, swap_sign.swap_id, "sign_received", received)
    glue_server.sendAck(client, swap_sign.swap_id)


def release_accept(swap_client, glue_server, cursor, swap_id: bytes) -> bool:
    offer = swap_client.queryOne(GlueOffer, cursor, {"swap_id": swap_id})
    if offer is None or offer.accepted_at is None:
        return False
    swap = swap_client.queryOne(GlueSwapOffer, cursor, {"bid_id": swap_id})
    swap_bridge = swap_client.queryOne(GlueSwapBridge, cursor, {"swap_id": swap_id})
    if (swap is not None and swap.in_progress) or (
        swap_bridge is not None
        and swap_bridge.state in (SwapBridgeStates.SIGNED, SwapBridgeStates.ENDED)
    ):
        glue_server.log.info(
            f"Kept the accept of offer {glue_server.log.id(offer.offer_id)}, its swap is already signed"
        )
        return False
    offer.accepted_at = None
    swap_client.updateDB(offer, cursor, ["offer_id"], ["accepted_at"])
    glue_server.log.info(
        f"Released the accept of offer {glue_server.log.id(offer.offer_id)}, the node refused its swap setup"
    )
    glue_server.onSwapSetupRefused(cursor, offer)
    if swap is not None and swap.was_received:
        swap_client.ci(swap.coin_from).unlockInputs(swap.a_lock_tx)
        swap.setState(BidStates.BID_ABANDONED, swap_client.getTime())
        swap_client.add(swap, cursor, upsert=True)
    return True


def process_ack(swap_client, glue_server, message_id, ack_msg, client):
    glue_server.log.debug("process_ack")

    liteclient = client["liteclient"]
    cursor = swap_client.openDB()
    try:
        cached_msg = swap_client.queryOne(
            GlueCachedMessage,
            cursor,
            {
                "active_ind": 1,
                "swap_id": ack_msg.message_id,
            },
        )
        if cached_msg is None:
            glue_server.log.debug(
                f"Ack for unknown message: {glue_server.log.id(ack_msg.message_id)}"
            )
            return
        # The ack must come from the client the message was sent to
        if cached_msg.client_pkh != liteclient.client_pkh:
            glue_server.misbehaving(client, 100, "Ack for another client's message")
            return
        glue_server.log.info(
            f"Ack received for message: {glue_server.log.id(ack_msg.message_id)} {ack_msg.code}"
        )

        if ack_msg.code == AckCodes.ERROR:
            glue_server.log.warning(f"Ack error: {ack_msg.error_code}")
        if ack_msg.code == AckCodes.ERROR and cached_msg.msg_type == int(
            MessageTypes.GLUE_SWAP_SETUP
        ):
            link = swap_client.queryOne(
                MessageLink,
                cursor,
                {
                    "linked_type": int(Concepts.BID),
                    "msg_type": int(MessageTypes.GLUE_SWAP_SETUP),
                    "msg_id": cached_msg.swap_id,
                },
            )
            if link is not None:
                swap_id: bytes = link.linked_id
                swap_bridge = swap_client.queryOne(
                    GlueSwapBridge, cursor, {"swap_id": swap_id}
                )
                if release_accept(swap_client, glue_server, cursor, swap_id) and (
                    swap_bridge is not None
                ):
                    swap_bridge.setState(
                        SwapBridgeStates.OFFER_REJECTED, swap_client.getTime()
                    )
                    swap_client.updateDB(
                        swap_bridge,
                        cursor,
                        ["bid_id"],
                        ["state", "state_time", "states"],
                    )

        cached_msg.active_ind = 2
        swap_client.updateDB(cached_msg, cursor, ["record_id"])
    finally:
        swap_client.closeDB(cursor)


def process_swap_sign(
    swap_client, glue_server, message_id, swap_sign, client, received=None
):
    refusal: int | None = None
    swap_bridge = None
    was_active: bool = swap_sign.swap_id in glue_server.swaps_in_progress
    commit: bool = True
    cursor = swap_client.openDB()
    try:
        offer = swap_client.queryOne(GlueOffer, cursor, {"swap_id": swap_sign.swap_id})
        if offer is None or offer.accepted_at is None:
            raise ValueError(
                f"Swap {glue_server.log.id(swap_sign.swap_id)} answers no accepted offer"
            )
        if offer.client_pkh != client["liteclient"].client_pkh:
            raise ClientFault(
                f"Swap {glue_server.log.id(swap_sign.swap_id)} is another client's"
            )
        swap_bridge = swap_client.queryOne(
            GlueSwapBridge, cursor, {"swap_id": swap_sign.swap_id}
        )
        if swap_bridge:
            return bridge_swap_sign(
                swap_client,
                glue_server,
                message_id,
                swap_sign,
                client,
                cursor,
                swap_bridge,
                received,
            )
        swap = swap_client.queryOne(
            GlueSwapOffer, cursor, {"bid_id": swap_sign.swap_id}
        )
        if swap is None:
            raise ValueError(f"Unknown swap_id {swap_sign.swap_id.hex()}")
        if swap.state == BidStates.BID_ABANDONED:
            refusal = RejectCodes.OFFER_EXPIRED
        elif swap.in_progress:
            glue_server.log.info(
                f"Swap {glue_server.log.id(swap_sign.swap_id)} is already signed"
            )
        elif swap.expire_at <= swap_client.getTime():
            refusal = RejectCodes.OFFER_EXPIRED
        else:
            if swap.was_received:
                lead_swap_sign(swap_client, swap, swap_sign)
            else:
                follow_swap_sign(swap_client, swap, swap_sign)
            ci_from = swap_client.ci(swap.coin_from)
            # Read before any write: a failed call must leave nothing for a resend to trip on
            chain_b_height_start: int = swap_client.ci(swap.coin_to).getChainHeight()

            swap_client.add(
                SwapTx(
                    bid_id=swap_sign.swap_id,
                    tx_type=TxTypes.XMR_SWAP_A_LOCK,
                    txid=swap.a_lock_tx_id,
                    vout=swap.a_lock_tx_vout,
                ),
                cursor,
            )
            swap.chain_b_height_start = chain_b_height_start

            glue_server.log.debug(
                f"Watching for lock txn {swap_client.logIDT(swap.a_lock_tx_id)} on the {ci_from.coin_name()} chain for swap {swap_client.log.id(swap_sign.swap_id)}."
            )

            glue_server.activateSwap(cursor, swap)
            swap.sign_received = received
            swap_client.add(swap, cursor, upsert=True)
            if swap.was_received:
                swap_client.createActionInSession(
                    0, ActionTypes.SEND_GS_SWAP_LOCK_TX_A, swap.bid_id, cursor
                )
    except Exception:
        # A bridged sign may already have sent basicswap's messages, so its writes stay
        if swap_bridge is None:
            commit = False
            if not was_active:
                glue_server.swaps_in_progress.pop(swap_sign.swap_id, None)
        raise
    finally:
        swap_client.closeDB(cursor, commit=commit)

    if refusal is not None:
        glue_server.log.info(
            f"Refused the SwapSign of swap {glue_server.log.id(swap_sign.swap_id)}: {rejectName(refusal)}"
        )
        glue_server.sendAck(client, swap_sign.swap_id, AckCodes.REJECTED, refusal)
        return
    glue_server.watchLockTxB(swap)
    # The node stops resending on this ack
    glue_server.sendAck(client, swap_sign.swap_id)


def follow_swap_sign(swap_client, swap, swap_sign) -> None:
    if len(swap_sign.lock_tx_a_refund_spend_otves_f) or len(
        swap_sign.lock_tx_a_refund_sig_f
    ):
        raise ValueError("SwapSign message has wrong fields set")
    ci_from = swap_client.ci(swap.coin_from)
    swap.al_lock_refund_tx_sig = swap_sign.lock_tx_a_refund_sig_l
    v = ci_from.verifyTxSig(
        swap.a_lock_refund_tx,
        swap.al_lock_refund_tx_sig,
        swap.pkal,
        0,
        swap.a_lock_tx_script,
        swap.amount_from,
    )
    ensure(v, "Invalid coin A lock refund tx leader sig")


def lead_swap_sign(swap_client, swap, swap_sign) -> None:
    if len(swap_sign.lock_tx_a_refund_sig_l):
        raise ValueError("SwapSign message has wrong fields set")
    ci_from = swap_client.ci(swap.coin_from)
    swap.af_lock_refund_tx_sig = swap_sign.lock_tx_a_refund_sig_f
    swap.af_lock_refund_spend_tx_esig = swap_sign.lock_tx_a_refund_spend_otves_f
    v = ci_from.verifyTxSig(
        swap.a_lock_refund_tx,
        swap.af_lock_refund_tx_sig,
        swap.pkaf,
        0,
        swap.a_lock_tx_script,
        swap.amount_from,
    )
    ensure(v, "Invalid coin A lock refund tx follower sig")
    v = ci_from.verifyTxOtVES(
        swap.a_lock_refund_spend_tx,
        swap.af_lock_refund_spend_tx_esig,
        swap.pkaf,
        swap.pkasl,
        0,
        swap.a_lock_refund_tx_script,
        swap.a_swap_refund_value,
    )
    ensure(v, "Invalid coin A lock refund spend tx follower esig")


def process_header_root_request(swap_client, glue_server, message_id, request, client):

    if not glue_server.header_merkle_ready.is_set():
        glue_server.log.info(
            f"Header root request for coin {request.coin_id} dropped, cache not built yet"
        )
        return
    liteclient = client["liteclient"]
    ci = swap_client.ci(request.coin_id)
    best_height: int = ci.getBlockHeader(ci.getBestBlockHash())["height"]
    if request.height < 0 or request.height > best_height - CHAIN_ANCHOR_OFFSET:
        glue_server.misbehaving(client, 10, "Bad header root height")
        return
    if request.height < best_height - CHAIN_ANCHOR_OFFSET - HEADER_ROOT_MAX_AGE:
        glue_server.log.info(
            f"Header root request at height {request.height} is too old, dropped"
        )
        return

    response = HeaderRoot(init_all=False)
    response.coin_id = request.coin_id
    response.height = request.height
    response.stake_modifier = ci.getStakeModifier(request.height)
    response.frontier = b"".join(
        glue_server.headerMerkleFrontier(ci, request.height).nodes()
    )
    response.parent_time = (
        ci.getBlockHeaderFromHeight(request.height - 1)["time"]
        if request.height > 0
        else 0
    )

    payload = bytes((MessageTypes.GLUE_HEADER_ROOT,)) + response.to_bytes()
    smsg = smsgEncrypt(
        glue_server.server_key,
        liteclient.client_pubkey,
        payload,
        difficulty_target=0x2100FFFF,
        smsg_version=SMSG_VERSION_BOUND,
    )
    client["handler"].send_bytes(smsg)


def process_offers_estimate_request(
    swap_client, glue_server, message_id, request, client
):
    reject_code: int = glue_server.requestRejectCode(client)
    if reject_code:
        glue_server.sendAck(client, message_id, AckCodes.REJECTED, reject_code)
        return
    at: int = swap_client.getTime() + request.wait_seconds
    swap_request = GlueSwapRequest(
        request_id=message_id,
        expire_at=at + glue_server.swap_request_max_valid_seconds,
        client_pkh=client["liteclient"].client_pkh,
        client=client["liteclient"].client,
        coin_from=request.coin_type_from,
        coin_to=request.coin_type_to,
        amount_from=request.amount_from,
        min_amount_to=request.min_amount_to,
        spend_all=request.spend_all != 0,
    )
    estimate = glue_server.estimateOffers(swap_request, client, at)
    estimate.message_id = message_id
    glue_server.log.info(
        f"Offers estimate {glue_server.log.id(message_id)}"
        f" {chainparams[swap_request.coin_from]['ticker']} to"
        f" {chainparams[swap_request.coin_to]['ticker']}: "
        f"{estimate.num_private} private, {estimate.num_providers} providers, "
        f"{estimate.num_bridged} bridged ({estimate.num_below_minimum} below the minimum)"
    )
    if client.get("departed"):
        return
    payload = bytes((MessageTypes.GLUE_OFFERS_ESTIMATE,)) + estimate.to_bytes()
    client["handler"].send_bytes(
        glue_server.encryptToClient(client["liteclient"].client_pkh, payload)
    )


def process_swap_recovery_request(
    swap_client, glue_server, message_id, request, client
):
    glue_server.answerSwapRecovery(client)


def process_swap_ended(swap_client, glue_server, message_id, swap_ended, client):
    liteclient = client["liteclient"]
    swap_id: bytes = swap_ended.swap_id
    cursor = swap_client.openDB()
    try:
        swap_bridge = swap_client.queryOne(GlueSwapBridge, cursor, {"swap_id": swap_id})
        if swap_bridge is not None:
            swap_request = swap_client.queryOne(
                GlueSwapRequest, cursor, {"request_id": swap_bridge.request_id}
            )
            if (
                swap_request is not None
                and swap_request.client_pkh != liteclient.client_pkh
            ):
                raise ClientFault(
                    f"Swap for another client: {glue_server.log.id(swap_id)}"
                )
            glue_server.log.info(
                f"Bridged swap {glue_server.log.id(swap_id)} ended on the app in state {swap_ended.state}"
            )
            columns = []
            if swap_bridge.state != SwapBridgeStates.ENDED:
                swap_bridge.setState(SwapBridgeStates.ENDED, swap_client.getTime())
                columns += ["state", "state_time", "states"]
            if swap_bridge.app_end_state != swap_ended.state:
                swap_bridge.app_end_state = swap_ended.state
                columns.append("app_end_state")
            if columns:
                swap_client.updateDB(swap_bridge, cursor, ["bid_id"], columns)
            try:
                glue_server.recordBridgedFeeLock(swap_id, cursor)
            except Exception as e:
                glue_server.log.warning(
                    f"Swap {glue_server.log.id(swap_id)} - fee lock tx not recorded: {e}"
                )
        else:
            swap = swap_client.queryOne(GlueSwapOffer, cursor, {"bid_id": swap_id})
            if swap is not None:
                swap_request = swap_client.queryOne(
                    GlueSwapRequest, cursor, {"request_id": swap.request_id}
                )
                if (
                    swap_request is not None
                    and swap_request.client_pkh != liteclient.client_pkh
                ):
                    raise ClientFault(
                        f"Swap for another client: {glue_server.log.id(swap_id)}"
                    )
                glue_server.log.info(
                    f"Swap {glue_server.log.id(swap_id)} ended on the app in state {swap_ended.state}"
                )
                abandon: bool = bool(swap.in_progress) and glue_server.lockedNothing(
                    swap, cursor
                )
                if swap.app_ended_at is None:
                    swap.app_ended_at = swap_client.getTime()
                    swap_client.updateDB(swap, cursor, ["bid_id"], ["app_ended_at"])
                if abandon:
                    glue_server.abandonSwap(swap, cursor)
    finally:
        swap_client.closeDB(cursor)
    glue_server.sendAck(client, swap_id)


def process_request_revoke(swap_client, glue_server, message_id, revoke, client):

    liteclient = client["liteclient"]
    request_id: bytes = revoke.request_id

    cursor = swap_client.openDB()
    try:
        swap_request = swap_client.queryOne(
            GlueSwapRequest, cursor, {"request_id": request_id}
        )
        if swap_request is None:
            # Already pruned or never held: nothing to withdraw.
            return
        if swap_request.client_pkh != liteclient.client_pkh:
            raise ClientFault(
                f"Request for another client: {glue_server.log.id(request_id)}"
            )
        if swap_request.state == SwapRequestStates.RECEIVED:
            glue_server.revokeRequest(swap_request, cursor)
    finally:
        swap_client.closeDB(cursor)


def accept_refusal(swap_client, swap_request, offer, accept) -> str | None:
    ci_from = swap_client.ci(swap_request.coin_from)
    try:
        outpoints = parse_request_utxos(ci_from, accept.utxos)
    except ValueError as e:
        return f"Malformed accept utxos: {e}"
    if not {outpoint_key(prevout) for prevout in outpoints} <= request_outpoints(
        swap_client, swap_request.request_id
    ):
        return "Accept utxos outside the request"

    ci_b = swap_client.ci(offer.coin_to)
    leads: bool = offer.coin_from == swap_request.coin_from
    bridged: bool = offer.kind == OfferKinds.BRIDGED
    proof: str = "proof kbsl owned for swap" if leads else "proof kbsf owned for swap"
    if ci_b.curve_type() == Curves.ed25519:
        if len(accept.kbv) != 32 or not ci_b.verifyKey(accept.kbv):
            return "Accept kbv invalid"
        if not ci_b.verifyPubkey(accept.pubkey_b):
            return "Accept pubkey_b is not a chain b point"
        msg32: bytes | None = None if bridged else dleag_msg32(proof, offer.offer_id)
        if len(accept.kbs_dleag) != ci_b.lengthDLEAG() or not ci_b.verifyDLEAG(
            accept.kbs_dleag, msg32
        ):
            return "Accept dleag invalid"
        if accept.kbs_dleag[33:65] != accept.pubkey_b:
            return "Accept dleag is not the chain b key's"
        return None
    if len(accept.kbv) > 0:
        return "Accept kbv on an unblinded chain b"
    if bridged and leads:
        # bound to the bsx bid, made after this accept: it comes with SwapSign
        return None
    context: bytes = offer.bsx_offer_id if bridged else offer.offer_id
    try:
        signer: bytes = ci_b.verifyKeyProof(accept.kbs_dleag, proof, context)
    except Exception as e:
        return f"Accept dleag unreadable: {e}"
    if signer != accept.pubkey_b:
        return "Accept dleag is not the chain b key's"
    return None


def accept_inputs_taken(swap_client, cursor, swap_request, offer, accept) -> bool:
    """Whether another accept of the request holds an input this one names. An ed25519
    coin's accepts name none: the request's key images back every one of them."""
    others = [
        row
        for row in swap_client.query(
            GlueOffer,
            cursor,
            {"request_id": offer.request_id},
            query_suffix=" AND accepted_at IS NOT NULL",
        )
        if row.offer_id != offer.offer_id
    ]
    if not others:
        return False
    ci_from = swap_client.ci(swap_request.coin_from)
    if ci_from.curve_type() == Curves.ed25519:
        return True
    try:
        named = {outpoint_key(p) for p in parse_request_utxos(ci_from, accept.utxos)}
    except ValueError:
        return False
    for row in others:
        try:
            held = {outpoint_key(p) for p in parse_request_utxos(ci_from, row.utxos)}
        except ValueError:
            return True
        if not named.isdisjoint(held):
            return True
    return False


def process_accept(
    swap_client,
    glue_server,
    offer_id: bytes,
    kind: OfferKinds,
    accept,
    client,
    received: bytes | None,
) -> None:
    liteclient = client["liteclient"]
    now: int = swap_client.getTime()

    cursor = swap_client.openDB()
    try:
        offer = swap_client.queryOne(
            GlueOffer, cursor, {"offer_id": offer_id, "kind": int(kind)}
        )
        if offer is None:
            raise ValueError(
                f"Unknown {kind.name.lower()} offer: {glue_server.log.id(offer_id)}"
            )
        if offer.client_pkh != liteclient.client_pkh:
            raise ClientFault(
                f"Offer for another client: {glue_server.log.id(offer_id)}"
            )
        swap_request = swap_client.queryOne(
            GlueSwapRequest, cursor, {"request_id": offer.request_id}
        )
        inputs_taken: bool = swap_request is not None and accept_inputs_taken(
            swap_client, cursor, swap_request, offer, accept
        )
    finally:
        swap_client.closeDB(cursor, commit=False)

    # The node resends until acked, so a repeat is acked again, not acted on twice
    if offer.accepted_at is not None:
        glue_server.log.info(f"Offer already accepted: {glue_server.log.id(offer_id)}")
        glue_server.sendAck(client, offer_id)
        return

    if offer.expire_at <= now:
        glue_server.log.info(f"Accepted offer expired: {glue_server.log.id(offer_id)}")
        glue_server.sendAck(
            client, offer_id, AckCodes.REJECTED, RejectCodes.OFFER_EXPIRED
        )
        return
    if swap_request is None or swap_request.state != SwapRequestStates.RECEIVED:
        glue_server.log.info(
            f"Offer {glue_server.log.id(offer_id)} refused, its request has ended"
        )
        glue_server.sendAck(
            client, offer_id, AckCodes.REJECTED, RejectCodes.REQUEST_ENDED
        )
        return
    if inputs_taken:
        glue_server.log.info(
            f"Offer {glue_server.log.id(offer_id)} refused, its inputs back another accept of its request"
        )
        glue_server.sendAck(
            client, offer_id, AckCodes.REJECTED, RejectCodes.INPUTS_IN_USE
        )
        return

    refusal = accept_refusal(swap_client, swap_request, offer, accept)
    if refusal is not None:
        glue_server.misbehaving(client, 10, refusal)
        glue_server.sendAck(
            client, offer_id, AckCodes.REJECTED, RejectCodes.ACCEPT_INVALID
        )
        return
    reject_code: int = glue_server.acceptRejectCode(client, swap_request, accept)
    if reject_code:
        glue_server.sendAck(client, offer_id, AckCodes.REJECTED, reject_code)
        return

    if not glue_server.checkRequestUtxos(swap_request):
        glue_server.log.info(
            f"Offer {glue_server.log.id(offer_id)} refused, its request's inputs are gone"
        )
        glue_server.sendAck(
            client, offer_id, AckCodes.REJECTED, RejectCodes.INPUTS_SPENT
        )
        return

    offer.accept_received = received
    try:
        if kind == OfferKinds.PRIVATE:
            glue_server.pushPrivateSetup(swap_request, offer, accept, client)
        else:
            glue_server.bridgeOffer(offer, accept)
    except Exception as e:
        # Acked, so the node releases the offer rather than resending to its cap
        glue_server.log.warning(
            f"Accept of offer {glue_server.log.id(offer_id)} failed: {e}"
        )
        glue_server.sendAck(
            client,
            offer_id,
            AckCodes.REJECTED,
            (
                e.reject_code
                if isinstance(e, AcceptRefused)
                else RejectCodes.SETUP_FAILED
            ),
        )
        return

    glue_server.sendAck(client, offer_id)


def process_private_accept(
    swap_client, glue_server, message_id, private_accept, client, received=None
):
    process_accept(
        swap_client,
        glue_server,
        private_accept.private_offer_id,
        OfferKinds.PRIVATE,
        private_accept,
        client,
        received,
    )


def process_bridge_accept(
    swap_client, glue_server, message_id, bridge_accept, client, received=None
):
    process_accept(
        swap_client,
        glue_server,
        bridge_accept.bridged_offer_id,
        OfferKinds.BRIDGED,
        bridge_accept,
        client,
        received,
    )


def had_state(packed_states: bytes | None, state: int) -> bool:
    if not packed_states:
        return False
    return any(
        struct.unpack_from("<i", packed_states, i * 12)[0] == state
        for i in range(len(packed_states) // 12)
    )


def lock_spend_refusal(
    swap_client,
    ci_from,
    swap,
    min_margin: int | None = None,
    unknown_time_ok: bool = False,
) -> str | None:
    try:
        refund_info = ci_from.getTxOutInfo(swap.a_lock_refund_tx_id, 0)
    except Exception as e:
        raise TemporaryError(f"Chain A lock refund tx unreadable: {e}")
    if refund_info is not None:
        return "Chain A lock refund tx already exists"
    try:
        lock_info = ci_from.getTxOutInfo(
            swap.a_lock_tx_id, swap.a_lock_tx_vout, include_mempool=True
        )
    except Exception as e:
        raise TemporaryError(f"Chain A lock tx unreadable: {e}")
    if lock_info is None:
        raise TemporaryError("Chain A lock tx spent or unconfirmed.")
    # Block count locks are regtest only and have no comparable margin
    if swap.lock_type != TxLockTypes.SEQUENCE_LOCK_TIME:
        return None
    margin: int = (
        swap_client._sc_lock_spend_min_margin if min_margin is None else min_margin
    )
    lock_remaining = ci_from.csvLockRemaining(
        swap.lock_type,
        ci_from.getExpectedSequence(swap.lock_type, swap.lock_time_1),
        lock_info["block_height"],
        lock_info["block_time"],
    )
    if lock_remaining is None:
        if unknown_time_ok:
            return None
        raise TemporaryError("Can't determine the coin a lock refund timelock.")
    if lock_remaining < margin:
        return f"refund timelock too close: {lock_remaining} < {margin}"
    return None


def bridge_swap_release(
    swap_client, glue_server, swap_release, cursor, swap_bridge, received=None
):
    bid, xmr_swap = swap_client.getXmrBid(swap_bridge.bid_id, cursor)
    ensure(bid and xmr_swap, f"Bid not found: {swap_client.log.id(swap_bridge.bid_id)}")
    offer, xmr_offer = swap_client.getXmrOffer(swap_bridge.offer_id, cursor)
    ensure(
        offer and xmr_offer,
        f"Adaptor-sig offer not found: {swap_client.log.id(swap_bridge.offer_id)}",
    )
    ensure(
        swap_client.is_reverse_ads_bid(offer.coin_from, offer.coin_to),
        "SwapRelease for a swap the app follows",
    )
    if bid.state == BidStates.XMR_SWAP_LOCK_RELEASED:
        return
    ensure(
        bid.state == BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_SPEND_TX,
        f"Bid {swap_client.log.id(bid.bid_id)} can't be released in state {bid.state}",
    )
    swap_request = swap_client.queryOne(
        GlueSwapRequest, cursor, {"request_id": swap_bridge.request_id}
    )
    ensure(
        swap_request,
        f"Swap request not found: {swap_client.log.id(swap_bridge.request_id)}",
    )

    ci_from = swap_client.ci(offer.coin_to)
    v = ci_from.verifyTxOtVES(
        xmr_swap.a_lock_spend_tx,
        swap_release.lock_tx_a_spend_otves_l,
        xmr_swap.pkal,
        xmr_swap.pkasf,
        0,
        xmr_swap.a_lock_tx_script,
        ci_from.getLockTxSwapOutputValue(bid, xmr_swap),
    )
    ensure(v, "verifyTxOtVES failed for chain a lock tx leader esig")
    xmr_swap.al_lock_spend_tx_esig = swap_release.lock_tx_a_spend_otves_l
    swap = swap_client.queryOne(GlueSwapOffer, cursor, {"bid_id": swap_bridge.swap_id})
    if swap is not None:
        glue_server.recordBridgedLockTxA(swap, xmr_swap, cursor)

    msg_buf = XmrBidLockReleaseMessage(
        bid_msg_id=bid.bid_id, al_lock_spend_tx_esig=xmr_swap.al_lock_spend_tx_esig
    )
    payload_hex = (
        str.format("{:02x}", BSXMessageTypes.XMR_BID_LOCK_RELEASE_LF)
        + msg_buf.to_bytes().hex()
    )
    release_msg_id = swap_client.sendMessage(
        bid.bid_addr,
        offer.addr_from,
        payload_hex,
        swap_client.getActiveBidMsgValidTime(),
        cursor,
        message_nets=bid.message_nets,
        header_signed=swap_client.headerSignedForPeers(offer, bid),
    )
    swap_client.addMessageLink(
        Concepts.BID,
        bid.bid_id,
        BSXMessageTypes.XMR_BID_LOCK_RELEASE_LF,
        release_msg_id,
        cursor=cursor,
    )
    bid.setState(BidStates.XMR_SWAP_LOCK_RELEASED)
    swap_client.saveBidInSession(
        bid.bid_id, bid, cursor, xmr_swap=xmr_swap, notify=False
    )
    keep_received(
        swap_client, cursor, swap_release.swap_id, "release_received", received
    )
    glue_server.incrementClientCounter(
        swap_request.client_pkh, "num_successful_swaps", cursor
    )
    glue_server.log.info(
        f"Sent XMR_BID_LOCK_RELEASE_LF {swap_client.logIDM(release_msg_id)} for bid {swap_client.log.id(bid.bid_id)}."
    )


def process_swap_release(
    swap_client, glue_server, message_id, swap_release, client, received=None
):
    glue_server.log.debug(f"process_swap_release {swap_release.swap_id.hex()}")

    cursor = swap_client.openDB()
    try:
        offer = swap_client.queryOne(
            GlueOffer, cursor, {"swap_id": swap_release.swap_id}
        )
        if offer is not None and offer.client_pkh != client["liteclient"].client_pkh:
            raise ClientFault(
                f"Swap {glue_server.log.id(swap_release.swap_id)} is another client's"
            )
        swap_bridge = swap_client.queryOne(
            GlueSwapBridge, cursor, {"swap_id": swap_release.swap_id}
        )
        if swap_bridge:
            return bridge_swap_release(
                swap_client, glue_server, swap_release, cursor, swap_bridge, received
            )
        swap = swap_client.queryOne(
            GlueSwapOffer, cursor, {"bid_id": swap_release.swap_id}
        )
        if swap is None:
            raise ValueError("Unknown swap_id {}".format(swap_release.swap_id.hex()))
        allowed_states = [
            BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED,
            BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED,
        ]
        if swap.state not in allowed_states:
            glue_server.log.info(
                f"Swap {glue_server.log.id(swap.bid_id)} can't be released in state {swap.state}"
            )
            return
        ci_from = swap_client.ci(swap.coin_from)

        prevout_amount: int = swap.amount_from
        swap.al_lock_spend_tx_esig = swap_release.lock_tx_a_spend_otves_l
        v = ci_from.verifyTxOtVES(
            swap.a_lock_spend_tx,
            swap.al_lock_spend_tx_esig,
            swap.pkal,
            swap.pkasf,
            0,
            swap.a_lock_tx_script,
            prevout_amount,
        )
        ensure(v, "verifyTxOtVES failed for chain a lock tx leader esig")
        swap.setState(BidStates.XMR_SWAP_LOCK_RELEASED, swap_client.getTime())
        swap.release_received = received

        swap_client.add(swap, cursor, upsert=True)
        swap_client.createActionInSession(
            0, ActionTypes.REDEEM_GS_SWAP_LOCK_TX_A, swap.bid_id, cursor
        )
    finally:
        swap_client.closeDB(cursor)


def process_block_header(swap_client, glue_server, message_id, block_header, client):
    glue_server.log.debug(
        f"process_block_header request {block_header.coin_type} {block_header.block_hash.hex()}"
    )
    ci = swap_client.ci(block_header.coin_type)
    if len(block_header.block_hash) != 32:
        raise ValueError("invalid block hash")
    header = ci.getBlockHeader(block_header.block_hash.hex())
    header_data = ci.getRawBlockHeader(block_header.block_hash.hex())

    block_header.block_height = header["height"]
    block_header.block_header = bytes.fromhex(header_data)

    payload = bytes((MessageTypes.GLUE_BLOCK_HEADER,)) + block_header.to_bytes()
    liteclient = client["liteclient"]
    smsg = smsgEncrypt(
        glue_server.server_key,
        liteclient.client_pubkey,
        payload,
        difficulty_target=0x2100FFFF,
        smsg_version=SMSG_VERSION_BOUND,
    )
    smsg_id: bytes = smsgGetID(smsg)
    glue_server.log.info(f"Sending block header: {smsg_id.hex()}")
    client["handler"].send_bytes(smsg)


def set_state(swap_client, new_state, states):
    now: int = swap_client.getTime()
    if states is None:
        states = pack_state(new_state, now)
    else:
        states += pack_state(new_state, now)


class GlueServerModes(IntEnum):
    BRIDGE = 1
    TEST = auto()
    HYBRID = auto()


class GlueServer(WebsocketServer):
    server_version = "1.1.22"
    send_queue_bytes = 8 * 1024 * 1024
    log_prefix = "GS"

    def __init__(self, host: str, port: int, swap_client, key=None, cert=None):
        super().__init__(self._ws_origin_allowed, host, port, key=key, cert=cert)
        self.swap_client = swap_client
        self.log = BSXLogAdapter(swap_client.log, self.log_prefix)
        self.log.info(f"Starting {type(self).__name__} {self.server_version}")
        self.set_fn_new_client(self.newClient)
        self.set_fn_client_left(self.clientLeft)
        self.set_fn_message_received(self.messageReceived)
        self._mode = GlueServerModes.BRIDGE
        self._debug_cases = []
        self._last_updated = 0
        self._checked_transactions_depth = 0
        self.check_transactions_seconds = 5
        # By coin: the best block each mined watched tx was last checked at
        self._watched_tx_tips: dict[int, dict[tuple, str]] = {}
        self._checked_header_merkle = 0
        self.check_header_merkle_seconds = 60
        self._last_checked_cached_msgs = 0
        self.check_cached_msgs_seconds = 10
        # Resend a cached message when it hasn't been acked for this long
        self.resend_cached_msg_seconds = 60
        self._last_sent_prices = 0
        self.send_prices_seconds = 60
        self._last_sampled_prices = 0
        self.sample_prices_seconds = 60
        self._price_samples: dict[int, deque] = {}
        self._price_samples_lock = threading.Lock()
        self.pushed_offer_valid_seconds = 10 * 60
        self.release_resend_seconds = 24 * 60 * 60
        self.action_handlers = {
            ActionTypes.SEND_GS_SWAP_LOCK_TX_B: self.sendSwapCoinBLockTx,
            ActionTypes.RECOVER_GS_SWAP_LOCK_TX_B: self.recoverSwapCoinBLockTx,
            ActionTypes.SWIPE_GS_SWAP_LOCK_TX_A: self.swipeSwapCoinALockRefundTx,
            ActionTypes.SEND_GS_MERCY_TX: self.sendSwapMercyTx,
            ActionTypes.REDEEM_GS_SWAP_LOCK_TX_A: self.redeemSwapCoinALockTx,
            ActionTypes.SEND_GS_SWAP_LOCK_TX_A: self.sendSwapCoinALockTx,
            ActionTypes.SEND_GS_SWAP_RELEASE: self.sendSwapRelease,
            ActionTypes.REDEEM_GS_SWAP_LOCK_TX_B: self.redeemSwapCoinBLockTx,
            ActionTypes.REFUND_GS_SWAP_LOCK_TX_A: self.refundSwapCoinALockTx,
            ActionTypes.SPEND_GS_SWAP_LOCK_REFUND_TX: self.spendSwapCoinALockRefundTx,
            ActionTypes.WATCH_GS_MERCY_TX: self.watchSwapMercyTx,
            ActionTypes.CHECK_GS_BRIDGED_LOCK_TX_B: self.checkBridgedLockTxB,
        }
        self.swap_request_max_valid_seconds = 24 * 60 * 60
        self.max_client_queue = 100
        self.handshake_max_age_seconds = 300
        # Insertion order is expiry order, so pruning stops at the first live entry
        self._seen_handshakes: OrderedDict = OrderedDict()
        self._seen_handshakes_lock = threading.Lock()
        self.max_seen_handshakes = 100000
        self._address_misbehaviour_scores = {}
        self._lock_b_spend_watches: dict = {}
        self.max_queue_drain = 10
        self.max_request_utxos = 64
        self.ban_seconds = 60 * 60
        self._last_expired_requests = 0
        self.expire_requests_seconds = 60
        self._last_released_bridges = 0
        self.release_bridges_seconds = 60
        self._last_recorded_fee_locks = 0
        self.record_fee_locks_seconds = 5 * 60
        self._last_pruned = 0
        self.prune_seconds = 60 * 60
        self.prune_retention_seconds = 7 * 24 * 60 * 60
        # A coin is priced only while its latest rate is at most this old
        self.prices_max_age_seconds = 15 * 60
        self.prices_currency = Fiat.USD

        glue_settings = swap_client.settings.get("glue_server", {})
        self.trusted_proxies = set(glue_settings.get("trusted_proxies", []))
        self.max_connections_per_address = glue_settings.get(
            "max_connections_per_address", MAX_CONNECTIONS_PER_ADDRESS
        )
        self.address_ipv6_prefix = glue_settings.get(
            "address_ipv6_prefix", ADDRESS_IPV6_PREFIX
        )
        if (
            not isinstance(self.address_ipv6_prefix, int)
            or not 0 <= self.address_ipv6_prefix <= 128
        ):
            raise ValueError("address_ipv6_prefix must be a whole number from 0 to 128")
        self.header_merkle: dict = {}
        self.recent_leaves: dict = {}
        self.header_merkle_lock = threading.Lock()
        self.header_merkle_store_lock = threading.Lock()
        self.header_merkle_ready = threading.Event()
        self.fee_rules = parseFeeRules(
            glue_settings.get("swap_fees", {}), swap_client.ci
        )
        self.max_margin_bps = int(glue_settings.get("max_margin_bps", 0))
        if not 0 <= self.max_margin_bps <= 10000:
            raise ValueError("max_margin_bps must be between 0 and 10000")
        self.client_retention_days = int(glue_settings.get("client_retention_days", 60))
        if self.client_retention_days < 0:
            raise ValueError("client_retention_days must be at least 0")
        self.swap_retention_days = int(glue_settings.get("swap_retention_days", 30))
        if self.swap_retention_days < 0:
            raise ValueError("swap_retention_days must be at least 0")
        self.keep_swap_history = bool(glue_settings.get("keep_swap_history", False))
        self.swipe_only_with_lock_b = bool(
            glue_settings.get("swipe_only_with_lock_b", False)
        )
        self.lock_b_spend_watch_seconds = int(
            glue_settings.get("lock_b_spend_watch_seconds", 7 * 24 * 60 * 60)
        )
        if not 0 < self.lock_b_spend_watch_seconds <= self.prune_retention_seconds:
            raise ValueError(
                f"lock_b_spend_watch_seconds must be between 1 and {self.prune_retention_seconds}"
            )
        self.price_average_seconds = 60 * int(
            glue_settings.get("price_average_minutes", 30)
        )
        if self.price_average_seconds < 0:
            raise ValueError("price_average_minutes must be at least 0")
        self.max_reverse_exposure: dict[int, int] = {}
        for ticker, amount in glue_settings.get("max_reverse_exposure", {}).items():
            try:
                coin_type = getCoinIdFromTicker(ticker.upper())
                ci = swap_client.ci(coin_type)
            except Exception:
                self.log.warning(f"Reverse exposure cap for unknown coin: {ticker}")
                continue
            self.max_reverse_exposure[coin_type] = ci.make_int(amount)
        self.relay_fee_floor: set[int] = set()
        for ticker in glue_settings.get("relay_fee_floor", ["PART"]):
            try:
                self.relay_fee_floor.add(int(getCoinIdFromTicker(ticker.upper())))
            except Exception:
                self.log.warning(f"Relay fee floor for unknown coin: {ticker}")
        self.reserve_proof: bool = bool(glue_settings.get("reserve_proof", True))
        self.handshakes: OrderedDict = OrderedDict()
        self.server_settings_sent: OrderedDict = OrderedDict()
        self._coin_handshake_data: dict[int, bytes] = {}

        key_hex: str = glue_settings.get("server_key")
        if key_hex:
            self.server_key = bytes.fromhex(key_hex)
        else:
            self.server_key = swap_client.getNetworkKey(2)
        self.server_pubkey = PublicKey.from_secret(self.server_key).format()
        self.log.info(f"Server pubkey: {self.server_pubkey.hex()}")
        nostr_settings: dict = glue_settings.get("nostr", {})
        self.nostr_link = (
            NostrLink(self, nostr_settings)
            if nostr_settings.get("enabled", False)
            else None
        )

        self.swaps_in_progress = dict()
        self._swipe_tries = {}
        self.max_swipe_tries = 10

        cursor = swap_client.openDB()
        try:
            swap_client.glue_db_version = swap_client.getIntKV(
                "glue_db_version", cursor, 0
            )
        finally:
            swap_client.closeDB(cursor)

        upgradeDatabase(swap_client, swap_client.glue_db_version)
        threading.Thread(
            target=self.buildHeaderMerkleCaches, name="header_merkle", daemon=True
        ).start()

        cursor = swap_client.openDB()
        try:
            for swap in list(
                swap_client.query(GlueSwapOffer, cursor, {"in_progress": 1})
            ):
                self.log.info(f"Reactivating glue swap {self.log.id(swap.bid_id)}")
                self.activateSwap(cursor, swap)
            self.reactivateLockTxBSpendWatches(cursor)
        finally:
            swap_client.closeDB(cursor)

        # self.lite_clients = dict()

    def logD(self, log_category: int, message: str) -> None:
        if log_category not in self.swap_client._enabled_log_categories:
            return
        self.log.debug("(" + LC(log_category).name + ") " + message)

    def _ws_origin_allowed(self, headers) -> bool:
        return True

    def checkRequestUtxos(self, swap_request) -> bool:
        return True

    def answerSwapRequest(self, swap_request, client) -> None:
        if self._mode == GlueServerModes.TEST:
            self.sendPrivateOffer(
                client,
                swap_request,
                swap_request.amount_from,
                swap_request.min_amount_to,
            )
        elif self._mode == GlueServerModes.BRIDGE:
            for offer in self.networkOffersFor(swap_request):
                try:
                    self.sendNetworkOffer(offer.offer_id, swap_request.request_id)
                except Exception as e:
                    self.log.warning(
                        f"sendNetworkOffer {self.log.id(offer.offer_id)} for {self.log.id(swap_request.request_id)} failed: {e}"
                    )

    def releaseDeadBridges(self, now: int) -> None:
        """Release the app's accept of a bridged offer whose bid will not become a
        swap, and tell the app, so it can accept another offer."""
        released = []
        cursor = self.swap_client.openDB()
        try:
            for bid_id, bid_state, bid_expire_at in cursor.execute(
                "SELECT b.bid_id, bid.state, bid.expire_at FROM glue_swap_bridges b"
                " LEFT JOIN bids bid ON bid.bid_id = b.bid_id WHERE b.state = :sent_bid",
                {"sent_bid": int(SwapBridgeStates.SENT_BID)},
            ).fetchall():
                if bid_state is not None and not bridged_bid_dead(
                    bid_state, bid_expire_at, now
                ):
                    continue
                swap_bridge = self.swap_client.queryOne(
                    GlueSwapBridge, cursor, {"bid_id": bid_id}
                )
                swap_bridge.setState(SwapBridgeStates.OFFER_REJECTED, now)
                self.swap_client.updateDB(
                    swap_bridge, cursor, ["bid_id"], ["state", "state_time", "states"]
                )
                offer = self.swap_client.queryOne(GlueOffer, cursor, {"bid_id": bid_id})
                if offer is not None and offer.accepted_at is not None:
                    offer.accepted_at = None
                    self.swap_client.updateDB(
                        offer, cursor, ["offer_id"], ["accepted_at"]
                    )
                    released.append(offer)
        finally:
            self.swap_client.closeDB(cursor)
        for offer in released:
            self.log.info(
                f"Released the accept of bridged offer {self.log.id(offer.offer_id)}, its bid will not become a swap"
            )
            app = self.getClientByPkh(offer.client_pkh)
            if app is not None:
                self.sendAck(
                    app,
                    offer.offer_id,
                    AckCodes.REJECTED,
                    RejectCodes.BRIDGED_BID_FAILED,
                )

    def networkOffersFor(self, swap_request) -> list:
        """The network offers that can take the request's bid within the module's
        rate band, best rate first."""
        fits = []
        for offer in self.swap_client.listOffers(
            filters={
                "active": "active",
                "coin_from": int(swap_request.coin_to),
                "coin_to": int(swap_request.coin_from),
            }
        ):
            if offer.swap_type != SwapTypes.XMR_SWAP or offer.amount_to < 1:
                continue
            amount = bridgedBidAmount(swap_request, offer)
            if offer.amount_negotiable:
                if not (offer.min_bid_amount or 0) <= amount <= offer.amount_from:
                    continue
            elif amount != offer.amount_from:
                continue
            if amount * 10000 < swap_request.min_amount_to * (
                10000 - BRIDGED_RATE_BAND_WORSE_BPS
            ):
                continue
            fits.append((amount, offer))
        fits.sort(key=lambda fit: fit[0], reverse=True)
        return [offer for _, offer in fits[:BRIDGED_OFFERS_PER_REQUEST]]

    def estimateOffers(self, swap_request, client, at: int) -> OffersEstimate:
        """What answerSwapRequest would send for swap_request if it arrived at `at`."""
        estimate = OffersEstimate()
        if self._mode == GlueServerModes.TEST:
            estimate.num_private = 1
        elif self._mode == GlueServerModes.BRIDGE:
            offers = self.networkOffersFor(swap_request)
            estimate.num_bridged = len(offers)
            estimate.num_below_minimum = sum(
                bridgedBidAmount(swap_request, offer) < swap_request.min_amount_to
                for offer in offers
            )
        return estimate

    def buildServerSettings(self, coins_list, client: str) -> ServerSettings:
        settings = ServerSettings(init_all=False)
        settings.version = SETTINGS_VERSION_FEE_TX
        rules = rulesForCoins(rulesForClient(self.fee_rules, client), coins_list)
        settings.fee_rules = ServerSettings.packFeeRules(rules, settings.version)
        settings.max_margin_bps = self.announcedMaxMargin()
        return settings

    def announcedMaxMargin(self) -> int:
        return self.max_margin_bps

    def feeDust(self, coin: int, address: str) -> int:
        ci = self.swap_client.ci(coin)
        return ci.outputDustThreshold(ci.getDestForAddress(address))

    def feeTurnKey(self, coin_x: int, coin_y: int) -> str:
        return "glue_fee_turn_{}_{}".format(*sorted((coin_x, coin_y)))

    def offerFees(
        self,
        coin_from: int,
        coin_to: int,
        amount_from: int,
        amount_to: int,
        owners,
        client: str,
        builds_lock_a_spend: bool,
    ) -> tuple:
        """The fee outputs an offer to the client states, and the key of the
        collapse turn they used.

        Raises FeeRefused when the swap is too small for its fees."""
        rules = matchFeeRules(
            rulesForClient(self.fee_rules, client), coin_from, coin_to
        )
        if len(rules) < 1:
            return [], None
        key = self.feeTurnKey(coin_from, coin_to)
        turn: int = self.swap_client.getIntKV(key, default_val=0)
        args = (rules, coin_from, coin_to, amount_from, amount_to, owners, self.feeDust)
        outputs = resolveFees(*args, turn=turn, builds_lock_a_spend=builds_lock_a_spend)
        collapsed = outputs != resolveFees(
            *args, turn=turn + 1, builds_lock_a_spend=builds_lock_a_spend
        )
        return outputs, key if collapsed else None

    def signPrivateOffer(self, msg) -> None:
        """A provider signs its offers; the glue's own carry no provider fields."""

    def signSwapSetup(self, msg) -> None:
        """A provider signs the setups of its offers."""

    def attachOfferFees(self, msg, swap_request, amounts=None) -> str | None:
        """Set the outputs of an offer the glue sends, the app the only one that
        pays; returns the collapse turn they used.  amounts, from and to, are the
        swap's where they differ from the offer's own."""
        app_leads: bool = msg.coin_type_from == swap_request.coin_from
        owners = {
            FeeLock.LOCK_A: FeeParty.APP if app_leads else None,
            FeeLock.LOCK_B: None if app_leads else FeeParty.APP,
        }
        amount_from, amount_to = amounts or (msg.amount_from, msg.amount_to)
        outputs, turn_key = self.offerFees(
            msg.coin_type_from,
            msg.coin_type_to,
            amount_from,
            amount_to,
            owners,
            swap_request.client or "",
            not isinstance(msg, BridgedOffer),
        )
        msg.fee_outputs = packFeeOutputs(outputs)
        return turn_key

    def lockFeeOutputs(
        self, ci, offer, lock: FeeLock, payer: FeeParty | None = FeeParty.APP
    ) -> list:
        """The outputs the offer states in a tx, paid by payer, or by anyone if
        None, in the offer's order."""
        return [
            ci.txoType()(output.amount, ci.getDestForAddress(output.address))
            for output in unpackFeeOutputs(offer.fee_outputs or bytes())
            if (payer is None or output.payer == payer) and output.lock == lock
        ]

    def advanceFeeTurn(self, offer, cursor) -> None:
        if offer.fee_turn:
            turn: int = self.swap_client.getIntKV(
                offer.fee_turn, cursor=cursor, default_val=0
            )
            self.swap_client.setIntKV(offer.fee_turn, turn + 1, cursor)

    def setDebugCase(self, debug_ind) -> None:
        # `None` as the id enables for every swap.

        self.log.debug(f"Setting debug case: {debug_ind}.")
        self._debug_cases.append((None, debug_ind))

    def clearDebugCases(self) -> None:
        self._debug_cases.clear()

    def haveDebugCase(self, debug_ind, swap_id: bytes = None) -> bool:
        if (None, debug_ind) in self._debug_cases:
            return True
        return swap_id is not None and (swap_id, debug_ind) in self._debug_cases

    def isClientMessageHeld(self, msg_type: int) -> bool:
        return (
            msg_type == MessageTypes.GLUE_SWAP_SETUP
            and self.haveDebugCase(DebugTypes.DONT_SEND_SWAP_SETUP)
        ) or (
            msg_type == MessageTypes.GLUE_SWAP_LOCK_SIGS
            and self.haveDebugCase(DebugTypes.DONT_SEND_SWAP_LOCK_SIGS)
        )

    def setSwapDebugInd(
        self, swap_id: bytes, debug_ind, add_to_swap: bool = True
    ) -> None:
        self.log.debug(f"Swap {self.log.id(swap_id)} Setting debug flag: {debug_ind}.")

        self._debug_cases.append((swap_id, debug_ind))
        if add_to_swap is False:
            return

        try:
            cursor = self.swap_client.openDB()
            swap = self.swap_client.queryOne(GlueSwapOffer, cursor, {"bid_id": swap_id})
            ensure(swap, f"Swap not found: {self.log.id(swap_id)}.")

            swap.debug_ind = debug_ind
            self.swap_client.add(swap, cursor, upsert=True)
        finally:
            self.swap_client.closeDB(cursor)

    def setSwapError(
        self,
        swap,
        error_str: str,
        save_swap: bool = True,
        cursor=None,
    ) -> None:
        self.log.error(f"Swap {self.log.id(swap.bid_id)} - Error: {error_str}")
        self.swap_client.logEvent(
            Concepts.BID, swap.bid_id, EventLogTypes.ERROR, error_str, cursor
        )
        swap.setState(BidStates.BID_ERROR)
        if save_swap:
            self.swap_client.add(swap, cursor, upsert=True)
        self.deactivateSwap(swap, "num_failed_error", cursor)

    def lockedNothing(self, swap, cursor) -> bool:
        """Lock tx a is neither recorded nor on chain, the mempool included."""
        if had_state(swap.states, BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED):
            return False
        a_lock = self.swap_client.queryOne(
            SwapTx,
            cursor,
            {"bid_id": swap.bid_id, "tx_type": int(TxTypes.XMR_SWAP_A_LOCK)},
        )
        if a_lock is None or a_lock.state not in (None, TxStates.TX_NONE):
            return False
        ci_from = self.swap_client.ci(swap.coin_from)
        return ci_from.getTxOut(swap.a_lock_tx_id, swap.a_lock_tx_vout) is None

    def abandonSwap(self, swap, cursor) -> None:
        if swap.was_received:
            self.swap_client.ci(swap.coin_from).unlockInputs(swap.a_lock_tx)
        swap.setState(BidStates.BID_ABANDONED, self.swap_client.getTime())
        self.deactivateSwap(swap, "abandoned", cursor)

    def processLockTxAInputSpend(self, bid_id: bytes, spend_txid_hex: str) -> None:
        """A block spent an input of lock tx a: in any other tx, lock tx a can't confirm."""
        cursor = self.swap_client.openDB()
        try:
            swap = self.swap_client.queryOne(GlueSwapOffer, cursor, {"bid_id": bid_id})
            if swap is None or not swap.in_progress or swap.was_received:
                return
            if bytes.fromhex(spend_txid_hex) == swap.a_lock_tx_id:
                return
            if not self.lockedNothing(swap, cursor):
                return
            self.log.info(
                f"Abandoning swap {self.log.id(bid_id)}, {self.log.id(spend_txid_hex)} spent an input of its lock tx a"
            )
            self.abandonSwap(swap, cursor)
        finally:
            self.swap_client.closeDB(cursor)

    def deactivateSwap(self, swap, outcome: str, cursor) -> None:
        # The only place an outcome counter moves, so a swap is counted once
        # however many times its transactions are seen.
        if swap.bid_id not in self.swaps_in_progress:
            self.log.debug(
                f"Glue swap {self.log.id(swap.bid_id)} is not in progress, not counting {outcome}."
            )
            return
        del self.swaps_in_progress[swap.bid_id]

        self.log.info(f"Deactivating glue swap {self.log.id(swap.bid_id)}: {outcome}")
        self.swap_client.removeWatchedOutput(swap.coin_from, swap.bid_id, None)
        self.swap_client.removeWatchedTransaction(swap.coin_from, swap.bid_id, None)

        query: str = "DELETE FROM actions WHERE linked_id = :bid_id "
        if self.swap_client.debug:
            query = "UPDATE actions SET active_ind = 2 WHERE linked_id = :bid_id "
        cursor.execute(query, {"bid_id": swap.bid_id})

        swap.in_progress = 0
        swap.ended_at = self.swap_client.getTime()
        swap.outcome = int(SWAP_OUTCOMES[outcome])
        self.swap_client.add(swap, cursor, upsert=True)
        self.returnUnpaidSwapAddresses(
            swap.bid_id, outcome == "num_successful_swaps", cursor
        )

        if outcome != "abandoned":
            self.incrementClientCounter(
                self.getClientPkhForSwap(swap, cursor), outcome, cursor
            )
        self.swapEnded(swap, outcome, cursor)

    def returnUnpaidSwapAddresses(
        self, swap_id: bytes, completed: bool, cursor
    ) -> None:
        a_lock = self.swap_client.queryOne(
            SwapTx,
            cursor,
            {"bid_id": swap_id, "tx_type": int(TxTypes.XMR_SWAP_A_LOCK)},
        )
        a_lock_unsent: bool = a_lock is None or a_lock.state in (None, TxStates.TX_NONE)
        # XMR_SWAP_A_LOCK pools the follower's dest_af, _REFUND the leader's refund address
        tx_types = []
        if a_lock_unsent:
            tx_types.append(TxTypes.XMR_SWAP_A_LOCK)
        if a_lock_unsent or completed:
            tx_types.append(TxTypes.XMR_SWAP_A_LOCK_REFUND)
        for tx_type in tx_types:
            cursor.execute(
                "UPDATE addresspool SET bid_id = NULL"
                " WHERE bid_id = :bid_id AND tx_type = :tx_type",
                {"bid_id": swap_id, "tx_type": int(tx_type)},
            )

    def swapEnded(self, swap, outcome: str, cursor) -> None:
        pass

    def activateSwap(self, cursor, swap) -> None:
        if swap.bid_id in self.swaps_in_progress:
            self.log.debug(
                f"Glue swap {self.log.id(swap.bid_id)} is already in progress."
            )

        self.log.debug(f"Activating glue swap {self.log.id(swap.bid_id)}")
        self.swaps_in_progress[swap.bid_id] = swap
        swap.in_progress = 1

        self.swap_client.setLastHeightCheckedStart(
            swap.coin_from, swap.chain_a_height_start, cursor
        )

        self.swap_client.addWatchedOutput(
            swap.coin_from,
            swap.bid_id,
            swap.a_lock_tx_id.hex(),
            swap.a_lock_tx_vout,
            TxTypes.XMR_SWAP_A_LOCK,
            SwapTypes.GLUE_SWAP,
        )
        self.swap_client.addWatchedOutput(
            swap.coin_from,
            swap.bid_id,
            swap.a_lock_refund_tx_id.hex(),
            0,
            TxTypes.XMR_SWAP_A_LOCK_REFUND,
            SwapTypes.GLUE_SWAP,
        )
        if not swap.was_received:
            ci_from = self.swap_client.ci(swap.coin_from)
            for txin in ci_from.loadTx(swap.a_lock_tx).vin:
                self.swap_client.addWatchedOutput(
                    swap.coin_from,
                    swap.bid_id,
                    txin.prevout.hash.to_bytes(32, "big").hex(),
                    txin.prevout.n,
                    TxTypes.XMR_SWAP_A_LOCK_INPUT,
                    SwapTypes.GLUE_SWAP,
                )
        self.swap_client.addWatchedTransaction(
            swap.coin_from,
            swap.bid_id,
            swap.a_lock_tx_id.hex(),
            TxTypes.XMR_SWAP_A_LOCK,
            SwapTypes.GLUE_SWAP,
        )

    def processLockTxASpend(
        self, bid_id: bytes, spend_txid_hex, spend_txn_hex, height: int, cursor=None
    ) -> None:
        self.log.debug(
            f"processLockTxASpend {bid_id.hex()}, bid: {self.log.id(spend_txid_hex)}"
        )
        try:
            use_cursor = self.swap_client.openDB(cursor)
            swap = self.swap_client.queryOne(
                GlueSwapOffer, use_cursor, {"bid_id": bid_id}
            )
            if swap is None:
                return
            spend_txid: bytes = bytes.fromhex(spend_txid_hex)
            if spend_txid == swap.a_lock_refund_tx_id:
                # Refunded rather than completed, so the swipe is still in play.
                if swap.was_received and (
                    self.swap_client.queryOne(
                        SwapTx,
                        use_cursor,
                        {
                            "bid_id": swap.bid_id,
                            "tx_type": TxTypes.XMR_SWAP_A_LOCK_REFUND,
                        },
                    )
                    is None
                ):
                    db_tx = SwapTx(
                        bid_id=swap.bid_id,
                        tx_type=TxTypes.XMR_SWAP_A_LOCK_REFUND,
                        txid=spend_txid,
                        vout=0,
                    )
                    db_tx.setState(TxStates.TX_IN_CHAIN)
                    self.swap_client.add(db_tx, use_cursor, upsert=True)
                    self.swap_client.createActionInSession(
                        self.swap_client.get_delay_event_seconds(),
                        ActionTypes.SPEND_GS_SWAP_LOCK_REFUND_TX,
                        swap.bid_id,
                        use_cursor,
                    )
                return
            swap.a_lock_spend_tx_id = spend_txid
            if swap.was_received:
                # The follower's spend carries the leader sig kbsf is recovered from
                swap.a_lock_spend_tx = bytes.fromhex(spend_txn_hex)
            self.swap_client.add(swap, use_cursor, upsert=True)

            db_tx = SwapTx(
                bid_id=swap.bid_id,
                tx_type=TxTypes.XMR_SWAP_A_LOCK_SPEND,
                txid=spend_txid,
            )
            db_tx.setState(TxStates.TX_IN_CHAIN)
            self.setTxBlockInfo(self.swap_client.ci(swap.coin_from), db_tx, height)
            self.swap_client.add(db_tx, use_cursor, upsert=True)
            if swap.was_received:
                self.swap_client.createActionInSession(
                    self.swap_client.get_delay_event_seconds(),
                    ActionTypes.REDEEM_GS_SWAP_LOCK_TX_B,
                    swap.bid_id,
                    use_cursor,
                )
        finally:
            if cursor is None:
                self.swap_client.closeDB(use_cursor)
        return

    def processLockRefundTxASpend(
        self, bid_id: bytes, spend_txid_hex, spend_txn_hex, cursor=None
    ) -> None:
        self.log.debug(
            f"processLockRefundTxASpend {bid_id.hex()}, bid: {self.log.id(spend_txid_hex)}"
        )
        # The chain a lock refund was spent, so the swap did not go through.
        # Bridged swaps run on the bid machinery and don't reach here.
        try:
            use_cursor = self.swap_client.openDB(cursor)
            swap = self.swap_client.queryOne(
                GlueSwapOffer, use_cursor, {"bid_id": bid_id}
            )
            if swap is None:
                return

            ci_from = self.swap_client.ci(swap.coin_from)
            spend_txid: bytes = bytes.fromhex(spend_txid_hex)

            # Our swipe carries no signature of the leader's, so the keyshare
            # recovery below would extract nonsense from it.
            if (
                swap.a_lock_refund_swipe_tx is not None
                and spend_txid == ci_from.getTxid(swap.a_lock_refund_swipe_tx)
            ):
                self.log.debug(
                    f"Lock refund tx a spent by our swipe for swap {self.log.id(bid_id)}."
                )
                # A queued action means we still intend to send a keyshare, and
                # it is held back until this swipe confirms, so the outcome is
                # counted in sendSwapMercyTx rather than here.
                if (
                    self.swap_client.countQueuedActions(
                        use_cursor, swap.bid_id, ActionTypes.SEND_GS_MERCY_TX
                    )
                    > 0
                ):
                    swap.setState(
                        BidStates.XMR_SWAP_FAILED_SWIPED_SENDING_MERCY,
                        self.swap_client.getTime(),
                    )
                    self.swap_client.add(swap, use_cursor, upsert=True)
                    return

                swap.setState(
                    BidStates.XMR_SWAP_FAILED_SWIPED, self.swap_client.getTime()
                )
                self.swap_client.add(swap, use_cursor, upsert=True)
                self.deactivateSwap(swap, "num_failed_swiped_gain", use_cursor)
                return

            # a_lock_refund_spend_tx is still the template here, replaced below.
            if spend_txid != ci_from.getTxid(swap.a_lock_refund_spend_tx):
                self.log.warning(
                    f"Lock refund tx a swiped by {self.log.id(spend_txid)} for swap "
                    f"{self.log.id(bid_id)}."
                )
                if swap.was_received and ci_from.canSendMercyTx():
                    self.watchForMercyTx(swap, spend_txid, use_cursor)
                    return
                self.deactivateSwap(swap, "num_failed_swiped_loss", use_cursor)
                return

            # Replace with the fully signed tx: only it carries the signature
            # the keyshare is recovered from.
            swap.a_lock_refund_spend_tx = bytes.fromhex(spend_txn_hex)
            swap.a_lock_refund_spend_tx_id = bytes.fromhex(spend_txid_hex)
            self.swap_client.add(swap, use_cursor, upsert=True)

            # In chain: a spend only reaches here from a block.
            db_tx = SwapTx(
                bid_id=swap.bid_id,
                tx_type=TxTypes.XMR_SWAP_A_LOCK_REFUND_SPEND,
                txid=swap.a_lock_refund_spend_tx_id,
            )
            db_tx.setState(TxStates.TX_IN_CHAIN)
            self.swap_client.add(db_tx, use_cursor, upsert=True)
            self.swap_client.logBidEvent(
                swap.bid_id,
                EventLogTypes.LOCK_TX_A_REFUND_SPEND_TX_SEEN,
                "",
                use_cursor,
            )

            if swap.b_lock_tx_id is None or swap.was_received:
                # Nothing of ours is locked, so the refund ends it here.
                self.deactivateSwap(swap, "num_failed_refunded", use_cursor)
                return
            delay: int = self.swap_client.get_delay_event_seconds()
            self.log.info(
                f"Recovering chain B lock tx for swap {self.log.id(bid_id)} in {delay} seconds."
            )
            self.swap_client.createActionInSession(
                delay, ActionTypes.RECOVER_GS_SWAP_LOCK_TX_B, swap.bid_id, use_cursor
            )
        finally:
            if cursor is None:
                self.swap_client.closeDB(use_cursor)
        return

    def ensureLockTxBSpendable(self, ci_to, swap, cursor) -> None:
        if ci_to.depth_spendable() < 1:
            return
        sc = self.swap_client
        query = {"bid_id": swap.bid_id, "tx_type": TxTypes.XMR_SWAP_B_LOCK}
        db_tx = sc.queryOne(SwapTx, cursor, query)
        if db_tx is None or not db_tx.chain_height:
            # A leader swiped before its release never looked for lock tx b
            self.readChainB(self.findTxB, ci_to, swap, cursor, False)
            db_tx = sc.queryOne(SwapTx, cursor, query)
        if db_tx is None or not db_tx.chain_height:
            raise TemporaryError("Chain B lock tx height not known.")
        lock_tx_depth: int = self.readChainB(ci_to.getChainHeight) - db_tx.chain_height
        if lock_tx_depth < ci_to.depth_spendable():
            raise TemporaryError(
                f"Chain B lock tx still confirming {lock_tx_depth} / {ci_to.depth_spendable()}."
            )

    def readChainB(self, read, *args):
        try:
            return read(*args)
        except TemporaryError:
            raise
        except Exception as e:
            # A DNS failure or a reply that isn't JSON is no TemporaryError where it's raised
            raise TemporaryError(f"Chain B read failed: {e}") from e

    def findTxB(self, ci_to, swap, cursor, bid_sender: bool) -> bool:
        bid_changed: bool = False
        found_tx = None

        sc = self.swap_client
        if ci_to.watch_blocks_for_scripts():
            if swap.b_lock_tx_id is None:
                # Watching chain for dest_address with WatchedScript
                pass
            else:
                dest_address: str = ci_to.pkh_to_address(ci_to.pkh(swap.pkbs))
                found_tx = ci_to.getLockTxHeight(
                    swap.b_lock_tx_id,
                    dest_address,
                    swap.amount_to,
                    swap.chain_b_height_start,
                    vout=swap.xmr_b_lock_tx.vout,
                )
        else:
            # Have to use findTxB instead of relying on the first seen height to detect chain reorgs
            found_tx = ci_to.findTxB(
                swap.vkbv,
                swap.pkbs,
                swap.amount_to,
                ci_to.blocks_confirmed,
                swap.chain_b_height_start,
                bid_sender,
                check_amount=(
                    False
                    if swap.debug_ind == DebugTypes.B_LOCK_TX_MISSED_SEND
                    else True
                ),
            )

        sc = self.swap_client
        if isinstance(found_tx, int) and found_tx == -1:
            # if sc.countEvents(SwapTypes.GLUE_SWAP, swap.bid_id, EventLogTypes.LOCK_TX_B_INVALID, cursor) < 1:
            if (
                sc.countEvents(
                    Concepts.BID, swap.bid_id, EventLogTypes.LOCK_TX_B_INVALID, cursor
                )
                < 1
            ):
                sc.logBidEvent(
                    swap.bid_id,
                    EventLogTypes.LOCK_TX_B_INVALID,
                    "Detected invalid lock tx B",
                    cursor,
                )
                bid_changed = True
        elif found_tx is not None:
            db_tx = sc.queryOne(
                SwapTx,
                cursor,
                {"bid_id": swap.bid_id, "tx_type": TxTypes.XMR_SWAP_B_LOCK},
            )
            if found_tx["height"] != 0:
                if db_tx is None or not db_tx.chain_height:
                    sc.logBidEvent(
                        swap.bid_id, EventLogTypes.LOCK_TX_B_SEEN, "", cursor
                    )
            found_txid = bytes.fromhex(found_tx["txid"])
            if (
                swap.b_lock_tx_id is None
                or db_tx is None
                or db_tx.chain_height is None
                or swap.b_lock_tx_id != found_txid
            ):
                self.log.debug(
                    f"Found lock tx B for swap {self.log.id(swap.bid_id)} in {ci_to.coin_name()} chain"
                )
                swap.b_lock_tx_id = found_txid
            if db_tx is None:
                db_tx = SwapTx(
                    bid_id=swap.bid_id,
                    tx_type=TxTypes.XMR_SWAP_B_LOCK,
                    txid=swap.b_lock_tx_id,
                )
            if db_tx.txid != found_txid:
                self.log.debug(
                    f"Updating {ci_to.coin_name()} lock txid: {self.log.id(found_txid)}"
                )
                swap.b_lock_tx_id = found_txid
                db_tx.txid = found_txid

            db_tx.chain_height = found_tx["height"]
            if db_tx.block_height != found_tx["height"]:
                self.setTxBlockInfo(ci_to, db_tx, found_tx["height"])
            bid_changed = True
            sc.add(swap, cursor, upsert=True)
            sc.add(db_tx, cursor, upsert=True)
        looked_up: bool = not (
            ci_to.watch_blocks_for_scripts() and swap.b_lock_tx_id is None
        )
        if looked_up and (found_tx is None or found_tx == -1):
            db_tx = sc.queryOne(
                SwapTx,
                cursor,
                {"bid_id": swap.bid_id, "tx_type": TxTypes.XMR_SWAP_B_LOCK},
            )
            if db_tx is not None and db_tx.chain_height:
                # A lock tx that left the chain must not keep counting as confirmed
                self.log.warning(
                    f"Lock tx B for swap {self.log.id(swap.bid_id)} is no longer found in the {ci_to.coin_name()} chain."
                )
                db_tx.chain_height = 0
                self.setTxBlockInfo(ci_to, db_tx, 0)
                sc.add(db_tx, cursor, upsert=True)
                bid_changed = True
        return bid_changed

    def retryCoinBLockTx(self, swap: GlueSwapOffer, cursor, reason) -> None:
        sc = self.swap_client
        delay = sc.get_delay_retry_seconds()
        self.log.info(
            f"Retrying sending adaptor-sig swap chain B lock tx for bid {self.log.id(swap.bid_id)} in {delay} seconds: {reason}"
        )
        sc.createActionInSession(
            delay, ActionTypes.SEND_GS_SWAP_LOCK_TX_B, swap.bid_id, cursor
        )

    def watchLockTxB(self, swap: GlueSwapOffer) -> None:
        """Lets chain B start looking for the swap's lock tx b before it's due."""
        sc = self.swap_client
        reverse_swap: bool = sc.is_reverse_ads_bid(swap.coin_from, swap.coin_to)
        ci_b = sc.ci(swap.coin_from if reverse_swap else swap.coin_to)
        try:
            ci_b.watchLockTxB(swap.vkbv, swap.pkbs, swap.chain_b_height_start)
        except TemporaryError as e:
            self.log.debug(
                f"Not watching lock tx b of swap {self.log.id(swap.bid_id)} yet: {e}"
            )

    def sendCoinBLockTx(self, swap: GlueSwapOffer, cursor) -> None:
        if not swap.in_progress:
            return
        if self.haveDebugCase(DebugTypes.DONT_SEND_COIN_B_LOCK, swap.bid_id):
            self.log.warning(
                f"Debug mode: Not sending lock b tx for swap {self.log.id(swap.bid_id)}."
            )
            return
        # Follower (participant) sending coin B lock tx
        self.log.debug(f"Sending coin B lock tx for swap {self.log.id(swap.bid_id)}.")
        sc = self.swap_client
        reverse_swap: bool = self.swap_client.is_reverse_ads_bid(
            swap.coin_from, swap.coin_to
        )
        swap_participant: bool = swap.was_received if reverse_swap else swap.was_sent
        ci_to = self.swap_client.ci(swap.coin_from if reverse_swap else swap.coin_to)
        b_fee_rate: int = swap.fee_rate_from if reverse_swap else swap.fee_rate_to

        try:
            if self.findTxB(ci_to, swap, cursor, swap_participant) is True:
                return
        except TemporaryError as e:
            self.retryCoinBLockTx(swap, cursor, e)
            return

        if swap.b_lock_tx_id:
            # Rare: a reorg that leaves an input immature evicts the tx, and
            # nothing re-adds it.
            self.log.warning(
                f"Rebroadcasting coin B lock tx {self.log.id(swap.b_lock_tx_id)} for swap {self.log.id(swap.bid_id)}."
            )
            try:
                lock_tx = ci_to.getWalletTransaction(swap.b_lock_tx_id)
                if lock_tx is None:
                    raise ValueError("not in the wallet")
                ci_to.publishTx(lock_tx)
            except Exception as e:
                self.log.warning(f"Rebroadcast failed: {e}")
            return

        ci_from = sc.ci(swap.coin_to if reverse_swap else swap.coin_from)
        try:
            refusal = lock_spend_refusal(
                sc, ci_from, swap, sc.getBLockMinMargin(ci_to), unknown_time_ok=True
            )
        except TemporaryError as e:
            self.retryCoinBLockTx(swap, cursor, e)
            return
        if refusal is not None:
            if (
                sc.countBidEvents(
                    swap, EventLogTypes.LOCK_TX_B_ABANDONED_LOCK_CLOSE, cursor
                )
                < 1
            ):
                self.log.error(
                    f"Not sending coin B lock tx for swap {self.log.id(swap.bid_id)}: {refusal}."
                )
                sc.logEvent(
                    Concepts.BID,
                    swap.bid_id,
                    EventLogTypes.LOCK_TX_B_ABANDONED_LOCK_CLOSE,
                    refusal,
                    cursor,
                )
            return

        unlock_time: int = 0
        if swap.debug_ind == DebugTypes.CREATE_INVALID_COIN_B_LOCK:
            swap.amount_to -= int(swap.amount_to * 0.1)
            self.log.debug(
                f"Adaptor-sig bid {self.log.id(swap.bid_id)}: Debug {swap.debug_ind} - Reducing lock b txn amount by 10% to {ci_to.format_amount(swap.amount_to)}.",
            )
            sc.logBidEvent(
                swap.bid_id,
                EventLogTypes.DEBUG_TWEAK_APPLIED,
                f"ind {swap.debug_ind}",
                cursor,
            )

        try:
            result = ci_to.publishBLockTx(
                swap.vkbv,
                swap.pkbs,
                swap.amount_to,
                b_fee_rate,
                unlock_time=unlock_time,
                fee_outputs=self.swapLockFeeOutputs(
                    ci_to, swap.bid_id, FeeLock.LOCK_B, cursor, FeeParty.PROVIDER
                ),
            )
            if isinstance(result, tuple):
                b_lock_tx_id, b_lock_vout = result
            else:
                b_lock_tx_id = result
            if swap.debug_ind == DebugTypes.B_LOCK_TX_MISSED_SEND:
                self.log.debug(
                    f"Adaptor-sig bid {self.log.id(swap.bid_id)}: Debug {swap.debug_ind} - Losing XMR lock tx {self.log.id(b_lock_tx_id)}."
                )
                sc.logBidEvent(
                    swap.bid_id,
                    EventLogTypes.DEBUG_TWEAK_APPLIED,
                    f"ind {swap.debug_ind}",
                    cursor,
                )
                raise TemporaryError("Fail for debug event")
        except Exception as e:
            if self.swap_client.debug:
                self.log.error(traceback.format_exc())
            error_msg = f"publishBLockTx failed for bid {self.log.id(swap.bid_id)} with error {e}"
            self.log.error(error_msg)

            if ci_to.is_transient_error(e) or sc.is_transient_error(e):
                delay = sc.get_delay_retry_seconds()
                self.log.info(
                    f"Retrying sending adaptor-sig swap chain B lock tx for bid {self.log.id(swap.bid_id)} in {delay} seconds."
                )
                sc.createActionInSession(
                    delay, ActionTypes.SEND_GS_SWAP_LOCK_TX_B, swap.bid_id, cursor
                )
            else:
                self.setSwapError(
                    swap,
                    "publishBLockTx failed: " + str(e),
                    save_swap=False,
                    cursor=cursor,
                )
                sc.add(swap, cursor, upsert=True)

            sc.logBidEvent(
                swap.bid_id, EventLogTypes.FAILED_TX_B_LOCK_PUBLISH, str(e), cursor
            )
            return

        self.log.debug(
            f"Submitted lock txn {sc.logIDT(b_lock_tx_id)} to {ci_to.coin_name()} chain for bid {self.log.id(swap.bid_id)}."
        )
        swap.xmr_b_lock_tx = SwapTx(
            bid_id=swap.bid_id,
            tx_type=TxTypes.XMR_SWAP_B_LOCK,
            txid=b_lock_tx_id,
        )
        swap.b_lock_tx_id = b_lock_tx_id
        swap.xmr_b_lock_tx.setState(TxStates.TX_SENT)
        sc.logBidEvent(swap.bid_id, EventLogTypes.LOCK_TX_B_PUBLISHED, "", cursor)
        if swap.debug_ind == DebugTypes.BID_STOP_AFTER_COIN_B_LOCK:
            self.log.debug(
                f"Adaptor-sig bid {self.log.id(swap.bid_id)}: Stalling bid for testing: {swap.debug_ind}."
            )
            swap.setState(BidStates.BID_STALLED_FOR_TEST)
            sc.logBidEvent(
                swap.bid_id,
                EventLogTypes.DEBUG_TWEAK_APPLIED,
                f"ind {swap.debug_ind}",
                cursor,
            )

    def sendSwapCoinALockTx(self, swap_id: bytes, cursor) -> None:
        sc = self.swap_client
        swap = sc.queryOne(GlueSwapOffer, cursor, {"bid_id": swap_id})
        ensure(swap, f"Swap not found: {self.log.id(swap_id)}.")
        if not swap.in_progress:
            return
        if self.haveDebugCase(DebugTypes.DONT_SEND_COIN_A_LOCK, swap_id):
            self.log.warning(
                f"Debug mode: Not sending lock a tx for swap {self.log.id(swap_id)}."
            )
            sc.createActionInSession(
                sc.get_delay_retry_seconds(),
                ActionTypes.SEND_GS_SWAP_LOCK_TX_A,
                swap_id,
                cursor,
            )
            return
        ci_from = sc.ci(swap.coin_from)

        swap_request = sc.queryOne(
            GlueSwapRequest, cursor, {"request_id": swap.request_id}
        )
        if swap_request is None or not self.checkRequestUtxos(swap_request):
            self.log.info(
                f"Not sending lock tx a for swap {self.log.id(swap_id)}, its request's inputs are gone"
            )
            ci_from.unlockInputs(swap.a_lock_tx)
            self.setSwapError(
                swap, "Request inputs spent before lock tx a", cursor=cursor
            )
            return

        try:
            signed_tx: bytes = ci_from.signTxWithWallet(swap.a_lock_tx)
            # The refund tx spends this txid, so a lock that signs to another has no refund
            if ci_from.getTxid(signed_tx) != swap.a_lock_tx_id:
                raise ValueError("Signed lock tx a changed its txid")
            ci_from.publishTx(signed_tx)
        except Exception as e:
            self.log.error(
                f"Sending lock tx a failed for swap {self.log.id(swap_id)}: {e}"
            )
            sc.logBidEvent(
                swap.bid_id, EventLogTypes.FAILED_TX_A_LOCK_PUBLISH, str(e), cursor
            )
            if ci_from.is_transient_error(e) or sc.is_transient_error(e):
                sc.createActionInSession(
                    sc.get_delay_retry_seconds(),
                    ActionTypes.SEND_GS_SWAP_LOCK_TX_A,
                    swap.bid_id,
                    cursor,
                )
                return
            ci_from.unlockInputs(swap.a_lock_tx)
            self.setSwapError(swap, f"Sending lock tx a failed: {e}", cursor=cursor)
            return

        self.log.info(
            f"Sent lock tx a {sc.logIDT(swap.a_lock_tx_id)} for swap {self.log.id(swap_id)}."
        )
        db_tx = sc.queryOne(
            SwapTx,
            cursor,
            {"bid_id": swap.bid_id, "tx_type": TxTypes.XMR_SWAP_A_LOCK},
        )
        db_tx.setState(TxStates.TX_SENT)
        sc.add(db_tx, cursor, upsert=True)
        sc.logBidEvent(swap.bid_id, EventLogTypes.LOCK_TX_A_PUBLISHED, "", cursor)

    def sendSwapRelease(self, swap_id: bytes, cursor) -> None:
        sc = self.swap_client
        swap = sc.queryOne(GlueSwapOffer, cursor, {"bid_id": swap_id})
        ensure(swap, f"Swap not found: {self.log.id(swap_id)}.")
        if not swap.in_progress or swap.state == BidStates.XMR_SWAP_LOCK_RELEASED:
            return
        ci_from = sc.ci(swap.coin_from)
        ci_to = sc.ci(swap.coin_to)

        refusal = lock_spend_refusal(sc, ci_from, swap, sc._sc_lock_release_min_margin)
        if refusal is not None:
            self.log.warning(f"Not releasing swap {self.log.id(swap_id)}: {refusal}")
            sc.logBidEvent(
                swap.bid_id,
                EventLogTypes.LOCK_RELEASE_ABANDONED_LOCK_CLOSE,
                refusal,
                cursor,
            )
            return

        self.readChainB(self.findTxB, ci_to, swap, cursor, False)
        db_tx = sc.queryOne(
            SwapTx, cursor, {"bid_id": swap.bid_id, "tx_type": TxTypes.XMR_SWAP_B_LOCK}
        )
        if (
            db_tx is None
            or not db_tx.chain_height
            or ci_to.confirmations(
                self.readChainB(ci_to.getChainHeight), db_tx.chain_height
            )
            < ci_to.blocks_confirmed
        ):
            sc.createActionInSession(
                sc.get_delay_retry_seconds(),
                ActionTypes.SEND_GS_SWAP_RELEASE,
                swap.bid_id,
                cursor,
            )
            return

        fee_error = self.lockTxBFeeError(
            ci_to,
            self.swapLockFeeOutputs(ci_to, swap.bid_id, FeeLock.LOCK_B, cursor),
            swap.b_lock_tx_id,
            True,
        )
        if fee_error is not None:
            self.reportLockTxBFees(swap, fee_error, cursor)
            self.log.warning(
                f"Not releasing swap {self.log.id(swap_id)}, its lock tx b is short of the platform fee"
            )
            return

        if self.haveDebugCase(DebugTypes.DONT_RELEASE_COIN_A_LOCK, swap.bid_id):
            self.log.warning(f"Debug mode: not releasing swap {self.log.id(swap_id)}.")
            return

        kal = sc.getPathKey(
            swap.coin_from,
            swap.coin_to,
            swap.created_at,
            swap.contract_count,
            KeyTypes.KAL,
        )
        swap.al_lock_spend_tx_esig = ci_from.signTxOtVES(
            kal,
            swap.pkasf,
            swap.a_lock_spend_tx,
            0,
            swap.a_lock_tx_script,
            swap.amount_from,
        )
        swap_request = sc.queryOne(
            GlueSwapRequest, cursor, {"request_id": swap.request_id}
        )
        msg_data = SwapRelease(init_all=False)
        msg_data.swap_id = swap.bid_id
        msg_data.lock_tx_a_spend_otves_l = swap.al_lock_spend_tx_esig
        payload = bytes((MessageTypes.GLUE_SWAP_RELEASE,)) + msg_data.to_bytes()
        smsg = self.encryptToClient(
            swap_request.client_pkh,
            payload,
            cursor,
            smsg_ttl=self.ttlUntil(sc.getTime() + self.release_resend_seconds),
        )
        smsg_id: bytes = smsgGetID(smsg)
        self.log.info(
            f"Sending swap release: {self.log.id(smsg_id)} for swap: {self.log.id(swap.bid_id)}"
        )
        self.cacheClientMessage(
            cursor,
            swap_request.client_pkh,
            smsg_id,
            MessageTypes.GLUE_SWAP_RELEASE,
            smsg,
            sc.getTime() + self.release_resend_seconds,
        )
        sc.addMessageLink(
            Concepts.BID,
            swap.bid_id,
            MessageTypes.GLUE_SWAP_RELEASE,
            smsg_id,
            cursor=cursor,
        )
        swap.setState(BidStates.XMR_SWAP_LOCK_RELEASED, sc.getTime())
        sc.add(swap, cursor, upsert=True)

    def sendSwapCoinBLockTx(self, swap_id: bytes, cursor) -> None:
        swap = self.swap_client.queryOne(GlueSwapOffer, cursor, {"bid_id": swap_id})
        ensure(swap, f"Swap not found: {self.log.id(swap_id)}.")
        self.sendCoinBLockTx(swap, cursor)
        self.swap_client.add(swap, cursor, upsert=True)

    def recoverSwapCoinBLockTx(self, swap_id: bytes, cursor) -> None:
        # Follower recovering B lock tx after the leader refunded on chain a
        self.log.debug(f"Recovering coin B lock tx for swap {self.log.id(swap_id)}.")
        sc = self.swap_client

        swap = sc.queryOne(GlueSwapOffer, cursor, {"bid_id": swap_id})
        ensure(swap, f"Swap not found: {self.log.id(swap_id)}.")

        reverse_swap: bool = sc.is_reverse_ads_bid(swap.coin_from, swap.coin_to)
        coin_from = Coins(swap.coin_to if reverse_swap else swap.coin_from)
        coin_to = Coins(swap.coin_from if reverse_swap else swap.coin_to)
        ci_from = sc.ci(coin_from)
        ci_to = sc.ci(coin_to)
        b_fee_rate: int = swap.fee_rate_from if reverse_swap else swap.fee_rate_to

        # The signature comes from the leader's published refund spend tx, so
        # a_lock_refund_spend_tx must be the seen one rather than our template.
        af_lock_refund_spend_tx_sig = ci_from.extractFollowerSig(
            swap.a_lock_refund_spend_tx
        )
        kbsl = ci_from.recoverEncKey(
            swap.af_lock_refund_spend_tx_esig,
            af_lock_refund_spend_tx_sig,
            swap.pkasl,
        )
        ensure(kbsl is not None, "kbsl is not set")
        ensure(
            ci_to.getPubkey(kbsl) == swap.pkbsl,
            "Keyshare recovered from lock refund spend tx does not match expected pubkey",
        )

        for_ed25519: bool = True if ci_to.curve_type() == Curves.ed25519 else False
        kbsf = sc.getPathKey(
            coin_from,
            coin_to,
            swap.created_at,
            swap.contract_count,
            KeyTypes.KBSF,
            for_ed25519,
        )
        vkbs = ci_to.sumKeys(kbsl, kbsf)

        try:
            if swap.b_lock_tx_id is None:
                raise TemporaryError("Chain B lock tx not found.")
            if coin_to in sc.xmr_based_coins:
                address_to = sc.getCachedMainWalletAddress(ci_to, cursor)
            else:
                address_to = sc.getReceiveAddressFromPool(
                    coin_to, swap.bid_id, TxTypes.XMR_SWAP_B_LOCK_REFUND, cursor
                )
            txid = ci_to.spendBLockTx(
                swap.b_lock_tx_id,
                address_to,
                swap.vkbv,
                vkbs,
                swap.amount_to,
                b_fee_rate,
                swap.chain_b_height_start,
            )
            self.log.debug(
                f"Submitted lock B refund txn {sc.logIDT(txid)} to {ci_to.coin_name()} chain for swap {self.log.id(swap_id)}."
            )
            sc.logBidEvent(
                swap.bid_id,
                EventLogTypes.LOCK_TX_B_REFUND_TX_PUBLISHED,
                txid.hex(),
                cursor,
            )
        except Exception as e:
            error_msg = f"spendBLockTx refund failed for swap {self.log.id(swap_id)} with error {e}"
            self.log.error(error_msg)

            if ci_to.is_transient_error(e) or sc.is_transient_error(e):
                delay = sc.get_delay_retry_seconds()
                self.log.info(
                    f"Retrying chain B refund tx for swap {self.log.id(swap_id)} in {delay} seconds."
                )
                sc.createActionInSession(
                    delay, ActionTypes.RECOVER_GS_SWAP_LOCK_TX_B, swap.bid_id, cursor
                )
            else:
                self.setSwapError(
                    swap,
                    "spendBLockTx for refund failed: " + str(e),
                    save_swap=False,
                    cursor=cursor,
                )
                sc.add(swap, cursor, upsert=True)

            sc.logBidEvent(
                swap.bid_id, EventLogTypes.FAILED_TX_B_REFUND, str(e), cursor
            )
            return

        swap.setState(BidStates.XMR_SWAP_NOSCRIPT_TX_RECOVERED)
        sc.add(swap, cursor, upsert=True)
        self.deactivateSwap(swap, "num_failed_refunded", cursor)

    def redeemSwapCoinBLockTx(self, swap_id: bytes, cursor) -> None:
        # Leader spending lock tx b with the keyshare the follower's lock spend revealed
        sc = self.swap_client
        swap = sc.queryOne(GlueSwapOffer, cursor, {"bid_id": swap_id})
        ensure(swap, f"Swap not found: {self.log.id(swap_id)}.")
        ci_from = sc.ci(swap.coin_from)
        ci_to = sc.ci(swap.coin_to)

        using_mercy: bool = swap.state == BidStates.XMR_SWAP_FAILED_SWIPED_USING_MERCY
        try:
            if using_mercy:
                # Checked against pkbsf when the mercy tx was seen
                kbsf = sc.queryOne(
                    SwapTx, cursor, {"bid_id": swap.bid_id, "tx_type": TxTypes.MERCY}
                ).tx_data
                # A swiper hands over kbsf whether or not it ever sent lock tx b
                if swap.b_lock_tx_id is None:
                    self.findTxB(ci_to, swap, cursor, False)
                if swap.b_lock_tx_id is None:
                    self.waitForMercyLockTxB(swap, cursor)
                    return
            else:
                kbsf = ci_from.recoverEncKey(
                    swap.al_lock_spend_tx_esig,
                    ci_from.extractLeaderSig(swap.a_lock_spend_tx),
                    swap.pkasf,
                )
                ensure(kbsf is not None, "kbsf is not set")
                ensure(
                    ci_to.getPubkey(kbsf) == swap.pkbsf,
                    "Keyshare recovered from lock spend tx does not match expected pubkey",
                )
            kbsl = sc.getPathKey(
                swap.coin_from,
                swap.coin_to,
                swap.created_at,
                swap.contract_count,
                KeyTypes.KBSL,
                ci_to.curve_type() == Curves.ed25519,
            )
            vkbs = ci_to.sumKeys(kbsl, kbsf)

            try:
                self.ensureLockTxBSpendable(ci_to, swap, cursor)
                if swap.coin_to in sc.xmr_based_coins:
                    address_to = sc.getCachedMainWalletAddress(ci_to, cursor)
                else:
                    address_to = sc.getReceiveAddressFromPool(
                        swap.coin_to, swap.bid_id, TxTypes.XMR_SWAP_B_LOCK_SPEND, cursor
                    )
                txid = ci_to.spendBLockTx(
                    swap.b_lock_tx_id,
                    address_to,
                    swap.vkbv,
                    vkbs,
                    swap.amount_to,
                    swap.fee_rate_to,
                    swap.chain_b_height_start,
                    fee_outputs=self.swapLockFeeOutputs(
                        ci_to,
                        swap.bid_id,
                        FeeLock.LOCK_B_SPEND,
                        cursor,
                        FeeParty.PROVIDER,
                    ),
                )
            except Exception as e:
                sc.logBidEvent(
                    swap.bid_id, EventLogTypes.FAILED_TX_B_SPEND, str(e), cursor
                )
                self.log.error(
                    f"Redeeming lock tx b failed for swap {self.log.id(swap_id)}: {e}"
                )
                if ci_to.is_transient_error(e) or sc.is_transient_error(e):
                    sc.createActionInSession(
                        sc.get_delay_retry_seconds(),
                        ActionTypes.REDEEM_GS_SWAP_LOCK_TX_B,
                        swap.bid_id,
                        cursor,
                    )
                    return
                self.setSwapError(
                    swap, f"Redeeming lock tx b failed: {e}", cursor=cursor
                )
                return
        except Exception as e:
            # The action loop logs the rest and leaves the swap going: its refunds may still be processed
            if not (ci_to.is_transient_error(e) or sc.is_transient_error(e)):
                raise
            self.log.warning(
                f"Redeeming lock tx b for swap {self.log.id(swap_id)} retried: {e}"
            )
            sc.createActionInSession(
                sc.get_delay_retry_seconds(),
                ActionTypes.REDEEM_GS_SWAP_LOCK_TX_B,
                swap.bid_id,
                cursor,
            )
            return

        self.log.info(
            f"Redeemed lock tx b with {sc.logIDT(txid)} for swap {self.log.id(swap_id)}."
        )
        sc.logBidEvent(
            swap.bid_id, EventLogTypes.LOCK_TX_B_SPEND_TX_PUBLISHED, txid.hex(), cursor
        )
        sc.add(
            SwapTx(bid_id=swap_id, tx_type=TxTypes.XMR_SWAP_B_LOCK_SPEND, txid=txid),
            cursor,
            upsert=True,
        )
        if using_mercy:
            swap.setState(BidStates.XMR_SWAP_FAILED_SWIPED_USED_MERCY, sc.getTime())
            sc.add(swap, cursor, upsert=True)
            self.deactivateSwap(swap, "num_failed_swiped_mercy", cursor)
            return
        swap.setState(BidStates.XMR_SWAP_NOSCRIPT_TX_REDEEMED, sc.getTime())
        sc.add(swap, cursor, upsert=True)
        self.deactivateSwap(swap, "num_successful_swaps", cursor)

    def watchForMercyTx(self, swap, swipe_txid: bytes, cursor) -> None:
        # The swiper may still hand over kbsf, in a tx spending its swipe payout
        sc = self.swap_client
        ci_from = sc.ci(swap.coin_from)
        for mercy_vout in ci_from.getMercyWatchVouts(swipe_txid.hex()):
            sc.addWatchedOutput(
                swap.coin_from,
                swap.bid_id,
                swipe_txid.hex(),
                mercy_vout,
                TxTypes.MERCY,
                SwapTypes.GLUE_SWAP,
            )
        # Seen again on a rescan after a restart, which must not restart the wait
        if swap.state in (
            BidStates.XMR_SWAP_FAILED_SWIPED,
            BidStates.XMR_SWAP_FAILED_SWIPED_USING_MERCY,
        ):
            return
        db_tx = SwapTx(
            bid_id=swap.bid_id,
            tx_type=TxTypes.XMR_SWAP_A_LOCK_REFUND_SWIPE,
            txid=swipe_txid,
            chain_height=ci_from.getChainHeight(),
        )
        db_tx.setState(TxStates.TX_IN_CHAIN)
        sc.add(db_tx, cursor, upsert=True)
        swap.setState(BidStates.XMR_SWAP_FAILED_SWIPED, sc.getTime())
        sc.add(swap, cursor, upsert=True)
        sc.createActionInSession(
            sc.get_delay_retry_seconds(),
            ActionTypes.WATCH_GS_MERCY_TX,
            swap.bid_id,
            cursor,
        )

    def watchSwapMercyTx(self, swap_id: bytes, cursor) -> None:
        # Polled until processMercyTx takes the keyshare up, or the wait runs out
        sc = self.swap_client
        swap = sc.queryOne(GlueSwapOffer, cursor, {"bid_id": swap_id})
        ensure(swap, f"Swap not found: {self.log.id(swap_id)}.")
        if not swap.in_progress or swap.state != BidStates.XMR_SWAP_FAILED_SWIPED:
            return
        blocks_watched: int = self.blocksSinceSwipe(swap, cursor)
        if blocks_watched < sc._mercy_watch_timeout_blocks:
            sc.createActionInSession(
                sc.get_delay_retry_seconds(),
                ActionTypes.WATCH_GS_MERCY_TX,
                swap.bid_id,
                cursor,
            )
            return
        reason: str = f"{blocks_watched} blocks passed"
        self.log.info(f"No mercy tx for swap {self.log.id(swap_id)}: {reason}.")
        sc.logBidEvent(swap.bid_id, EventLogTypes.MERCY_TX_NOT_FOUND, reason, cursor)
        self.deactivateSwap(swap, "num_failed_swiped_loss", cursor)

    def blocksSinceSwipe(self, swap, cursor) -> int:
        sc = self.swap_client
        swipe_tx = sc.queryOne(
            SwapTx,
            cursor,
            {"bid_id": swap.bid_id, "tx_type": TxTypes.XMR_SWAP_A_LOCK_REFUND_SWIPE},
        )
        return sc.ci(swap.coin_from).getChainHeight() - swipe_tx.chain_height

    def waitForMercyLockTxB(self, swap, cursor) -> None:
        sc = self.swap_client
        blocks_watched: int = self.blocksSinceSwipe(swap, cursor)
        if blocks_watched < sc._mercy_watch_timeout_blocks:
            sc.createActionInSession(
                sc.get_delay_retry_seconds(),
                ActionTypes.REDEEM_GS_SWAP_LOCK_TX_B,
                swap.bid_id,
                cursor,
            )
            return
        reason: str = f"{blocks_watched} blocks passed"
        self.log.info(
            f"No lock tx b for swap {self.log.id(swap.bid_id)}'s mercy tx: {reason}."
        )
        sc.logBidEvent(
            swap.bid_id,
            EventLogTypes.MERCY_TX_UNUSABLE,
            f"No lock tx b, {reason}",
            cursor,
        )
        swap.setState(BidStates.XMR_SWAP_FAILED_SWIPED_MERCY_UNUSED, sc.getTime())
        sc.add(swap, cursor, upsert=True)
        self.deactivateSwap(swap, "num_failed_swiped_loss", cursor)

    def processMercyTx(
        self, bid_id: bytes, spend_txid_hex: str, spend_txn: dict, cursor=None
    ) -> None:
        self.log.debug(
            f"processMercyTx {bid_id.hex()}, tx: {self.log.id(spend_txid_hex)}"
        )
        sc = self.swap_client
        try:
            use_cursor = sc.openDB(cursor)
            swap = sc.queryOne(GlueSwapOffer, use_cursor, {"bid_id": bid_id})
            if swap is None or swap.state != BidStates.XMR_SWAP_FAILED_SWIPED:
                return
            ci_from = sc.ci(swap.coin_from)
            ci_to = sc.ci(swap.coin_to)
            try:
                keyshare = ci_from.extractMercyKeyshare(spend_txn)
            except Exception as e:
                self.log.debug(f"extractMercyKeyshare failed: {e}")
                keyshare = None
            if keyshare is None:
                # Not a mercy tx, so the wait goes on until it runs out
                self.log.info(
                    f"Swipe payout spent by a tx with no keyshare for swap {self.log.id(bid_id)}."
                )
                return
            try:
                valid: bool = (
                    ci_to.verifyKey(keyshare)
                    and ci_to.getPubkey(keyshare) == swap.pkbsf
                )
            except Exception as e:
                self.log.debug(f"Mercy keyshare check failed: {e}")
                valid = False
            if not valid:
                self.log.warning(
                    f"Invalid keyshare in mercy tx for swap {self.log.id(bid_id)}."
                )
                sc.logBidEvent(
                    swap.bid_id,
                    EventLogTypes.MERCY_TX_UNUSABLE,
                    "Keyshare is not kbsf",
                    use_cursor,
                )
                swap.setState(
                    BidStates.XMR_SWAP_FAILED_SWIPED_MERCY_UNUSED, sc.getTime()
                )
                sc.add(swap, use_cursor, upsert=True)
                self.deactivateSwap(swap, "num_failed_swiped_loss", use_cursor)
                return

            self.log.info(f"Found mercy tx for swap {self.log.id(bid_id)}.")
            sc.logBidEvent(
                swap.bid_id, EventLogTypes.MERCY_TX_FOUND, spend_txid_hex, use_cursor
            )
            db_tx = SwapTx(
                bid_id=swap.bid_id,
                tx_type=TxTypes.MERCY,
                txid=bytes.fromhex(spend_txid_hex),
                tx_data=keyshare,
            )
            db_tx.setState(TxStates.TX_IN_CHAIN)
            sc.add(db_tx, use_cursor, upsert=True)
            swap.setState(BidStates.XMR_SWAP_FAILED_SWIPED_USING_MERCY, sc.getTime())
            sc.add(swap, use_cursor, upsert=True)
            sc.createActionInSession(
                sc.get_delay_event_seconds(),
                ActionTypes.REDEEM_GS_SWAP_LOCK_TX_B,
                swap.bid_id,
                use_cursor,
            )
        finally:
            if cursor is None:
                sc.closeDB(use_cursor)

    def refundSwapCoinALockTx(self, swap_id: bytes, cursor) -> None:
        sc = self.swap_client
        swap = sc.queryOne(GlueSwapOffer, cursor, {"bid_id": swap_id})
        ensure(swap, f"Swap not found: {self.log.id(swap_id)}.")
        if not swap.in_progress:
            return
        ci_from = sc.ci(swap.coin_from)
        # A sent lock spend has revealed kbsf, a mined refund would give the leader both locks
        db_spend = self.queryLockSpend(swap.bid_id, ci_from, cursor)
        if db_spend is not None and (db_spend.state or 0) >= TxStates.TX_SENT:
            return

        try:
            lock_info = ci_from.getTxOutInfo(swap.a_lock_tx_id, swap.a_lock_tx_vout)
        except Exception as e:
            self.log.warning(
                f"Reading lock tx a failed for swap {self.log.id(swap_id)}: {e}"
            )
            lock_info = None
        if lock_info is None:
            # Polled until lock tx a's spend is recorded, a lock spend returns above
            db_refund = sc.queryOne(
                SwapTx,
                cursor,
                {"bid_id": swap.bid_id, "tx_type": TxTypes.XMR_SWAP_A_LOCK_REFUND},
            )
            if db_refund is None or (db_refund.state or 0) < TxStates.TX_IN_CHAIN:
                sc.createActionInSession(
                    sc.get_delay_retry_seconds(),
                    ActionTypes.REFUND_GS_SWAP_LOCK_TX_A,
                    swap.bid_id,
                    cursor,
                )
            return
        if not ci_from.isCsvLockMature(
            swap.lock_type,
            ci_from.getExpectedSequence(swap.lock_type, swap.lock_time_1),
            lock_info["block_height"],
            lock_info["block_time"],
        ):
            sc.createActionInSession(
                sc.get_delay_retry_seconds(),
                ActionTypes.REFUND_GS_SWAP_LOCK_TX_A,
                swap.bid_id,
                cursor,
            )
            return
        if swap.b_lock_tx_id is None and self.haveDebugCase(
            DebugTypes.WAIT_FOR_COIN_B_LOCK_BEFORE_REFUND, swap.bid_id
        ):
            sc.createActionInSession(
                sc.get_delay_retry_seconds(),
                ActionTypes.REFUND_GS_SWAP_LOCK_TX_A,
                swap.bid_id,
                cursor,
            )
            return
        if self.haveDebugCase(DebugTypes.SKIP_LOCK_TX_REFUND, swap.bid_id):
            self.log.warning(
                f"Debug mode: not sending lock refund tx a for swap {self.log.id(swap_id)}."
            )
            return

        refund_tx = ci_from.setTxSignature(
            swap.a_lock_refund_tx,
            [
                b"",
                swap.al_lock_refund_tx_sig,
                swap.af_lock_refund_tx_sig,
                swap.a_lock_tx_script,
            ],
        )
        try:
            ci_from.publishTx(refund_tx)
        except Exception as e:
            # A follower's lock spend in the mempool conflicts until it confirms or drops out
            self.log.warning(
                f"Sending lock refund tx a failed for swap {self.log.id(swap_id)}: {e}"
            )
            sc.createActionInSession(
                sc.get_delay_retry_seconds(),
                ActionTypes.REFUND_GS_SWAP_LOCK_TX_A,
                swap.bid_id,
                cursor,
            )
            return

        self.log.info(
            f"Sent lock refund tx a {sc.logIDT(swap.a_lock_refund_tx_id)} for swap {self.log.id(swap_id)}."
        )
        sc.logBidEvent(
            swap.bid_id, EventLogTypes.LOCK_TX_A_REFUND_TX_PUBLISHED, "", cursor
        )
        db_tx = SwapTx(
            bid_id=swap.bid_id,
            tx_type=TxTypes.XMR_SWAP_A_LOCK_REFUND,
            txid=swap.a_lock_refund_tx_id,
            vout=0,
        )
        db_tx.setState(TxStates.TX_SENT)
        sc.add(db_tx, cursor, upsert=True)
        if swap.was_received:
            sc.createActionInSession(
                sc.get_delay_retry_seconds(),
                ActionTypes.SPEND_GS_SWAP_LOCK_REFUND_TX,
                swap.bid_id,
                cursor,
            )

    def spendSwapCoinALockRefundTx(self, swap_id: bytes, cursor) -> None:
        # Leader reclaiming lock tx a; the spend reveals kbsl, the follower's lock tx b key share
        sc = self.swap_client
        swap = sc.queryOne(GlueSwapOffer, cursor, {"bid_id": swap_id})
        ensure(swap, f"Swap not found: {self.log.id(swap_id)}.")
        if not swap.in_progress:
            return
        if self.haveDebugCase(
            DebugTypes.BID_DONT_SPEND_COIN_A_LOCK_REFUND, swap.bid_id
        ):
            self.log.warning(
                f"Debug mode: not spending lock refund tx a for swap {self.log.id(swap_id)}."
            )
            return
        ci_from = sc.ci(swap.coin_from)

        db_refund = sc.queryOne(
            SwapTx,
            cursor,
            {"bid_id": swap.bid_id, "tx_type": TxTypes.XMR_SWAP_A_LOCK_REFUND},
        )
        try:
            refund_info = ci_from.getTxOutInfo(swap.a_lock_refund_tx_id, 0)
        except Exception as e:
            self.log.warning(
                f"Reading lock refund tx a failed for swap {self.log.id(swap_id)}: {e}"
            )
            refund_info = None
        if refund_info is None:
            # Polled until processLockRefundTxASpend records the refund's spend
            db_refund_spend = sc.queryOne(
                SwapTx,
                cursor,
                {
                    "bid_id": swap.bid_id,
                    "tx_type": TxTypes.XMR_SWAP_A_LOCK_REFUND_SPEND,
                },
            )
            if (
                db_refund_spend is not None
                and (db_refund_spend.state or 0) >= TxStates.TX_IN_CHAIN
            ):
                return
            sc.createActionInSession(
                sc.get_delay_retry_seconds(),
                ActionTypes.SPEND_GS_SWAP_LOCK_REFUND_TX,
                swap.bid_id,
                cursor,
            )
            return
        if db_refund is not None and (db_refund.state or 0) < TxStates.TX_IN_CHAIN:
            db_refund.setState(TxStates.TX_IN_CHAIN)
            sc.add(db_refund, cursor, upsert=True)

        kal = sc.getPathKey(
            swap.coin_from,
            swap.coin_to,
            swap.created_at,
            swap.contract_count,
            KeyTypes.KAL,
        )
        kbsl = sc.getPathKey(
            swap.coin_from,
            swap.coin_to,
            swap.created_at,
            swap.contract_count,
            KeyTypes.KBSL,
            sc.ci(swap.coin_to).curve_type() == Curves.ed25519,
        )
        al_sig = ci_from.signTx(
            kal,
            swap.a_lock_refund_spend_tx,
            0,
            swap.a_lock_refund_tx_script,
            swap.a_swap_refund_value,
        )
        af_sig = ci_from.decryptOtVES(kbsl, swap.af_lock_refund_spend_tx_esig)
        spend_tx = ci_from.setTxSignature(
            swap.a_lock_refund_spend_tx,
            [b"", al_sig, af_sig, bytes((1,)), swap.a_lock_refund_tx_script],
        )
        db_spend = sc.queryOne(
            SwapTx,
            cursor,
            {"bid_id": swap.bid_id, "tx_type": TxTypes.XMR_SWAP_A_LOCK_REFUND_SPEND},
        )
        try:
            ci_from.publishTx(spend_tx)
            if db_spend is None:
                self.log.info(
                    f"Sent lock refund spend tx a for swap {self.log.id(swap_id)}."
                )
                sc.logBidEvent(
                    swap.bid_id,
                    EventLogTypes.LOCK_TX_A_REFUND_SPEND_TX_PUBLISHED,
                    "",
                    cursor,
                )
                db_spend = SwapTx(
                    bid_id=swap.bid_id,
                    tx_type=TxTypes.XMR_SWAP_A_LOCK_REFUND_SPEND,
                    txid=swap.a_lock_refund_spend_tx_id,
                )
                db_spend.setState(TxStates.TX_SENT)
                sc.add(db_spend, cursor, upsert=True)
        except Exception as e:
            self.log.warning(
                f"Sending lock refund spend tx a failed for swap {self.log.id(swap_id)}: {e}"
            )
        # Resent until the refund output is spent in a block
        sc.createActionInSession(
            sc.get_delay_retry_seconds(),
            ActionTypes.SPEND_GS_SWAP_LOCK_REFUND_TX,
            swap.bid_id,
            cursor,
        )

    def createSwapCoinALockRefundSwipeTx(self, swap: GlueSwapOffer, cursor) -> None:
        sc = self.swap_client
        reverse_swap: bool = sc.is_reverse_ads_bid(swap.coin_from, swap.coin_to)
        coin_from = Coins(swap.coin_to if reverse_swap else swap.coin_from)
        coin_to = Coins(swap.coin_from if reverse_swap else swap.coin_to)
        ci_from = sc.ci(coin_from)
        a_fee_rate: int = swap.fee_rate_to if reverse_swap else swap.fee_rate_from

        self.log.debug(
            f"Creating {ci_from.coin_name()} lock refund swipe tx for swap {self.log.id(swap.bid_id)}."
        )

        pubkey_dest = None
        if ci_from.altruistic() and ci_from.canSendMercyTx():
            # Derived per swap rather than taken from the address pool: the mercy tx
            # spends this output, and a pooled address is one the coin wallet could
            # spend first, which is what the prevout lock used to guard against.
            ka_swipe = sc.getPathKey(
                coin_from,
                coin_to,
                swap.created_at,
                swap.contract_count,
                KeyTypes.KA_SWIPE,
            )
            pubkey_dest = ci_from.getPubkey(ka_swipe)
            pkh_dest = ci_from.getPubkeyHash(pubkey_dest)
        else:
            pkh_dest = ci_from.decodeAddress(
                sc.getReceiveAddressForCoin(ci_from.coin_type())
            )
        spend_tx = ci_from.createSCLockRefundSpendToFTx(
            swap.a_lock_refund_tx,
            swap.a_lock_refund_tx_script,
            pkh_dest,
            a_fee_rate,
            swap.vkbv,
            pubkey_dest,
        )

        vkaf = sc.getPathKey(
            coin_from, coin_to, swap.created_at, swap.contract_count, KeyTypes.KAF
        )
        prevout_amount: int = swap.a_swap_refund_value
        sig = ci_from.signTx(
            vkaf, spend_tx, 0, swap.a_lock_refund_tx_script, prevout_amount
        )
        witness_stack = [sig, b"", swap.a_lock_refund_tx_script]
        swap.a_lock_refund_swipe_tx = ci_from.setTxSignature(spend_tx, witness_stack)

    def queryLockSpend(self, swap_id: bytes, ci_from, cursor) -> SwapTx | None:
        sc = self.swap_client
        db_spend = sc.queryOne(
            SwapTx,
            cursor,
            {"bid_id": swap_id, "tx_type": TxTypes.XMR_SWAP_A_LOCK_SPEND},
        )
        if (
            db_spend is not None
            and (db_spend.state or 0) < TxStates.TX_SENT
            and ci_from.getWalletTransaction(db_spend.txid) is not None
        ):
            db_spend.setState(TxStates.TX_SENT)
            sc.add(db_spend, cursor, upsert=True)
        return db_spend

    def redeemSwapCoinALockTx(self, swap_id: bytes, cursor) -> None:
        sc = self.swap_client
        swap = sc.queryOne(GlueSwapOffer, cursor, {"bid_id": swap_id})
        ensure(swap, f"Swap not found: {self.log.id(swap_id)}.")
        ci_from = sc.ci(swap.coin_from)
        db_spend = self.queryLockSpend(swap_id, ci_from, cursor)
        if db_spend is not None and (db_spend.state or 0) >= TxStates.TX_SENT:
            if ci_from.findConfirmedTxnByHash(db_spend.txid.hex()) is not None:
                self.deactivateSwap(swap, "num_successful_swaps", cursor)
                self.watchLockTxBSpend(swap, swap.b_lock_tx_id, swap.pkbs, None, cursor)
                return
            # No margin check: once sent the spend has revealed kbsf
            try:
                ci_from.publishTx(swap.a_lock_spend_tx)
            except Exception as e:
                self.log.debug(
                    f"Rebroadcasting lock spend txn {sc.logIDT(db_spend.txid)} for swap {self.log.id(swap_id)}: {e}"
                )
            sc.createActionInSession(
                sc.get_delay_retry_seconds(),
                ActionTypes.REDEEM_GS_SWAP_LOCK_TX_A,
                swap.bid_id,
                cursor,
            )
            return
        ci_to = sc.ci(swap.coin_to)

        refusal = lock_spend_refusal(sc, ci_from, swap)
        if refusal is not None:
            self.log.error(
                f"Not publishing the lock spend tx for swap {self.log.id(swap_id)}: {refusal}."
            )
            sc.logEvent(
                Concepts.BID,
                swap_id,
                EventLogTypes.LOCK_SPEND_ABANDONED_LOCK_CLOSE,
                refusal,
                cursor,
            )
            return

        prevout_amount: int = swap.amount_from
        for_ed25519: bool = True if ci_to.curve_type() == Curves.ed25519 else False
        kaf = sc.getPathKey(
            swap.coin_from,
            swap.coin_to,
            swap.created_at,
            swap.contract_count,
            KeyTypes.KAF,
        )
        kbsf: bytes = sc.getPathKey(
            swap.coin_from,
            swap.coin_to,
            swap.created_at,
            swap.contract_count,
            KeyTypes.KBSF,
            for_ed25519,
        )
        al_lock_spend_sig = ci_from.decryptOtVES(kbsf, swap.al_lock_spend_tx_esig)
        v = ci_from.verifyTxSig(
            swap.a_lock_spend_tx,
            al_lock_spend_sig,
            swap.pkal,
            0,
            swap.a_lock_tx_script,
            prevout_amount,
        )
        ensure(v, "Invalid coin A lock tx spend tx leader sig")

        af_lock_spend_sig = ci_from.signTx(
            kaf,
            swap.a_lock_spend_tx,
            0,
            swap.a_lock_tx_script,
            prevout_amount,
        )
        v = ci_from.verifyTxSig(
            swap.a_lock_spend_tx,
            af_lock_spend_sig,
            swap.pkaf,
            0,
            swap.a_lock_tx_script,
            prevout_amount,
        )
        ensure(v, "Invalid coin A lock tx spend tx follower sig")
        witness_stack = [
            b"",
            al_lock_spend_sig,
            af_lock_spend_sig,
            swap.a_lock_tx_script,
        ]

        swap.a_lock_spend_tx = ci_from.setTxSignature(
            swap.a_lock_spend_tx, witness_stack
        )
        txid = ci_from.getTxid(swap.a_lock_spend_tx)
        db_spend = SwapTx(
            bid_id=swap_id,
            tx_type=TxTypes.XMR_SWAP_A_LOCK_SPEND,
            txid=txid,
        )
        db_spend.setState(TxStates.TX_NONE)
        sc.add(db_spend, cursor, upsert=True)
        sc.add(swap, cursor, upsert=True)
        sc.commitDB()
        try:
            ci_from.publishTx(swap.a_lock_spend_tx)
        except Exception as e:
            self.log.warning(
                f"Publishing lock spend txn {sc.logIDT(txid)} for swap {self.log.id(swap_id)} failed, will retry: {e}"
            )
            sc.createActionInSession(
                sc.get_delay_retry_seconds(),
                ActionTypes.REDEEM_GS_SWAP_LOCK_TX_A,
                swap.bid_id,
                cursor,
            )
            return
        db_spend.setState(TxStates.TX_SENT)
        sc.add(db_spend, cursor, upsert=True)
        self.log.debug(
            f"Submitted lock spend txn {sc.logIDT(txid)} to {ci_from.coin_name()} chain for swap {self.log.id(swap_id)}."
        )

        sc.logEvent(
            Concepts.BID,
            swap_id,
            EventLogTypes.LOCK_TX_A_SPEND_TX_PUBLISHED,
            "",
            cursor,
        )
        sc.createActionInSession(
            sc.get_delay_retry_seconds(),
            ActionTypes.REDEEM_GS_SWAP_LOCK_TX_A,
            swap.bid_id,
            cursor,
        )

    def swipeSwapCoinALockRefundTx(self, swap_id: bytes, cursor) -> None:
        sc = self.swap_client
        swap = sc.queryOne(GlueSwapOffer, cursor, {"bid_id": swap_id})
        ensure(swap, f"Swap not found: {self.log.id(swap_id)}.")

        # Returning without requeueing is what stops this polling for the whole
        # lock period of every swap that completes normally.  A tx row, not
        # a_lock_refund_spend_tx_id: that holds the template's id, set from the
        # start.
        for tx_type, min_state in (
            (TxTypes.XMR_SWAP_A_LOCK_REFUND_SPEND, TxStates.TX_SENT),
            (TxTypes.XMR_SWAP_A_LOCK_SPEND, TxStates.TX_IN_CHAIN),
        ):
            db_tx = sc.queryOne(
                SwapTx, cursor, {"bid_id": swap.bid_id, "tx_type": tx_type}
            )
            if db_tx is not None and (db_tx.state or 0) >= min_state:
                self.log.debug(
                    f"{strTxType(tx_type)} is {strTxState(db_tx.state)} for swap "
                    f"{self.log.id(swap_id)}, not swiping."
                )
                return

        reverse_swap: bool = sc.is_reverse_ads_bid(swap.coin_from, swap.coin_to)
        ci_from = sc.ci(swap.coin_to if reverse_swap else swap.coin_from)

        try:
            refund_tx_info = ci_from.getTxOutInfo(swap.a_lock_refund_tx_id, 0)
        except Exception as e:
            self.log.warning(
                f"Reading lock refund tx a failed for swap {self.log.id(swap_id)}: {e}"
            )
            refund_tx_info = None
        mature: bool = False
        if refund_tx_info and refund_tx_info.get("block_height", None) is not None:
            # lock_time_2 is stored as the raw delay; isCsvLockMature decodes a
            # sequence.
            mature = ci_from.isCsvLockMature(
                swap.lock_type,
                ci_from.getExpectedSequence(swap.lock_type, swap.lock_time_2),
                refund_tx_info["block_height"],
                refund_tx_info["block_time"],
            )
        if not mature:
            delay: int = sc.get_delay_retry_seconds()
            sc.createActionInSession(
                delay, ActionTypes.SWIPE_GS_SWAP_LOCK_TX_A, swap.bid_id, cursor
            )
            return

        if self.swipe_only_with_lock_b and swap.b_lock_tx_id is None:
            self.log.info(
                f"Not swiping swap {self.log.id(swap_id)}: no lock tx b was sent."
            )
            self.deactivateSwap(swap, "num_failed_refunded", cursor)
            return

        if swap.a_lock_refund_swipe_tx is None:
            self.createSwapCoinALockRefundSwipeTx(swap, cursor)
            sc.add(swap, cursor, upsert=True)

        try:
            txid_hex: str = ci_from.publishTx(swap.a_lock_refund_swipe_tx)
        except Exception as e:
            self.log.error(
                f"Publishing lock refund swipe tx failed for swap {self.log.id(swap_id)}: {e}"
            )
            tries: int = self._swipe_tries.get(swap.bid_id, 0) + 1
            self._swipe_tries[swap.bid_id] = tries
            if tries >= self.max_swipe_tries:
                self.log.error(
                    f"Giving up on the swipe for swap {self.log.id(swap_id)} after {tries} tries"
                )
                return
            delay: int = sc.get_delay_retry_seconds()
            sc.createActionInSession(
                delay, ActionTypes.SWIPE_GS_SWAP_LOCK_TX_A, swap.bid_id, cursor
            )
            return

        self.log.info(
            f"Submitted lock refund swipe tx {sc.logIDT(bytes.fromhex(txid_hex))} for swap {self.log.id(swap_id)}."
        )
        sc.logBidEvent(
            swap.bid_id,
            EventLogTypes.LOCK_TX_A_REFUND_SWIPE_TX_PUBLISHED,
            txid_hex,
            cursor,
        )

        # chain_height is what the mercy timeout is measured against
        db_tx = SwapTx(
            bid_id=swap.bid_id,
            tx_type=TxTypes.XMR_SWAP_A_LOCK_REFUND_SWIPE,
            txid=bytes.fromhex(txid_hex),
            chain_height=ci_from.getChainHeight(),
        )
        db_tx.setState(TxStates.TX_SENT)
        sc.add(db_tx, cursor, upsert=True)

        if ci_from.altruistic() and ci_from.canSendMercyTx():
            # Swiping strands the chain b coins we locked; the keyshare lets the
            # leader take them instead.  It goes in a tx of its own, sent only
            # once the swipe has confirmed.
            sc.createActionInSession(
                sc.get_delay_retry_seconds(),
                ActionTypes.SEND_GS_MERCY_TX,
                swap.bid_id,
                cursor,
            )

    def spendSwipePayout(
        self,
        swap: GlueSwapOffer,
        coin_from: Coins,
        coin_to: Coins,
        swipe_txid: bytes,
        swipe_out,
        keyshare: bytes | None,
        cursor,
    ) -> str | None:
        # Returns None where the wallet was left to spend the payout itself.
        sc = self.swap_client
        ci_from = sc.ci(coin_from)
        ka_swipe = sc.getPathKey(
            coin_from,
            coin_to,
            swap.created_at,
            swap.contract_count,
            KeyTypes.KA_SWIPE,
        )
        ci_from.prepareMercySpend(ka_swipe, swipe_out["block_height"])
        if keyshare is None and ci_from.mercySpendImportsKey():
            return None

        addr_to = sc.getReceiveAddressFromPool(
            coin_from,
            swap.bid_id,
            TxTypes.XMR_SWAP_A_LOCK_REFUND_SWIPE,
            cursor,
        )
        reverse_swap: bool = sc.is_reverse_ads_bid(swap.coin_from, swap.coin_to)
        a_fee_rate: int = swap.fee_rate_to if reverse_swap else swap.fee_rate_from
        spend_tx = ci_from.createMercyTx(
            swap.a_lock_refund_swipe_tx,
            swipe_txid,
            swap.a_lock_refund_tx_script,
            keyshare,
            a_fee_rate,
            ka_swipe,
            addr_to,
        )
        return ci_from.publishTx(spend_tx)

    def sweepSwipePayout(
        self, swap: GlueSwapOffer, coin_from: Coins, coin_to: Coins, cursor
    ) -> None:
        sc = self.swap_client
        ci_from = sc.ci(coin_from)
        if swap.a_lock_refund_swipe_tx is None or not ci_from.canSendMercyTx():
            return
        try:
            swipe_txid: bytes = ci_from.getTxid(swap.a_lock_refund_swipe_tx)
            swipe_out = ci_from.getTxOutInfo(swipe_txid, 0)
            ensure(swipe_out, "The swipe payout is unconfirmed or already spent")
            txid_hex: str | None = self.spendSwipePayout(
                swap, coin_from, coin_to, swipe_txid, swipe_out, None, cursor
            )
        except Exception as e:
            self.log.error(
                f"Could not sweep the swipe payout for swap {self.log.id(swap.bid_id)}: {e}"
            )
            sc.logBidEvent(
                swap.bid_id,
                EventLogTypes.SYSTEM_WARNING,
                f"Swipe payout not swept: {e}",
                cursor,
            )
            return
        if txid_hex is None:
            sc.logBidEvent(
                swap.bid_id,
                EventLogTypes.SWIPE_PAYOUT_SWEPT,
                "by importing its key",
                cursor,
            )
            return

        db_tx = SwapTx(
            bid_id=swap.bid_id,
            tx_type=TxTypes.SWIPE_SWEEP,
            txid=bytes.fromhex(txid_hex),
        )
        db_tx.setState(TxStates.TX_SENT)
        sc.add(db_tx, cursor, upsert=True)
        self.log.info(
            f"Swept the swipe payout for swap {self.log.id(swap.bid_id)}, txid {sc.logIDT(bytes.fromhex(txid_hex))}."
        )
        sc.logBidEvent(
            swap.bid_id, EventLogTypes.SWIPE_PAYOUT_SWEPT, f"in tx {txid_hex}", cursor
        )

    def checkMercySends(self) -> None:
        sc = self.swap_client
        cursor = sc.openDB()
        try:
            for swap in list(
                sc.query(
                    GlueSwapOffer,
                    cursor,
                    {
                        "state": int(BidStates.XMR_SWAP_FAILED_SWIPED_SENDING_MERCY),
                        "in_progress": 1,
                    },
                )
            ):
                if (
                    sc.countQueuedActions(
                        cursor, swap.bid_id, ActionTypes.SEND_GS_MERCY_TX
                    )
                    > 0
                ):
                    continue
                self.log.info(
                    f"Requeuing mercy tx for swap {self.log.id(swap.bid_id)}."
                )
                sc.createActionInSession(
                    sc.get_delay_retry_seconds(),
                    ActionTypes.SEND_GS_MERCY_TX,
                    swap.bid_id,
                    cursor,
                )
        finally:
            sc.closeDB(cursor)

    def sendSwapMercyTx(self, swap_id: bytes, cursor) -> None:
        sc = self.swap_client
        swap = sc.queryOne(GlueSwapOffer, cursor, {"bid_id": swap_id})
        ensure(swap, f"Swap not found: {self.log.id(swap_id)}.")

        db_tx = sc.queryOne(
            SwapTx, cursor, {"bid_id": swap.bid_id, "tx_type": TxTypes.MERCY}
        )
        if db_tx is not None:
            self.log.debug(f"Mercy tx already exists for swap {self.log.id(swap_id)}.")
            return

        reverse_swap: bool = sc.is_reverse_ads_bid(swap.coin_from, swap.coin_to)
        coin_from = Coins(swap.coin_to if reverse_swap else swap.coin_from)
        coin_to = Coins(swap.coin_from if reverse_swap else swap.coin_to)
        ci_from = sc.ci(coin_from)
        ci_to = sc.ci(coin_to)

        swipe_db_tx = sc.queryOne(
            SwapTx,
            cursor,
            {"bid_id": swap.bid_id, "tx_type": TxTypes.XMR_SWAP_A_LOCK_REFUND_SWIPE},
        )

        skip_reason: str = ""
        if swap.a_lock_refund_swipe_tx is None:
            skip_reason = "no swipe tx"
        elif not ci_from.altruistic():
            # The setting can be changed while the swipe confirms
            skip_reason = "altruistic is disabled"
        elif not ci_from.canSendMercyTx():
            skip_reason = f"{ci_from.coin_name()} can't build a mercy tx"
        elif swipe_db_tx is None or swipe_db_tx.chain_height is None:
            # Nothing drives this state but the send, don't wait on a timeout
            # that can never be measured.
            skip_reason = "the swipe tx height is unknown"
        else:
            blocks_waited: int = ci_from.getChainHeight() - swipe_db_tx.chain_height
            if blocks_waited >= sc._mercy_watch_timeout_blocks:
                skip_reason = f"{blocks_waited} blocks passed"
        if skip_reason:
            self.log.info(
                f"Not sending mercy tx for swap {self.log.id(swap_id)}: {skip_reason}."
            )
            sc.logBidEvent(
                swap.bid_id, EventLogTypes.MERCY_TX_NOT_SENT, skip_reason, cursor
            )
            self.sweepSwipePayout(swap, coin_from, coin_to, cursor)
            swap.setState(BidStates.XMR_SWAP_FAILED_SWIPED, sc.getTime())
            sc.add(swap, cursor, upsert=True)
            self.deactivateSwap(swap, "num_failed_swiped_gain", cursor)
            return

        swipe_txid: bytes = ci_from.getTxid(swap.a_lock_refund_swipe_tx)

        # The keyshare must not go out while the swipe can still be replaced: a
        # leader whose refund spend wins that race would take both legs.  Read
        # from the utxo set rather than the wallet, which does not hold the
        # derived swipe payout, and rather than a watch, which is in memory and
        # so does not survive a restart between the swipe and the mercy tx.
        try:
            swipe_out = ci_from.getTxOutInfo(swipe_txid, 0)
        except Exception as e:
            raise TemporaryError(
                f"Reading swipe tx failed for swap {self.log.id(swap_id)}: {e}"
            )
        swipe_depth: int = (
            0
            if swipe_out is None
            else ci_from.getChainHeight() - swipe_out["block_height"] + 1
        )
        if swipe_depth < ci_from.blocks_confirmed:
            raise TemporaryError(
                f"Swipe tx not yet confirmed for swap {self.log.id(swap_id)}, "
                f"depth {swipe_depth}."
            )

        for_ed25519: bool = True if ci_to.curve_type() == Curves.ed25519 else False
        kbsf = sc.getPathKey(
            coin_from,
            coin_to,
            swap.created_at,
            swap.contract_count,
            KeyTypes.KBSF,
            for_ed25519,
        )

        if self.haveDebugCase(DebugTypes.MAKE_INVALID_MERCY_TX, swap.bid_id):
            self.log.debug(f"Swap {self.log.id(swap_id)}: Sending an invalid keyshare.")
            kbsf = ci_to.getNewRandomKey()

        try:
            txid_hex: str = self.spendSwipePayout(
                swap, coin_from, coin_to, swipe_txid, swipe_out, kbsf, cursor
            )
        except Exception as e:
            # Requeued rather than raised: a failure that isn't transient would
            # drop the action, leaving the swap in SENDING_MERCY with nothing to
            # move it on.  The block timeout above ends it either way.
            self.log.error(
                f"Sending mercy tx failed for swap {self.log.id(swap_id)}: {e}"
            )
            sc.createActionInSession(
                sc.get_delay_retry_seconds(),
                ActionTypes.SEND_GS_MERCY_TX,
                swap.bid_id,
                cursor,
            )
            return

        db_tx = SwapTx(
            bid_id=swap.bid_id,
            tx_type=TxTypes.MERCY,
            txid=bytes.fromhex(txid_hex),
        )
        db_tx.setState(TxStates.TX_SENT)
        sc.add(db_tx, cursor, upsert=True)

        self.log.info(
            f"Submitted mercy tx {sc.logIDT(bytes.fromhex(txid_hex))} for swap {self.log.id(swap_id)}."
        )
        sc.logBidEvent(swap.bid_id, EventLogTypes.MERCY_TX_PUBLISHED, "", cursor)

        if swap.state == BidStates.XMR_SWAP_FAILED_SWIPED_SENDING_MERCY:
            swap.setState(BidStates.XMR_SWAP_FAILED_SWIPED, sc.getTime())
            sc.add(swap, cursor, upsert=True)
        self.deactivateSwap(swap, "num_failed_swiped_mercy", cursor)

    def txConfirmed(self, wt: WatchedTransaction, cursor) -> None:
        txid: bytes = bytes.fromhex(wt.txid_hex)
        self.log.debug(
            f"Tx confirmed - swap: {self.log.id(wt.bid_id)}, tx: {self.log.id(txid)}"
        )

        swap = self.swap_client.queryOne(GlueSwapOffer, cursor, {"bid_id": wt.bid_id})
        if not swap:
            raise RuntimeError(f"Data not found for swap {self.log.id(wt.bid_id)}")

        reverse_bid: bool = self.swap_client.is_reverse_ads_bid(
            swap.coin_from, swap.coin_to
        )
        swap_participant: bool = swap.was_received if reverse_bid else swap.was_sent

        if wt.tx_type == TxTypes.XMR_SWAP_A_LOCK:
            # A restart's rescan finds lock tx a again, its actions are queued already
            if had_state(swap.states, BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED):
                if swap_participant:
                    self.sendCoinBLockTx(swap, cursor)
                    self.swap_client.updateDB(swap, cursor, ["bid_id"])
                return
            swap.setState(
                BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED, self.swap_client.getTime()
            )
            if swap_participant:
                self.sendCoinBLockTx(swap, cursor)
                # Retried until the timelock matures, or until the leader spends
                # the refund and it removes itself.
                self.swap_client.createActionInSession(
                    self.swap_client.get_delay_retry_seconds(),
                    ActionTypes.SWIPE_GS_SWAP_LOCK_TX_A,
                    swap.bid_id,
                    cursor,
                )
                # Either side may send the refund, and the swipe needs it mined
                self.swap_client.createActionInSession(
                    self.swap_client.get_delay_retry_seconds(),
                    ActionTypes.REFUND_GS_SWAP_LOCK_TX_A,
                    swap.bid_id,
                    cursor,
                )
            else:
                # Polled until lock tx b is deep enough, or the refund too near to release
                self.swap_client.createActionInSession(
                    self.swap_client.get_delay_retry_seconds(),
                    ActionTypes.SEND_GS_SWAP_RELEASE,
                    swap.bid_id,
                    cursor,
                )
                # Polled until lock tx a is spent, or its refund timelock matures
                self.swap_client.createActionInSession(
                    self.swap_client.get_delay_retry_seconds(),
                    ActionTypes.REFUND_GS_SWAP_LOCK_TX_A,
                    swap.bid_id,
                    cursor,
                )
            self.swap_client.updateDB(
                swap,
                cursor,
                [
                    "bid_id",
                ],
            )
        else:
            raise RuntimeError(f"Unknown tx type {wt.tx_type}")

    def setTxBlockInfo(self, ci, db_tx, height: int | None) -> None:
        """Records the block at height, none for an unconfirmed tx (height 0)."""
        if height is not None and height > 0:
            self.swap_client.setTxBlockInfoFromHeight(ci, db_tx, height)
        else:
            db_tx.block_hash = db_tx.block_height = db_tx.block_time = None

    def setTxBlock(self, ci, txid: bytes, height: int | None, cursor) -> None:
        """Records the block a swap tx is in, None once a reorg drops it."""
        sc = self.swap_client
        for db_tx in sc.query(SwapTx, cursor, {"txid": txid}):
            if db_tx.block_height == height:
                continue
            self.setTxBlockInfo(ci, db_tx, height)
            sc.updateDB(
                db_tx,
                cursor,
                ["bid_id", "tx_type"],
                ["block_hash", "block_height", "block_time"],
            )

    def setTxState(
        self, txid: bytes, new_state: int, new_block_hash: bytes, cursor=None
    ) -> None:
        try:
            use_cursor = self.swap_client.openDB(cursor)

            query = (
                "SELECT state, states, block_hash FROM transactions WHERE txid = :txid"
            )
            rows = use_cursor.execute(query, {"txid": txid}).fetchall()
            if len(rows) < 1:
                raise ValueError("Transaction {} not found".format(self.log.id(txid)))
            state, states, block_hash = rows[0]

            if state == new_state and block_hash == new_block_hash:
                return
            set_state(self.swap_client, new_state, states)

            query = "UPDATE transactions SET state = :state, states = :states, block_hash = :block_hash WHERE txid = :txid"
            use_cursor.execute(
                query,
                {
                    "txid": txid,
                    "state": new_state,
                    "states": states,
                    "block_hash": new_block_hash,
                },
            )
        finally:
            if cursor is None:
                self.swap_client.closeDB(use_cursor)

    def processFoundTransaction(
        self,
        watched_txn: WatchedTransaction,
        block_hash_hex: str,
        block_height: int,
        chain_blocks: int,
    ) -> None:
        new_block_hash = bytes.fromhex(block_hash_hex)
        watched_txn.block_hash = new_block_hash

        txid = bytes.fromhex(watched_txn.txid_hex)

        new_state: int = TxStates.TX_IN_CHAIN
        watched_txn.depth: int = chain_blocks - block_height
        ci = self.swap_client.ci(watched_txn.coin_type)
        if watched_txn.depth + 1 >= self.lockAConfirmations(ci):
            new_state = TxStates.TX_CONFIRMED

        cursor = self.swap_client.openDB()
        try:
            self.setTxState(txid, new_state, new_block_hash, cursor)
            self.setTxBlock(ci, txid, block_height, cursor)
        finally:
            self.swap_client.closeDB(cursor)

    def processSpentOutput(
        self, coin_type, watched_output, spend_txid_hex, spend_n, spend_txn, height: int
    ) -> None:
        self.log.debug(
            f"processSpentOutput bid_id {self.log.id(watched_output.bid_id)}"
        )
        if watched_output.tx_type == TxTypes.XMR_SWAP_A_LOCK:
            self.processLockTxASpend(
                watched_output.bid_id, spend_txid_hex, spend_txn["hex"], height
            )
        elif watched_output.tx_type == TxTypes.XMR_SWAP_A_LOCK_REFUND:
            self.processLockRefundTxASpend(
                watched_output.bid_id, spend_txid_hex, spend_txn["hex"]
            )
        elif watched_output.tx_type == TxTypes.MERCY:
            self.processMercyTx(watched_output.bid_id, spend_txid_hex, spend_txn)
        elif watched_output.tx_type == TxTypes.XMR_SWAP_B_LOCK:
            self.processLockTxBSpend(
                watched_output.bid_id, spend_txid_hex, spend_txn, height
            )
        elif watched_output.tx_type == TxTypes.XMR_SWAP_A_LOCK_INPUT:
            self.processLockTxAInputSpend(watched_output.bid_id, spend_txid_hex)
        else:
            self.log.warning(
                f"Unknown swap type for {self.log.id(watched_output.bid_id)}"
            )

        self.swap_client.removeWatchedOutput(
            coin_type, watched_output.bid_id, watched_output.txid_hex
        )

    def run_forever(self, threaded=False):
        if self.nostr_link is not None:
            self.nostr_link.start()
        return super().run_forever(threaded=threaded)

    def shutdown_gracefully(self, *args, **kwargs):
        if self.nostr_link is not None:
            self.nostr_link.stop()
        return super().shutdown_gracefully(*args, **kwargs)

    def server_close(self):
        if self.nostr_link is not None:
            self.nostr_link.stop()
        super().server_close()

    def newClient(self, client, server):
        self.log.debug(f'glue new_client {client["id"]}')
        # From anyone but the proxy the header is attacker-controlled.
        address = client["address"][0]
        if address in self.trusted_proxies:
            address = client["handler"].headers.get("x-real-ip", address)
        client["remote_addr"] = address
        address_key = self.addressKey(client)

        address_misbehaving, expires = self._address_misbehaviour_scores.get(
            address_key, (0, 0)
        )
        if (
            address_misbehaving >= MAX_CLIENT_MISBEHAVING
            and expires > self.swap_client.getTime()
        ):
            self.log.warning(
                f'Disconnecting banned address {address}, client {client["id"]}'
            )
            client["handler"].send_close(reason="ban".encode("utf-8"))
            client["handler"].keep_alive = False
            return

        connections = sum(
            1 for c in server.clients if self.addressKey(c) == address_key
        )
        if connections > self.max_connections_per_address:
            self.log.warning(
                f'Disconnecting client {client["id"]}: {address_key} has {connections} connections'
            )
            client["handler"].send_close(reason="busy".encode("utf-8"))
            client["handler"].keep_alive = False

    def addressKey(self, client) -> str | None:
        """What the connection cap and the address ban count a client by."""
        address = client.get("remote_addr")
        if address is None:
            return None
        return lockoutKey(address, self.address_ipv6_prefix)

    def clientLeft(self, client, server):
        if client is None:
            return
        self.log.debug(f'glue client_left {client["id"]}')
        # Sent before it left, so still to be processed; only the ack is lost.
        client["departed"] = True
        if "liteclient" in client:
            self.drainClientQueue(client)

    def recordClient(
        self,
        client_pubkey: bytes | None,
        protocol_version: int,
        cursor,
        client_pkh: bytes | None = None,
    ) -> None:
        # The row outlives the in-memory LiteClient, so a client still lists
        # after it disconnects
        now: int = self.swap_client.getTime()
        if client_pkh is None:
            client_pkh = hash160(client_pubkey)
        try:
            use_cursor = self.swap_client.openDB(cursor)
            glue_client = self.swap_client.queryOne(
                GlueClient, use_cursor, {"client_pkh": client_pkh}
            )
            if glue_client is None:
                glue_client = GlueClient(
                    client_pkh=client_pkh,
                    client_pubkey=client_pubkey,
                    created_at=now,
                    last_seen_at=now,
                    client_protocol_version=protocol_version,
                    misbehaving=0,
                    banned_until=0,
                    num_requests=0,
                    num_successful_swaps=0,
                    num_missing_fees=0,
                    num_failed_refunded=0,
                    num_failed_swiped_gain=0,
                    num_failed_swiped_loss=0,
                    num_failed_swiped_mercy=0,
                    num_failed_error=0,
                )
                self.swap_client.add(glue_client, use_cursor)
                return
            glue_client.last_seen_at = now
            glue_client.client_protocol_version = protocol_version
            update_columns = ["last_seen_at", "client_protocol_version"]
            self.swap_client.updateDB(
                glue_client, use_cursor, ["client_pkh"], update_columns
            )
        finally:
            if cursor is None:
                self.swap_client.closeDB(use_cursor)

    def getClientPkhForSwap(self, swap, cursor):
        # GlueSwapOffer only carries the request id, the pkh is on the request
        if swap is None or swap.request_id is None:
            return None
        try:
            use_cursor = self.swap_client.openDB(cursor)
            swap_request = self.swap_client.queryOne(
                GlueSwapRequest, use_cursor, {"request_id": swap.request_id}
            )
            return None if swap_request is None else swap_request.client_pkh
        finally:
            if cursor is None:
                self.swap_client.closeDB(use_cursor, commit=False)

    _VALID_CLIENT_COUNTERS = frozenset(
        {
            "num_requests",
            "num_successful_swaps",
            "num_missing_fees",
            "num_failed_refunded",
            "num_failed_swiped_gain",
            "num_failed_swiped_loss",
            "num_failed_swiped_mercy",
            "num_failed_error",
        }
    )

    def incrementClientCounter(self, client_pkh: bytes, column: str, cursor) -> None:
        if client_pkh is None:
            return
        ensure(
            column in self._VALID_CLIENT_COUNTERS, f"Invalid counter column: {column}"
        )
        try:
            use_cursor = self.swap_client.openDB(cursor)
            glue_client = self.swap_client.queryOne(
                GlueClient, use_cursor, {"client_pkh": client_pkh}
            )
            if glue_client is None:
                self.log.warning(
                    f"incrementClientCounter: Unknown client {self.log.id(client_pkh)}"
                )
                return
            setattr(glue_client, column, (getattr(glue_client, column) or 0) + 1)
            self.swap_client.updateDB(glue_client, use_cursor, ["client_pkh"], [column])
        finally:
            if cursor is None:
                self.swap_client.closeDB(use_cursor)

    def headerMerkleCache(self, ci) -> HeaderMerkleCache:
        cache = self.header_merkle.get(ci.coin_type())
        if cache is None:
            cursor = self.swap_client.openDB()
            try:
                row = self.swap_client.queryOne(
                    GlueHeaderMerkle, cursor, {"coin_type": int(ci.coin_type())}
                )
            finally:
                self.swap_client.closeDB(cursor)
            if row is None:
                cache = HeaderMerkleCache(ci.getBlockHashes)
            else:
                level = [row.level[i : i + 32] for i in range(0, len(row.level), 32)]
                cache = HeaderMerkleCache(
                    ci.getBlockHashes, row.depth_higher, row.length, level
                )
            self.header_merkle[ci.coin_type()] = cache
        return cache

    def storeHeaderMerkleCache(self, ci, cache: HeaderMerkleCache) -> None:
        cursor = self.swap_client.openDB()
        try:
            row = self.swap_client.queryOne(
                GlueHeaderMerkle, cursor, {"coin_type": int(ci.coin_type())}
            )
            level: bytes = b"".join(cache.level)
            if row is None:
                self.swap_client.add(
                    GlueHeaderMerkle(
                        coin_type=int(ci.coin_type()),
                        depth_higher=cache.depth_higher,
                        length=cache.length,
                        level=level,
                    ),
                    cursor,
                )
            else:
                row.depth_higher = cache.depth_higher
                row.length = cache.length
                row.level = level
                self.swap_client.updateDB(
                    row, cursor, ["coin_type"], ["depth_higher", "length", "level"]
                )
        finally:
            self.swap_client.closeDB(cursor)

    def extendHeaderMerkleCache(self, ci, length: int) -> HeaderMerkleCache:
        # Published caches are never mutated, so readers use them without the lock
        with self.header_merkle_lock:
            cache = self.headerMerkleCache(ci)
        if cache.length >= length:
            return cache
        extended = HeaderMerkleCache(
            cache.source_func, cache.depth_higher, cache.length, list(cache.level)
        )
        extended.extend_to(length)
        with self.header_merkle_lock:
            current = self.header_merkle[ci.coin_type()]
            if current.length >= extended.length:
                return current
            self.header_merkle[ci.coin_type()] = extended
        with self.header_merkle_store_lock:
            with self.header_merkle_lock:
                if self.header_merkle[ci.coin_type()] is not extended:
                    return extended
            self.storeHeaderMerkleCache(ci, extended)
        return extended

    def checkHeaderMerkleCache(self, ci) -> HeaderMerkleCache:
        with self.header_merkle_lock:
            cache = self.headerMerkleCache(ci)
        if cache.length == 0:
            return cache
        (tip_hash,) = ci.getBlockHashes(cache.length - 1, 1)
        if tip_hash == cache.tip_hash:
            return cache
        checked = HeaderMerkleCache(
            cache.source_func, cache.depth_higher, cache.length, list(cache.level)
        )
        stale: int = checked.stale_segments()
        if stale > 0:
            self.log.warning(
                f"{ci.coin_name()} reorg below the anchor: rebuilding {stale} header merkle segments"
            )
        full: int = (checked.length >> checked.depth_higher) - stale
        checked.truncate(full << checked.depth_higher)
        checked.extend_to(cache.length)
        if checked.tip_hash is None:
            checked.tip_hash = tip_hash
        with self.header_merkle_lock:
            if self.header_merkle.get(ci.coin_type()) is not cache:
                return self.header_merkle[ci.coin_type()]
            self.header_merkle[ci.coin_type()] = checked
        with self.header_merkle_store_lock:
            with self.header_merkle_lock:
                if self.header_merkle[ci.coin_type()] is not checked:
                    return checked
            self.storeHeaderMerkleCache(ci, checked)
        return checked

    def headerMerkleFrontier(self, ci, height: int) -> MerkleFrontier:
        cache = self.extendHeaderMerkleCache(ci, height + 1)
        with self.header_merkle_lock:
            recent = self.recent_leaves.get(ci.coin_type())
            if recent is None or recent.depth_higher != cache.depth_higher:
                recent = RecentLeaves(cache.source_func, cache.depth_higher)
                self.recent_leaves[ci.coin_type()] = recent
        return cache.frontier(height + 1, recent.get)

    def buildHeaderMerkleCaches(self) -> None:
        delay_event = self.swap_client.delay_event
        while not delay_event.is_set():
            try:
                ci = self.swap_client.ci(Coins.PART)
                height: int = ci.getBlockHeader(ci.getBestBlockHash())["height"]
                length: int = max(height - CHAIN_ANCHOR_OFFSET, 0) + 1
                cache = self.checkHeaderMerkleCache(ci)
                if cache.length < length:
                    self.log.info(
                        f"Building PART header merkle cache from {cache.length} to {length - 1}"
                    )
                while cache.length < length:
                    if delay_event.is_set():
                        return
                    cache = self.extendHeaderMerkleCache(
                        ci, min(cache.length + HEADER_MERKLE_BUILD_CHUNK, length)
                    )
                self.header_merkle_ready.set()
                self.log.info(f"PART header merkle cache built to {cache.length - 1}")
                return
            except Exception as e:
                self.log.warning(
                    f"PART header merkle cache not built: {type(e).__name__}: {e}"
                )
            delay_event.wait(60)

    def misbehaving(self, client, amount, reason):
        self.log.debug(f"misbehaving {reason}")

        now: int = self.swap_client.getTime()
        liteclient = client.get("liteclient", None)
        glue_client = None
        if liteclient is not None:
            cursor = self.swap_client.openDB()
            try:
                glue_client = self.swap_client.queryOne(
                    GlueClient, cursor, {"client_pkh": liteclient.client_pkh}
                )
                if glue_client is not None:
                    if now - glue_client.last_seen_at > self.ban_seconds:
                        glue_client.misbehaving = 0
                    glue_client.misbehaving += amount
                    glue_client.last_seen_at = now
                    total = glue_client.misbehaving
                    if total >= MAX_CLIENT_MISBEHAVING:
                        glue_client.banned_until = now + self.ban_seconds
                    self.swap_client.updateDB(
                        glue_client,
                        cursor,
                        ["client_pkh"],
                        ["misbehaving", "banned_until", "last_seen_at"],
                    )
            finally:
                self.swap_client.closeDB(cursor)
        # A provider's relayed clients have no address of their own
        address = self.addressKey(client)
        if address is not None:
            address_misbehaving, expires = self._address_misbehaviour_scores.pop(
                address, (0, 0)
            )
            address_total = (address_misbehaving if expires > now else 0) + amount
            if len(self._address_misbehaviour_scores) >= MAX_TRACKED_ADDRESSES:
                del self._address_misbehaviour_scores[
                    next(iter(self._address_misbehaviour_scores))
                ]
            self._address_misbehaviour_scores[address] = (
                address_total,
                now + self.ban_seconds,
            )
            total = address_total if glue_client is None else max(total, address_total)
        elif glue_client is None:
            total = amount

        if total >= MAX_CLIENT_MISBEHAVING:
            self.log.warning(
                f'Disconnecting client {client["id"]}, misbehaving {total}'
            )
            client["handler"].send_close(reason="misb".encode("utf-8"))
            client["handler"].keep_alive = False

    def freshHandshake(self, client, msg) -> bool:
        # The smsg mac binds the timestamp, so a replay cannot refresh it.
        now: int = self.swap_client.getTime()
        if abs(now - msg["sent"]) > self.handshake_max_age_seconds:
            # A relay decides when a Nostr event arrives, and replays a backlog after a restart
            if client.get("nostr"):
                self.log.debug(f'Dropped a stale handshake from client {client["id"]}')
                return False
            self.misbehaving(client, 10, "Stale handshake")
            return False
        with self._seen_handshakes_lock:
            while self._seen_handshakes:
                if next(iter(self._seen_handshakes.values())) > now:
                    break
                self._seen_handshakes.popitem(last=False)
            # The msgid also covers header bytes outside the mac, so a replay can change it
            replayed: bool = msg["mac"] in self._seen_handshakes
            if not replayed:
                if len(self._seen_handshakes) >= self.max_seen_handshakes:
                    self._seen_handshakes.popitem(last=False)
                self._seen_handshakes[msg["mac"]] = (
                    now + self.handshake_max_age_seconds * 2
                )
        if replayed:
            self.misbehaving(client, 10, "Replayed handshake")
            return False
        return True

    def processHandshake(self, client, msg):
        msg_bytes = bytes.fromhex(msg["hex"][2:])
        msg_data = Handshake(init_all=False)
        try:
            msg_data.from_bytes(msg_bytes)
        except Exception as e:
            self.log.debug(f"Failed to decode Handshake message {e}")
            self.misbehaving(client, 10, "Invalid Handshake message")
            return

        # Checked before freshHandshake records it, so a copy can't make the app's own a replay
        if client.get("nostr") and getattr(
            msg_data, "nostr_pubkey", b""
        ) != bytes.fromhex(client["handler"].pubkey):
            self.misbehaving(client, 100, "Handshake names another Nostr key")
            return

        if not self.freshHandshake(client, msg):
            return

        client_id = client["id"]

        protocol_version = agreeProtocolVersion(msg_data)
        if protocol_version is None:
            self.log.warning(f"Disconnecting client {client['id']}, bad version")
            client["handler"].send_close(reason="badv".encode("utf-8"))
            return

        if msg_data.chain != CHAIN_TYPES.get(self.swap_client.chain, 0):
            self.log.warning(f"Disconnecting client {client['id']}, wrong network")
            client["handler"].send_close(reason="badn".encode("utf-8"))
            return

        if "liteclient" in client:
            registered = client["liteclient"]
            if registered.client_pubkey != bytes.fromhex(msg["pubkey_from"]):
                self.misbehaving(client, 100, "Mismatched pubkey")
                return
            # The client sent it before our reply reached it: answer again
            registered.server_settings_hash = msg_data.server_settings_hash
            registered.client_protocol_version = protocol_version
            registered.state = LiteClientStates.UNINITIALISED
            return
        client_name: str = msg_data.client
        if len(client_name) > MAX_CLIENT_NAME_BYTES or not all(
            c.isascii() and (c.isalnum() or c in "._-") for c in client_name
        ):
            self.misbehaving(client, 10, "Invalid client name")
            return
        lc = LiteClient(client_id, bytes.fromhex(msg["pubkey_from"]), protocol_version)
        lc.client = client_name

        cursor = self.swap_client.openDB()
        try:
            glue_client = self.swap_client.queryOne(
                GlueClient, cursor, {"client_pkh": lc.client_pkh}
            )
            if glue_client is not None:
                now: int = self.swap_client.getTime()
                if glue_client.banned_until and glue_client.banned_until > now:
                    self.log.warning(f'Disconnecting banned client {client["id"]}')
                    client["handler"].send_close(reason="ban".encode("utf-8"))
                    client["handler"].keep_alive = False
                    return
                if glue_client.banned_until:
                    glue_client.banned_until = 0
                    glue_client.misbehaving = 0
                    self.swap_client.updateDB(
                        glue_client,
                        cursor,
                        ["client_pkh"],
                        ["misbehaving", "banned_until"],
                    )
        finally:
            self.swap_client.closeDB(cursor)

        try:
            lc.coins = decode_handshake_coins(msg_data.coins)
        except ValueError as e:
            self.misbehaving(client, 100, str(e))
            return
        lc.server_settings_hash = msg_data.server_settings_hash
        countFor(self.handshakes, lc.client_pubkey)

        for other in list(self.clients):
            other_lc = other.get("liteclient")
            if (
                other is client
                or other_lc is None
                or other_lc.client_pkh != lc.client_pkh
            ):
                continue
            self.log.info(
                f"Closing client {other['id']}, client {client_id} has its key"
            )
            del other["liteclient"]
            other["handler"].send_close(reason="dup".encode("utf-8"))
            other["handler"].keep_alive = False
        client["liteclient"] = lc
        self.log.info(
            f"Client {client_id} handshake, keyid {self.log.id(lc.client_pkh)}, client {lc.client},"
            f" protocol {lc.client_protocol_version}"
        )
        self.recordClient(lc.client_pubkey, lc.client_protocol_version, None)

    def processSwapRequest(self, client, msg):
        self.log.debug("processSwapRequest")
        msg_id: bytes = bytes.fromhex(msg["msgid"])
        msg_bytes: bytes = bytes.fromhex(msg["hex"][2:])
        liteclient = client["liteclient"]
        if (
            len(msg_bytes)
            > MAX_REQUEST_BYTES + MAX_REQUEST_BYTES_PER_UTXO * self.max_request_utxos
        ):
            self.misbehaving(client, 10, "Oversized SwapRequest message")
            return
        msg_data = SwapRequest(init_all=False)
        try:
            msg_data.from_bytes(msg_bytes)
            # The stored and forwarded request is the re-encoding, which must keep its id
            if msg_data.to_bytes() != msg_bytes:
                raise ValueError("Not in canonical encoding")
            if (
                msg_data.coin_type_from not in liteclient.coins
                or msg_data.coin_type_to not in liteclient.coins
                or msg_data.coin_type_from == msg_data.coin_type_to
            ):
                raise ValueError("Invalid coins")
            request_id: bytes = payloadId(
                MessageTypes.GLUE_SWAP_REQUEST, msg_id, msg_bytes
            )
        except Exception as e:
            self.log.debug(f"Failed to decode SwapRequest message {e}")
            self.misbehaving(client, 10, "Invalid SwapRequest message")
            return
        liteclient.message_queue.append(
            (MessageTypes.GLUE_SWAP_REQUEST, request_id, msg_data, receivedForm(msg))
        )

    def processSwapAccept(self, client, msg):
        self.log.debug("processSwapAccept")
        msg_id: bytes = bytes.fromhex(msg["msgid"])
        msg_bytes: bytes = bytes.fromhex(msg["hex"][2:])
        msg_data = SwapSign(init_all=False)
        liteclient = client["liteclient"]
        try:
            msg_data.from_bytes(msg_bytes)
            if len(msg_data.swap_id) != 28:
                raise ValueError("Invalid swap_id")
            # TODO validate data field sizes
        except Exception as e:
            self.log.debug(f"Failed to decode SwapSign message {e}")
            self.misbehaving(client, 10, "Invalid SwapSign message")
            return

        liteclient.message_queue.append(
            (MessageTypes.GLUE_SWAP_SIGN, msg_id, msg_data, receivedForm(msg))
        )

    def processBridgeAccept(self, client, msg):
        self.log.debug("processBridgeAccept")
        msg_id: bytes = bytes.fromhex(msg["msgid"])
        msg_bytes: bytes = bytes.fromhex(msg["hex"][2:])
        msg_data = BridgeAccept(init_all=False)
        liteclient = client["liteclient"]
        try:
            msg_data.from_bytes(msg_bytes)
            if len(msg_data.bridged_offer_id) != 28:
                raise ValueError("Invalid bridged_offer_id")
        except Exception as e:
            self.log.debug(f"Failed to decode BridgeAccept message {e}")
            self.misbehaving(client, 10, "Invalid BridgeAccept message")
            return

        liteclient.message_queue.append(
            (MessageTypes.GLUE_BRIDGE_ACCEPT, msg_id, msg_data, receivedForm(msg))
        )

    def processPrivateAccept(self, client, msg):
        self.log.debug("processPrivateAccept")
        msg_id: bytes = bytes.fromhex(msg["msgid"])
        msg_bytes: bytes = bytes.fromhex(msg["hex"][2:])
        msg_data = PrivateAccept(init_all=False)
        liteclient = client["liteclient"]
        try:
            msg_data.from_bytes(msg_bytes)
            if len(msg_data.private_offer_id) != 28:
                raise ValueError("Invalid private_offer_id")
        except Exception as e:
            self.log.debug(f"Failed to decode PrivateAccept message {e}")
            self.misbehaving(client, 10, "Invalid PrivateAccept message")
            return

        liteclient.message_queue.append(
            (MessageTypes.GLUE_PRIVATE_ACCEPT, msg_id, msg_data, receivedForm(msg))
        )

    def processRequestRevoke(self, client, msg):
        self.log.debug("processRequestRevoke")
        msg_id: bytes = bytes.fromhex(msg["msgid"])
        msg_bytes: bytes = bytes.fromhex(msg["hex"][2:])
        msg_data = RequestRevoke(init_all=False)
        liteclient = client["liteclient"]
        try:
            msg_data.from_bytes(msg_bytes)
            if len(msg_data.request_id) != 28:
                raise ValueError("Invalid request_id")
        except Exception as e:
            self.log.debug(f"Failed to decode RequestRevoke message {e}")
            self.misbehaving(client, 10, "Invalid RequestRevoke message")
            return

        liteclient.message_queue.append(
            (MessageTypes.GLUE_REQUEST_REVOKE, msg_id, msg_data, receivedForm(msg))
        )

    def processHeaderRootRequest(self, client, msg):
        self.log.debug("processHeaderRootRequest")
        msg_id: bytes = bytes.fromhex(msg["msgid"])
        msg_bytes: bytes = bytes.fromhex(msg["hex"][2:])
        msg_data = HeaderRootRequest(init_all=False)
        liteclient = client["liteclient"]
        try:
            msg_data.from_bytes(msg_bytes)
            if (
                msg_data.coin_id != Coins.PART
                or msg_data.coin_id not in liteclient.coins
            ):
                raise ValueError("No header root for coin")
        except Exception as e:
            self.log.debug(f"Failed to decode HeaderRootRequest message {e}")
            self.misbehaving(client, 10, "Invalid HeaderRootRequest message")
            return

        liteclient.message_queue.append(
            (MessageTypes.GLUE_HEADER_ROOT_REQUEST, msg_id, msg_data, receivedForm(msg))
        )

    def processOffersEstimateRequest(self, client, msg):
        self.log.debug("processOffersEstimateRequest")
        msg_id: bytes = bytes.fromhex(msg["msgid"])
        msg_bytes: bytes = bytes.fromhex(msg["hex"][2:])
        msg_data = OffersEstimateRequest(init_all=False)
        liteclient = client["liteclient"]
        try:
            msg_data.from_bytes(msg_bytes)
            if (
                msg_data.coin_type_from not in liteclient.coins
                or msg_data.coin_type_to not in liteclient.coins
                or msg_data.coin_type_from == msg_data.coin_type_to
            ):
                raise ValueError("Invalid coins")
            if msg_data.amount_from <= 0 or msg_data.min_amount_to <= 0:
                raise ValueError("Invalid amounts")
            if msg_data.spend_all not in (0, 1):
                raise ValueError("Invalid spend_all")
            if not 0 <= msg_data.wait_seconds <= MAX_ESTIMATE_WAIT_SECONDS:
                raise ValueError("Invalid wait_seconds")
        except Exception as e:
            self.log.debug(f"Failed to decode OffersEstimateRequest message {e}")
            self.misbehaving(client, 10, "Invalid OffersEstimateRequest message")
            return
        now: int = self.swap_client.getTime()
        if now - liteclient.last_estimate_at < OFFERS_ESTIMATE_INTERVAL:
            # A relay can hold an app's requests back and deliver them together
            if client.get("nostr"):
                self.log.debug(
                    f'Dropped an early offers estimate from client {client["id"]}'
                )
                return
            self.misbehaving(client, 10, "Offers estimates too often")
            return
        liteclient.last_estimate_at = now

        liteclient.message_queue.append(
            (
                MessageTypes.GLUE_OFFERS_ESTIMATE_REQUEST,
                msg_id,
                msg_data,
                receivedForm(msg),
            )
        )

    def processSwapRecoveryRequest(self, client, msg):
        self.log.debug("processSwapRecoveryRequest")
        msg_id: bytes = bytes.fromhex(msg["msgid"])
        msg_bytes: bytes = bytes.fromhex(msg["hex"][2:])
        msg_data = SwapRecoveryRequest(init_all=False)
        try:
            msg_data.from_bytes(msg_bytes)
        except Exception as e:
            self.log.debug(f"Failed to decode SwapRecoveryRequest message {e}")
            self.misbehaving(client, 10, "Invalid SwapRecoveryRequest message")
            return
        client["liteclient"].message_queue.append(
            (
                MessageTypes.GLUE_SWAP_RECOVERY_REQUEST,
                msg_id,
                msg_data,
                receivedForm(msg),
            )
        )

    def processSwapEnded(self, client, msg):
        self.log.debug("processSwapEnded")
        msg_id: bytes = bytes.fromhex(msg["msgid"])
        msg_bytes: bytes = bytes.fromhex(msg["hex"][2:])
        msg_data = SwapEnded(init_all=False)
        try:
            msg_data.from_bytes(msg_bytes)
        except Exception as e:
            self.log.debug(f"Failed to decode SwapEnded message {e}")
            self.misbehaving(client, 10, "Invalid SwapEnded message")
            return
        client["liteclient"].message_queue.append(
            (
                MessageTypes.GLUE_SWAP_ENDED,
                msg_id,
                msg_data,
                receivedForm(msg),
            )
        )

    def processSwapRelease(self, client, msg):
        self.log.debug("processSwapRelease")
        msg_id: bytes = bytes.fromhex(msg["msgid"])
        msg_bytes: bytes = bytes.fromhex(msg["hex"][2:])
        msg_data = SwapRelease(init_all=False)
        liteclient = client["liteclient"]
        try:
            msg_data.from_bytes(msg_bytes)
            if len(msg_data.swap_id) != 28:
                raise ValueError("Invalid swap_id")
        except Exception as e:
            self.log.debug(f"Failed to decode SwapRelease message {e}")
            self.misbehaving(client, 10, "Invalid SwapRelease message")
            return

        liteclient.message_queue.append(
            (MessageTypes.GLUE_SWAP_RELEASE, msg_id, msg_data, receivedForm(msg))
        )

    def processBlockHeader(self, client, msg):
        self.log.debug("processBlockHeader")
        msg_id: bytes = bytes.fromhex(msg["msgid"])
        msg_bytes: bytes = bytes.fromhex(msg["hex"][2:])
        msg_data = BlockHeader(init_all=False)
        liteclient = client["liteclient"]
        try:
            msg_data.from_bytes(msg_bytes)
            try:
                Coins(msg_data.coin_type)
            except Exception as e:  # noqa: F841
                raise ValueError("Unknown coinid")
            if len(msg_data.block_hash) != 32:
                raise ValueError("Invalid block_hash")

        except Exception as e:
            self.log.debug(f"Failed to decode BlockHeader message {e}")
            self.misbehaving(client, 10, "Invalid BlockHeader message")
            return

        liteclient.message_queue.append(
            (MessageTypes.GLUE_BLOCK_HEADER, msg_id, msg_data, receivedForm(msg))
        )

    def processAck(self, client, msg):
        self.log.debug("processAck")
        msg_id: bytes = bytes.fromhex(msg["msgid"])
        msg_bytes: bytes = bytes.fromhex(msg["hex"][2:])
        msg_data = Ack(init_all=False)
        liteclient = client["liteclient"]
        try:
            msg_data.from_bytes(msg_bytes)
            if len(msg_data.message_id) != 28:
                raise ValueError("Invalid message_id")
        except Exception as e:
            self.log.debug(f"Failed to decode Ack message {e}")
            self.misbehaving(client, 10, "Invalid Ack message")
            return

        liteclient.message_queue.append(
            (MessageTypes.GLUE_ACK, msg_id, msg_data, receivedForm(msg))
        )

    def binaryMessageReceived(self, client, server, data):
        if client is None:
            self.log.warning("Binary message received with uninitialised client")
            self.logD(LC.NET, f"Message: {data.hex()}")
            return
        self.logD(LC.NET, f'glue binary message received {client["id"]} {data.hex()}')

        liteclient = client.get("liteclient", None)
        if (
            liteclient is not None
            and len(liteclient.message_queue) >= self.max_client_queue
        ):
            self.misbehaving(client, 5, "Message queue full")
            return

        try:
            self.receiveMessage(client, data)
        except Exception as e:
            self.misbehaving(client, 10, f"Unprocessable message: {e}")
            if self.swap_client.debug:
                self.log.error(traceback.format_exc())

    def receiveMessage(self, client, data) -> None:
        decoded_msg = smsgDecrypt(self.server_key, bytes(data), True)
        ensure(
            decoded_msg["smsg_version"] == SMSG_VERSION_BOUND,
            f"Unsupported smsg version {decoded_msg['smsg_version'].hex()}",
        )
        decoded_msg["client_id"] = client["id"]

        msg_type = int(decoded_msg["hex"][:2], 16)

        if self.dispatchOtherMessage(client, msg_type, decoded_msg):
            return

        if msg_type == MessageTypes.GLUE_HANDSHAKE:
            self.processHandshake(client, decoded_msg)
            return

        if msg_type == MessageTypes.GLUE_KEEPALIVE:
            self.processKeepAlive(client, decoded_msg)
            return

        if "liteclient" not in client:
            # Nostr has no connection to lose, so a glue restart leaves the app thinking it shook hands
            if client.get("nostr", False):
                self.askForHandshake(client, decoded_msg)
                return
            self.misbehaving(client, 10, "Unexpected message")
            return
        liteclient = client["liteclient"]
        if liteclient.client_pubkey != bytes.fromhex(decoded_msg["pubkey_from"]):
            self.misbehaving(client, 100, "Mismatched pubkey")
            return

        self.dispatchClientMessage(client, msg_type, decoded_msg)

    def processKeepAlive(self, client, msg) -> None:
        msg_data = KeepAlive(init_all=False)
        try:
            msg_data.from_bytes(bytes.fromhex(msg["hex"][2:]))
        except Exception as e:
            self.log.debug(f"Failed to decode KeepAlive message {e}")
            self.misbehaving(client, 10, "Invalid KeepAlive message")
            return
        liteclient = client.get("liteclient")
        if liteclient is not None and liteclient.client_pubkey == bytes.fromhex(
            msg["pubkey_from"]
        ):
            return
        self.askForHandshake(client, msg)

    def askForHandshake(self, client, msg) -> None:
        payload = (
            bytes((MessageTypes.GLUE_KEEPALIVE,))
            + KeepAlive(handshake_required=1).to_bytes()
        )
        smsg = smsgEncrypt(
            self.server_key,
            bytes.fromhex(msg["pubkey_from"]),
            payload,
            difficulty_target=0x2100FFFF,
            smsg_version=SMSG_VERSION_BOUND,
        )
        client["handler"].send_bytes(smsg)

    def dispatchOtherMessage(self, client, msg_type: int, decoded_msg) -> bool:
        return False

    def dispatchClientMessage(self, client, msg_type: int, decoded_msg) -> None:
        if msg_type == MessageTypes.GLUE_SWAP_REQUEST:
            self.processSwapRequest(client, decoded_msg)
        elif msg_type == MessageTypes.GLUE_SWAP_SIGN:
            self.processSwapAccept(client, decoded_msg)
        elif msg_type == MessageTypes.GLUE_SWAP_RELEASE:
            self.processSwapRelease(client, decoded_msg)
        elif msg_type == MessageTypes.GLUE_BRIDGE_ACCEPT:
            self.processBridgeAccept(client, decoded_msg)
        elif msg_type == MessageTypes.GLUE_PRIVATE_ACCEPT:
            self.processPrivateAccept(client, decoded_msg)
        elif msg_type == MessageTypes.GLUE_REQUEST_REVOKE:
            self.processRequestRevoke(client, decoded_msg)
        elif msg_type == MessageTypes.GLUE_HEADER_ROOT_REQUEST:
            self.processHeaderRootRequest(client, decoded_msg)
        elif msg_type == MessageTypes.GLUE_OFFERS_ESTIMATE_REQUEST:
            self.processOffersEstimateRequest(client, decoded_msg)
        elif msg_type == MessageTypes.GLUE_SWAP_RECOVERY_REQUEST:
            self.processSwapRecoveryRequest(client, decoded_msg)
        elif msg_type == MessageTypes.GLUE_SWAP_ENDED:
            self.processSwapEnded(client, decoded_msg)
        elif msg_type == MessageTypes.GLUE_BLOCK_HEADER:
            self.processBlockHeader(client, decoded_msg)
        elif msg_type == MessageTypes.GLUE_ACK:
            self.processAck(client, decoded_msg)
        else:
            self.log.warning(f"Unknown message type received {msg_type}")

    def messageReceived(self, client, server, msg):
        message = msg[:200] + ".." if len(msg) > 200 else msg

        self.logD(LC.NET, f'glue message_received {client["id"]} {message}')

    def lockAConfirmations(self, ci) -> int:
        return max(ci.blocks_confirmed, ci.depth_spendable())

    def checkWatchedTransactions(self):
        for c, cc in self.swap_client.coin_clients.items():
            coin_type: int = cc["coin"]
            mined = [
                wt for wt in cc["watched_transactions"] if wt.block_hash is not None
            ]
            if len(mined) < 1:
                self._watched_tx_tips.pop(coin_type, None)
                continue
            ci = self.swap_client.ci(coin_type)
            try:
                tip: str = ci.getBestBlockHash()
            except Exception as e:
                self.log.warning(f"Unable to get the {ci.coin_name()} best block: {e}")
                continue
            # A depth changes only with the best block, which any reorg changes too
            checked = self._watched_tx_tips.get(coin_type, {})
            still_checked = {}
            to_remove = []
            for wt in mined:
                key = (wt.txid_hex, wt.block_hash)
                if checked.get(key) == tip:
                    still_checked[key] = tip
                    continue

                try:
                    block_header = ci.getBlockHeader(wt.block_hash.hex())
                    current_depth: int = block_header["confirmations"]
                except Exception as e:  # noqa: F841
                    self.log.warning(
                        f"Unable to get block depth for {wt.block_hash.hex()}"
                    )
                    continue

                if current_depth < 0:
                    # Block is no longer in chain
                    # Find the fork
                    ancestor_in_chain = ci.getPrevBlockInChain(block_header)
                    fork_height: int = ancestor_in_chain["height"]
                    self.swap_client.setLastHeightCheckedStart(coin_type, fork_height)
                    wt.block_hash = None
                    txid: bytes = bytes.fromhex(wt.txid_hex)
                    cursor = self.swap_client.openDB()
                    try:
                        self.setTxState(txid, TxStates.TX_NONE, None, cursor)
                        self.setTxBlock(ci, txid, None, cursor)
                    finally:
                        self.swap_client.closeDB(cursor)
                    continue

                if current_depth < self.lockAConfirmations(ci):
                    still_checked[key] = tip
                    continue
                txid: bytes = bytes.fromhex(wt.txid_hex)
                cursor = self.swap_client.openDB()
                try:
                    self.setTxState(txid, TxStates.TX_CONFIRMED, None, cursor)
                    self.txConfirmed(wt, cursor)
                finally:
                    self.swap_client.closeDB(cursor)
                to_remove.append(wt)
                try:
                    self.betweenSwapWork()
                except Exception as e:
                    self.log.warning(f"betweenSwapWork failed: {e}")
            self._watched_tx_tips[coin_type] = still_checked
            for wt in to_remove:
                self.swap_client.removeWatchedTransaction(
                    wt.coin_type, wt.bid_id, wt.txid_hex
                )

    def listSwaps(self, filters={}, cursor=None):
        # query() already emits "WHERE 1=1", so this appends " AND ..."
        query_suffix: str = ""
        query_data = {}

        filter_coin_from = filters.get("coin_from", None)
        if filter_coin_from is not None and filter_coin_from > -1:
            query_suffix += " AND coin_from = :filter_coin_from"
            query_data["filter_coin_from"] = int(filter_coin_from)
        filter_coin_to = filters.get("coin_to", None)
        if filter_coin_to is not None and filter_coin_to > -1:
            query_suffix += " AND coin_to = :filter_coin_to"
            query_data["filter_coin_to"] = int(filter_coin_to)
        filter_state = filters.get("state", None)
        if filter_state is not None:
            query_suffix += " AND state = :filter_state"
            query_data["filter_state"] = int(filter_state)
        scope = filters.get("client_pkhs", None)
        if scope is not None:
            # The swap row carries only the request id, the pkh is on the request
            query_suffix += (
                " AND request_id IN (SELECT request_id FROM glue_swap_requests"
                f" WHERE client_pkh IN ({scopeParams(scope, query_data)}))"
            )

        # Validates the sort column and direction, don't inline it
        query_suffix += orderBy(filters, "bid_id")

        limit = filters.get("limit", None)
        offset = filters.get("offset", None)
        if limit is not None:
            query_suffix += " LIMIT :limit"
            query_data["limit"] = limit
            # sqlite rejects OFFSET without a LIMIT
            if offset is not None:
                query_suffix += " OFFSET :offset"
                query_data["offset"] = offset

        try:
            use_cursor = self.swap_client.openDB(cursor)
            return [
                swap
                for swap in self.swap_client.query(
                    GlueSwapOffer,
                    use_cursor,
                    query_suffix=query_suffix,
                    extra_query_data=query_data,
                )
            ]
        finally:
            if cursor is None:
                self.swap_client.closeDB(use_cursor, commit=False)

    def getSwap(self, swap_id: bytes, cursor=None):
        """One swap with the request it came from and the bid it was bridged to.

        Returns (swap, request, bridge), any of which may be None: a swap can
        exist before its request row is found, and only a bridged swap has a
        bridge row.
        """
        try:
            use_cursor = self.swap_client.openDB(cursor)
            swap = self.swap_client.queryOne(
                GlueSwapOffer, use_cursor, {"bid_id": swap_id}
            )
            request = None
            if swap is not None and swap.request_id is not None:
                request = self.swap_client.queryOne(
                    GlueSwapRequest, use_cursor, {"request_id": swap.request_id}
                )
            bridge = self.swap_client.queryOne(
                GlueSwapBridge, use_cursor, {"swap_id": swap_id}
            )
            return swap, request, bridge
        finally:
            if cursor is None:
                self.swap_client.closeDB(use_cursor, commit=False)

    def requestClients(self, request_ids: list[bytes], cursor=None) -> dict:
        """The client app each request came from, by request id."""
        if len(request_ids) < 1:
            return {}
        query_data = {f"request_id{i}": rid for i, rid in enumerate(request_ids)}
        try:
            use_cursor = self.swap_client.openDB(cursor)
            return dict(
                use_cursor.execute(
                    "SELECT request_id, client FROM glue_swap_requests"
                    " WHERE request_id IN ("
                    + ", ".join(":" + k for k in query_data)
                    + ")",
                    query_data,
                ).fetchall()
            )
        finally:
            if cursor is None:
                self.swap_client.closeDB(use_cursor, commit=False)

    def swapBridges(self, swap_ids: list[bytes], cursor=None) -> dict:
        """The bridge rows of the swaps that have one, by swap id."""
        if len(swap_ids) < 1:
            return {}
        query_data = {f"swap_id{i}": swap_id for i, swap_id in enumerate(swap_ids)}
        try:
            use_cursor = self.swap_client.openDB(cursor)
            return {
                bridge.swap_id: bridge
                for bridge in self.swap_client.query(
                    GlueSwapBridge,
                    use_cursor,
                    query_suffix=" AND swap_id IN ("
                    + ", ".join(":" + k for k in query_data)
                    + ")",
                    extra_query_data=query_data,
                )
            }
        finally:
            if cursor is None:
                self.swap_client.closeDB(use_cursor, commit=False)

    def listClients(self, filters={}, cursor=None):
        query_suffix: str = ""
        query_data = {}
        scope = filters.get("client_pkhs", None)
        if scope is not None:
            query_suffix += f" AND client_pkh IN ({scopeParams(scope, query_data)})"

        query_suffix += orderBy(filters, "client_pkh")

        limit = filters.get("limit", None)
        offset = filters.get("offset", None)
        if limit is not None:
            query_suffix += " LIMIT :limit"
            query_data["limit"] = limit
            # sqlite rejects OFFSET without a LIMIT
            if offset is not None:
                query_suffix += " OFFSET :offset"
                query_data["offset"] = offset

        try:
            use_cursor = self.swap_client.openDB(cursor)
            clients = [
                client
                for client in self.swap_client.query(
                    GlueClient,
                    use_cursor,
                    query_suffix=query_suffix,
                    extra_query_data=query_data,
                )
            ]
        finally:
            if cursor is None:
                self.swap_client.closeDB(use_cursor, commit=False)

        # Pair each stored client with its live connection, if any
        connected = {}
        for client in list(self.clients):
            if "liteclient" not in client:
                continue
            connected[client["liteclient"].client_pkh] = client
        return [(client, connected.get(client.client_pkh, None)) for client in clients]

    def clientProtocolVersion(self, client_pkh: bytes, cursor=None) -> int:
        client = self.getClientByPkh(client_pkh)
        if client is not None:
            return client["liteclient"].client_protocol_version
        use_cursor = self.swap_client.openDB(cursor)
        try:
            glue_client = self.swap_client.queryOne(
                GlueClient, use_cursor, {"client_pkh": client_pkh}
            )
        finally:
            if cursor is None:
                self.swap_client.closeDB(use_cursor, commit=False)
        if glue_client is not None and glue_client.client_protocol_version:
            return glue_client.client_protocol_version
        return MBSX_MIN_PROTOCOL_VERSION

    def getClientByPkh(self, client_pkh: bytes):
        for client in list(self.clients):

            if "liteclient" not in client:
                continue
            liteclient = client["liteclient"]
            # Not before our handshake reply: the app drops anything sent ahead of it
            if liteclient.state == LiteClientStates.UNINITIALISED:
                continue
            if liteclient.client_pkh == client_pkh:
                return client
        return None

    def listRequests(self, filters={}, cursor=None):
        # query() already emits "WHERE 1=1", so this appends " AND ..."
        query_suffix: str = ""
        query_data = {}
        for column in ("coin_from", "coin_to"):
            value = filters.get(column, None)
            if value is not None and value > -1:
                query_suffix += f" AND {column} = :filter_{column}"
                query_data[f"filter_{column}"] = int(value)
        filter_state = filters.get("state", None)
        if filter_state is not None:
            query_suffix += " AND state = :filter_state"
            query_data["filter_state"] = int(filter_state)
        scope = filters.get("client_pkhs", None)
        if scope is not None:
            query_suffix += f" AND client_pkh IN ({scopeParams(scope, query_data)})"
        query_suffix += orderBy(filters, "request_id")
        limit = filters.get("limit", None)
        offset = filters.get("offset", None)
        if limit is not None:
            query_suffix += " LIMIT :limit"
            query_data["limit"] = limit
            # sqlite rejects OFFSET without a LIMIT
            if offset is not None:
                query_suffix += " OFFSET :offset"
                query_data["offset"] = offset
        try:
            use_cursor = self.swap_client.openDB(cursor)
            return [
                request
                for request in self.swap_client.query(
                    GlueSwapRequest,
                    use_cursor,
                    query_suffix=query_suffix,
                    extra_query_data=query_data,
                )
            ]
        finally:
            if cursor is None:
                self.swap_client.closeDB(use_cursor, commit=False)

    def getRequest(self, request_id: bytes, cursor=None):
        """One request and the swaps it produced, newest first."""
        try:
            use_cursor = self.swap_client.openDB(cursor)
            request = self.swap_client.queryOne(
                GlueSwapRequest, use_cursor, {"request_id": request_id}
            )
            swaps = []
            if request is not None:
                swaps = [
                    swap
                    for swap in self.swap_client.query(
                        GlueSwapOffer,
                        use_cursor,
                        query_suffix=" AND request_id = :request_id ORDER BY created_at DESC",
                        extra_query_data={"request_id": request_id},
                    )
                ]
            return request, swaps
        finally:
            if cursor is None:
                self.swap_client.closeDB(use_cursor, commit=False)

    def getCounts(self, scope=None, cursor=None) -> dict:
        """Counts over the whole server, or over the clients in scope."""
        query_data = {}
        if scope is None:
            by_pkh = swaps_where = ""
            connected: int = sum(
                1 for client in list(self.clients) if "liteclient" in client
            )
        else:
            by_pkh = f" WHERE client_pkh IN ({scopeParams(scope, query_data)})"
            swaps_where = (
                " WHERE request_id IN (SELECT request_id FROM glue_swap_requests"
                + by_pkh
                + ")"
            )
            in_scope = set(scope)
            connected = sum(
                1
                for client in list(self.clients)
                if "liteclient" in client
                and client["liteclient"].client_pkh in in_scope
            )
        try:
            use_cursor = self.swap_client.openDB(cursor)
            known: int = use_cursor.execute(
                "SELECT COUNT(*) FROM glue_clients" + by_pkh, query_data
            ).fetchone()[0]
            swaps, swaps_in_progress = use_cursor.execute(
                "SELECT COUNT(*), COUNT(CASE WHEN in_progress != 0 THEN 1 END) FROM glue_swap_offers"
                + swaps_where,
                query_data,
            ).fetchone()
            failed_columns = sorted(
                c for c in self._VALID_CLIENT_COUNTERS if c.startswith("num_failed_")
            )
            swaps_failed: int = use_cursor.execute(
                "SELECT COALESCE(SUM("
                + " + ".join(f"COALESCE({c}, 0)" for c in failed_columns)
                + "), 0) FROM glue_clients"
                + by_pkh,
                query_data,
            ).fetchone()[0]
            requests_by_state = dict(
                use_cursor.execute(
                    "SELECT state, COUNT(*) FROM glue_swap_requests"
                    + by_pkh
                    + " GROUP BY state",
                    query_data,
                ).fetchall()
            )
        finally:
            if cursor is None:
                self.swap_client.closeDB(use_cursor, commit=False)
        return {
            "server": type(self).__name__,
            "server_version": self.server_version,
            "version": __version__,
            "clients": {"connected": connected, "known": known},
            "swaps": {
                "total": swaps,
                "in_progress": swaps_in_progress,
                "failed": swaps_failed,
            },
            "requests": {
                "total": sum(requests_by_state.values()),
                "received": requests_by_state.get(int(SwapRequestStates.RECEIVED), 0),
                "expired": requests_by_state.get(int(SwapRequestStates.EXPIRED), 0),
                "revoked": requests_by_state.get(int(SwapRequestStates.REVOKED), 0),
            },
        }

    def lookupSpotPrices(self, coins_list) -> dict:
        if len(coins_list) == 0:
            return {}
        try:
            return self.swap_client.lookupFiatRates(
                coins_list,
                currency_to=self.prices_currency,
                saved_ttl=self.prices_max_age_seconds,
            )
        except Exception as e:
            # A price the server hasn't got is ordinary: the fetch thread logs
            # its own failures and leaves the cache empty.
            self.log.warning(f"lookupFiatRates failed: {e}")
            return {}

    def samplePrices(self, now: int) -> None:
        rates = self.lookupSpotPrices(list(self.swap_client.activeCoins()))
        oldest_valid: int = now - self.price_average_seconds
        with self._price_samples_lock:
            for coin_id, rate in rates.items():
                self._price_samples.setdefault(coin_id, deque()).append((now, rate))
            for samples in self._price_samples.values():
                while samples and samples[0][0] <= oldest_valid:
                    samples.popleft()

    def lookupCoinPrices(self, coins_list) -> dict:
        rates = self.lookupSpotPrices(coins_list)
        if self.price_average_seconds < 1:
            return rates
        oldest_valid: int = self.swap_client.getTime() - self.price_average_seconds
        with self._price_samples_lock:
            for coin_id in rates:
                window = [
                    rate
                    for sampled_at, rate in self._price_samples.get(coin_id, ())
                    if sampled_at > oldest_valid
                ]
                if window:
                    rates[coin_id] = sum(window) / len(window)
        return rates

    def buildCoinPrices(self, coins_list, rates: dict) -> bytes:
        # Serialised CoinPrices, or empty when nothing is priced. The handshake
        # embeds this and GLUE_COIN_PRICES carries it, so both parse the same.
        packed = bytes()
        num_prices: int = 0
        for coin_id in coins_list:
            rate = rates.get(coin_id, None)
            if rate is None:
                continue
            try:
                price: int = make_int(rate, 8, r=1)
            except Exception as e:
                self.log.warning(f"Bad price for coin ID {coin_id}: {rate}, {e}")
                continue
            if price <= 0:
                continue
            packed += encode_varint(coin_id) + encode_varint(price)
            num_prices += 1

        if num_prices < 1:
            return bytes()

        msg_data = CoinPrices(init_all=False)
        msg_data.currency = fiatTicker(self.prices_currency)
        msg_data.updated_at = self.swap_client.getTime()
        msg_data.prices = packed
        return msg_data.to_bytes()

    def sendCoinPrices(self, client, rates: dict) -> None:
        liteclient = client["liteclient"]
        prices_data: bytes = self.buildCoinPrices(liteclient.coins, rates)
        if len(prices_data) < 1:
            return

        payload = bytes((MessageTypes.GLUE_COIN_PRICES,)) + prices_data
        smsg = smsgEncrypt(
            self.server_key,
            liteclient.client_pubkey,
            payload,
            difficulty_target=0x2100FFFF,
            smsg_version=SMSG_VERSION_BOUND,
        )
        # Not cached for resend: Next tick carries a fresher one.
        client["handler"].send_bytes(smsg)

    def offererReliability(self, address: str) -> int:
        """0-100 from what this server has seen of an address; 50 unseen."""
        return 50

    def storeOffer(
        self,
        offer_id: bytes,
        kind: OfferKinds,
        swap_request,
        msg,
        bsx_offer_id: bytes | None = None,
        fee_turn: str | None = None,
        offer_smsg: bytes | None = None,
    ) -> None:
        cursor = self.swap_client.openDB()
        try:
            self.swap_client.add(
                GlueOffer(
                    offer_id=offer_id,
                    offer_smsg=offer_smsg,
                    request_id=swap_request.request_id,
                    kind=kind,
                    bsx_offer_id=bsx_offer_id,
                    client_pkh=swap_request.client_pkh,
                    created_at=self.swap_client.getTime(),
                    expire_at=msg.expire_at,
                    coin_from=msg.coin_type_from,
                    coin_to=msg.coin_type_to,
                    amount_from=msg.amount_from,
                    amount_to=msg.amount_to,
                    lock_type=msg.lock_type,
                    lock_time_1=msg.lock_time_1,
                    lock_time_2=msg.lock_time_2,
                    fee_rate_from=msg.fee_rate_from,
                    fee_rate_to=msg.fee_rate_to,
                    fee_outputs=getattr(msg, "fee_outputs", None),
                    fee_turn=fee_turn,
                ),
                cursor,
            )
        finally:
            self.swap_client.closeDB(cursor)

    def feeRateRefusal(self, coin_type: int, fee_rate: int) -> str | None:
        try:
            ci = self.swap_client.ci(coin_type)
            estimate: int = ci.make_int(ci.get_fee_rate(2)[0])
        except Exception as e:
            return f"no fee estimate: {e}"
        low: int = estimate // 10
        if coin_type in self.relay_fee_floor:
            try:
                relay_fee: int = ci.make_int(ci.rpc("getnetworkinfo")["relayfee"])
                low = min(low, relay_fee)
            except Exception as e:
                self.log.debug(f"No relay fee for {ci.coin_name()}: {e}")
        high: int = min(estimate * 10, ci.make_int(MAX_FEE_RATE))
        if not low <= fee_rate <= high:
            return f"{ci.coin_name()} fee rate {fee_rate} outside {low}..{high}"
        return None

    def sendPrivateOffer(
        self, client, swap_request, amount_from: int, amount_to: int
    ) -> bytes | None:
        """Offer the request's coins from this server's own wallet."""
        ci_from = self.swap_client.ci(swap_request.coin_from)
        ci_to = self.swap_client.ci(swap_request.coin_to)

        # A spend-all request is sized to the lock fee at its own rate, so no other rate funds it
        if swap_request.spend_all:
            refusal = self.feeRateRefusal(
                swap_request.coin_from, swap_request.fee_rate_from
            )
            if refusal is not None:
                self.log.info(
                    f"No private offer for request {self.log.id(swap_request.request_id)}: {refusal}"
                )
                return None
            fee_rate_from: int = swap_request.fee_rate_from
        else:
            fee_rate_from = ci_from.make_int(ci_from.get_fee_rate(2)[0])
        fee_rate_to: int = ci_to.make_int(ci_to.get_fee_rate(2)[0])

        # An offer's coin from holds lock tx a
        mirrored: bool = self.swap_client.is_reverse_ads_bid(
            swap_request.coin_from, swap_request.coin_to
        )
        lock_type, lock_value_1, lock_value_2 = self.offerLockTerms(mirrored)

        msg = PrivateOffer(init_all=False)
        msg.protocol_version = client["liteclient"].client_protocol_version
        msg.swap_request_id = swap_request.request_id
        if mirrored:
            if ci_from.watch_blocks_for_scripts():
                self.log.info(
                    f"No private offer for request {self.log.id(swap_request.request_id)}: {ci_from.coin_name()} lock tx b is found by watched scripts"
                )
                return None
            refusal = self.reverseExposureRefusal(swap_request.coin_to, amount_to)
            if refusal is not None:
                self.log.info(
                    f"No private offer for request {self.log.id(swap_request.request_id)}: {refusal}"
                )
                return None
            msg.coin_type_from = swap_request.coin_to
            msg.coin_type_to = swap_request.coin_from
            msg.amount_from = amount_to
            msg.amount_to = amount_from
            msg.fee_rate_from = fee_rate_to
            msg.fee_rate_to = fee_rate_from
        else:
            msg.coin_type_from = swap_request.coin_from
            msg.coin_type_to = swap_request.coin_to
            msg.amount_from = amount_from
            msg.amount_to = amount_to
            msg.fee_rate_from = fee_rate_from
            msg.fee_rate_to = fee_rate_to
        msg.lock_type = lock_type
        # Delay before the chain a lock refund tx can be mined
        msg.lock_time_1 = lock_value_1
        # Delay before the follower can spend from the chain a lock refund tx
        msg.lock_time_2 = lock_value_2
        msg.expire_at = min(
            self.swap_client.getTime() + self.pushed_offer_valid_seconds,
            swap_request.expire_at,
        )

        try:
            fee_turn = self.attachOfferFees(msg, swap_request)
        except FeeRefused as e:
            self.log.info(
                f"No private offer for request {self.log.id(swap_request.request_id)}: {e}"
            )
            return None
        msg.nonce = secrets.token_bytes(16)
        self.signPrivateOffer(msg)
        payload = bytes((MessageTypes.GLUE_PRIVATE_OFFER,)) + msg.to_bytes()
        smsg = self.encryptToClient(client["liteclient"].client_pkh, payload)
        private_offer_id: bytes = payloadId(
            MessageTypes.GLUE_PRIVATE_OFFER, smsgGetID(smsg), payload[1:]
        )
        self.storeOffer(
            private_offer_id,
            OfferKinds.PRIVATE,
            swap_request,
            msg,
            fee_turn=fee_turn,
            offer_smsg=smsg,
        )

        self.log.info(
            f"Sending private offer: {self.log.id(private_offer_id)} for request: {self.log.id(swap_request.request_id)}"
        )
        client["handler"].send_bytes(smsg)
        return private_offer_id

    def sendBridgedOffer(
        self, client, swap_request, offer, xmr_offer, message_net: int = 0
    ) -> bytes:
        """Send a network offer to the node. No bid is posted until it answers."""
        msg = BridgedOffer(init_all=False)
        msg.protocol_version = client["liteclient"].client_protocol_version
        if message_net and msg.protocol_version >= PROTOCOL_BRIDGED_OFFER_NET:
            msg.message_net = message_net
        msg.swap_request_id = swap_request.request_id
        msg.bsx_offer_id = offer.offer_id
        msg.offerer_address = offer.addr_from.encode("utf-8")
        msg.offerer_reliability = self.offererReliability(offer.addr_from)
        # A reverse bid makes the node the leader, so it is shown the swap as it runs.
        if self.swap_client.is_reverse_ads_bid(offer.coin_from, offer.coin_to):
            msg.coin_type_from = offer.coin_to
            msg.coin_type_to = offer.coin_from
            msg.amount_from = offer.amount_to
            msg.amount_to = offer.amount_from
            msg.fee_rate_from = xmr_offer.b_fee_rate
            msg.fee_rate_to = xmr_offer.a_fee_rate
        else:
            msg.coin_type_from = offer.coin_from
            msg.coin_type_to = offer.coin_to
            msg.amount_from = offer.amount_from
            msg.amount_to = offer.amount_to
            msg.fee_rate_from = xmr_offer.a_fee_rate
            msg.fee_rate_to = xmr_offer.b_fee_rate
        msg.lock_type = offer.lock_type
        # What the bridged SwapSetup will carry, so the node's terms check
        # compares like with like: xmr_offer.lock_time_1 is the processed value.
        msg.lock_time_1 = offer.lock_value
        msg.lock_time_2 = offer.lock_value
        msg.expire_at = min(offer.expire_at, swap_request.expire_at)
        # Priced as bridgeOffer sizes the bid: the request's amount_from at the offer's rate
        app_pays: int = swap_request.amount_from
        app_receives: int = bridgedBidAmount(swap_request, offer)
        app_leads: bool = msg.coin_type_from == swap_request.coin_from
        fee_turn = self.attachOfferFees(
            msg,
            swap_request,
            (app_pays, app_receives) if app_leads else (app_receives, app_pays),
        )

        msg.nonce = secrets.token_bytes(16)
        payload = bytes((MessageTypes.GLUE_BRIDGED_OFFER,)) + msg.to_bytes()
        smsg = self.encryptToClient(client["liteclient"].client_pkh, payload)
        bridged_offer_id: bytes = payloadId(
            MessageTypes.GLUE_BRIDGED_OFFER, smsgGetID(smsg), payload[1:]
        )
        self.storeOffer(
            bridged_offer_id,
            OfferKinds.BRIDGED,
            swap_request,
            msg,
            bsx_offer_id=offer.offer_id,
            fee_turn=fee_turn,
            offer_smsg=smsg,
        )

        self.log.info(
            f"Sending bridged offer: {self.log.id(bridged_offer_id)} for request: {self.log.id(swap_request.request_id)}, offer: {self.log.id(offer.offer_id)}"
        )
        client["handler"].send_bytes(smsg)
        return bridged_offer_id

    def revokeBridgedOffers(self, offer_id: bytes) -> None:
        """Tell every client holding a bridged offer that its network offer is gone."""
        cursor = self.swap_client.openDB()
        try:
            rows = cursor.execute(
                "SELECT o.offer_id, o.client_pkh, o.expire_at FROM glue_offers o"
                " JOIN glue_swap_requests r ON r.request_id = o.request_id"
                " WHERE o.bsx_offer_id = :offer_id AND o.bid_id IS NULL"
                " AND r.state = :received",
                {"offer_id": offer_id, "received": int(SwapRequestStates.RECEIVED)},
            ).fetchall()

            for bridged_offer_id, client_pkh, expire_at in rows:
                msg = BridgedOfferRevoke(init_all=False)
                msg.bridged_offer_id = bridged_offer_id

                payload = (
                    bytes((MessageTypes.GLUE_BRIDGED_OFFER_REVOKE,)) + msg.to_bytes()
                )
                smsg = self.encryptToClient(
                    client_pkh, payload, cursor, smsg_ttl=self.ttlUntil(expire_at)
                )
                self.log.info(
                    f"Revoking bridged offer: {self.log.id(bridged_offer_id)} for offer: {self.log.id(offer_id)}"
                )
                self.cacheClientMessage(
                    cursor,
                    client_pkh,
                    smsgGetID(smsg),
                    MessageTypes.GLUE_BRIDGED_OFFER_REVOKE,
                    smsg,
                    expire_at,
                )
        finally:
            self.swap_client.closeDB(cursor)

    def sendAck(
        self,
        client,
        message_id: bytes,
        code: int = AckCodes.RECEIVED,
        error_code: int = 0,
    ) -> None:
        if client.get("departed"):
            return
        ack = Ack(init_all=False)
        ack.message_id = message_id
        ack.code = code
        if error_code:
            ack.error_code = error_code

        payload = bytes((MessageTypes.GLUE_ACK,)) + ack.to_bytes()
        smsg = self.encryptToClient(client["liteclient"].client_pkh, payload)
        # Not cached for resend: the node resends the message until it is acked.
        client["handler"].send_bytes(smsg)

    def requestRevoked(self, swap_request, cursor) -> None:
        pass

    def requestRejectCode(self, client) -> int:
        """The RejectCodes value refusing the client's swap requests and offers estimates, or 0."""
        return 0

    def inputsRejectCode(self, client, coin_type: int, utxo_map: dict) -> int:
        """The RejectCodes value refusing a swap request for its inputs, or 0."""
        return 0

    def acceptRejectCode(self, client, swap_request, accept) -> int:
        """The RejectCodes value refusing an accept for its payout, or 0."""
        return 0

    def ttlUntil(self, expire_at: int) -> int:
        return max(SMSG_MIN_TTL, expire_at - self.swap_client.getTime())

    def encryptToClient(
        self,
        client_pkh: bytes,
        payload: bytes,
        cursor=None,
        smsg_timestamp=None,
        smsg_ttl: int = SMSG_MIN_TTL,
    ) -> bytes:
        client = self.getClientByPkh(client_pkh)
        if client is not None:
            client_pubkey: bytes = client["liteclient"].client_pubkey
        else:
            try:
                use_cursor = self.swap_client.openDB(cursor)
                glue_client = self.swap_client.queryOne(
                    GlueClient, use_cursor, {"client_pkh": client_pkh}
                )
            finally:
                if cursor is None:
                    self.swap_client.closeDB(use_cursor, commit=False)
            ensure(glue_client, f"Unknown client {self.log.id(client_pkh)}")
            client_pubkey = glue_client.client_pubkey
        return smsgEncrypt(
            self.server_key,
            client_pubkey,
            payload,
            smsg_timestamp=smsg_timestamp,
            smsg_ttl=smsg_ttl,
            difficulty_target=0x2100FFFF,
            smsg_version=SMSG_VERSION_BOUND,
        )

    def ownershipPubkey(self) -> bytes:
        return self.server_pubkey

    def reverseExposure(self, coin_type: int, cursor) -> int:
        """What the lock txs a this server leads hold in coin_type until released or ended."""
        return cursor.execute(
            "SELECT COALESCE(SUM(amount_from), 0) FROM glue_swap_offers"
            " WHERE was_received = 1 AND coin_from = :coin_type"
            " AND ((in_progress = 1 AND (state IS NULL OR state != :released))"
            " OR ((in_progress IS NULL OR in_progress = 0)"
            " AND state IS NULL AND expire_at > :now))",
            {
                "coin_type": int(coin_type),
                "released": int(BidStates.XMR_SWAP_LOCK_RELEASED),
                "now": self.swap_client.getTime(),
            },
        ).fetchone()[0]

    def utxosInUse(self, cursor, coin_type: int, outpoints: list, now: int) -> bool:
        users: dict[bytes, tuple[int, int]] = {}
        for txid, vout in outpoints:
            for request_id, state, expire_at in cursor.execute(
                "SELECT r.request_id, r.state, r.expire_at"
                " FROM glue_swap_request_utxos u"
                " JOIN glue_swap_requests r ON r.request_id = u.request_id"
                " WHERE u.coin_type = :coin_type AND u.txid = :txid AND u.vout = :vout",
                {"coin_type": coin_type, "txid": txid, "vout": vout},
            ).fetchall():
                users[request_id] = (state, expire_at)
        return self.inputUsersOpen(cursor, users, now)

    def keyImagesInUse(self, cursor, coin_type: int, key_images, now: int) -> bool:
        users: dict[bytes, tuple[int, int]] = {}
        for key_image in key_images:
            for request_id, state, expire_at in cursor.execute(
                "SELECT r.request_id, r.state, r.expire_at"
                " FROM glue_swap_request_key_images k"
                " JOIN glue_swap_requests r ON r.request_id = k.request_id"
                " WHERE k.coin_type = :coin_type AND k.key_image = :key_image",
                {"coin_type": coin_type, "key_image": key_image},
            ).fetchall():
                users[request_id] = (state, expire_at)
        return self.inputUsersOpen(cursor, users, now)

    def replaceableRequests(
        self, cursor, swap_request, outpoints: list, key_images, now: int
    ) -> list:
        """The client's open requests on these inputs, if a new request may replace them."""
        request_ids: set[bytes] = set()
        for txid, vout in outpoints:
            request_ids.update(
                row[0]
                for row in cursor.execute(
                    "SELECT request_id FROM glue_swap_request_utxos"
                    " WHERE coin_type = :coin_type AND txid = :txid AND vout = :vout",
                    {"coin_type": swap_request.coin_from, "txid": txid, "vout": vout},
                )
            )
        for key_image in key_images:
            request_ids.update(
                row[0]
                for row in cursor.execute(
                    "SELECT request_id FROM glue_swap_request_key_images"
                    " WHERE coin_type = :coin_type AND key_image = :key_image",
                    {"coin_type": swap_request.coin_from, "key_image": key_image},
                )
            )
        if not self.heldRequestIds(cursor).isdisjoint(request_ids):
            return []
        replaced = []
        for request_id in request_ids:
            request = self.swap_client.queryOne(
                GlueSwapRequest, cursor, {"request_id": request_id}
            )
            if (
                request is None
                or request.state != SwapRequestStates.RECEIVED
                or request.expire_at <= now
            ):
                continue
            if request.client_pkh != swap_request.client_pkh or request.replacement:
                return []
            replaced.append(request)
        return replaced

    def revokeRequest(self, swap_request, cursor) -> None:
        swap_request.setState(SwapRequestStates.REVOKED)
        self.swap_client.updateDB(swap_request, cursor, ["request_id"])
        self.log.info(f"Revoked swap request: {self.log.id(swap_request.request_id)}")
        self.requestRevoked(swap_request, cursor)

    def inputUsersOpen(self, cursor, users: dict, now: int) -> bool:
        if any(
            state == SwapRequestStates.RECEIVED and expire_at > now
            for state, expire_at in users.values()
        ):
            return True
        return len(users) > 0 and not self.heldRequestIds(cursor).isdisjoint(users)

    def heldRequestIds(self, cursor) -> set[bytes]:
        """Requests with an accepted swap still open, which their inputs back."""
        now: int = self.swap_client.getTime()
        held: set[bytes] = {
            row[0]
            for row in cursor.execute(
                "SELECT s.request_id FROM glue_swap_offers s"
                " LEFT JOIN glue_offers o ON o.swap_id = s.bid_id"
                " WHERE s.in_progress = 1 OR ((s.in_progress IS NULL OR s.in_progress = 0)"
                " AND s.state IS NULL AND s.expire_at > :now"
                " AND o.accepted_at IS NOT NULL)",
                {"now": now},
            )
        }
        held.update(
            row[0]
            for row in cursor.execute(
                "SELECT o.request_id FROM glue_offers o JOIN bids b ON b.bid_id = o.bid_id"
                " WHERE o.accepted_at IS NOT NULL AND b.state < :accepted"
                " AND b.expire_at > :now",
                {"accepted": int(BidStates.BID_ACCEPTED), "now": now},
            )
        )
        for bid_id in list(self.swap_client.swaps_in_progress):
            offer = self.swap_client.queryOne(GlueOffer, cursor, {"bid_id": bid_id})
            if offer is not None:
                held.add(offer.request_id)
        return held

    def unfinishedSwaps(self, client_pkh: bytes, cursor) -> list:
        """The client's swaps still open here, as heldRequestIds counts them, and
        those ended here the app hasn't reported ended, while their cached
        messages last."""
        rows = cursor.execute(
            "SELECT o.offer_id, o.kind, o.bid_id FROM glue_offers o"
            " JOIN glue_swap_offers s ON s.bid_id = o.swap_id"
            " WHERE o.client_pkh = :client_pkh AND (o.kind = :bridged"
            " OR s.in_progress = 1 OR ((s.in_progress IS NULL OR s.in_progress = 0)"
            " AND s.state IS NULL AND s.expire_at > :now)"
            " OR (s.state IS NOT NULL AND s.app_ended_at IS NULL AND EXISTS ("
            "SELECT 1 FROM message_links m JOIN glue_cached_messages c"
            " ON c.swap_id = m.msg_id WHERE m.linked_type = :bid"
            " AND m.linked_id = s.bid_id AND c.client_pkh = :client_pkh)))"
            " ORDER BY s.created_at, s.bid_id",
            {
                "client_pkh": client_pkh,
                "bridged": int(OfferKinds.BRIDGED),
                "now": self.swap_client.getTime(),
                "bid": int(Concepts.BID),
            },
        ).fetchall()
        swaps = []
        for offer_id, kind, bid_id in rows:
            if kind == OfferKinds.BRIDGED and not self.bridgedSwapOpen(bid_id, cursor):
                continue
            offer = self.swap_client.queryOne(GlueOffer, cursor, {"offer_id": offer_id})
            swap = self.swap_client.queryOne(
                GlueSwapOffer, cursor, {"bid_id": offer.swap_id}
            )
            swaps.append((swap, offer))
        return swaps

    def bridgedSwapOpen(self, bid_id: bytes, cursor) -> bool:
        swap_bridge = self.swap_client.queryOne(
            GlueSwapBridge, cursor, {"bid_id": bid_id}
        )
        if swap_bridge is not None and swap_bridge.state == SwapBridgeStates.ENDED:
            return False
        if bid_id in self.swap_client.swaps_in_progress:
            return True
        if swap_bridge is None or swap_bridge.state != SwapBridgeStates.SIGNED:
            return False
        row = cursor.execute(
            "SELECT state FROM bids WHERE bid_id = :bid_id", {"bid_id": bid_id}
        ).fetchone()
        return row is not None and not isFinalBidState(row[0])

    def cachedSwapSmsgs(self, client_pkh: bytes, linked_ids, cursor) -> list[bytes]:
        cached = []
        for linked_id in linked_ids:
            links = list(
                self.swap_client.query(
                    MessageLink,
                    cursor,
                    {"linked_type": int(Concepts.BID), "linked_id": linked_id},
                )
            )
            for link in links:
                cached_msg = self.swap_client.queryOne(
                    GlueCachedMessage,
                    cursor,
                    {"client_pkh": client_pkh, "swap_id": link.msg_id},
                )
                if cached_msg is not None:
                    cached.append(cached_msg)
        return [m.message_data for m in sorted(cached, key=lambda m: m.record_id)]

    def swapRecoveryEntry(self, client_pkh: bytes, swap, offer, cursor) -> SwapRecovery:
        entry = SwapRecovery(init_all=False)
        swap_request = self.swap_client.queryOne(
            GlueSwapRequest, cursor, {"request_id": offer.request_id}
        )
        for field, received in (
            ("request", swap_request.request_received),
            ("offer", offer.offer_smsg),
            ("accept", offer.accept_received),
            ("sign", swap.sign_received),
            ("release", swap.release_received),
        ):
            if received is not None:
                setattr(entry, field, received)
        linked_ids = (swap.bid_id,)
        if offer.kind == OfferKinds.BRIDGED:
            linked_ids += (offer.bid_id,)
        entry.smsgs = b"".join(
            encode_varint(len(smsg)) + smsg
            for smsg in self.cachedSwapSmsgs(client_pkh, linked_ids, cursor)
        )
        return entry

    def answerSwapRecovery(self, client) -> None:
        liteclient = client["liteclient"]
        cursor = self.swap_client.openDB()
        try:
            swaps = self.unfinishedSwaps(liteclient.client_pkh, cursor)
            entries = [
                self.swapRecoveryEntry(liteclient.client_pkh, swap, offer, cursor)
                for swap, offer in swaps
            ]
            if len(entries) == 0:
                entries.append(SwapRecovery(init_all=False))
            smsgs: list[bytes] = []
            for index, entry in enumerate(entries):
                entry.protocol_version = liteclient.client_protocol_version
                entry.index = index
                entry.count = len(swaps)
                payload = bytes((MessageTypes.GLUE_SWAP_RECOVERY,)) + entry.to_bytes()
                smsgs.append(
                    self.encryptToClient(liteclient.client_pkh, payload, cursor)
                )
        finally:
            self.swap_client.closeDB(cursor)
        self.log.info(
            f"Answering swap recovery for client {self.log.id(liteclient.client_pkh)} with {len(swaps)} swaps"
        )
        if client.get("departed"):
            return
        for smsg in smsgs:
            client["handler"].send_bytes(smsg)

    def reverseExposureRefusal(self, coin_type: int, amount: int) -> str | None:
        cap: int | None = self.max_reverse_exposure.get(int(coin_type))
        if cap is None:
            return None
        cursor = self.swap_client.openDB()
        try:
            held: int = self.reverseExposure(coin_type, cursor)
        finally:
            self.swap_client.closeDB(cursor, commit=False)
        if held + amount > cap:
            return f"reverse exposure {held} + {amount} over its cap {cap}"
        return None

    def offerLockTerms(self, reverse: bool = False) -> tuple[int, int, int]:
        if self.haveDebugCase(DebugTypes.SHORT_LOCK_TX_A_LOCK):
            return TxLockTypes.SEQUENCE_LOCK_BLOCKS, 20, 120
        if self.haveDebugCase(DebugTypes.SHORT_SEQUENCE_LOCKS):
            return TxLockTypes.SEQUENCE_LOCK_BLOCKS, 20, 20
        lock_time_1: int = (12 if reverse else 48) * 60 * 60
        return TxLockTypes.SEQUENCE_LOCK_TIME, lock_time_1, 48 * 60 * 60

    def pushPrivateSetup(self, swap_request, offer, accept, client) -> None:
        push_swap_setup(self.swap_client, self, swap_request, offer, accept, client)

    def cacheClientMessage(
        self,
        cursor,
        client_pkh: bytes,
        swap_id: bytes,
        msg_type: int,
        smsg: bytes,
        expire_at: int,
    ) -> None:
        # Store the encrypted message so the exact bytes can be resent (a
        # re-encryption would change the smsg ID, which the ack names).
        now: int = self.swap_client.getTime()
        cached_msg = GlueCachedMessage(
            active_ind=1,
            created_at=now,
            expire_at=expire_at,
            last_sent_at=0,
            client_pkh=client_pkh,
            swap_id=swap_id,
            msg_type=msg_type,
            message_data=smsg,
        )
        client = self.getClientByPkh(client_pkh)
        if self.isClientMessageHeld(msg_type):
            self.log.warning(
                f"Debug mode: Not sending message type {msg_type} for swap: {self.log.id(swap_id)}."
            )
        elif client is not None:
            try:
                client["handler"].send_bytes(smsg)
                cached_msg.last_sent_at = now
            except Exception as e:
                self.log.warning(f"cacheClientMessage send failed: {e}")
        else:
            self.log.info(
                f"Client not connected {self.log.id(client_pkh)}, queueing message type {msg_type} for swap: {self.log.id(swap_id)}"
            )
        self.swap_client.add(cached_msg, cursor)

    def resendCachedMessages(self, client, resent_before=None) -> None:
        # Resends cached messages for a client, skipping any sent after
        # resent_before.  Pass resent_before None to send all, eg on reconnect.
        liteclient = client["liteclient"]
        now: int = self.swap_client.getTime()
        cursor = self.swap_client.openDB()
        try:
            cached_msgs = list(
                self.swap_client.query(
                    GlueCachedMessage,
                    cursor,
                    {"active_ind": 1, "client_pkh": liteclient.client_pkh},
                )
            )
            for cached_msg in cached_msgs:
                if cached_msg.expire_at <= now:
                    cached_msg.active_ind = 2
                    self.swap_client.updateDB(cached_msg, cursor, ["record_id"])
                    continue
                if self.isClientMessageHeld(cached_msg.msg_type):
                    continue
                if (
                    resent_before is not None
                    and cached_msg.last_sent_at > resent_before
                ):
                    continue
                self.log.info(
                    f"Resending cached message type {cached_msg.msg_type} for swap: {self.log.id(cached_msg.swap_id)}"
                )
                try:
                    client["handler"].send_bytes(cached_msg.message_data)
                    cached_msg.last_sent_at = now
                    self.swap_client.updateDB(cached_msg, cursor, ["record_id"])
                except Exception as e:
                    self.log.warning(f"resendCachedMessages send failed: {e}")
        finally:
            self.swap_client.closeDB(cursor)

    def isBridgedSwap(self, bid_id: bytes, cursor) -> bool:
        try:
            use_cursor = self.swap_client.openDB(cursor)
            swap_bridge = self.swap_client.queryOne(
                GlueSwapBridge, use_cursor, {"bid_id": bid_id}
            )
            if swap_bridge is None:
                return False
            return True
        finally:
            if cursor is None:
                self.swap_client.closeDB(use_cursor, commit=False)

    def sendNetworkOffer(self, offer_id: bytes, request_id: bytes) -> bytes:
        """Offer a network offer to the request's node and stop there.

        The bid follows only if the node answers with a BridgeAccept, so the
        same validation bridgeOffer makes is made here, before the user is shown
        something that could never be bridged.
        """
        self.log.info(
            f"sendNetworkOffer {self.log.id(offer_id)} {self.log.id(request_id)}"
        )

        cursor = self.swap_client.openDB()
        try:
            offer, xmr_offer = self.swap_client.getXmrOffer(offer_id, cursor)
            ensure(
                offer and xmr_offer,
                f"Adaptor-sig offer not found: {self.log.id(offer_id)}.",
            )
            swap_request = self.swap_client.queryOne(
                GlueSwapRequest, cursor, {"request_id": request_id}
            )
            ensure(swap_request, f"Swap request not found: {request_id.hex()}")
            ensure(
                not swap_request.expire_at
                or swap_request.expire_at > self.swap_client.getTime(),
                f"Swap request expired: {self.log.id(request_id)}",
            )
            message_net: int = self.bidMessageNet(offer, cursor)
        finally:
            self.swap_client.closeDB(cursor, commit=False)

        if (
            offer.coin_to != swap_request.coin_from
            or offer.coin_from != swap_request.coin_to
        ):
            raise ValueError(
                f"Can't offer {self.log.id(offer_id)} to request {self.log.id(request_id)}: coins mismatch."
            )

        client = self.getClientByPkh(swap_request.client_pkh)
        ensure(client, f"Client not connected for request: {self.log.id(request_id)}")

        return self.sendBridgedOffer(
            client, swap_request, offer, xmr_offer, message_net
        )

    def bidMessageNet(self, offer, cursor) -> int:
        """The network basicswap's bid on this offer would go over, 0 when none fits."""
        try:
            net: str = self.swap_client.selectMessageNetStringForConcept(
                Concepts.OFFER, offer.offer_id, offer.message_nets, cursor
            )
            return int(networkTypeToID(net.removeprefix("b.")))
        except RuntimeError:
            return 0

    def bridgeOffer(self, bridged_offer, accept) -> bytes:
        offer_id: bytes = bridged_offer.bsx_offer_id
        request_id: bytes = bridged_offer.request_id
        self.log.info(f"bridgeOffer {self.log.id(offer_id)} {self.log.id(request_id)}")

        cursor = self.swap_client.openDB()
        try:
            offer, xmr_offer = self.swap_client.getXmrOffer(offer_id, cursor)
            ensure(
                offer and xmr_offer,
                f"Adaptor-sig offer not found: {self.log.id(offer_id)}.",
            )
            swap_request = self.swap_client.queryOne(
                GlueSwapRequest, cursor, {"request_id": request_id}
            )
            ensure(swap_request, f"Swap request not found: {request_id.hex()}")
            ensure(
                not swap_request.expire_at
                or swap_request.expire_at > self.swap_client.getTime(),
                f"Swap request expired: {self.log.id(request_id)}",
            )
        finally:
            self.swap_client.closeDB(cursor, commit=False)

        if (
            offer.coin_to != swap_request.coin_from
            or offer.coin_from != swap_request.coin_to
        ):
            raise ValueError(
                f"Can't bridge request: {self.log.id(request_id)} to offer: {self.log.id(offer_id)}, coins mismatch."
            )

        if self.swap_client.ci(offer.coin_to).curve_type() == Curves.ed25519:
            kbvf = accept.kbv
        else:
            # unused viewkey when swapping unblinded coins
            kbvf = self.swap_client.getPathKey(
                offer.coin_from,
                offer.coin_to,
                offer.created_at,
                1,
                KeyTypes.KBVF,
                False,
            )
        bid_options = {
            "dest_af": accept.coin_to_dest,
            "vkbvf": kbvf,
            "pkbsf": accept.pubkey_b,
            "pkaf": accept.pubkey_a,
            "kbsf_dleag": accept.kbs_dleag,
            "lock_funded_by_peer": True,
            "valid_for_seconds": BRIDGED_BID_VALID_SECONDS,
        }

        # Sized to what the request leased: the payment is that amount exactly,
        # and what comes back for it follows the offer's rate.
        bid_options["amount_to"] = swap_request.amount_from
        bid_options["adjust_amount_for_rate"] = False
        amount: int = (swap_request.amount_from * offer.amount_from) // offer.amount_to
        addr_send_from = None
        # Held across the bid, so another accept of the request waits for this one's write
        cursor = self.swap_client.openDB()
        try:
            if accept_inputs_taken(
                self.swap_client, cursor, swap_request, bridged_offer, accept
            ):
                raise AcceptRefused(
                    "its inputs back another accept of its request",
                    RejectCodes.INPUTS_IN_USE,
                )
            bid_id = self.swap_client.postXmrBid(
                offer_id, amount, addr_send_from, bid_options
            )

            swap_bridge = GlueSwapBridge(
                request_id=request_id,
                offer_id=offer_id,
                bid_id=bid_id,
            )
            swap_bridge.setState(SwapBridgeStates.SENT_BID, self.swap_client.getTime())
            record_accept(self.swap_client, bridged_offer, accept)
            bridged_offer.bid_id = bid_id

            self.swap_client.add(swap_bridge, cursor)
            self.swap_client.add(bridged_offer, cursor, upsert=True)
        finally:
            self.swap_client.closeDB(cursor)
        return bid_id

    def processBridgedAcceptedBid(self, bid_id: bytes, cursor) -> bool:
        self.log.info(f"processBridgedAcceptedBid {bid_id.hex()}")
        # From BSX
        swap_bridge = self.swap_client.queryOne(
            GlueSwapBridge, cursor, {"bid_id": bid_id}
        )
        if swap_bridge is None:
            self.log.info(f"Bridge not found for bid {self.log.id(bid_id)}")
            return False

        bid, xmr_swap = self.swap_client.getXmrBid(bid_id, cursor)
        ensure(bid and xmr_swap, f"Bid not found: {self.log.id(bid_id)}")
        offer, xmr_offer = self.swap_client.getXmrOffer(swap_bridge.offer_id, cursor)
        ensure(
            offer and xmr_offer,
            f"Adaptor-sig offer not found: {self.log.id(swap_bridge.offer_id)}",
        )
        swap_request = self.swap_client.queryOne(
            GlueSwapRequest, cursor, {"request_id": swap_bridge.request_id}
        )
        ensure(
            swap_request,
            f"Swap request not found: {self.log.id(swap_bridge.request_id)}",
        )
        bridged_offer = self.swap_client.queryOne(GlueOffer, cursor, {"bid_id": bid_id})
        ensure(bridged_offer, f"Bridged offer not found for bid {self.log.id(bid_id)}")

        ci_from = self.swap_client.ci(offer.coin_from)

        swap = GlueSwapOffer()
        swap.created_at: int = bid.created_at
        swap.expire_at: int = bid.expire_at
        swap.was_sent = False
        swap.request_id = swap_request.request_id
        swap.coin_from = offer.coin_from
        swap.coin_to = offer.coin_to
        swap.amount_from = bid.amount
        swap.amount_to = bid.amount_to

        response_data = SwapSetup(init_all=False)
        response_data.protocol_version = self.clientProtocolVersion(
            swap_request.client_pkh, cursor
        )
        response_data.swap_request_id = swap_bridge.request_id
        response_data.coin_type_from = offer.coin_from
        response_data.coin_type_to = offer.coin_to
        response_data.amount_from = bid.amount
        response_data.amount_to = bid.amount_to
        response_data.pubkey_a = xmr_swap.pkal
        response_data.pubkey_b = xmr_swap.pkbsl
        response_data.kbs_dleag = xmr_swap.kbsl_dleag
        response_data.lock_type = offer.lock_type
        response_data.lock_time_1 = (
            offer.lock_value
        )  # xmr_offer.lock_time_1 is the processed value
        response_data.lock_time_2 = offer.lock_value
        response_data.lock_tx_a = xmr_swap.a_lock_tx
        response_data.lock_tx_a_refund = xmr_swap.a_lock_refund_tx
        response_data.lock_tx_a_refund_spend = xmr_swap.a_lock_refund_spend_tx

        a_lock_spend_tx_data: bytes = ci_from.createSCLockSpendTx(
            xmr_swap.a_lock_tx,
            xmr_swap.a_lock_tx_script,
            xmr_swap.dest_af,
            xmr_offer.a_fee_rate,
            xmr_swap.vkbv,
            tx_lock_refund_bytes=xmr_swap.a_lock_refund_tx,
        )
        lock_spend_tx = ci_from.loadTx(a_lock_spend_tx_data)
        response_data.lock_tx_a_spend_vout = lock_spend_tx.vout[0].serialize()

        response_data.fee_rate_from = xmr_offer.a_fee_rate
        response_data.fee_rate_to = xmr_offer.b_fee_rate
        response_data.expire_at = swap.expire_at

        response_data.lock_tx_a_refund_sig_l = xmr_swap.al_lock_refund_tx_sig
        response_data.offer_id = bridged_offer.offer_id
        response_data.bsx_bid_id = bid_id
        if self.swap_client.ci(offer.coin_to).curve_type() == Curves.ed25519:
            response_data.kbv = xmr_swap.vkbvl

        self.sendBridgedSwapSetup(
            cursor, swap, response_data, swap_bridge, bridged_offer, swap_request, bid
        )
        return True

    def sendBridgedSwapSetup(
        self, cursor, swap, response_data, swap_bridge, bridged_offer, swap_request, bid
    ) -> None:
        payload = bytes((MessageTypes.GLUE_SWAP_SETUP,)) + response_data.to_bytes()
        smsg = self.encryptToClient(
            swap_request.client_pkh,
            payload,
            cursor,
            smsg_ttl=self.ttlUntil(bid.expire_at),
        )
        smsg_id: bytes = smsgGetID(smsg)
        swap_id: bytes = payloadId(MessageTypes.GLUE_SWAP_SETUP, smsg_id, payload[1:])
        self.log.info(
            f"Sending swap setup: {self.log.id(swap_id)} for request: {self.log.id(swap_bridge.request_id)}"
        )

        swap.bid_id = swap_id
        swap_bridge.swap_id = swap_id
        bridged_offer.swap_id = swap_id
        # The block scan for lock tx a starts above this, so it is read before the node can send it
        swap.chain_a_height_start = self.swap_client.ci(swap.coin_from).getChainHeight()

        self.swap_client.add(swap, cursor)
        self.swap_client.updateDB(bridged_offer, cursor, ["offer_id"], ["swap_id"])
        self.advanceFeeTurn(bridged_offer, cursor)
        self.swap_client.updateDB(
            swap_bridge,
            cursor,
            [
                "bid_id",
            ],
            [
                "swap_id",
            ],
        )

        self.cacheClientMessage(
            cursor,
            swap_request.client_pkh,
            smsg_id,
            MessageTypes.GLUE_SWAP_SETUP,
            smsg,
            bid.expire_at,
        )
        self.swap_client.addMessageLink(
            Concepts.BID, swap_id, MessageTypes.GLUE_SWAP_SETUP, smsg_id, cursor=cursor
        )

    def processBridgedReverseBid(self, bid, xmr_swap, cursor) -> bool:
        """The network offerer took a reverse bid made for a node, which leads:
        lock tx a is built around the node's keys and utxos, and the setup goes
        out without the offerer's signatures, which follow in SwapLockSigs."""
        swap_bridge = self.swap_client.queryOne(
            GlueSwapBridge, cursor, {"bid_id": bid.bid_id}
        )
        if swap_bridge is None:
            return False
        self.log.info(f"processBridgedReverseBid {self.log.id(bid.bid_id)}")

        offer, xmr_offer = self.swap_client.getXmrOffer(swap_bridge.offer_id, cursor)
        ensure(
            offer and xmr_offer,
            f"Adaptor-sig offer not found: {self.log.id(swap_bridge.offer_id)}",
        )
        swap_request = self.swap_client.queryOne(
            GlueSwapRequest, cursor, {"request_id": swap_bridge.request_id}
        )
        ensure(
            swap_request,
            f"Swap request not found: {self.log.id(swap_bridge.request_id)}",
        )
        bridged_offer = self.swap_client.queryOne(
            GlueOffer, cursor, {"bid_id": bid.bid_id}
        )
        ensure(
            bridged_offer and bridged_offer.accepted_at,
            f"Accepted bridged offer not found for bid {self.log.id(bid.bid_id)}",
        )

        ci_from = self.swap_client.ci(offer.coin_to)
        ci_to = self.swap_client.ci(offer.coin_from)

        if ci_to.curve_type() == Curves.ed25519:
            kbvl = bridged_offer.kbv
            ensure(
                kbvl and ci_to.verifyKey(kbvl), "Bridged offer accept has no view key"
            )
        else:
            # unused viewkey when swapping unblinded coins
            kbvl = self.swap_client.getPathKey(
                offer.coin_to,
                offer.coin_from,
                bid.created_at,
                xmr_swap.contract_count,
                KeyTypes.KBVL,
                False,
            )
        xmr_swap.vkbvl = kbvl
        xmr_swap.pkbvl = ci_to.getPubkey(kbvl)
        xmr_swap.vkbv = ci_to.sumKeys(kbvl, xmr_swap.vkbvf)
        xmr_swap.pkbv = ci_to.sumPubkeys(xmr_swap.pkbvl, xmr_swap.pkbvf)

        xmr_swap.pkal = bridged_offer.pubkey_a
        xmr_swap.pkbsl = bridged_offer.pubkey_b
        xmr_swap.kbsl_dleag = bridged_offer.kbs_dleag
        if ci_to.curve_type() == Curves.ed25519:
            xmr_swap.pkasl = xmr_swap.kbsl_dleag[0:33]
        else:
            xmr_swap.pkasl = xmr_swap.pkbsl
        ensure(xmr_swap.pkbsl != xmr_swap.pkbsf, "Duplicate scriptless spend pubkey.")
        xmr_swap.pkbs = ci_to.sumPubkeys(xmr_swap.pkbsl, xmr_swap.pkbsf)

        lock_spend_tx_vout: bytes = build_lock_a(
            self.swap_client,
            self,
            xmr_swap,
            ci_from,
            bid.amount,
            bridged_offer.utxos,
            bridged_offer.change_script,
            xmr_offer.b_fee_rate,
            xmr_offer.lock_time_1,
            xmr_offer.lock_time_2,
            lock_fee_rate=(
                swap_request.fee_rate_from if swap_request.spend_all else None
            ),
            fee_outputs=self.lockFeeOutputs(ci_from, bridged_offer, FeeLock.LOCK_A),
        )

        swap = GlueSwapOffer()
        swap.created_at: int = bid.created_at
        swap.expire_at: int = bid.expire_at
        swap.was_sent = False
        swap.request_id = swap_request.request_id
        swap.coin_from = offer.coin_to
        swap.coin_to = offer.coin_from
        swap.amount_from = bid.amount
        swap.amount_to = bid.amount_to

        response_data = SwapSetup(init_all=False)
        response_data.protocol_version = self.clientProtocolVersion(
            swap_request.client_pkh, cursor
        )
        response_data.swap_request_id = swap_bridge.request_id
        response_data.coin_type_from = offer.coin_to
        response_data.coin_type_to = offer.coin_from
        response_data.amount_from = bid.amount
        response_data.amount_to = bid.amount_to
        response_data.pubkey_a = xmr_swap.pkaf
        response_data.pubkey_b = xmr_swap.pkbsf
        response_data.kbs_dleag = xmr_swap.kbsf_dleag
        response_data.lock_type = offer.lock_type
        response_data.lock_time_1 = offer.lock_value
        response_data.lock_time_2 = offer.lock_value
        response_data.lock_tx_a = xmr_swap.a_lock_tx
        response_data.lock_tx_a_refund = xmr_swap.a_lock_refund_tx
        response_data.lock_tx_a_refund_spend = xmr_swap.a_lock_refund_spend_tx
        response_data.lock_tx_a_spend_vout = lock_spend_tx_vout
        response_data.fee_rate_from = xmr_offer.b_fee_rate
        response_data.fee_rate_to = xmr_offer.a_fee_rate
        response_data.expire_at = swap.expire_at
        response_data.offer_id = bridged_offer.offer_id
        response_data.bsx_bid_id = bid.bid_id
        if ci_to.curve_type() == Curves.ed25519:
            response_data.kbv = xmr_swap.vkbvf

        self.sendBridgedSwapSetup(
            cursor, swap, response_data, swap_bridge, bridged_offer, swap_request, bid
        )
        return True

    def processBridgedLockSigs(self, bid, xmr_swap, offer, msg_data) -> bool:
        """The network offerer's refund signatures for a reverse bid made for a
        node: checked here, then relayed to the node, which holds lock tx a
        until it has them."""
        cursor = self.swap_client.openDB()
        try:
            swap_bridge = self.swap_client.queryOne(
                GlueSwapBridge, cursor, {"bid_id": bid.bid_id}
            )
            if swap_bridge is None:
                return False
            swap_request = self.swap_client.queryOne(
                GlueSwapRequest, cursor, {"request_id": swap_bridge.request_id}
            )
            ensure(
                swap_request,
                f"Swap request not found: {self.log.id(swap_bridge.request_id)}",
            )

            ci_from = self.swap_client.ci(offer.coin_to)
            v = ci_from.verifyTxSig(
                xmr_swap.a_lock_refund_tx,
                msg_data.af_lock_refund_tx_sig,
                xmr_swap.pkaf,
                0,
                xmr_swap.a_lock_tx_script,
                ci_from.getLockTxSwapOutputValue(bid, xmr_swap),
            )
            ensure(v, "Invalid coin A lock refund tx follower sig")
            v = ci_from.verifyTxOtVES(
                xmr_swap.a_lock_refund_spend_tx,
                msg_data.af_lock_refund_spend_tx_esig,
                xmr_swap.pkaf,
                xmr_swap.pkasl,
                0,
                xmr_swap.a_lock_refund_tx_script,
                ci_from.getLockRefundTxSwapOutputValue(bid, xmr_swap),
            )
            ensure(v, "Invalid coin A lock refund spend tx follower esig")

            xmr_swap.af_lock_refund_tx_sig = msg_data.af_lock_refund_tx_sig
            xmr_swap.af_lock_refund_spend_tx_esig = (
                msg_data.af_lock_refund_spend_tx_esig
            )

            msg = SwapLockSigs(init_all=False)
            msg.swap_id = swap_bridge.swap_id
            msg.lock_tx_a_refund_sig_f = xmr_swap.af_lock_refund_tx_sig
            msg.lock_tx_a_refund_spend_otves_f = xmr_swap.af_lock_refund_spend_tx_esig
            payload = bytes((MessageTypes.GLUE_SWAP_LOCK_SIGS,)) + msg.to_bytes()
            resend_until: int = self.swap_client.getTime() + self.release_resend_seconds
            smsg = self.encryptToClient(
                swap_request.client_pkh,
                payload,
                cursor,
                smsg_ttl=self.ttlUntil(resend_until),
            )
            msg_id: bytes = smsgGetID(smsg)
            self.log.info(
                f"Sending swap lock sigs: {self.log.id(msg_id)} for swap: {self.log.id(swap_bridge.swap_id)}"
            )
            self.cacheClientMessage(
                cursor,
                swap_request.client_pkh,
                msg_id,
                MessageTypes.GLUE_SWAP_LOCK_SIGS,
                smsg,
                resend_until,
            )
            self.swap_client.addMessageLink(
                Concepts.BID,
                swap_bridge.swap_id,
                MessageTypes.GLUE_SWAP_LOCK_SIGS,
                msg_id,
                cursor=cursor,
            )

            # A bsx follower starts watching for lock tx a only on receiving this
            xmr_swap.a_lock_spend_tx_id = ci_from.getTxid(xmr_swap.a_lock_spend_tx)
            msg_buf = XmrBidLockSpendTxMessage(
                bid_msg_id=bid.bid_id,
                a_lock_spend_tx=xmr_swap.a_lock_spend_tx,
                kal_sig=xmr_swap.kal_sig,
            )
            payload_hex = (
                str.format("{:02x}", BSXMessageTypes.XMR_BID_LOCK_SPEND_TX_LF)
                + msg_buf.to_bytes().hex()
            )
            xmr_swap.coin_a_lock_refund_spend_tx_msg_id = self.swap_client.sendMessage(
                bid.bid_addr,
                offer.addr_from,
                payload_hex,
                self.swap_client.getActiveBidMsgValidTime(),
                cursor,
                message_nets=bid.message_nets,
                header_signed=self.swap_client.headerSignedForPeers(offer, bid),
            )
            self.log.info(
                f"Sent XMR_BID_LOCK_SPEND_TX_LF for bid {self.log.id(bid.bid_id)}."
            )

            bid.setState(BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_SPEND_TX)
            self.swap_client.saveBidInSession(
                bid.bid_id, bid, cursor, xmr_swap=xmr_swap
            )
        finally:
            self.swap_client.closeDB(cursor)
        return True

    def swapLockFeeOutputs(
        self, ci, swap_id: bytes, lock: FeeLock, cursor, payer: FeeParty = FeeParty.APP
    ) -> list:
        offer = self.swap_client.queryOne(GlueOffer, cursor, {"swap_id": swap_id})
        return [] if offer is None else self.lockFeeOutputs(ci, offer, lock, payer)

    def feeViewKey(self, ci, dest: bytes) -> str | None:
        for rule in self.fee_rules:
            for fee in rule.fees:
                if (
                    fee.coin == ci.coin_type()
                    and fee.view_key != ""
                    and ci.getFeeDestForAddress(fee.address) == dest
                ):
                    return fee.view_key
        return None

    def lockTxBFeeError(
        self, ci_to, fee_outputs: list, lock_tx_b_id: bytes | None, watched: bool
    ) -> str | None:
        if len(fee_outputs) < 1:
            return None
        if lock_tx_b_id is None:
            return "Lock tx b not found"
        if ci_to.curve_type() == Curves.ed25519:
            outputs = [
                (fee_out, self.feeViewKey(ci_to, fee_out.scriptPubKey))
                for fee_out in fee_outputs
            ]
            if any(view_key is None for _, view_key in outputs):
                return "No view key for a lock tx b fee output"
            return ci_to.txFeeOutputsError(lock_tx_b_id, outputs)
        fetch_tx = ci_to.getWatchedTransaction if watched else ci_to.getTransaction
        tx_bytes = fetch_tx(lock_tx_b_id)
        if tx_bytes is None:
            return f"Could not fetch lock tx b {lock_tx_b_id.hex()}"
        return self.missingFeeOutputsError(ci_to, tx_bytes, fee_outputs, "Lock tx b")

    def missingFeeOutputsError(
        self, ci, tx_bytes: bytes, fee_outputs: list, tx_name: str
    ) -> str | None:
        unmatched = list(fee_outputs)
        for txo in ci.loadTx(tx_bytes).vout:
            for i, fee_out in enumerate(unmatched):
                if (
                    txo.scriptPubKey == fee_out.scriptPubKey
                    and txo.nValue == fee_out.nValue
                ):
                    del unmatched[i]
                    break
        if len(unmatched) > 0:
            values = ", ".join(str(fee_out.nValue) for fee_out in unmatched)
            return f"{tx_name} missing {len(unmatched)} fee output(s): {values}"
        return None

    def reportLockTxBFees(self, swap, error_str: str, cursor) -> None:
        self.log.warning(f"Swap {self.log.id(swap.bid_id)} - {error_str}")
        self.swap_client.logEvent(
            Concepts.BID,
            swap.bid_id,
            EventLogTypes.SWAP_FEES_INVALID,
            error_str,
            cursor,
        )
        self.incrementClientCounter(
            self.getClientPkhForSwap(swap, cursor), "num_missing_fees", cursor
        )

    def watchLockTxBSpend(
        self, swap, lock_tx_b_id: bytes | None, pkbs: bytes, height: int | None, cursor
    ) -> None:
        """Watches lock tx b for the app's spend, once only the app can spend it."""
        sc = self.swap_client
        ci_to = sc.ci(swap.coin_to)
        fee_outputs = self.swapLockFeeOutputs(
            ci_to, swap.bid_id, FeeLock.LOCK_B_SPEND, cursor
        )
        if len(fee_outputs) < 1:
            return
        db_tx = sc.queryOne(
            SwapTx, cursor, {"bid_id": swap.bid_id, "tx_type": TxTypes.XMR_SWAP_B_LOCK}
        )
        if height is None and db_tx is not None:
            height = db_tx.chain_height
        if not height and lock_tx_b_id is not None:
            found = ci_to.findConfirmedTxnByHash(lock_tx_b_id.hex())
            height = found["height"] if found else None
        vout = None
        if lock_tx_b_id is not None and height:
            vout, _ = ci_to.getBLockTxo(lock_tx_b_id, None, ci_to.getPkDest(pkbs))
        if vout is None:
            self.log.warning(
                f"Swap {self.log.id(swap.bid_id)} - lock tx b not found, its spend's fees are unchecked"
            )
            return
        db_tx = self.recordLockTx(
            swap, TxTypes.XMR_SWAP_B_LOCK, lock_tx_b_id, height, cursor, vout
        )
        self.addLockTxBSpendWatch(swap, db_tx, cursor)

    def recordLockTx(
        self,
        swap,
        tx_type: TxTypes,
        txid: bytes,
        height: int | None,
        cursor,
        vout: int | None = None,
    ) -> SwapTx:
        sc = self.swap_client
        db_tx = sc.queryOne(SwapTx, cursor, {"bid_id": swap.bid_id, "tx_type": tx_type})
        if db_tx is None:
            db_tx = SwapTx(bid_id=swap.bid_id, tx_type=tx_type)
        db_tx.txid = txid
        if vout is not None:
            db_tx.vout = vout
        db_tx.chain_height = height
        if db_tx.block_height != height:
            coin = (
                swap.coin_from if tx_type == TxTypes.XMR_SWAP_A_LOCK else swap.coin_to
            )
            self.setTxBlockInfo(sc.ci(coin), db_tx, height)
        sc.add(db_tx, cursor, upsert=True)
        return db_tx

    def addLockTxBSpendWatch(self, swap, db_tx, cursor) -> None:
        sc = self.swap_client
        sc.setLastHeightCheckedStart(swap.coin_to, db_tx.chain_height, cursor)
        sc.addWatchedOutput(
            swap.coin_to,
            swap.bid_id,
            db_tx.txid.hex(),
            db_tx.vout,
            TxTypes.XMR_SWAP_B_LOCK,
            SwapTypes.GLUE_SWAP,
        )
        self._lock_b_spend_watches[swap.bid_id] = (
            swap.coin_to,
            db_tx.txid.hex(),
            swap.created_at + self.lock_b_spend_watch_seconds,
        )

    def missedLockTxBSpend(self, swap, cursor) -> None:
        ci_to = self.swap_client.ci(swap.coin_to)
        fee_outputs = self.swapLockFeeOutputs(
            ci_to, swap.bid_id, FeeLock.LOCK_B_SPEND, cursor
        )
        if len(fee_outputs) < 1:
            return
        self.reportLockTxBFees(
            swap,
            "Lock tx b spend not seen before its watch ended, its fees count as missing",
            cursor,
        )

    def processLockTxBSpend(
        self, swap_id: bytes, spend_txid_hex: str, spend_txn, height: int
    ) -> None:
        self._lock_b_spend_watches.pop(swap_id, None)
        sc = self.swap_client
        cursor = sc.openDB()
        try:
            swap = sc.queryOne(GlueSwapOffer, cursor, {"bid_id": swap_id})
            db_tx = sc.queryOne(
                SwapTx, cursor, {"bid_id": swap_id, "tx_type": TxTypes.XMR_SWAP_B_LOCK}
            )
            if swap is None or db_tx is None or db_tx.spend_txid is not None:
                return
            db_tx.spend_txid = bytes.fromhex(spend_txid_hex)
            sc.add(db_tx, cursor, upsert=True)
            ci_to = sc.ci(swap.coin_to)
            spend_tx = SwapTx(
                bid_id=swap_id,
                tx_type=TxTypes.XMR_SWAP_B_LOCK_SPEND,
                txid=db_tx.spend_txid,
                tx_data=bytes.fromhex(spend_txn["hex"]),
            )
            self.setTxBlockInfo(ci_to, spend_tx, height)
            sc.add(spend_tx, cursor, upsert=True)
            error_str = self.missingFeeOutputsError(
                ci_to,
                bytes.fromhex(spend_txn["hex"]),
                self.swapLockFeeOutputs(ci_to, swap_id, FeeLock.LOCK_B_SPEND, cursor),
                "Lock tx b spend",
            )
            if error_str is not None:
                self.reportLockTxBFees(swap, error_str, cursor)
        finally:
            sc.closeDB(cursor)

    def reactivateLockTxBSpendWatches(self, cursor) -> None:
        sc = self.swap_client
        now: int = sc.getTime()
        ended: int = sc.getIntKV(LOCK_B_SPEND_WATCHES_ENDED, cursor, 0)
        rows = cursor.execute(
            "SELECT s.bid_id FROM glue_swap_offers s JOIN transactions t"
            " ON t.bid_id = s.bid_id AND t.tx_type = :lock_b"
            " WHERE (s.in_progress IS NULL OR s.in_progress = 0)"
            " AND s.created_at > :created_after"
            " AND t.vout IS NOT NULL AND t.chain_height IS NOT NULL"
            " AND t.spend_txid IS NULL",
            {
                "lock_b": int(TxTypes.XMR_SWAP_B_LOCK),
                "created_after": ended - self.lock_b_spend_watch_seconds,
            },
        ).fetchall()
        for (swap_id,) in rows:
            swap = sc.queryOne(GlueSwapOffer, cursor, {"bid_id": swap_id})
            if swap.created_at + self.lock_b_spend_watch_seconds <= now:
                self.missedLockTxBSpend(swap, cursor)
                continue
            db_tx = sc.queryOne(
                SwapTx, cursor, {"bid_id": swap_id, "tx_type": TxTypes.XMR_SWAP_B_LOCK}
            )
            self.log.info(f"Watching lock tx b of swap {self.log.id(swap_id)} again")
            self.addLockTxBSpendWatch(swap, db_tx, cursor)
        sc.setIntKV(LOCK_B_SPEND_WATCHES_ENDED, now, cursor)

    def expireLockTxBSpendWatches(self, now: int) -> None:
        ended = [
            swap_id
            for swap_id, (_, _, end) in list(self._lock_b_spend_watches.items())
            if end <= now
        ]
        if len(ended) < 1:
            return
        sc = self.swap_client
        cursor = sc.openDB()
        try:
            for swap_id in ended:
                watch = self._lock_b_spend_watches.pop(swap_id, None)
                if watch is None:
                    continue
                coin_to, txid_hex, _ = watch
                sc.removeWatchedOutput(coin_to, swap_id, txid_hex)
                swap = sc.queryOne(GlueSwapOffer, cursor, {"bid_id": swap_id})
                if swap is not None:
                    self.missedLockTxBSpend(swap, cursor)
            sc.setIntKV(LOCK_B_SPEND_WATCHES_ENDED, now, cursor)
        finally:
            sc.closeDB(cursor)

    def bridgedLockTxB(self, ci_to, bid, xmr_swap) -> tuple[bytes, int | None] | None:
        """Lock tx b's txid and block height, the height 0 or None while unconfirmed."""
        # The app publishes lock tx b, so the glue's own bid seldom records it
        if bid.xmr_b_lock_tx is not None and bid.xmr_b_lock_tx.txid:
            return bid.xmr_b_lock_tx.txid, bid.xmr_b_lock_tx.chain_height
        if ci_to.watch_blocks_for_scripts() or xmr_swap.pkbs is None:
            return None
        found = ci_to.findTxB(
            xmr_swap.vkbv,
            xmr_swap.pkbs,
            bid.amount_to,
            ci_to.blocks_confirmed,
            bid.chain_b_height_start,
            True,
        )
        if not isinstance(found, dict) or "txid" not in found or "invalid" in found:
            return None
        return bytes.fromhex(found["txid"]), found.get("height")

    def recordBridgedFeeLocks(self) -> None:
        """Records the fee-paying lock tx of each signed bridged swap once it confirms."""
        cursor = self.swap_client.openDB()
        try:
            swap_ids = [
                row[0]
                for row in cursor.execute(
                    "SELECT swap_id FROM glue_swap_bridges"
                    " WHERE state = :signed AND swap_id IS NOT NULL",
                    {"signed": int(SwapBridgeStates.SIGNED)},
                ).fetchall()
            ]
            for swap_id in swap_ids:
                try:
                    self.recordBridgedFeeLock(swap_id, cursor)
                except Exception as e:
                    self.log.warning(
                        f"Swap {self.log.id(swap_id)} - fee lock tx not recorded: {e}"
                    )
        finally:
            self.swap_client.closeDB(cursor)

    def recordBridgedFeeLock(self, swap_id: bytes, cursor) -> None:
        """Records the lock tx paying a bridged swap's fees, the one the app builds,
        once it confirms, so they are booked whatever the swap's outcome."""
        sc = self.swap_client
        swap = sc.queryOne(GlueSwapOffer, cursor, {"bid_id": swap_id})
        swap_bridge = sc.queryOne(GlueSwapBridge, cursor, {"swap_id": swap_id})
        if swap is None or swap_bridge is None:
            return
        bid, xmr_swap = sc.getXmrBid(swap_bridge.bid_id, cursor)
        if bid is None or xmr_swap is None:
            return
        for lock, tx_type, coin in (
            (FeeLock.LOCK_A, TxTypes.XMR_SWAP_A_LOCK, swap.coin_from),
            (FeeLock.LOCK_B, TxTypes.XMR_SWAP_B_LOCK, swap.coin_to),
        ):
            ci = sc.ci(coin)
            if len(self.swapLockFeeOutputs(ci, swap_id, lock, cursor)) < 1:
                continue
            db_tx = sc.queryOne(
                SwapTx, cursor, {"bid_id": swap_id, "tx_type": int(tx_type)}
            )
            if db_tx is not None and db_tx.block_height:
                continue
            if lock == FeeLock.LOCK_A:
                if xmr_swap.a_lock_tx_id is None:
                    continue
                lock_info = ci.getTxOutInfo(
                    xmr_swap.a_lock_tx_id, xmr_swap.a_lock_tx_vout
                )
                if lock_info is not None:
                    self.recordLockTx(
                        swap,
                        tx_type,
                        xmr_swap.a_lock_tx_id,
                        lock_info["block_height"],
                        cursor,
                        xmr_swap.a_lock_tx_vout,
                    )
                continue
            lock_tx_b = self.bridgedLockTxB(ci, bid, xmr_swap)
            if lock_tx_b is not None and lock_tx_b[1]:
                self.recordLockTx(swap, tx_type, lock_tx_b[0], lock_tx_b[1], cursor)

    def recordBridgedLockTxA(self, swap, xmr_swap, cursor) -> None:
        """At the app's release, lock tx a is deep enough for the offerer to have
        locked b. Recorded for the booking of its fees."""
        # The app's release is forwarded after this, so nothing here may raise
        try:
            ci_from = self.swap_client.ci(swap.coin_from)
            fee_outputs = self.swapLockFeeOutputs(
                ci_from, swap.bid_id, FeeLock.LOCK_A, cursor
            )
            if len(fee_outputs) < 1:
                return
            lock_info = ci_from.getTxOutInfo(
                xmr_swap.a_lock_tx_id, xmr_swap.a_lock_tx_vout
            )
            if lock_info is None:
                self.log.warning(
                    f"Swap {self.log.id(swap.bid_id)} - lock tx a unconfirmed or spent, its fees are unbooked"
                )
                return
            self.recordLockTx(
                swap,
                TxTypes.XMR_SWAP_A_LOCK,
                xmr_swap.a_lock_tx_id,
                lock_info["block_height"],
                cursor,
                xmr_swap.a_lock_tx_vout,
            )
        except Exception as e:
            self.log.warning(
                f"Swap {self.log.id(swap.bid_id)} - lock tx a fees unbooked: {e}"
            )

    def checkLockTxB(self, swap, bid, xmr_swap, cursor) -> bool:
        """At the offerer's release: records lock tx b for the booking of its fees,
        and checks them."""
        # Reported only: the swap is between the app and the offerer, and sound without the fees
        ci_to = self.swap_client.ci(swap.coin_to)
        fee_outputs = self.swapLockFeeOutputs(
            ci_to, swap.bid_id, FeeLock.LOCK_B, cursor
        )
        if len(fee_outputs) < 1:
            return True
        try:
            lock_tx_b = self.bridgedLockTxB(ci_to, bid, xmr_swap)
            if lock_tx_b is None:
                self.log.warning(
                    f"Swap {self.log.id(swap.bid_id)} - lock tx b not found, its fees are unchecked"
                )
                return False
            self.recordLockTx(
                swap, TxTypes.XMR_SWAP_B_LOCK, lock_tx_b[0], lock_tx_b[1], cursor
            )
            error_str = self.lockTxBFeeError(ci_to, fee_outputs, lock_tx_b[0], False)
        except TemporaryError as e:
            delay = self.swap_client.get_delay_retry_seconds()
            self.log.info(
                f"Swap {self.log.id(swap.bid_id)} - lock tx b fees checked again in {delay} seconds: {e}"
            )
            self.swap_client.createActionInSession(
                delay, ActionTypes.CHECK_GS_BRIDGED_LOCK_TX_B, swap.bid_id, cursor
            )
            return False
        except Exception as e:
            self.log.warning(
                f"Swap {self.log.id(swap.bid_id)} - lock tx b fees unchecked: {e}"
            )
            return False
        if error_str is None:
            return True
        self.reportLockTxBFees(swap, error_str, cursor)
        return False

    def checkBridgedLockTxB(self, swap_id: bytes, cursor) -> None:
        sc = self.swap_client
        swap = sc.queryOne(GlueSwapOffer, cursor, {"bid_id": swap_id})
        swap_bridge = sc.queryOne(GlueSwapBridge, cursor, {"swap_id": swap_id})
        if swap is None or swap_bridge is None:
            return
        bid, xmr_swap = sc.getXmrBid(swap_bridge.bid_id, cursor)
        if bid is None or xmr_swap is None:
            return
        self.checkLockTxB(swap, bid, xmr_swap, cursor)

    def processBridgedLockASpend(self, bid, xmr_swap, cursor) -> None:
        sc = self.swap_client
        swap_bridge = sc.queryOne(GlueSwapBridge, cursor, {"bid_id": bid.bid_id})
        if swap_bridge is None:
            return
        swap = sc.queryOne(GlueSwapOffer, cursor, {"bid_id": swap_bridge.swap_id})
        if swap is None:
            return
        lock_tx_b = self.bridgedLockTxB(sc.ci(swap.coin_to), bid, xmr_swap)
        self.watchLockTxBSpend(
            swap,
            None if lock_tx_b is None else lock_tx_b[0],
            xmr_swap.pkbs,
            None if lock_tx_b is None else lock_tx_b[1],
            cursor,
        )

    def processBridgedBidLockSpendTx(self, bid_id: bytes) -> bool:
        self.log.info(f"processBridgedBidLockSpendTx {bid_id.hex()}")
        # From BSX

        cursor = self.swap_client.openDB()
        try:
            swap_bridge = self.swap_client.queryOne(
                GlueSwapBridge, cursor, {"bid_id": bid_id}
            )
            if swap_bridge is None:
                self.log.info(f"Bridge not found for bid {self.log.id(bid_id)}")
                return False
        finally:
            self.swap_client.closeDB(cursor)
        return True

    def onSwapSetupRefused(self, cursor, offer) -> None:
        """The node refused the swap setup of this offer, whose accept is released."""

    def processBridgedLockRelease(self, bid_id: bytes) -> bool:
        self.log.info(f"processBridgedLockRelease {bid_id.hex()}")
        # From BSX

        cursor = self.swap_client.openDB()
        try:
            swap_bridge = self.swap_client.queryOne(
                GlueSwapBridge, cursor, {"bid_id": bid_id}
            )
            if swap_bridge is None:
                self.log.info(f"Bridge not found for bid {self.log.id(bid_id)}")
                return False

            existing = self.swap_client.queryOne(
                MessageLink,
                cursor,
                {
                    "linked_type": int(Concepts.BID),
                    "linked_id": bid_id,
                    "msg_type": int(MessageTypes.GLUE_SWAP_RELEASE),
                },
            )
            if existing is not None:
                self.log.info(
                    f"Bridged lock release already cached for swap {self.log.id(swap_bridge.swap_id)}, skipping"
                )
                return True

            bid, xmr_swap = self.swap_client.getXmrBid(bid_id, cursor)
            ensure(bid and xmr_swap, f"Bid not found: {self.log.id(bid_id)}")
            swap_request = self.swap_client.queryOne(
                GlueSwapRequest, cursor, {"request_id": swap_bridge.request_id}
            )
            ensure(
                swap_request,
                f"Swap request not found: {self.log.id(swap_bridge.request_id)}",
            )

            # The offerer has released, so lock tx b is on chain by now
            swap = self.swap_client.queryOne(
                GlueSwapOffer, cursor, {"bid_id": swap_bridge.swap_id}
            )
            if swap is not None:
                self.checkLockTxB(swap, bid, xmr_swap, cursor)

            msg_data = SwapRelease(init_all=False)
            msg_data.swap_id = swap_bridge.swap_id
            msg_data.lock_tx_a_spend_otves_l = xmr_swap.al_lock_spend_tx_esig

            payload = bytes((MessageTypes.GLUE_SWAP_RELEASE,)) + msg_data.to_bytes()
            resend_until: int = self.swap_client.getTime() + self.release_resend_seconds
            smsg = self.encryptToClient(
                swap_request.client_pkh,
                payload,
                cursor,
                smsg_ttl=self.ttlUntil(resend_until),
            )
            smsg_id: bytes = smsgGetID(smsg)
            self.log.info(
                f"Sending swap release: {self.log.id(smsg_id)} for swap: {self.log.id(swap_bridge.swap_id)}"
            )

            self.cacheClientMessage(
                cursor,
                swap_request.client_pkh,
                smsg_id,
                MessageTypes.GLUE_SWAP_RELEASE,
                smsg,
                resend_until,
            )
            self.swap_client.addMessageLink(
                Concepts.BID,
                bid_id,
                MessageTypes.GLUE_SWAP_RELEASE,
                smsg_id,
                cursor=cursor,
            )

            # The release is on its way to the client, the swap has gone through
            self.incrementClientCounter(
                swap_request.client_pkh, "num_successful_swaps", cursor
            )

            # bid.setState(BidStates.XMR_SWAP_LOCK_RELEASED)
            self.swap_client.saveBidInSession(bid_id, bid, cursor, xmr_swap=xmr_swap)
        finally:
            self.swap_client.closeDB(cursor)
        return True

    def expireRequests(self, now: int) -> None:
        cursor = self.swap_client.openDB()
        try:
            cursor.execute(
                "UPDATE glue_swap_requests SET state = :state_expired"
                " WHERE state = :state_received AND expire_at > 0 AND expire_at <= :now",
                {
                    "state_expired": int(SwapRequestStates.EXPIRED),
                    "state_received": int(SwapRequestStates.RECEIVED),
                    "now": now,
                },
            )
            num_expired: int = cursor.rowcount
        finally:
            self.swap_client.closeDB(cursor)
        if num_expired > 0:
            self.log.info(f"Expired {num_expired} swap requests")
        self.expireUnsignedSetups(now)
        self.returnUnsignedSetupAddresses(now)
        if now - self._last_pruned >= self.prune_seconds:
            self._last_pruned = now
            self.pruneRows(now)
            self._address_misbehaviour_scores = {
                a: v for a, v in self._address_misbehaviour_scores.items() if v[1] > now
            }

    def expireUnsignedSetups(self, now: int) -> None:
        """Unlock the lock tx a inputs of setups this server led that were never signed."""
        cursor = self.swap_client.openDB()
        try:
            swaps = list(
                self.swap_client.query(
                    GlueSwapOffer,
                    cursor,
                    {"was_received": True},
                    query_suffix=" AND (in_progress IS NULL OR in_progress = 0)"
                    " AND state IS NULL AND expire_at <= :now",
                    extra_query_data={"now": now},
                )
            )
            for swap in swaps:
                self.log.info(
                    f"Unlocking lock tx a inputs of unsigned swap {self.log.id(swap.bid_id)}"
                )
                self.swap_client.ci(swap.coin_from).unlockInputs(swap.a_lock_tx)
                swap.setState(BidStates.BID_ABANDONED, now)
                self.swap_client.add(swap, cursor, upsert=True)
        finally:
            self.swap_client.closeDB(cursor)

    def returnUnsignedSetupAddresses(self, now: int) -> None:
        """Return the pool addresses of setups that expired before being signed."""
        cursor = self.swap_client.openDB()
        try:
            cursor.execute(
                "UPDATE addresspool SET bid_id = NULL"
                " WHERE tx_type IN (:a_lock, :a_lock_refund) AND bid_id IN"
                " (SELECT bid_id FROM glue_swap_offers WHERE expire_at <= :now)"
                " AND NOT EXISTS (SELECT 1 FROM transactions AS t"
                " WHERE t.bid_id = addresspool.bid_id AND t.tx_type = :a_lock)",
                {
                    "now": now,
                    "a_lock": int(TxTypes.XMR_SWAP_A_LOCK),
                    "a_lock_refund": int(TxTypes.XMR_SWAP_A_LOCK_REFUND),
                },
            )
        finally:
            self.swap_client.closeDB(cursor)

    def pruneRows(self, now: int) -> None:
        cutoff: int = now - self.prune_retention_seconds
        seen: set[bytes] = self.seenClientPkhs()
        cursor = self.swap_client.openDB()
        try:
            cursor.execute(
                "DELETE FROM glue_cached_messages WHERE expire_at > 0"
                " AND expire_at < :cutoff",
                {"cutoff": cutoff},
            )
            num_msgs: int = cursor.rowcount
            num_swaps: int = 0
            if self.swap_retention_days > 0:
                num_swaps = self.pruneEndedSwaps(
                    cursor, now - self.swap_retention_days * 24 * 60 * 60
                )
            cursor.execute(
                "DELETE FROM glue_swap_requests"
                " WHERE state IN (:state_expired, :state_revoked)"
                " AND expire_at > 0 AND expire_at < :cutoff AND request_id NOT IN"
                f" ({' UNION '.join(self.swapRequestIdsSql())})",
                {
                    "state_expired": int(SwapRequestStates.EXPIRED),
                    "state_revoked": int(SwapRequestStates.REVOKED),
                    "cutoff": cutoff,
                },
            )
            num_requests: int = cursor.rowcount
            for table in ("glue_swap_request_utxos", "glue_swap_request_key_images"):
                cursor.execute(
                    f"DELETE FROM {table} WHERE request_id NOT IN"
                    " (SELECT request_id FROM glue_swap_requests)"
                )
            cursor.execute(
                "DELETE FROM glue_offers WHERE request_id NOT IN"
                " (SELECT request_id FROM glue_swap_requests)"
            )
            num_offers: int = cursor.rowcount
            # At most daily: last_seen_at also times the misbehaviour decay
            cursor.executemany(
                "UPDATE glue_clients SET last_seen_at = ?"
                " WHERE client_pkh = ? AND last_seen_at < ?",
                [(now, pkh, now - 24 * 60 * 60) for pkh in seen],
            )
            pruned_clients: list[bytes] = []
            if self.client_retention_days > 0:
                params = {"cutoff": now - self.client_retention_days * 24 * 60 * 60}
                pruned_clients = [
                    row[0]
                    for row in cursor.execute(
                        "SELECT client_pkh FROM glue_clients WHERE last_seen_at < :cutoff",
                        params,
                    ).fetchall()
                ]
                cursor.execute(
                    "DELETE FROM glue_clients WHERE last_seen_at < :cutoff", params
                )
        finally:
            self.swap_client.closeDB(cursor)
        if num_msgs > 0 or num_requests > 0 or num_offers > 0:
            self.log.info(
                f"Pruned {num_msgs} cached messages, {num_requests} expired or revoked requests and {num_offers} offers"
            )
        if num_swaps > 0:
            self.log.info(
                f"Pruned {num_swaps} swaps ended {self.swap_retention_days} days ago"
            )
        if pruned_clients:
            self.clientsPruned(pruned_clients)
            self.log.info(
                f"Pruned {len(pruned_clients)} clients not seen for {self.client_retention_days} days"
            )

    def swapRequestIdsSql(self) -> list[str]:
        """The requests a swap still needs, kept until the swap is pruned."""
        return [
            "SELECT request_id FROM glue_swap_offers",
            "SELECT request_id FROM glue_swap_bridges",
        ]

    def swapHistory(
        self, cursor, kind, swap_id, request_id, ended_at, outcome, bid_id=None
    ) -> None:
        if not self.keep_swap_history:
            return
        if kind == SwapHistoryKinds.BRIDGED:
            where, ref = " WHERE bid_id = :ref", bid_id
        else:
            where, ref = " WHERE swap_id = :ref", swap_id
        offer = cursor.execute(
            "SELECT coin_from, coin_to, amount_from, amount_to, accepted_at"
            " FROM glue_offers" + where,
            {"ref": ref},
        ).fetchone()
        terms = dict(
            zip(
                ("coin_from", "coin_to", "amount_from", "amount_to", "started_at"),
                offer if offer else (None,) * 5,
            )
        )
        self.swap_client.add(
            GlueSwapHistory(
                swap_id=swap_id,
                request_id=request_id,
                kind=int(kind),
                ended_at=ended_at,
                outcome=outcome,
                **terms,
            ),
            cursor,
        )

    def pruneEndedSwaps(self, cursor, cutoff: int) -> int:
        """Private and bridged swaps that ended before cutoff, a history row each if kept."""
        num_pruned: int = 0
        # An errored swap's row holds the only keys to recover its locks by hand
        for bid_id, request_id, state, ended_at in cursor.execute(
            "SELECT bid_id, request_id, state,"
            " CASE WHEN state IS NULL THEN expire_at"
            " ELSE MAX(COALESCE(ended_at, state_time, 0), COALESCE(app_ended_at, 0)) END"
            " FROM glue_swap_offers WHERE (in_progress IS NULL OR in_progress = 0)"
            " AND (state IS NULL OR state != :error)",
            {"error": int(BidStates.BID_ERROR)},
        ).fetchall():
            if not ended_at or ended_at >= cutoff:
                continue
            self.swapHistory(
                cursor, SwapHistoryKinds.PRIVATE, bid_id, request_id, ended_at, state
            )
            cursor.execute(
                "DELETE FROM glue_swap_offers WHERE bid_id = :bid_id",
                {"bid_id": bid_id},
            )
            num_pruned += 1
        ended_states = (
            int(SwapBridgeStates.ENDED),
            int(SwapBridgeStates.OFFER_REJECTED),
        )
        for (
            rowid,
            request_id,
            swap_id,
            bid_id,
            state,
            state_time,
            bid_state,
            bid_time,
        ) in cursor.execute(
            "SELECT b.rowid, b.request_id, b.swap_id, b.bid_id, b.state, b.state_time,"
            " bid.state, bid.state_time FROM glue_swap_bridges b"
            " LEFT JOIN bids bid ON bid.bid_id = b.bid_id"
        ).fetchall():
            ended_at = (
                state_time if state in ended_states or bid_state is None else None
            )
            # A bridge written before its state changes set state_time has none
            if not ended_at and bid_state is not None and isFinalBidState(bid_state):
                ended_at = bid_time
            if not ended_at or ended_at >= cutoff:
                continue
            self.swapHistory(
                cursor,
                SwapHistoryKinds.BRIDGED,
                swap_id,
                request_id,
                ended_at,
                bid_state,
                bid_id=bid_id,
            )
            cursor.execute(
                "DELETE FROM glue_swap_bridges WHERE rowid = :rowid", {"rowid": rowid}
            )
            num_pruned += 1
        return num_pruned

    def seenClientPkhs(self) -> set[bytes]:
        # Pings never reach the handlers, so a connection counts as seen
        return {
            client["liteclient"].client_pkh
            for client in list(self.clients)
            if "liteclient" in client
        }

    def clientsPruned(self, client_pkhs: list[bytes]) -> None:
        pass

    def betweenSwapWork(self) -> None:
        """Called after each swap bsx checks, each queued action it runs and each lock tx a
        the glue acts on."""
        for client in list(self.clients):
            liteclient = client.get("liteclient")
            if (
                liteclient is not None
                and liteclient.state != LiteClientStates.UNINITIALISED
            ):
                self.drainClientQueue(client, self.max_queue_drain)

    def drainClientQueue(self, client, max_messages=None) -> None:
        liteclient = client["liteclient"]
        with liteclient.drain_lock:
            self.drainQueueLocked(liteclient, client, max_messages)

    def drainQueueLocked(self, liteclient, client, max_messages) -> None:
        drained = 0
        while max_messages is None or drained < max_messages:
            if not liteclient.message_queue:
                break
            msg_type, msg_id, swap_message, received = (
                liteclient.message_queue.popleft()
            )
            drained += 1

            try:
                if msg_type == MessageTypes.GLUE_SWAP_REQUEST:
                    process_swap_request(
                        self.swap_client, self, msg_id, swap_message, client, received
                    )
                elif msg_type == MessageTypes.GLUE_SWAP_SIGN:
                    process_swap_sign(
                        self.swap_client, self, msg_id, swap_message, client, received
                    )
                elif msg_type == MessageTypes.GLUE_SWAP_RELEASE:
                    process_swap_release(
                        self.swap_client, self, msg_id, swap_message, client, received
                    )
                elif msg_type == MessageTypes.GLUE_BRIDGE_ACCEPT:
                    process_bridge_accept(
                        self.swap_client, self, msg_id, swap_message, client, received
                    )
                elif msg_type == MessageTypes.GLUE_PRIVATE_ACCEPT:
                    process_private_accept(
                        self.swap_client, self, msg_id, swap_message, client, received
                    )
                elif msg_type == MessageTypes.GLUE_REQUEST_REVOKE:
                    process_request_revoke(
                        self.swap_client, self, msg_id, swap_message, client
                    )
                elif msg_type == MessageTypes.GLUE_HEADER_ROOT_REQUEST:
                    process_header_root_request(
                        self.swap_client, self, msg_id, swap_message, client
                    )
                elif msg_type == MessageTypes.GLUE_OFFERS_ESTIMATE_REQUEST:
                    process_offers_estimate_request(
                        self.swap_client, self, msg_id, swap_message, client
                    )
                elif msg_type == MessageTypes.GLUE_SWAP_RECOVERY_REQUEST:
                    process_swap_recovery_request(
                        self.swap_client, self, msg_id, swap_message, client
                    )
                elif msg_type == MessageTypes.GLUE_SWAP_ENDED:
                    process_swap_ended(
                        self.swap_client, self, msg_id, swap_message, client
                    )
                elif msg_type == MessageTypes.GLUE_BLOCK_HEADER:
                    process_block_header(
                        self.swap_client, self, msg_id, swap_message, client
                    )
                elif msg_type == MessageTypes.GLUE_ACK:
                    process_ack(self.swap_client, self, msg_id, swap_message, client)
                else:
                    raise ValueError(f"Unknown message type: {msg_type}")
            except ClientFault as e:
                self.log.warning(f"process queued message refused: {e}")
                self.misbehaving(client, e.amount, str(e))
            except Exception as e:
                self.log.warning(f"process queued message failed: {e}")
                if self.swap_client.debug:
                    self.log.error(traceback.format_exc())

    def update(self, swap_client, now):
        if now - self._checked_transactions_depth >= self.check_transactions_seconds:
            self.checkWatchedTransactions()
            self.checkMercySends()
            self.expireLockTxBSpendWatches(now)
            self._checked_transactions_depth = now
        if (
            self.header_merkle_ready.is_set()
            and now - self._checked_header_merkle >= self.check_header_merkle_seconds
        ):
            self._checked_header_merkle = now
            try:
                self.checkHeaderMerkleCache(swap_client.ci(Coins.PART))
            except Exception as e:
                self.log.warning(f"PART header merkle cache not checked: {e}")

        if now - self._last_updated < 1:
            return
        self._last_updated = now

        if (
            self.price_average_seconds > 0
            and now - self._last_sampled_prices >= self.sample_prices_seconds
        ):
            self._last_sampled_prices = now
            try:
                self.samplePrices(now)
            except Exception as e:
                self.log.warning(f"samplePrices failed: {e}")

        if now - self._last_expired_requests >= self.expire_requests_seconds:
            self._last_expired_requests = now
            try:
                self.expireRequests(now)
            except Exception as e:
                self.log.warning(f"expireRequests failed: {e}")

        if now - self._last_released_bridges >= self.release_bridges_seconds:
            self._last_released_bridges = now
            try:
                self.releaseDeadBridges(now)
            except Exception as e:
                self.log.warning(f"releaseDeadBridges failed: {e}")

        if now - self._last_recorded_fee_locks >= self.record_fee_locks_seconds:
            self._last_recorded_fee_locks = now
            try:
                self.recordBridgedFeeLocks()
            except Exception as e:
                self.log.warning(f"recordBridgedFeeLocks failed: {e}")

        check_cached_msgs: bool = (
            now - self._last_checked_cached_msgs >= self.check_cached_msgs_seconds
        )
        if check_cached_msgs:
            self._last_checked_cached_msgs = now

        send_prices: bool = now - self._last_sent_prices >= self.send_prices_seconds
        rates = {}
        if send_prices:
            self._last_sent_prices = now
            # One lookup for all active coins, then each client is sent only its own.
            coins_wanted = set()
            for client in list(self.clients):
                if "liteclient" not in client:
                    continue
                coins_wanted.update(client["liteclient"].coins)
            rates = self.lookupCoinPrices(sorted(coins_wanted))

        self._coin_handshake_data = {}
        for client in list(self.clients):

            if "liteclient" not in client:
                # TODO: timeout
                continue
            liteclient = client["liteclient"]

            if liteclient.state == LiteClientStates.UNINITIALISED:
                try:
                    process_new_liteclient(self, swap_client, client)
                except Exception as e:
                    self.log.warning(f"Setting up client {client['id']} failed: {e}")
                    if swap_client.debug:
                        self.log.error(traceback.format_exc())
                continue

            self.drainClientQueue(client, self.max_queue_drain)

            if check_cached_msgs:
                self.resendCachedMessages(
                    client, resent_before=now - self.resend_cached_msg_seconds
                )

            if send_prices:
                try:
                    self.sendCoinPrices(client, rates)
                except Exception as e:
                    self.log.warning(f"sendCoinPrices failed: {e}")

            # self.send_message(client, "hello")

    def disconnect_client(self, client_id):
        raise ValueError("TODO")
