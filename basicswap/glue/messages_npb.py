# -*- coding: utf-8 -*-

# Copyright (c) 2025-2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import copy
import hashlib
from enum import IntEnum
from typing import NamedTuple
from basicswap.messages_npb import (
    NonProtobufClass,
    NonProtobufClassZeroInts,
    NPBW_INT,
    NPBW_BYTES,
    NPBF_STR,
)
from basicswap.util.crypto import hash160, ripemd160
from basicswap.util.integer import decode_varint, encode_varint


class MessageTypes(IntEnum):
    GLUE_HANDSHAKE = 101
    GLUE_DEBUG_DATA = 102
    GLUE_SWAP_REQUEST = 103
    GLUE_SWAP_SETUP = 104
    GLUE_SWAP_SIGN = 105  # node -> server
    GLUE_SWAP_RELEASE = 106  # node <> server
    GLUE_BLOCK_HEADER = 107  # node <> server
    GLUE_ACK = 108  # node <> server
    GLUE_COIN_PRICES = 109  # server -> node
    GLUE_BRIDGED_OFFER = 110  # server -> node
    GLUE_BRIDGE_ACCEPT = 111  # node -> server
    GLUE_REQUEST_REVOKE = 112  # node -> server
    GLUE_BRIDGED_OFFER_REVOKE = 113  # server -> node
    GLUE_HEADER_ROOT_REQUEST = 114  # node -> server
    GLUE_HEADER_ROOT = 115  # server -> node
    GLUE_PRIVATE_OFFER = 116  # server -> node
    GLUE_PRIVATE_ACCEPT = 117  # node -> server
    GLUE_SWAP_LOCK_SIGS = 118  # server -> node
    GLUE_OFFERS_ESTIMATE_REQUEST = 119  # node -> server
    GLUE_OFFERS_ESTIMATE = 120  # server -> node
    GLUE_SWAP_RECOVERY_REQUEST = 121  # node -> server
    GLUE_SWAP_RECOVERY = 122  # server -> node
    GLUE_SWAP_ENDED = 123  # node -> server
    GLUE_CORE_TOKENS = 124  # server -> node
    GLUE_KEEPALIVE = 125  # node <-> server


SETTINGS_VERSION_FEE_TX = 3


class Handshake(NonProtobufClass):
    _map = {
        1: ("version", NPBW_INT, 0),
        2: ("coins", NPBW_BYTES, 0),
        3: ("coin_prices", NPBW_BYTES, 0),  # A serialised CoinPrices
        4: ("server_settings_hash", NPBW_BYTES, 0),  # node -> server
        5: (
            "server_settings",
            NPBW_BYTES,
            0,
        ),  # server -> node, only when the hash differs
        6: ("chain", NPBW_INT, 0),  # node <> server
        7: ("client", NPBW_BYTES, NPBF_STR),  # node -> server
        8: ("min_version", NPBW_INT, 0),  # the sender's lowest; version is its highest
        9: ("core_tokens", NPBW_INT, 0),  # server -> node, the balance; none is 0
        10: (
            "nostr_pubkey",
            NPBW_BYTES,
            0,
        ),  # node -> server over Nostr, its events' key
    }


class FeeParty(IntEnum):
    APP = 1
    PROVIDER = 2


class FeeLock(IntEnum):
    LOCK_A = 1
    LOCK_B = 2
    LOCK_A_SPEND = 3
    LOCK_B_SPEND = 4


def isViewKeyHex(view_key: str) -> bool:
    return len(view_key) == 64 and all(c in "0123456789abcdefABCDEF" for c in view_key)


class FeeSpec(NamedTuple):
    coin: int  # paid in this coin, on the tx that tx names
    bps: int
    desc: str
    payer: tuple  # empty for the rule's
    address: str
    # A view-key coin's address: its view key as the coin's wallets show it, empty otherwise
    view_key: str = ""
    clients: tuple = ()  # empty for every client; never packed
    tx: int = 0  # a FeeLock, or 0 for the lock in coin


class FeeRule(NamedTuple):
    coin_a: int  # 0 for any coin
    coin_b: int
    payer: tuple
    collapse: bool
    raise_max_bps: int  # 0 for no raise
    fees: tuple
    priority: int = 0
    clients: tuple = ()  # empty for every client; never packed


class FeeOutput(NamedTuple):
    payer: int
    lock: int
    coin: int
    address: str
    amount: int
    desc: str


MAX_FEE_BPS = 10000
MAX_CLIENT_NAME_BYTES = 64


class _Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.i = 0

    def done(self) -> bool:
        return self.i >= len(self.data)

    def int(self) -> int:
        try:
            value, nb = decode_varint(self.data, self.i)
        except IndexError:
            raise ValueError("Truncated")
        self.i += nb
        return value

    def bytes(self) -> bytes:
        length = self.int()
        if self.i + length > len(self.data):
            raise ValueError("Truncated")
        value = self.data[self.i : self.i + length]
        self.i += length
        return value

    def string(self) -> str:
        return self.bytes().decode("utf-8")

    def parties(self, allowed) -> tuple:
        count = self.int()
        parties = tuple(self.int() for _ in range(count))
        if any(party not in allowed for party in parties):
            raise ValueError("Unknown fee party")
        return parties


def _pack_string(value: str) -> bytes:
    data = value.encode("utf-8")
    return encode_varint(len(data)) + data


def _pack_ints(values) -> bytes:
    return encode_varint(len(values)) + b"".join(encode_varint(int(v)) for v in values)


def packFeeOutputs(outputs) -> bytes:
    packed = bytes()
    for output in outputs:
        packed += encode_varint(output.payer) + encode_varint(output.lock)
        packed += encode_varint(output.coin) + _pack_string(output.address)
        packed += encode_varint(output.amount) + _pack_string(output.desc)
    return packed


def unpackFeeOutputs(data: bytes) -> list:
    reader = _Reader(data)
    outputs = []
    while not reader.done():
        output = FeeOutput(
            reader.int(),
            reader.int(),
            reader.int(),
            reader.string(),
            reader.int(),
            reader.string(),
        )
        if output.payer not in (FeeParty.APP, FeeParty.PROVIDER):
            raise ValueError("Unknown fee payer")
        if output.lock not in set(FeeLock):
            raise ValueError("Unknown fee lock")
        if output.coin < 1 or output.amount < 1 or output.address == "":
            raise ValueError("Bad fee output")
        outputs.append(output)
    return outputs


class ServerSettings(NonProtobufClassZeroInts):
    # version keeps the message on the wire: a zero-length byte field is not sent
    _map = {
        1: ("version", NPBW_INT, 0),
        3: ("max_margin_bps", NPBW_INT, 0),
        4: ("fee_rules", NPBW_BYTES, 0),
    }

    # Each rule is length-prefixed, the rules sorted by their bytes and a pair's
    # coins in order: equal rules pack to equal bytes.
    @staticmethod
    def packFeeRules(rules, version: int = SETTINGS_VERSION_FEE_TX) -> bytes:
        if version != SETTINGS_VERSION_FEE_TX:
            raise ValueError(f"Unknown server settings version {version}")
        bodies = []
        for rule in rules:
            coin_a, coin_b = sorted((int(rule.coin_a), int(rule.coin_b)))
            body = encode_varint(coin_a) + encode_varint(coin_b)
            body += encode_varint(rule.priority)
            body += _pack_ints(rule.payer) + encode_varint(1 if rule.collapse else 0)
            body += encode_varint(rule.raise_max_bps) + encode_varint(len(rule.fees))
            for fee in rule.fees:
                body += encode_varint(fee.coin) + encode_varint(fee.bps)
                body += _pack_string(fee.desc) + _pack_ints(fee.payer)
                body += _pack_string(fee.address) + _pack_string(fee.view_key)
                body += encode_varint(fee.tx)
            bodies.append(body)
        return b"".join(encode_varint(len(body)) + body for body in sorted(bodies))

    @staticmethod
    def unpackFeeRules(data: bytes, version: int = SETTINGS_VERSION_FEE_TX) -> list:
        if version != SETTINGS_VERSION_FEE_TX:
            raise ValueError(f"Unknown server settings version {version}")
        parties = set(FeeParty)
        rules = []
        outer = _Reader(data)
        while not outer.done():
            reader = _Reader(outer.bytes())
            coin_a, coin_b = reader.int(), reader.int()
            priority = reader.int()
            payer = reader.parties(parties)
            collapse = reader.int()
            raise_max_bps = reader.int()
            if collapse not in (0, 1) or raise_max_bps > MAX_FEE_BPS:
                raise ValueError("Bad small amount settings")
            fees = []
            for _ in range(reader.int()):
                coin, bps = reader.int(), reader.int()
                desc = reader.string()
                fee_payer = reader.parties(parties)
                address = reader.string()
                view_key = reader.string()
                tx = reader.int()
                if coin < 1 or coin not in (coin_a, coin_b):
                    raise ValueError("Bad fee coin")
                if bps < 1 or bps > MAX_FEE_BPS:
                    raise ValueError("Bad fee bps")
                if address == "":
                    raise ValueError("Bad fee address")
                if view_key != "" and not isViewKeyHex(view_key):
                    raise ValueError("Bad fee view key")
                if tx != 0 and tx not in set(FeeLock):
                    raise ValueError("Bad fee tx")
                fees.append(
                    FeeSpec(coin, bps, desc, fee_payer, address, view_key, tx=tx)
                )
            if not reader.done():
                raise ValueError("Trailing bytes in a fee rule")
            rules.append(
                FeeRule(
                    coin_a,
                    coin_b,
                    payer,
                    collapse == 1,
                    raise_max_bps,
                    tuple(fees),
                    priority,
                )
            )
        return rules

    def hash(self) -> bytes:
        return hash160(self.to_bytes())


class DebugCoins(NonProtobufClass):
    _map = {
        1: ("utxos", NPBW_BYTES, 0),
        2: ("keys", NPBW_BYTES, 0),
    }


class SwapRequest(NonProtobufClassZeroInts):
    _map = {
        1: ("protocol_version", NPBW_INT, 0),
        2: ("coin_type_from", NPBW_INT, 0),
        3: ("coin_type_to", NPBW_INT, 0),
        4: ("amount_from", NPBW_INT, 0),
        5: ("min_amount_to", NPBW_INT, 0),
        6: ("utxos", NPBW_BYTES, 0),
        7: ("expire_at", NPBW_INT, 0),
        8: ("ownership_proof", NPBW_BYTES, 0),
        9: ("spend_all", NPBW_INT, 0),
        10: ("fee_rate_from", NPBW_INT, 0),
        11: ("address_from", NPBW_BYTES, 0),
    }

    def ownershipCommitment(self, server_pubkey: bytes) -> bytes:
        unsigned = copy.copy(self)
        unsigned.ownership_proof = b""
        return hashlib.sha256(
            b"mbsx ownership proof" + server_pubkey + unsigned.to_bytes()
        ).digest()


class SwapSetup(NonProtobufClass):
    _map = {
        1: ("protocol_version", NPBW_INT, 0),
        2: ("swap_request_id", NPBW_BYTES, 0),
        3: ("coin_type_from", NPBW_INT, 0),
        4: ("coin_type_to", NPBW_INT, 0),
        5: ("amount_from", NPBW_INT, 0),
        6: ("amount_to", NPBW_INT, 0),
        7: ("pubkey_a", NPBW_BYTES, 0),
        8: ("pubkey_b", NPBW_BYTES, 0),
        9: ("kbs_dleag", NPBW_BYTES, 0),
        10: ("lock_type", NPBW_INT, 0),
        11: ("lock_time_1", NPBW_INT, 0),
        12: ("lock_time_2", NPBW_INT, 0),
        13: ("lock_tx_a", NPBW_BYTES, 0),
        14: ("lock_tx_a_refund", NPBW_BYTES, 0),
        15: ("lock_tx_a_refund_spend", NPBW_BYTES, 0),
        16: ("lock_tx_a_spend_vout", NPBW_BYTES, 0),
        17: (
            "lock_tx_a_refund_sig_l",
            NPBW_BYTES,
            0,
        ),  # contains sig_l or sig_f depending on offer direction
        18: ("lock_tx_a_refund_sig_f", NPBW_BYTES, 0),
        19: ("lock_tx_a_refund_spend_otves_f", NPBW_BYTES, 0),
        20: ("fee_rate_from", NPBW_INT, 0),
        21: ("fee_rate_to", NPBW_INT, 0),
        22: ("expire_at", NPBW_INT, 0),
        23: ("offer_id", NPBW_BYTES, 0),
        24: ("kbv", NPBW_BYTES, 0),
        25: ("bsx_bid_id", NPBW_BYTES, 0),  # bridged
        26: ("provider_sig", NPBW_BYTES, 0),  # by the offer's provider_key
    }


class SwapSign(NonProtobufClass):
    _map = {
        1: ("swap_id", NPBW_BYTES, 0),
        # When initiating/leading
        3: ("lock_tx_a_refund_sig_l", NPBW_BYTES, 0),
        # When participating/following
        4: ("lock_tx_a_refund_sig_f", NPBW_BYTES, 0),
        5: ("lock_tx_a_refund_spend_otves_f", NPBW_BYTES, 0),
        # When leading a bridged swap: bsx's XmrBidLockSpendTx proof of kal
        6: ("kal_sig", NPBW_BYTES, 0),
        # and on a secp256k1 chain b, its XmrBidAccept proof of kbsl
        7: ("kbsl_dleag", NPBW_BYTES, 0),
    }


class SwapRelease(NonProtobufClass):
    _map = {
        1: ("swap_id", NPBW_BYTES, 0),
        2: ("lock_tx_a_spend_otves_l", NPBW_BYTES, 0),
    }


class BlockHeader(NonProtobufClass):
    _map = {
        1: ("coin_type", NPBW_INT, 0),
        2: ("block_hash", NPBW_BYTES, 0),
        3: ("block_height", NPBW_INT, 0),
        4: ("block_header", NPBW_BYTES, 0),
    }


class Ack(NonProtobufClass):
    _map = {
        1: ("message_id", NPBW_BYTES, 0),
        2: ("code", NPBW_INT, 0),
        3: ("error_code", NPBW_INT, 0),
    }


class BridgedOffer(NonProtobufClass):
    # An offer to choose from; no keys or txs until the offer is bridged
    _map = {
        1: ("protocol_version", NPBW_INT, 0),
        2: ("swap_request_id", NPBW_BYTES, 0),
        3: ("bsx_offer_id", NPBW_BYTES, 0),
        4: ("offerer_address", NPBW_BYTES, 0),
        5: ("offerer_reliability", NPBW_INT, 0),
        6: ("coin_type_from", NPBW_INT, 0),
        7: ("coin_type_to", NPBW_INT, 0),
        8: ("amount_from", NPBW_INT, 0),
        9: ("amount_to", NPBW_INT, 0),
        10: ("lock_type", NPBW_INT, 0),
        11: ("lock_time_1", NPBW_INT, 0),
        12: ("lock_time_2", NPBW_INT, 0),
        13: ("fee_rate_from", NPBW_INT, 0),
        14: ("fee_rate_to", NPBW_INT, 0),
        15: ("expire_at", NPBW_INT, 0),
        16: ("nonce", NPBW_BYTES, 0),
        17: ("fee_outputs", NPBW_BYTES, 0),  # packFeeOutputs
        18: ("core_token_fees", NPBW_BYTES, 0),  # paid in tokens, not in fee_outputs
        19: ("message_net", NPBW_INT, 0),  # MessageNetworks id the glue bids over
    }


ACCEPT_FIELDS = {
    3: ("pubkey_a", NPBW_BYTES, 0),
    4: ("pubkey_b", NPBW_BYTES, 0),
    5: ("kbs_dleag", NPBW_BYTES, 0),
    6: ("kbv", NPBW_BYTES, 0),
    7: ("utxos", NPBW_BYTES, 0),
    8: ("change_script", NPBW_BYTES, 0),
    9: ("coin_to_dest", NPBW_BYTES, 0),
}


class BridgeAccept(NonProtobufClass):
    # The node's choice of one bridged offer
    _map = {
        1: ("protocol_version", NPBW_INT, 0),
        2: ("bridged_offer_id", NPBW_BYTES, 0),
        **ACCEPT_FIELDS,
    }


class PrivateOffer(NonProtobufClass):
    _map = {
        1: ("protocol_version", NPBW_INT, 0),
        2: ("swap_request_id", NPBW_BYTES, 0),
        3: ("coin_type_from", NPBW_INT, 0),
        4: ("coin_type_to", NPBW_INT, 0),
        5: ("amount_from", NPBW_INT, 0),
        6: ("amount_to", NPBW_INT, 0),
        7: ("lock_type", NPBW_INT, 0),
        8: ("lock_time_1", NPBW_INT, 0),
        9: ("lock_time_2", NPBW_INT, 0),
        10: ("fee_rate_from", NPBW_INT, 0),
        11: ("fee_rate_to", NPBW_INT, 0),
        12: ("expire_at", NPBW_INT, 0),
        13: ("provider_reliability", NPBW_INT, 0),  # BridgedOffer's offerer scale
        14: ("nonce", NPBW_BYTES, 0),
        15: ("fee_outputs", NPBW_BYTES, 0),  # packFeeOutputs
        16: ("core_token_fees", NPBW_BYTES, 0),  # paid in tokens, not in fee_outputs
        17: ("provider_key", NPBW_BYTES, 0),  # the provider's registry key, protocol 10
        18: ("provider_label", NPBW_BYTES, NPBF_STR),
        19: ("provider_sig", NPBW_BYTES, 0),  # by provider_key
    }


class KeepAlive(NonProtobufClass):
    # From the node on a link with no connection to lose (Nostr); from the server to ask for a handshake
    _map = {
        1: ("handshake_required", NPBW_INT, 0),
    }


class CoreTokens(NonProtobufClass):
    # The client's balance whenever it changes, in 1e-8 of a burned PART
    _map = {
        1: ("balance", NPBW_INT, 0),
    }


class PrivateAccept(NonProtobufClass):
    _map = {
        1: ("protocol_version", NPBW_INT, 0),
        2: ("private_offer_id", NPBW_BYTES, 0),
        **ACCEPT_FIELDS,
    }


class SwapLockSigs(NonProtobufClass):
    _map = {
        1: ("swap_id", NPBW_BYTES, 0),
        2: ("lock_tx_a_refund_sig_f", NPBW_BYTES, 0),
        3: ("lock_tx_a_refund_spend_otves_f", NPBW_BYTES, 0),
    }


class RequestRevoke(NonProtobufClass):
    # The node withdrawing a request it has deleted
    _map = {
        1: ("request_id", NPBW_BYTES, 0),
    }


class BridgedOfferRevoke(NonProtobufClass):
    # The offer behind a bridged offer has been revoked on the network
    _map = {
        1: ("bridged_offer_id", NPBW_BYTES, 0),
    }


class HeaderRootRequest(NonProtobufClass):
    # The node asking for the chain commitment it verifies stake proofs against
    _map = {
        1: ("coin_id", NPBW_INT, 0),
        2: ("height", NPBW_INT, 0),
    }


class HeaderRoot(NonProtobufClass):
    _map = {
        1: ("coin_id", NPBW_INT, 0),
        2: ("height", NPBW_INT, 0),
        3: ("stake_modifier", NPBW_BYTES, 0),
        4: (
            "frontier",
            NPBW_BYTES,
            0,
        ),  # One node per set bit of height + 1, lowest first
        5: ("parent_time", NPBW_INT, 0),
    }


class OffersEstimateRequest(NonProtobufClass):
    # What a request like this would be offered, asked before a pay-in is paid
    _map = {
        1: ("coin_type_from", NPBW_INT, 0),
        2: ("coin_type_to", NPBW_INT, 0),
        3: ("amount_from", NPBW_INT, 0),
        4: ("min_amount_to", NPBW_INT, 0),
        5: ("spend_all", NPBW_INT, 0),
        6: ("wait_seconds", NPBW_INT, 0),  # Until the request would go out
    }


class OffersEstimate(NonProtobufClass):
    _map = {
        1: ("message_id", NPBW_BYTES, 0),  # The OffersEstimateRequest's smsg id
        2: ("num_private", NPBW_INT, 0),
        3: ("num_providers", NPBW_INT, 0),  # Each may decline
        4: ("num_bridged", NPBW_INT, 0),
        5: ("num_below_minimum", NPBW_INT, 0),  # Of num_bridged
    }


class SwapRecoveryRequest(NonProtobufClass):
    _map = {
        1: ("protocol_version", NPBW_INT, 0),
    }


class SwapRecovery(NonProtobufClass):
    # One per open swap, count 0 for none; app messages: 8-byte BE time, 65-byte sig, typed payload
    _map = {
        1: ("protocol_version", NPBW_INT, 0),
        2: ("index", NPBW_INT, 0),
        3: ("count", NPBW_INT, 0),
        4: ("request", NPBW_BYTES, 0),  # The app's SwapRequest
        5: ("offer", NPBW_BYTES, 0),  # The offer's smsg as sent
        6: ("accept", NPBW_BYTES, 0),  # The app's; its time is the keys' time
        8: ("sign", NPBW_BYTES, 0),  # The app's SwapSign, once sent
        9: ("release", NPBW_BYTES, 0),  # The app's SwapRelease, when it leads
        10: ("smsgs", NPBW_BYTES, 0),  # Glue to app, each varint length-prefixed
    }


class SwapEnded(NonProtobufClass):
    _map = {
        1: ("protocol_version", NPBW_INT, 0),
        2: ("swap_id", NPBW_BYTES, 0),
        3: ("state", NPBW_INT, 0),  # The app's final swap state, logged only
    }


class CoinPrices(NonProtobufClass):
    # prices packs varint(coin_id) ‖ varint(price) per coin, price scaled by 1e8.
    # There are no repeated fields: from_bytes setattrs, so a second tag with the
    # same number replaces the first.
    _map = {
        1: ("currency", NPBW_BYTES, NPBF_STR),
        2: ("updated_at", NPBW_INT, 0),
        3: ("prices", NPBW_BYTES, 0),
    }


# What a provider signs, as messages_npb.h builds it: the listed fields in order, each int as
# 8 bytes little-endian and each byte field after its length as 4 bytes little-endian. The
# lists leave out what the glue sets: protocol_version, and the offer's provider_reliability.
PROVIDER_OFFER_PROOF = "proof provider offer"
PROVIDER_SETUP_PROOF = "proof provider setup"
MAX_PROVIDER_LABEL_BYTES = 100
PROVIDER_OFFER_FIELDS = (2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 15, 16, 17, 18)
PROVIDER_SETUP_FIELDS = tuple(range(2, 26))


def providerContext(msg, fields) -> bytes:
    rv = bytes()
    for field_num in fields:
        field_name, wire_type, _ = msg._map[field_num]
        value = getattr(msg, field_name, None)
        if wire_type == NPBW_INT:
            rv += int(value or 0).to_bytes(8, "little", signed=True)
            continue
        if isinstance(value, str):
            value = value.encode("utf-8")
        value = bytes(value or b"")
        rv += len(value).to_bytes(4, "little") + value
    return rv


def providerOfferContext(offer) -> bytes:
    return providerContext(offer, PROVIDER_OFFER_FIELDS)


def providerSetupContext(setup) -> bytes:
    return providerContext(setup, PROVIDER_SETUP_FIELDS)


def providerProofHash(message: str, key: bytes, context: bytes) -> bytes:
    """What the provider's compact sig is over, as the key proofs hash theirs."""
    return hashlib.sha256(message.encode("utf-8") + key + context).digest()


def payloadId(msg_type: int, smsg_id: bytes, msg_bytes: bytes) -> bytes:
    """A request, offer or swap id: the smsg's time and a hash of the message, which a relay keeps."""
    hashed = bytearray(b"mbsx payload id") + bytes((msg_type,))
    o: int = 0
    while o < len(msg_bytes):
        start: int = o
        tag, nb = decode_varint(msg_bytes, o)
        o += nb
        if tag & 7 == NPBW_INT:
            _, nb = decode_varint(msg_bytes, o)
            o += nb
        elif tag & 7 == NPBW_BYTES:
            size, nb = decode_varint(msg_bytes, o)
            o += nb + size
        else:
            raise ValueError(f"Unknown wire type {tag & 7}")
        if o > len(msg_bytes):
            raise ValueError("Truncated message")
        # The relaying glue sets provider_reliability
        if msg_type == MessageTypes.GLUE_PRIVATE_OFFER and tag >> 3 == 13:
            continue
        hashed += msg_bytes[start:o]
    return smsg_id[:8] + ripemd160(bytes(hashed))
