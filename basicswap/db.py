# -*- coding: utf-8 -*-

# Copyright (c) 2019-2024 tecnovert
# Copyright (c) 2024-2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import inspect
import sqlite3
import time

from contextlib import contextmanager
from enum import IntEnum, auto

CURRENT_DB_VERSION = 49
CURRENT_DB_DATA_VERSION = 11


class Concepts(IntEnum):
    OFFER = auto()
    BID = auto()
    NETWORK_MESSAGE = auto()
    AUTOMATION = auto()


def strConcepts(state):
    if state == Concepts.OFFER:
        return "Offer"
    if state == Concepts.BID:
        return "Bid"
    if state == Concepts.NETWORK_MESSAGE:
        return "Network Message"
    return "Unknown"


def firstOrNone(gen):
    all_rows = list(gen)
    return all_rows[0] if len(all_rows) > 0 else None


def validColumnName(name: str) -> bool:
    if not isinstance(name, str):
        return False
    if len(name) < 1:
        return False
    # First character must be alpha
    if not name[0].isalpha():
        return False
    # Rest can be alphanumeric or underscores
    for c in name[1:]:
        if not c.isalnum() and c != "_":
            return False
    return True


def getOrderByStr(
    filters: dict, default_sort_by: str = "created_at", table_name: str = ""
):
    sort_by = filters.get("sort_by", default_sort_by)
    if not validColumnName(sort_by):
        raise ValueError("Invalid sort by")
    if table_name != "":
        sort_by = table_name + "." + sort_by
    sort_dir = filters.get("sort_dir", "DESC").upper()
    if sort_dir not in ("ASC", "DESC"):
        raise ValueError("Invalid sort dir")
    return f" ORDER BY {sort_by} {sort_dir}"


def pack_state(new_state: int, now: int) -> bytes:
    return int(new_state).to_bytes(4, "little") + now.to_bytes(8, "little")


class Table:
    __sqlite3_table__ = True

    def __init__(self, **kwargs):
        init_all_columns: bool = True
        for name, value in kwargs.items():
            if name == "_init_all_columns":
                init_all_columns = value
                continue
            if not hasattr(self, name):
                raise ValueError(f"Unknown attribute {name}")
            setattr(self, name, value)
        if init_all_columns is False:
            return
        # Init any unset columns to None
        for mc in inspect.getmembers(self):
            mc_name, mc_obj = mc
            if hasattr(mc_obj, "__sqlite3_column__"):
                setattr(self, mc_name, None)

    def isSet(self, field: str):
        io = getattr(self, field)

        # Column is not set in instance
        if hasattr(io, "__sqlite3_column__"):
            return False
        return True if io is not None else False


COLUMN_TYPES = {
    "BLOB": "BLOB",
    "BOOL": "INTEGER",
    "INTEGER": "INTEGER",
    "STRING": "TEXT",
    "TEXT": "TEXT",
}


class Column:
    __sqlite3_column__ = True

    def __init__(
        self, column_type, primary_key=False, autoincrement=False, unique=False
    ):
        self.column_type = column_type
        self.primary_key = primary_key
        self.autoincrement = autoincrement
        self.unique = unique


class PrimaryKeyConstraint:
    __sqlite3_primary_key__ = True

    def __init__(self, column_1, column_2=None, column_3=None):
        self.column_1 = column_1
        self.column_2 = column_2
        self.column_3 = column_3


class UniqueConstraint:
    __sqlite3_unique__ = True

    def __init__(self, column_1, column_2=None, column_3=None):
        self.column_1 = column_1
        self.column_2 = column_2
        self.column_3 = column_3


class Index:
    __sqlite3_index__ = True

    def __init__(self, name, column_1, column_2=None, column_3=None):
        self.name = name
        self.column_1 = column_1
        self.column_2 = column_2
        self.column_3 = column_3


class StateRows:
    state = Column("integer")
    state_time = Column("integer")  # Timestamp of last state change
    states = Column("blob")  # Packed states and times

    def setState(self, new_state, state_time=None):
        now = int(time.time()) if state_time is None else state_time
        self.state = new_state
        self.state_time = now
        if self.isSet("states") is False:
            self.states = pack_state(new_state, now)
        else:
            self.states += pack_state(new_state, now)


class DBKVInt(Table):
    __tablename__ = "kv_int"

    key = Column("string", primary_key=True)
    value = Column("integer")


class DBKVString(Table):
    __tablename__ = "kv_string"

    key = Column("string", primary_key=True)
    value = Column("string")


class Offer(Table, StateRows):
    __tablename__ = "offers"

    offer_id = Column("blob", primary_key=True)
    active_ind = Column("integer")

    protocol_version = Column("integer")
    coin_from = Column("integer")
    coin_to = Column("integer")
    amount_from = Column("integer")
    amount_to = Column("integer")
    rate = Column("integer")
    min_bid_amount = Column("integer")
    time_valid = Column("integer")
    lock_type = Column("integer")
    lock_value = Column("integer")
    swap_type = Column("integer")

    proof_address = Column("string")
    proof_signature = Column("blob")
    proof_utxos = Column("blob")
    pkhash_seller = Column("blob")
    secret_hash = Column("blob")

    addr_from = Column("string")
    pk_from = Column("blob")
    addr_to = Column("string")
    created_at = Column("integer")
    expire_at = Column("integer")

    from_feerate = Column("integer")
    to_feerate = Column("integer")

    amount_negotiable = Column("bool")
    rate_negotiable = Column("bool")
    auto_accept_type = Column("integer")
    message_nets = Column("string")

    # Local fields
    auto_accept_bids = Column("bool")
    was_sent = Column("bool")  # Sent by node
    withdraw_to_addr = Column(
        "string"
    )  # Address to spend lock tx to - address from wallet if empty TODO
    security_token = Column("blob")
    bid_reversed = Column("bool")
    smsg_payload_version = Column("integer")


class Bid(Table, StateRows):
    __tablename__ = "bids"

    bid_id = Column("blob", primary_key=True)
    offer_id = Column("blob")
    active_ind = Column("integer")
    protocol_version = Column("integer")
    created_at = Column("integer")
    expire_at = Column("integer")
    bid_addr = Column("string")
    pk_bid_addr = Column("blob")
    proof_address = Column("string")
    proof_signature = Column("blob")
    proof_utxos = Column("blob")
    # Address to spend lock tx to - address from wallet if empty TODO
    withdraw_to_addr = Column("string")

    recovered_secret = Column("blob")
    amount_to = Column("integer")  # amount * offer.rate

    pkhash_buyer = Column("blob")
    pkhash_buyer_to = Column("blob")  # Used for the ptx if coin pubkey hashes differ
    amount = Column("integer")
    rate = Column("integer")

    pkhash_seller = Column("blob")
    message_nets = Column("string")

    initiate_txn_redeem = Column("blob")
    initiate_txn_refund = Column("blob")

    participate_txn_redeem = Column("blob")
    participate_txn_refund = Column("blob")

    in_progress = Column("integer")

    was_sent = Column("bool")  # Sent by node
    was_received = Column("bool")
    contract_count = Column("integer")
    debug_ind = Column("integer")
    security_token = Column("blob")

    chain_a_height_start = Column("integer")  # Height of script chain before the swap
    # Height of scriptless chain before the swap
    chain_b_height_start = Column("integer")

    reject_code = Column("integer")

    index = Index("bid_offer_id_index", "offer_id")

    # Shared by the bids placed together by one multi-offer buy, else null.
    plan_id = Column("blob")

    initiate_tx = None
    participate_tx = None
    xmr_a_lock_tx = None
    xmr_a_lock_spend_tx = None
    xmr_b_lock_tx = None  # TODO: Can't move to txns due to error: Exception UPDATE statement on table expected to update 1 row(s); 0 were matched

    txns = {}

    def getITxState(self):
        if self.isSet("initiate_tx") is False:
            return None
        return self.initiate_tx.state

    def setITxState(self, new_state):
        if self.isSet("initiate_tx"):
            self.initiate_tx.setState(new_state)

    def getPTxState(self):
        if self.isSet("participate_tx") is False:
            return None
        return self.participate_tx.state

    def setPTxState(self, new_state):
        if self.isSet("participate_tx"):
            self.participate_tx.setState(new_state)

    def getLockTXBVout(self):
        if self.isSet("xmr_b_lock_tx"):
            return self.xmr_b_lock_tx.vout
        return None

    def getTxnByTxid(self, txid: bytes):
        for swap_tx in self.txns.values():
            if swap_tx.txid == txid:
                return swap_tx
        return None


class SwapTx(Table, StateRows):
    __tablename__ = "transactions"

    bid_id = Column("blob")
    tx_type = Column("integer")  # TxTypes

    txid = Column("blob")
    vout = Column("integer")
    tx_data = Column("blob")

    script = Column("blob")

    tx_fee = Column("integer")
    chain_height = Column("integer")
    conf = Column("integer")

    spend_txid = Column("blob")
    spend_n = Column("integer")

    block_hash = Column("blob")
    block_height = Column("integer")
    block_time = Column("integer")

    primary_key = PrimaryKeyConstraint("bid_id", "tx_type")


class PrefundedTx(Table):
    __tablename__ = "prefunded_transactions"

    record_id = Column("integer", primary_key=True, autoincrement=True)
    active_ind = Column("integer")
    created_at = Column("integer")
    linked_type = Column("integer")
    linked_id = Column("blob")
    tx_type = Column("integer")  # TxTypes
    tx_data = Column("blob")
    used_by = Column("blob")


class PooledAddress(Table):
    __tablename__ = "addresspool"

    addr_id = Column("integer", primary_key=True, autoincrement=True)
    coin_type = Column("integer")
    addr = Column("string")
    bid_id = Column("blob")
    tx_type = Column("integer")


class SentOffer(Table):
    __tablename__ = "sentoffers"

    offer_id = Column("blob", primary_key=True)


class SmsgAddress(Table):
    __tablename__ = "smsgaddresses"

    addr_id = Column("integer", primary_key=True, autoincrement=True)
    active_ind = Column("integer")
    created_at = Column("integer")
    addr = Column("string", unique=True)
    pubkey = Column("string")
    use_type = Column("integer")
    note = Column("string")

    index = Index("smsgaddresses_address_index", "addr")


class Action(Table):
    __tablename__ = "actions"

    action_id = Column("integer", primary_key=True, autoincrement=True)
    active_ind = Column("integer")
    created_at = Column("integer")
    trigger_at = Column("integer")
    linked_id = Column("blob")
    action_type = Column("integer")
    action_data = Column("blob")


class EventLog(Table):
    __tablename__ = "eventlog"

    event_id = Column("integer", primary_key=True, autoincrement=True)
    active_ind = Column("integer")
    created_at = Column("integer")
    linked_type = Column("integer")
    linked_id = Column("blob")
    event_type = Column("integer")
    event_msg = Column("string")

    index = Index("main_index", "linked_type", "linked_id")


class XmrOffer(Table):
    __tablename__ = "xmr_offers"
    # TODO: Merge to Offer

    swap_id = Column("integer", primary_key=True, autoincrement=True)
    offer_id = Column("blob")

    # TODO: rename to from/to - values are not switched for reverse swaps
    a_fee_rate = Column("integer")  # Chain from fee rate
    b_fee_rate = Column("integer")  # Chain to fee rate

    # Delay before the chain a lock refund tx can be mined
    lock_time_1 = Column("integer")
    # Delay before the follower can spend from the chain a lock refund tx
    lock_time_2 = Column("integer")

    index = Index("offer_id_index", "offer_id")


class XmrSwap(Table):
    __tablename__ = "xmr_swaps"

    swap_id = Column("integer", primary_key=True, autoincrement=True)
    bid_id = Column("blob")

    contract_count = Column("integer")

    # Destination for coin A amount to follower when swap completes successfully
    dest_af = Column("blob")
    dest_bl = Column(
        "blob"
    )  # Destination for coin B amount to leader when swap completes successfully

    pkal = Column("blob")
    pkasl = Column("blob")

    pkaf = Column("blob")
    pkasf = Column("blob")

    vkbvl = Column("blob")
    vkbsl = Column("blob")
    pkbvl = Column("blob")
    pkbsl = Column("blob")

    vkbvf = Column("blob")
    vkbsf = Column("blob")
    pkbvf = Column("blob")
    pkbsf = Column("blob")

    kbsl_dleag = Column("blob")
    kbsf_dleag = Column("blob")
    # The received message whose proof the split messages complete
    split_parent_msg_id = Column("blob")
    # Set once the accept is built and saved: a retry re-sends it, never rebuilds
    accept_prepared_at = Column("integer")
    # The same for a reverse bid's intent accept, a self-bid runs both on one row
    intent_accept_prepared_at = Column("integer")

    vkbv = Column("blob")  # chain b view private key
    pkbv = Column("blob")  # chain b view public key
    pkbs = Column("blob")  # chain b spend public key

    a_lock_tx = Column("blob")
    a_lock_tx_script = Column("blob")
    a_lock_tx_id = Column("blob")
    a_lock_tx_vout = Column("integer")

    a_lock_refund_tx = Column("blob")
    a_lock_refund_tx_script = Column("blob")
    a_lock_refund_tx_id = Column("blob")
    a_swap_refund_value = Column("integer")
    al_lock_refund_tx_sig = Column("blob")
    af_lock_refund_tx_sig = Column("blob")

    a_lock_refund_spend_tx = Column("blob")
    a_lock_refund_spend_tx_id = Column("blob")

    af_lock_refund_spend_tx_esig = Column("blob")
    af_lock_refund_spend_tx_sig = Column("blob")

    a_lock_spend_tx = Column("blob")
    a_lock_spend_tx_id = Column("blob")
    al_lock_spend_tx_esig = Column("blob")
    kal_sig = Column("blob")

    # Follower spends script coin lock refund tx
    a_lock_refund_swipe_tx = Column("blob")

    b_lock_tx_id = Column("blob")

    msg_split_info = Column("string")

    index = Index("xmr_swaps_bid_id_index", "bid_id")

    def getMsgSplitInfo(self):
        if self.msg_split_info is None:
            return 16000, 17000
        msg_split_info = self.msg_split_info.split(":")
        return int(msg_split_info[0]), int(msg_split_info[1])


class EvmXmrSwap(Table):
    # Per-bid state for EVM_XMR_SWAP (SwapCreator contract escrow). Keys are
    # 32-byte keys valid on both curves, as in adaptor-sig swaps; the evm_*
    # half is the EVM side's (leader), xmr_* the XMR side's (follower).
    __tablename__ = "evm_xmr_swaps"

    swap_id = Column("integer", primary_key=True, autoincrement=True)
    bid_id = Column("blob")
    contract_address = Column("string")
    evm_coin = Column("integer")
    contract_count = Column("integer")

    evm_addr = Column("string")  # Swap owner
    xmr_side_addr = Column("string")  # Swap claimer

    evm_kbv = Column("blob")
    evm_kbs = Column("blob")  # ours, or revealed by refund
    evm_pkbs = Column("blob")
    evm_pkas = Column("blob")  # secp256k1 point of evm_kbs, from its DLEAG

    xmr_kbv = Column("blob")
    xmr_kbs = Column("blob")  # ours, or revealed by claim
    xmr_pkbs = Column("blob")
    xmr_pkas = Column("blob")

    peer_dleag = Column("blob")
    msg_split_info = Column("string")
    split_parent_msg_id = Column("blob")

    timeout1 = Column("integer")
    timeout2 = Column("integer")
    timeout3 = Column("integer")
    xmr_lock_deadline = Column(
        "integer"
    )  # the EVM side refunds if no XMR lock is mined by then

    gas_request = Column("integer")  # wei the XMR side asked the EVM side for
    gas_drip_txid = Column("blob")  # set once the drip is mined

    evm_lock_tx_id = Column("blob")  # set once the lock is mined
    evm_spend_tx_id = Column("blob")
    evm_refund_tx_id = Column("blob")
    b_lock_tx_id = Column("blob")

    index = Index("evm_xmr_swaps_bid_id_index", "bid_id")

    getMsgSplitInfo = XmrSwap.getMsgSplitInfo


class EvmSignedTx(Table):
    # Every tx the account signs, saved before broadcasting, so a stuck one
    # can be re-signed at its nonce; versions of one tx share its handle
    __tablename__ = "evm_signed_txs"

    record_id = Column("integer", primary_key=True, autoincrement=True)
    coin_type = Column("integer")
    address = Column("string")
    nonce = Column("integer")
    handle = Column("blob")  # txid of the first version
    txid = Column("blob")
    raw = Column("blob")
    kind = Column("string")
    bid_id = Column("blob")
    bump_at = Column("integer")  # chain time from which to bump; None never
    state = Column("integer")  # EvmTxStates: pending, mined or dropped
    created_at = Column("integer")


class EvmWalletTx(Table):
    # EVM JSON-RPC has no address history, so the wallet keeps its own
    __tablename__ = "evm_wallet_txs"

    record_id = Column("integer", primary_key=True, autoincrement=True)
    coin_type = Column("integer")
    txid = Column("blob")
    kind = Column("string")
    amount = Column("integer")  # coin units, negative when sent
    fee = Column("integer")
    address = Column("string")  # our account's address
    to_addr = Column("string")
    bid_id = Column("blob")
    block_height = Column("integer")
    created_at = Column("integer")


class XmrSplitData(Table):
    __tablename__ = "xmr_split_data"

    record_id = Column("integer", primary_key=True, autoincrement=True)
    addr_from = Column("string")
    addr_to = Column("string")
    bid_id = Column("blob")
    msg_type = Column("integer")
    msg_sequence = Column("integer")
    dleag = Column("blob")
    created_at = Column("integer")
    parent_msg_id = Column("blob")
    smsg_version = Column("blob")

    index = Index("xmr_split_data_bid_id_index", "bid_id")


class RevokedMessage(Table):
    __tablename__ = "revoked_messages"

    record_id = Column("integer", primary_key=True, autoincrement=True)
    active_ind = Column("integer")
    msg_id = Column("blob")
    created_at = Column("integer")
    expires_at = Column("integer")


class Wallets(Table):
    __tablename__ = "wallets"

    record_id = Column("integer", primary_key=True, autoincrement=True)
    active_ind = Column("integer")
    coin_id = Column("integer")
    wallet_name = Column("string")
    wallet_data = Column("string")
    balance_type = Column("integer")
    created_at = Column("integer")


class KnownIdentity(Table):
    __tablename__ = "knownidentities"

    record_id = Column("integer", primary_key=True, autoincrement=True)
    active_ind = Column("integer")
    address = Column("string")
    label = Column("string")
    publickey = Column("blob")
    num_sent_bids_successful = Column("integer")
    num_recv_bids_successful = Column("integer")
    num_sent_bids_rejected = Column("integer")
    num_recv_bids_rejected = Column("integer")
    num_sent_bids_failed = Column("integer")
    num_recv_bids_failed = Column("integer")
    reputation_usd_under_10 = Column("integer")
    reputation_usd_under_100 = Column("integer")
    reputation_usd_under_1k = Column("integer")
    reputation_usd_under_10k = Column("integer")
    reputation_usd_under_100k = Column("integer")
    reputation_usd_over_100k = Column("integer")

    completed_usd_e2_under_10 = Column("integer")
    completed_usd_e2_under_100 = Column("integer")
    completed_usd_e2_under_1k = Column("integer")
    completed_usd_e2_under_10k = Column("integer")
    completed_usd_e2_under_100k = Column("integer")
    completed_usd_e2_over_100k = Column("integer")
    automation_override = Column("integer")  # AutomationOverrideOptions
    visibility_override = Column("integer")  # VisibilityOverrideOptions
    data = Column("blob")
    note = Column("string")
    updated_at = Column("integer")
    created_at = Column("integer")


class AutomationStrategy(Table):
    __tablename__ = "automationstrategies"

    record_id = Column("integer", primary_key=True, autoincrement=True)
    active_ind = Column("integer")

    label = Column("string")
    type_ind = Column("integer")
    only_known_identities = Column("integer")
    num_concurrent = Column("integer")  # Deprecated, use data["max_concurrent"]
    data = Column("blob")

    note = Column("string")
    created_at = Column("integer")


class AutomationLink(Table):
    __tablename__ = "automationlinks"
    # Contains per order/bid options

    record_id = Column("integer", primary_key=True, autoincrement=True)
    active_ind = Column("integer")

    linked_type = Column("integer")
    linked_id = Column("blob")
    strategy_id = Column("integer")

    data = Column("blob")
    repeat_limit = Column("integer")
    repeat_count = Column("integer")

    note = Column("string")
    created_at = Column("integer")

    index = Index("linked_index", "linked_type", "linked_id")


class History(Table):
    __tablename__ = "history"

    record_id = Column("integer", primary_key=True, autoincrement=True)
    concept_type = Column("integer")
    concept_id = Column("integer")

    changed_data = Column("blob")
    created_at = Column("integer")


class BidState(Table):
    __tablename__ = "bidstates"

    record_id = Column("integer", primary_key=True, autoincrement=True)
    active_ind = Column("integer")
    state_id = Column("integer")
    label = Column("string")
    in_progress = Column("integer")
    in_error = Column("integer")
    swap_failed = Column("integer")
    swap_ended = Column("integer")
    can_accept = Column("integer")
    can_expire = Column("integer")
    can_timeout = Column("integer")

    note = Column("string")
    created_at = Column("integer")


class Notification(Table):
    __tablename__ = "notifications"

    record_id = Column("integer", primary_key=True, autoincrement=True)
    active_ind = Column("integer")
    created_at = Column("integer")
    event_type = Column("integer")
    event_data = Column("blob")


class MessageLink(Table):
    __tablename__ = "message_links"

    record_id = Column("integer", primary_key=True, autoincrement=True)
    active_ind = Column("integer")
    created_at = Column("integer")

    linked_type = Column("integer")
    linked_id = Column("blob")
    # linked_row_id = sa.Column(sa.Integer)  # TODO: Find a way to use table rowids

    msg_type = Column("integer")
    msg_sequence = Column("integer")
    msg_id = Column("blob")


class SmsgSendQueue(Table):
    __tablename__ = "smsg_send_queue"

    record_id = Column("integer", primary_key=True, autoincrement=True)
    created_at = Column("integer")
    linked_type = Column("integer")
    linked_id = Column("blob")
    addr_from = Column("string")
    message_nets = Column("string")
    smsg = Column("blob")  # Built, without its proof of work
    last_error = Column("string")
    portal_network_from = Column(
        "integer"
    )  # Through a portal into SMSG, reached on this network


class CheckedBlock(Table):
    __tablename__ = "checkedblocks"

    record_id = Column("integer", primary_key=True, autoincrement=True)
    created_at = Column("integer")
    coin_type = Column("integer")
    block_height = Column("integer")
    block_hash = Column("blob")
    block_time = Column("integer")


class CoinRates(Table):
    __tablename__ = "coinrates"

    record_id = Column("integer", primary_key=True, autoincrement=True)
    currency_from = Column("integer")
    currency_to = Column("integer")
    rate = Column("string")
    source = Column("string")
    last_updated = Column("integer")


class CoinVolume(Table):
    __tablename__ = "coinvolume"

    record_id = Column("integer", primary_key=True, autoincrement=True)
    coin_id = Column("integer")
    volume_24h = Column("string")
    price_change_24h = Column("string")
    source = Column("string")
    last_updated = Column("integer")


class CoinHistory(Table):
    __tablename__ = "coinhistory"

    record_id = Column("integer", primary_key=True, autoincrement=True)
    coin_id = Column("integer")
    days = Column("integer")
    price_data = Column("blob")
    source = Column("string")
    last_updated = Column("integer")


class MessageNetworks(Table):
    __tablename__ = "message_networks"

    record_id = Column("integer", primary_key=True, autoincrement=True)
    active_ind = Column("integer")
    name = Column("string")
    created_at = Column("integer")


class MessageNetworkLink(Table):
    __tablename__ = "message_network_links"

    record_id = Column("integer", primary_key=True, autoincrement=True)
    active_ind = Column("integer")

    linked_type = Column("integer")
    linked_id = Column("blob")

    network_id = Column("integer")
    link_type = Column("integer")  # MessageNetworkLinkTypes
    created_at = Column("integer")

    index = Index("network_linked_index", "linked_type", "linked_id")


class DirectMessageRoute(Table):
    __tablename__ = "direct_message_routes"

    record_id = Column("integer", primary_key=True, autoincrement=True)
    active_ind = Column("integer")
    network_id = Column("integer")
    linked_type = Column("integer")
    linked_id = Column("blob")
    smsg_addr_local = Column("string")
    smsg_addr_remote = Column("string")
    # smsg_addr_id_local = Column("integer")  # SmsgAddress
    # smsg_addr_id_remote = Column("integer")  # KnownIdentity
    route_data = Column("blob")
    created_at = Column("integer")


class DirectMessageRouteLink(Table):
    __tablename__ = "direct_message_route_links"

    record_id = Column("integer", primary_key=True, autoincrement=True)
    active_ind = Column("integer")
    direct_message_route_id = Column("integer")
    linked_type = Column("integer")
    linked_id = Column("blob")
    created_at = Column("integer")


class NetworkPortal(Table):
    __tablename__ = "network_portals"

    def set(
        self, time_start, time_valid, network_from, network_to, address_from, address_to
    ):
        super().__init__()
        self.active_ind = 1
        self.time_start = time_start
        self.time_valid = time_valid
        self.network_from = network_from
        self.network_to = network_to
        self.address_from = address_from
        self.address_to = address_to

        self.smsg_difficulty = 0x1EFFFFFF

        self.num_refreshes = 0
        self.messages_sent = 0
        self.responses_seen = 0
        self.time_last_used = 0
        self.num_issues = 0

    record_id = Column("integer", primary_key=True, autoincrement=True)
    active_ind = Column("integer")
    own_portal = Column("integer")

    address_from = Column("string", unique=True)
    address_to = Column("string")

    network_from = Column("integer")
    network_to = Column("integer")

    time_start = Column("integer")
    time_valid = Column("integer")
    smsg_difficulty = Column("integer")
    num_refreshes = Column("integer")

    messages_sent = Column("integer")
    responses_seen = Column("integer")
    time_last_used = Column("integer")
    num_issues = Column("integer")

    created_at = Column("integer")


class OfferTracking(Table):
    __tablename__ = "offer_tracking"

    offer_id = Column("blob", primary_key=True)
    active_ind = Column("integer")
    mode = Column("integer")  # OfferTrackingModes
    per_swap_amount = Column("integer")  # Amount sold per swap / chunk
    total_budget = Column("integer")  # Total amount allowed to sell (0 == unlimited)
    filled_amount = Column("integer")  # Amount completed successfully
    reserved_amount = Column("integer")  # Amount reserved by in-flight accepted bids
    max_fills = Column("integer")  # Maximum successful fills (0 == unlimited)
    fills_completed = Column("integer")  # Number of successful fills so far
    min_wallet_reserve = Column("integer")  # STANDING wallet floor
    created_at = Column("integer")
    updated_at = Column("integer")


def extract_schema(input_globals: dict = None) -> dict:
    g = (input_globals if input_globals else globals()).copy()

    tables = {}
    for name, obj in g.items():
        if not inspect.isclass(obj):
            continue
        if not hasattr(obj, "__sqlite3_table__"):
            continue
        if not hasattr(obj, "__tablename__"):
            continue

        table_name: str = obj.__tablename__
        table = {}
        columns = {}
        primary_key = None
        constraints = []
        indices = []
        for m in inspect.getmembers(obj):
            m_name, m_obj = m
            if hasattr(m_obj, "__sqlite3_primary_key__"):
                primary_key = m_obj
                continue
            if hasattr(m_obj, "__sqlite3_unique__"):
                constraints.append(m_obj)
                continue
            if hasattr(m_obj, "__sqlite3_index__"):
                indices.append(m_obj)
                continue
            if hasattr(m_obj, "__sqlite3_column__"):
                col_type = COLUMN_TYPES.get(m_obj.column_type.upper())
                if col_type is None:
                    raise ValueError(
                        f"Unknown column type {m_obj.column_type} for {table_name}.{m_name}"
                    )
                columns[m_name] = {
                    "type": col_type,
                    "primary_key": m_obj.primary_key,
                    "unique": m_obj.unique,
                }
        table["columns"] = columns
        if primary_key is not None:
            table["primary_key"] = {"column_1": primary_key.column_1}
            if primary_key.column_2:
                table["primary_key"]["column_2"] = primary_key.column_2
            if primary_key.column_3:
                table["primary_key"]["column_3"] = primary_key.column_3

        for constraint in constraints:
            if "constraints" not in table:
                table["constraints"] = []
            table_constraint = {"column_1": constraint.column_1}
            if constraint.column_2:
                table_constraint["column_2"] = constraint.column_2
            if constraint.column_3:
                table_constraint["column_3"] = constraint.column_3
            table["constraints"].append(table_constraint)

        for i in indices:
            if "indices" not in table:
                table["indices"] = []
            table_index = {"index_name": i.name, "column_1": i.column_1}
            if i.column_2 is not None:
                table_index["column_2"] = i.column_2
            if i.column_3 is not None:
                table_index["column_3"] = i.column_3
            table["indices"].append(table_index)

        tables[table_name] = table
    return tables


def create_table(c, table_name, table) -> None:
    query: str = f"CREATE TABLE {table_name} ("

    for i, (colname, column) in enumerate(table["columns"].items()):
        col_type = column["type"]
        query += ("," if i > 0 else "") + f" {colname} {col_type} "
        if column["primary_key"]:
            query += "PRIMARY KEY ASC "
        if column["unique"]:
            query += "UNIQUE "

    if "primary_key" in table:
        column_1 = table["primary_key"]["column_1"]
        column_2 = table["primary_key"].get("column_2", None)
        column_3 = table["primary_key"].get("column_3", None)
        query += f", PRIMARY KEY ({column_1}"
        if column_2:
            query += f", {column_2}"
        if column_3:
            query += f", {column_3}"
        query += ") "

    constraints = table.get("constraints", [])
    for constraint in constraints:
        column_1 = constraint["column_1"]
        column_2 = constraint.get("column_2", None)
        column_3 = constraint.get("column_3", None)
        query += f", UNIQUE ({column_1}"
        if column_2:
            query += f", {column_2}"
        if column_3:
            query += f", {column_3}"
        query += ") "

    query += ")"
    c.execute(query)

    indices = table.get("indices", [])
    for index in indices:
        index_name = index["index_name"]
        column_1 = index["column_1"]
        column_2 = index.get("column_2", None)
        column_3 = index.get("column_3", None)
        query: str = f"CREATE INDEX {index_name} ON {table_name} ({column_1}"
        if column_2:
            query += f", {column_2}"
        if column_3:
            query += f", {column_3}"
        query += ")"
        c.execute(query)


def create_db_(con, log) -> None:
    from .db_wallet import extract_wallet_schema

    db_schema = extract_schema()
    db_schema.update(extract_wallet_schema())
    c = con.cursor()
    for table_name, table in db_schema.items():
        create_table(c, table_name, table)


def create_db(db_path: str, log) -> None:
    con = None
    try:
        con = sqlite3.connect(db_path)
        create_db_(con, log)
        con.commit()
    finally:
        if con:
            con.close()


class DBMethods:
    _db_lock_depth = 0

    def _db_lock_held(self) -> bool:

        if hasattr(self.mxDB, "_is_owned"):
            return self.mxDB._is_owned()
        return self.mxDB.locked()

    def openDB(self, cursor=None):
        if cursor:
            assert self._db_lock_held()
            return cursor

        if self._db_lock_held():
            self._db_lock_depth += 1
            return self._db_con.cursor()

        self.mxDB.acquire()
        try:
            self._db_con = sqlite3.connect(self.sqlite_file)
            self._db_con.execute("PRAGMA busy_timeout = 30000")
        except BaseException:
            self.mxDB.release()
            raise
        self._db_lock_depth = 1
        return self._db_con.cursor()

    def getNewDBCursor(self):
        assert self._db_lock_held()
        return self._db_con.cursor()

    def commitDB(self):
        assert self._db_lock_held()
        self._db_con.commit()
        self._onDBCommitted()

    def rollbackDB(self):
        assert self._db_lock_held()
        self._db_con.rollback()
        self._onDBRolledBack()

    @contextmanager
    def dbSavepoint(self, cursor, name: str):
        assert self._db_lock_held()
        # Releasing an outermost savepoint would commit
        if not self._db_con.in_transaction:
            cursor.execute("BEGIN")
        cursor.execute(f"SAVEPOINT {name}")
        try:
            yield
        except BaseException:
            cursor.execute(f"ROLLBACK TO SAVEPOINT {name}")
            cursor.execute(f"RELEASE SAVEPOINT {name}")
            raise
        cursor.execute(f"RELEASE SAVEPOINT {name}")

    @contextmanager
    def readDB(self):
        cursor = self.openDB()
        try:
            if not self._db_con.in_transaction:
                cursor.execute("BEGIN")
            yield cursor
        finally:
            self.closeDB(cursor, commit=False)

    def _onDBCommitted(self) -> None:
        pass

    def _onDBRolledBack(self) -> None:
        pass

    def closeDBCursor(self, cursor):
        assert self._db_lock_held()
        if cursor:
            cursor.close()

    def closeDB(self, cursor, commit=True):
        assert self._db_lock_held()

        if self._db_lock_depth > 1:
            if commit:
                self._db_con.commit()
            cursor.close()
            self._db_lock_depth -= 1
            return

        if commit:
            self._db_con.commit()

        cursor.close()
        self._db_con.close()
        self._db_lock_depth = 0
        self.mxDB.release()

        if commit:
            self._onDBCommitted()
        else:
            self._onDBRolledBack()

    def setIntKV(self, str_key: str, int_val: int, cursor=None) -> None:
        try:
            use_cursor = self.openDB(cursor)
            use_cursor.execute(
                """INSERT INTO kv_int (key, value)
                   VALUES (:key, :value)
                   ON CONFLICT(key)
                   DO UPDATE SET value=:value
                   WHERE key=:key;""",
                {
                    "key": str_key,
                    "value": int(int_val),
                },
            )
        finally:
            if cursor is None:
                self.closeDB(use_cursor)

    def getIntKV(
        self,
        str_key: str,
        cursor=None,
        default_val: int = None,
        update_if_default: bool = True,
    ) -> int | None:
        try:
            use_cursor = self.openDB(cursor)
            rows = use_cursor.execute(
                "SELECT value FROM kv_int WHERE key = :key", {"key": str_key}
            ).fetchall()
            return rows[0][0]
        except Exception as e:  # noqa: F841
            if default_val is not None:
                if update_if_default:
                    use_cursor.execute(
                        """INSERT INTO kv_int (key, value)
                           VALUES (:key, :value)""",
                        {
                            "key": str_key,
                            "value": int(default_val),
                        },
                    )
                return default_val
            else:
                raise
        finally:
            if cursor is None:
                self.closeDB(use_cursor)

    def setStringKV(self, str_key: str, str_val: str, cursor=None) -> None:
        try:
            use_cursor = self.openDB(cursor)
            use_cursor.execute(
                """INSERT INTO kv_string (key, value)
                   VALUES (:key, :value)
                   ON CONFLICT(key)
                   DO UPDATE SET value=:value""",
                {
                    "key": str_key,
                    "value": str_val,
                },
            )
        finally:
            if cursor is None:
                self.closeDB(use_cursor)

    def getStringKV(self, str_key: str, cursor=None) -> str | None:
        try:
            use_cursor = self.openDB(cursor)
            rows = use_cursor.execute(
                "SELECT value FROM kv_string WHERE key = :key", {"key": str_key}
            ).fetchall()
            if len(rows) < 1:
                return None
            return rows[0][0]
        finally:
            if cursor is None:
                self.closeDB(use_cursor, commit=False)

    def clearStringKV(self, str_key: str, cursor=None) -> None:
        try:
            use_cursor = self.openDB(cursor)
            use_cursor.execute(
                "DELETE FROM kv_string WHERE key = :key", {"key": str_key}
            )
        finally:
            if cursor is None:
                self.closeDB(use_cursor, commit=True)

    def add(self, obj, cursor, upsert: bool = False, columns_list=None):
        if cursor is None:
            raise ValueError("Cursor is null")
        if not hasattr(obj, "__tablename__"):
            raise ValueError("Adding invalid object")
        table_name: str = obj.__tablename__

        values = {}
        query: str = f"INSERT INTO {table_name} ("

        # See if the instance overwrote any class methods
        for mc in inspect.getmembers(obj.__class__):
            mc_name, mc_obj = mc
            if columns_list is not None and mc_name not in columns_list:
                continue
            if not hasattr(mc_obj, "__sqlite3_column__"):
                continue

            m_obj = getattr(obj, mc_name)

            # Column is not set in instance
            if hasattr(m_obj, "__sqlite3_column__"):
                continue

            values[mc_name] = m_obj

        query_values: str = " VALUES ("
        for i, key in enumerate(values):
            if i > 0:
                query += ", "
                query_values += ", "
            query += key
            query_values += ":" + key
        query += ") " + query_values + ")"

        if upsert:
            query += " ON CONFLICT DO UPDATE SET "
            for i, key in enumerate(values):
                if not validColumnName(key):
                    raise ValueError(f"Invalid column: {key}")
                if i > 0:
                    query += ", "
                query += f"{key}=:{key}"

        cursor.execute(query, values)
        return cursor.lastrowid

    def query(
        self,
        table_class,
        cursor,
        constraints={},
        order_by={},
        query_suffix=None,
        extra_query_data={},
        columns_list=None,
    ):
        if cursor is None:
            raise ValueError("Cursor is null")
        if not hasattr(table_class, "__tablename__"):
            raise ValueError("Querying invalid class")
        table_name: str = table_class.__tablename__

        query: str = "SELECT "
        columns = []

        for mc in inspect.getmembers(table_class):
            mc_name, mc_obj = mc
            if columns_list is not None and mc_name not in columns_list:
                continue
            if not hasattr(mc_obj, "__sqlite3_column__"):
                continue
            if len(columns) > 0:
                query += ", "
            query += mc_name
            columns.append((mc_name, mc_obj.column_type))

        query += f" FROM {table_name} WHERE 1=1 "

        query_data = {}
        for ck in constraints:
            if not validColumnName(ck):
                raise ValueError(f"Invalid constraint column: {ck}")

            constraint_value = constraints[ck]
            if isinstance(constraint_value, tuple) or isinstance(
                constraint_value, list
            ):
                if len(constraint_value) < 2:
                    raise ValueError(f"Too few constraint values for list: {ck}")
                query += f" AND {ck} IN ("

                for i, cv in enumerate(constraint_value):
                    cv_name: str = f"{ck}_{i}"
                    if i > 0:
                        query += ","
                    query += ":" + cv_name
                    query_data[cv_name] = cv
                query += ") "
            else:
                if constraint_value is None:
                    query += f" AND {ck} IS NULL "
                else:
                    query += f" AND {ck} = :{ck} "
                    query_data[ck] = constraint_value

        order_terms = []
        for order_col, order_dir in order_by.items():
            if validColumnName(order_col) is False:
                raise ValueError(f"Invalid sort by: {order_col}")
            order_dir = order_dir.upper()
            if order_dir not in ("ASC", "DESC"):
                raise ValueError(f"Invalid sort dir: {order_dir}")
            order_terms.append(f"{order_col} {order_dir}")
        if len(order_terms) > 0:
            query += " ORDER BY " + ", ".join(order_terms)

        if query_suffix:
            query += query_suffix

        query_data.update(extra_query_data)
        rows = cursor.execute(query, query_data)
        for row in rows:
            obj = table_class()
            for i, column_info in enumerate(columns):
                colname, coltype = column_info
                value = row[i]
                if coltype == "bool":
                    if row[i] is not None:
                        value = False if row[i] == 0 else True
                setattr(obj, colname, value)
            yield obj

    def queryOne(
        self,
        table_class,
        cursor,
        constraints={},
        order_by={},
        query_suffix=None,
        extra_query_data={},
        columns_list=None,
    ):
        return firstOrNone(
            self.query(
                table_class,
                cursor,
                constraints,
                order_by,
                query_suffix,
                extra_query_data,
                columns_list,
            )
        )

    def updateDB(self, obj, cursor, constraints=[], columns_list=None):
        if cursor is None:
            raise ValueError("Cursor is null")
        if not hasattr(obj, "__tablename__"):
            raise ValueError("Updating invalid obj")
        table_name: str = obj.__tablename__

        query: str = f"UPDATE {table_name} SET "

        values = {}
        constraint_values = {}
        set_columns = []
        for mc in inspect.getmembers(obj.__class__):
            mc_name, mc_obj = mc
            if not hasattr(mc_obj, "__sqlite3_column__"):
                continue

            m_obj = getattr(obj, mc_name)
            # Column is not set in instance
            if hasattr(m_obj, "__sqlite3_column__"):
                continue

            if mc_name in constraints:
                constraint_values[mc_name] = m_obj
                continue
            if columns_list is not None and mc_name not in columns_list:
                continue

            set_columns.append(f"{mc_name} = :{mc_name}")
            values[mc_name] = m_obj

        query += ", ".join(set_columns)
        query += " WHERE 1=1 "

        for ck in constraints:
            query += f" AND {ck} = :{ck} "

        values.update(constraint_values)
        cursor.execute(query, values)
