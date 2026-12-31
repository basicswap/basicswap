# -*- coding: utf-8 -*-

# Copyright (c) 2021-2024 tecnovert
# Copyright (c) 2024-2025 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.


import struct
import hashlib
from enum import IntEnum, auto
from html import escape as html_escape
from .util.address import (
    encodeAddress,
    decodeAddress,
)
from .chainparams import (
    chainparams,
    Fiat,
)

# The chain a lock spend tx must pay more than the lock refund tx, or the refund tx can
# replace it by RBF once the spend tx has been broadcast.  Reachable from Bitcoin Core v29.1,
# which lowered the incremental relay fee to 100 sat/kvB
ADAPTOR_SIG_LOCK_SPEND_FEE_BUFFER = 12  # sats

PRICE_TRADING_MAX_AGE = 60  # >= PRICE_REFRESH_MIN_GAP, or trading reads can't refresh


class TxLockTypes(IntEnum):
    SEQUENCE_LOCK_BLOCKS = 1
    SEQUENCE_LOCK_TIME = 2
    ABS_LOCK_BLOCKS = 3
    ABS_LOCK_TIME = 4


class KeyTypes(IntEnum):
    KBVL = 1
    KBSL = 2
    KAL = 3
    KBVF = 4
    KBSF = 5
    KAF = 6
    KA_SWIPE = 7


class MessageNetworks(IntEnum):
    SMSG = auto()
    SIMPLEX = auto()
    NOSTR = auto()


class MessageNetworkLinkTypes(IntEnum):
    RECEIVED_ON = auto()
    SENT_ON = auto()


class MessageTypes(IntEnum):
    OFFER = auto()
    BID = auto()
    BID_ACCEPT = auto()

    XMR_OFFER = auto()
    XMR_BID_FL = auto()
    XMR_BID_SPLIT = auto()
    XMR_BID_ACCEPT_LF = auto()
    XMR_BID_TXN_SIGS_FL = auto()
    XMR_BID_LOCK_SPEND_TX_LF = auto()
    XMR_BID_LOCK_RELEASE_LF = auto()
    OFFER_REVOKE = auto()

    ADS_BID_LF = auto()
    ADS_BID_ACCEPT_FL = auto()

    CONNECT_REQ = auto()
    PORTAL_OFFER = auto()
    PORTAL_SEND = auto()

    # Appended at the end so existing message-type values are not shifted.
    EVM_XMR_BID_FL = auto()
    EVM_XMR_BID_ACCEPT_LF = auto()
    EVM_XMR_LOCK = auto()


class AddressTypes(IntEnum):
    OFFER = auto()
    BID = auto()
    RECV_OFFER = auto()
    SEND_OFFER = auto()
    PORTAL_LOCAL = auto()
    PORTAL = auto()


class SwapTypes(IntEnum):
    SELLER_FIRST = auto()
    BUYER_FIRST = auto()
    SELLER_FIRST_2MSG = auto()
    BUYER_FIRST_2MSG = auto()
    XMR_SWAP = auto()
    XMR_BCH_SWAP = auto()
    EVM_XMR_SWAP = auto()
    GLUE_SWAP = auto()


class OfferStates(IntEnum):
    OFFER_SENT = 1
    OFFER_RECEIVED = 2
    OFFER_ABANDONED = 3
    OFFER_EXPIRED = 4


class BidStates(IntEnum):
    BID_SENT = 1
    BID_RECEIVING = 2  # Partially received
    BID_RECEIVED = 3
    BID_RECEIVING_ACC = 4  # Partially received accept message
    BID_ACCEPTED = 5  # BidAcceptMessage received/sent
    SWAP_INITIATED = 6  # Initiate txn validated
    SWAP_PARTICIPATING = 7  # Participate txn validated
    SWAP_COMPLETED = 8  # All swap txns spent
    XMR_SWAP_SCRIPT_COIN_LOCKED = 9
    XMR_SWAP_HAVE_SCRIPT_COIN_SPEND_TX = 10
    XMR_SWAP_NOSCRIPT_COIN_LOCKED = 11
    XMR_SWAP_LOCK_RELEASED = 12
    XMR_SWAP_SCRIPT_TX_REDEEMED = 13
    XMR_SWAP_SCRIPT_TX_PREREFUND = 14  # script txo moved into pre-refund tx
    XMR_SWAP_NOSCRIPT_TX_REDEEMED = 15
    XMR_SWAP_NOSCRIPT_TX_RECOVERED = 16
    XMR_SWAP_FAILED_REFUNDED = 17
    XMR_SWAP_FAILED_SWIPED = 18
    XMR_SWAP_FAILED = 19
    SWAP_DELAYING = 20
    SWAP_TIMEDOUT = 21
    BID_ABANDONED = 22  # Bid will no longer be processed
    BID_ERROR = 23  # An error occurred
    BID_STALLED_FOR_TEST = 24
    BID_REJECTED = 25
    BID_STATE_UNKNOWN = 26
    XMR_SWAP_MSG_SCRIPT_LOCK_TX_SIGS = 27  # XmrBidLockTxSigsMessage
    XMR_SWAP_MSG_SCRIPT_LOCK_SPEND_TX = 28  # XmrBidLockSpendTxMessage
    BID_REQUEST_SENT = 29
    BID_REQUEST_ACCEPTED = 30
    BID_EXPIRED = 31
    BID_AACCEPT_DELAY = 32
    BID_AACCEPT_FAIL = 33
    CONNECT_REQ_SENT = 34
    XMR_SWAP_FAILED_SWIPED_USED_MERCY = 36
    XMR_SWAP_FAILED_SWIPED_USING_MERCY = 37
    XMR_SWAP_FAILED_SWIPED_MERCY_UNUSED = 38
    XMR_SWAP_FAILED_SWIPED_SENDING_MERCY = 39
    BID_REVOKED = 40
    XMR_SWAP_FAILED_NOTHING_TO_RECOVER = 41


class TxStates(IntEnum):
    TX_NONE = auto()
    TX_SENT = auto()
    TX_CONFIRMED = auto()
    TX_REDEEMED = auto()
    TX_REFUNDED = auto()
    TX_IN_MEMPOOL = auto()
    TX_IN_CHAIN = auto()


class TxTypes(IntEnum):
    ITX = auto()
    PTX = auto()
    ITX_REDEEM = auto()
    ITX_REFUND = auto()
    PTX_REDEEM = auto()
    PTX_REFUND = auto()

    XMR_SWAP_A_LOCK = auto()
    XMR_SWAP_A_LOCK_SPEND = auto()
    XMR_SWAP_A_LOCK_REFUND = auto()
    XMR_SWAP_A_LOCK_REFUND_SPEND = auto()
    XMR_SWAP_A_LOCK_REFUND_SWIPE = auto()
    XMR_SWAP_B_LOCK = auto()
    XMR_SWAP_B_LOCK_SPEND = auto()
    XMR_SWAP_B_LOCK_REFUND = auto()

    ITX_PRE_FUNDED = auto()

    MERCY = auto()

    PTX_PRE_FUNDED = auto()

    SWIPE_SWEEP = auto()

    XMR_SWAP_A_LOCK_INPUT = auto()


class ActionTypes(IntEnum):
    ACCEPT_BID = auto()
    ACCEPT_XMR_BID = auto()
    SIGN_XMR_SWAP_LOCK_TX_A = auto()
    SEND_XMR_SWAP_LOCK_TX_A = auto()
    SEND_XMR_SWAP_LOCK_TX_B = auto()
    SEND_XMR_LOCK_RELEASE = auto()
    REDEEM_XMR_SWAP_LOCK_TX_A = auto()  # Follower
    REDEEM_XMR_SWAP_LOCK_TX_B = auto()  # Leader
    RECOVER_XMR_SWAP_LOCK_TX_B = auto()
    SEND_XMR_SWAP_LOCK_SPEND_MSG = auto()
    REDEEM_ITX = auto()
    ACCEPT_AS_REV_BID = auto()
    SEND_MERCY_TX = auto()
    SEND_PARTICIPATE_TX = auto()

    ACCEPT_EVM_XMR_BID = auto()
    SEND_EVM_LOCK = auto()
    SEND_XMR_LOCK_FOR_EVM = auto()
    SEND_EVM_LOCK_READY = auto()
    CLAIM_EVM_LOCK = auto()
    REDEEM_XMR_FOR_EVM = auto()
    REFUND_EVM_LOCK = auto()
    RECOVER_XMR_FROM_EVM_REFUND = auto()
    SEND_EVM_GAS_DRIP = auto()

    SEND_GS_SWAP_LOCK_TX_B = auto()
    RECOVER_GS_SWAP_LOCK_TX_B = auto()
    SWIPE_GS_SWAP_LOCK_TX_A = auto()
    SEND_GS_MERCY_TX = auto()
    REDEEM_GS_SWAP_LOCK_TX_A = auto()
    SEND_GS_SWAP_LOCK_TX_A = auto()
    SEND_GS_SWAP_RELEASE = auto()
    REDEEM_GS_SWAP_LOCK_TX_B = auto()
    REFUND_GS_SWAP_LOCK_TX_A = auto()
    SPEND_GS_SWAP_LOCK_REFUND_TX = auto()
    WATCH_GS_MERCY_TX = auto()
    CHECK_GS_BRIDGED_LOCK_TX_B = auto()


class EventLogTypes(IntEnum):
    FAILED_TX_B_LOCK_PUBLISH = auto()
    LOCK_TX_A_PUBLISHED = auto()
    LOCK_TX_B_PUBLISHED = auto()
    FAILED_TX_B_SPEND = auto()
    LOCK_TX_A_SEEN = auto()
    LOCK_TX_A_CONFIRMED = auto()
    LOCK_TX_B_SEEN = auto()
    LOCK_TX_B_CONFIRMED = auto()
    DEBUG_TWEAK_APPLIED = auto()
    FAILED_TX_B_REFUND = auto()
    LOCK_TX_B_INVALID = auto()
    LOCK_TX_A_REFUND_TX_PUBLISHED = auto()
    LOCK_TX_A_REFUND_SPEND_TX_PUBLISHED = auto()
    LOCK_TX_A_REFUND_SWIPE_TX_PUBLISHED = auto()
    LOCK_TX_B_REFUND_TX_PUBLISHED = auto()
    SYSTEM_WARNING = auto()
    LOCK_TX_A_SPEND_TX_PUBLISHED = auto()
    LOCK_TX_B_SPEND_TX_PUBLISHED = auto()
    LOCK_TX_A_REFUND_TX_SEEN = auto()
    LOCK_TX_A_REFUND_SPEND_TX_SEEN = auto()
    ERROR = auto()
    AUTOMATION_CONSTRAINT = auto()
    AUTOMATION_ACCEPTING_BID = auto()
    ITX_PUBLISHED = auto()
    ITX_REDEEM_PUBLISHED = auto()
    ITX_REFUND_PUBLISHED = auto()
    PTX_PUBLISHED = auto()
    PTX_REDEEM_PUBLISHED = auto()
    PTX_REFUND_PUBLISHED = auto()
    LOCK_TX_B_IN_MEMPOOL = auto()
    MERCY_TX_PUBLISHED = auto()
    MERCY_TX_FOUND = auto()
    LOCK_TX_A_IN_MEMPOOL = auto()
    LOCK_TX_A_CONFLICTS = auto()
    LOCK_TX_B_RPC_ERROR = auto()
    LOCK_TX_A_SPEND_TX_SEEN = auto()
    LOCK_TX_B_SPEND_TX_SEEN = auto()
    LOCK_TX_B_REFUND_TX_SEEN = auto()
    LOCK_TX_A_INVALID = auto()
    LOCK_TX_A_REFUND_TX_CONFIRMED = auto()
    LOCK_RELEASE_ABANDONED_LOCK_CLOSE = auto()
    LOCK_SPEND_ABANDONED_LOCK_CLOSE = auto()
    MERCY_TX_NOT_FOUND = auto()
    MERCY_TX_NOT_SENT = auto()
    MERCY_TX_UNUSABLE = auto()
    SWIPE_PAYOUT_SWEPT = auto()
    LOCK_TX_B_ABANDONED_LOCK_CLOSE = auto()
    LOCK_TX_B_SPEND_TX_MISSING = auto()
    LOCK_TX_B_SPEND_TX_CONFIRMED = auto()
    LOCK_TX_A_REFUND_SPEND_TX_CONFIRMED = auto()

    EVM_LOCK_TX_PUBLISHED = auto()
    EVM_LOCK_TX_SEEN = auto()
    EVM_LOCK_SPEND_TX_PUBLISHED = auto()
    EVM_LOCK_REFUND_TX_PUBLISHED = auto()
    EVM_LOCK_TX_READY = auto()
    EVM_GAS_DRIP_TX_PUBLISHED = auto()
    EVM_LOCK_TX_SENT = auto()
    SMSG_SEND_FAILED = auto()
    AUTOMATION_RATE_CHECK = auto()
    LATE_COMPLETION = auto()
    TX_CPFP_BUMPED = auto()

    SWAP_FEES_INVALID = auto()
    FAILED_TX_A_LOCK_PUBLISH = auto()


class XmrSplitMsgTypes(IntEnum):
    BID = auto()
    BID_ACCEPT = auto()


class DebugTypes(IntEnum):
    NONE = 0
    BID_STOP_AFTER_COIN_A_LOCK = auto()
    BID_DONT_SPEND_COIN_A_LOCK_REFUND = auto()
    BID_DONT_SPEND_COIN_A_LOCK_REFUND2 = auto()  # continues
    CREATE_INVALID_COIN_A_LOCK = auto()
    CREATE_INVALID_COIN_B_LOCK = auto()
    BUYER_STOP_AFTER_ITX = auto()
    MAKE_INVALID_ITX = auto()
    MAKE_INVALID_PTX = auto()
    DONT_SPEND_ITX = auto()
    SKIP_LOCK_TX_REFUND = auto()
    SEND_LOCKED_XMR = auto()
    B_LOCK_TX_MISSED_SEND = auto()
    DUPLICATE_ACTIONS = auto()
    DONT_CONFIRM_PTX = auto()
    OFFER_LOCK_2_VALUE_INC = auto()
    BID_STOP_AFTER_COIN_B_LOCK = auto()
    BID_DONT_SPEND_COIN_B_LOCK = auto()
    WAIT_FOR_COIN_B_LOCK_BEFORE_PREREFUND = auto()
    WAIT_FOR_COIN_B_LOCK_BEFORE_REFUND = auto()
    BID_DONT_SPEND_COIN_A_LOCK = auto()
    DONT_SEND_COIN_B_LOCK = auto()
    DONT_RELEASE_COIN_A_LOCK = auto()
    MAKE_INVALID_MERCY_TX = auto()
    SKIP_FIRST_REDEEM_BROADCAST = auto()
    DROP_SWAP_RELEASE_MSG = auto()
    DELAY_SWAP_RELEASE_MSG = auto()
    SHORT_SEQUENCE_LOCKS = auto()
    SHORT_LOCK_TX_A_LOCK = auto()
    DONT_ANSWER_SWAP_REQUESTS = auto()
    DONT_SEND_SWAP_SETUP = auto()
    DONT_SEND_SWAP_LOCK_SIGS = auto()
    DONT_SEND_COIN_A_LOCK = auto()


class NotificationTypes(IntEnum):
    NONE = 0
    OFFER_RECEIVED = auto()
    BID_RECEIVED = auto()
    BID_ACCEPTED = auto()
    SWAP_COMPLETED = auto()
    UPDATE_AVAILABLE = auto()
    SWEEP_COMPLETED = auto()


class ConnectionRequestTypes(IntEnum):
    BID = 1
    ACK = 2


class AutomationOverrideOptions(IntEnum):
    DEFAULT = 0
    ALWAYS_ACCEPT = 1
    NEVER_ACCEPT = auto()


def strAutomationOverrideOption(option):
    if option == AutomationOverrideOptions.DEFAULT:
        return "Default"
    if option == AutomationOverrideOptions.ALWAYS_ACCEPT:
        return "Always Accept"
    if option == AutomationOverrideOptions.NEVER_ACCEPT:
        return "Never Accept"
    return "Unknown"


def bidderLimit(offer, standing: float) -> int:
    """Most of an offer a bidder with this standing can take: the newcomer
    limit once, plus once more per unit of standing."""
    return min(offer.amount_from, int(newcomerLimit(offer) * (1 + standing)))


def knownIdentityRefusal(num_successful: int, num_failed: int) -> str | None:
    if num_successful < 1:
        return "Bidder has too few successful swaps"
    if num_successful <= num_failed:
        return "Bidder has too many failed swaps"
    return None


def newcomerLimit(offer) -> int:
    # Offers stored before 0.20 have no limit
    return offer.public_max_amount or offer.amount_from


class VisibilityOverrideOptions(IntEnum):
    DEFAULT = 0
    HIDE = 1
    BLOCK = auto()


def strVisibilityOverrideOption(option):
    if option == VisibilityOverrideOptions.DEFAULT:
        return "Default"
    if option == VisibilityOverrideOptions.HIDE:
        return "Hide"
    if option == VisibilityOverrideOptions.BLOCK:
        return "Block"
    return "Unknown"


def strOfferState(state):
    if state == OfferStates.OFFER_SENT:
        return "Sent"
    if state == OfferStates.OFFER_RECEIVED:
        return "Received"
    if state == OfferStates.OFFER_ABANDONED:
        return "Abandoned"
    if state == OfferStates.OFFER_EXPIRED:
        return "Expired"
    return "Unknown"


def strBidState(state):
    if state == BidStates.BID_SENT:
        return "Sent"
    if state == BidStates.BID_RECEIVING:
        return "Receiving"
    if state == BidStates.BID_RECEIVING_ACC:
        return "Receiving accept"
    if state == BidStates.BID_RECEIVED:
        return "Received"
    if state == BidStates.BID_ACCEPTED:
        return "Accepted"
    if state == BidStates.SWAP_INITIATED:
        return "Initiated"
    if state == BidStates.SWAP_PARTICIPATING:
        return "Participating"
    if state == BidStates.SWAP_COMPLETED:
        return "Completed"
    if state == BidStates.SWAP_TIMEDOUT:
        return "Timed-out"
    if state == BidStates.BID_ABANDONED:
        return "Abandoned"
    if state == BidStates.BID_STALLED_FOR_TEST:
        return "Stalled (debug)"
    if state == BidStates.BID_ERROR:
        return "Error"
    if state == BidStates.BID_REJECTED:
        return "Rejected"
    if state == BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED:
        return "Script coin locked"
    if state == BidStates.XMR_SWAP_HAVE_SCRIPT_COIN_SPEND_TX:
        return "Script coin spend tx valid"
    if state == BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED:
        return "Scriptless coin locked"
    if state == BidStates.XMR_SWAP_LOCK_RELEASED:
        return "Script coin lock released"
    if state == BidStates.XMR_SWAP_SCRIPT_TX_REDEEMED:
        return "Script tx redeemed"
    if state == BidStates.XMR_SWAP_SCRIPT_TX_PREREFUND:
        return "Script pre-refund tx in chain"
    if state == BidStates.XMR_SWAP_NOSCRIPT_TX_REDEEMED:
        return "Scriptless tx redeemed"
    if state == BidStates.XMR_SWAP_NOSCRIPT_TX_RECOVERED:
        return "Scriptless tx recovered"
    if state == BidStates.XMR_SWAP_FAILED_REFUNDED:
        return "Failed, refunded"
    if state == BidStates.XMR_SWAP_FAILED_SWIPED:
        return "Failed, swiped"
    if state == BidStates.XMR_SWAP_FAILED_SWIPED_SENDING_MERCY:
        return "Failed, swiped, sending mercy"
    if state == BidStates.XMR_SWAP_FAILED_SWIPED_USING_MERCY:
        return "Failed, swiped, recovering"
    if state == BidStates.XMR_SWAP_FAILED_SWIPED_USED_MERCY:
        return "Failed, swiped, recovered"
    if state == BidStates.XMR_SWAP_FAILED_SWIPED_MERCY_UNUSED:
        return "Failed, swiped, mercy unused"
    if state == BidStates.XMR_SWAP_FAILED:
        return "Failed"
    if state == BidStates.XMR_SWAP_FAILED_NOTHING_TO_RECOVER:
        return "Failed, nothing to recover"
    if state == BidStates.SWAP_DELAYING:
        return "Delaying"
    if state == BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_TX_SIGS:
        return "Exchanged script lock tx sigs msg"
    if state == BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_SPEND_TX:
        return "Exchanged script lock spend tx msg"
    if state == BidStates.BID_REQUEST_SENT:
        return "Request sent"
    if state == BidStates.BID_REQUEST_ACCEPTED:
        return "Request accepted"
    if state == BidStates.BID_STATE_UNKNOWN:
        return "Unknown bid state"
    if state == BidStates.BID_EXPIRED:
        return "Expired"
    if state == BidStates.BID_REVOKED:
        return "Revoked"
    if state == BidStates.BID_AACCEPT_DELAY:
        return "Auto accept delay"
    if state == BidStates.BID_AACCEPT_FAIL:
        return "Auto accept failed"
    if state == BidStates.CONNECT_REQ_SENT:
        return "Connect request sent"
    return "Unknown" + " " + str(state)


_COMMON_BID_STATES = (
    BidStates.BID_SENT,
    BidStates.BID_RECEIVING,
    BidStates.BID_RECEIVED,
    BidStates.BID_RECEIVING_ACC,
    BidStates.BID_ACCEPTED,
    BidStates.SWAP_COMPLETED,
    BidStates.SWAP_DELAYING,
    BidStates.SWAP_TIMEDOUT,
    BidStates.BID_ABANDONED,
    BidStates.BID_ERROR,
    BidStates.BID_STALLED_FOR_TEST,
    BidStates.BID_REJECTED,
    BidStates.BID_STATE_UNKNOWN,
    BidStates.BID_REQUEST_SENT,
    BidStates.BID_REQUEST_ACCEPTED,
    BidStates.BID_EXPIRED,
    BidStates.BID_AACCEPT_DELAY,
    BidStates.BID_AACCEPT_FAIL,
    BidStates.CONNECT_REQ_SENT,
)
_SELLER_FIRST_BID_STATES = (
    BidStates.SWAP_INITIATED,
    BidStates.SWAP_PARTICIPATING,
)
_XMR_SWAP_BID_STATES = (
    BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED,
    BidStates.XMR_SWAP_HAVE_SCRIPT_COIN_SPEND_TX,
    BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED,
    BidStates.XMR_SWAP_LOCK_RELEASED,
    BidStates.XMR_SWAP_SCRIPT_TX_REDEEMED,
    BidStates.XMR_SWAP_SCRIPT_TX_PREREFUND,
    BidStates.XMR_SWAP_NOSCRIPT_TX_REDEEMED,
    BidStates.XMR_SWAP_NOSCRIPT_TX_RECOVERED,
    BidStates.XMR_SWAP_FAILED_REFUNDED,
    BidStates.XMR_SWAP_FAILED_SWIPED,
    BidStates.XMR_SWAP_FAILED,
    BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_TX_SIGS,
    BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_SPEND_TX,
)
_EVM_XMR_SWAP_BID_STATES = (
    BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED,
    BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED,
    BidStates.XMR_SWAP_LOCK_RELEASED,
    BidStates.XMR_SWAP_SCRIPT_TX_REDEEMED,
    BidStates.XMR_SWAP_NOSCRIPT_TX_REDEEMED,
    BidStates.XMR_SWAP_FAILED_REFUNDED,
    BidStates.XMR_SWAP_FAILED_NOTHING_TO_RECOVER,
)


def bidStatesForSwapType(swap_type):
    """BidStates reachable for a swap type, in enum order.  Unknown/None returns
    every state (no filter)."""
    if swap_type == SwapTypes.SELLER_FIRST:
        specific = _SELLER_FIRST_BID_STATES
    elif swap_type == SwapTypes.XMR_SWAP:
        specific = _XMR_SWAP_BID_STATES
    elif swap_type == SwapTypes.EVM_XMR_SWAP:
        specific = _EVM_XMR_SWAP_BID_STATES
    else:
        return list(BidStates)
    keep = set(_COMMON_BID_STATES) | set(specific)
    return [s for s in BidStates if s in keep]


def strTxState(state):
    if state == TxStates.TX_NONE:
        return "None"
    if state == TxStates.TX_SENT:
        return "Sent"
    if state == TxStates.TX_CONFIRMED:
        return "Confirmed"
    if state == TxStates.TX_REDEEMED:
        return "Redeemed"
    if state == TxStates.TX_REFUNDED:
        return "Refunded"
    if state == TxStates.TX_IN_MEMPOOL:
        return "In Mempool"
    if state == TxStates.TX_IN_CHAIN:
        return "In Chain"
    return "Unknown"


def strTxType(tx_type):
    if tx_type == TxTypes.XMR_SWAP_A_LOCK:
        return "Chain A Lock Tx"
    if tx_type == TxTypes.XMR_SWAP_A_LOCK_SPEND:
        return "Chain A Lock Spend Tx"
    if tx_type == TxTypes.XMR_SWAP_A_LOCK_REFUND:
        return "Chain A Lock Refund Tx"
    if tx_type == TxTypes.XMR_SWAP_A_LOCK_REFUND_SPEND:
        return "Chain A Lock Refund Spend Tx"
    if tx_type == TxTypes.XMR_SWAP_A_LOCK_REFUND_SWIPE:
        return "Chain A Lock Refund Swipe Tx"
    if tx_type == TxTypes.XMR_SWAP_B_LOCK:
        return "Chain B Lock Tx"
    if tx_type == TxTypes.XMR_SWAP_B_LOCK_SPEND:
        return "Chain B Lock Spend Tx"
    if tx_type == TxTypes.XMR_SWAP_B_LOCK_REFUND:
        return "Chain B Lock Refund Tx"
    if tx_type == TxTypes.ITX_PRE_FUNDED:
        return "Funded mock initiate Tx"
    if tx_type == TxTypes.MERCY:
        return "Mercy Tx"
    if tx_type == TxTypes.SWIPE_SWEEP:
        return "Swipe Payout Sweep Tx"
    if tx_type == TxTypes.ITX_REDEEM:
        return "Initiate Redeem Tx"
    if tx_type == TxTypes.PTX_REDEEM:
        return "Participate Redeem Tx"
    if tx_type == TxTypes.XMR_SWAP_A_LOCK_INPUT:
        return "Chain A Lock Tx Input"
    return "Unknown"


def strAddressType(addr_type):
    return {
        AddressTypes.OFFER: "Offer",
        AddressTypes.BID: "Bid",
        AddressTypes.RECV_OFFER: "Offer recv",
        AddressTypes.SEND_OFFER: "Offer send",
        AddressTypes.PORTAL_LOCAL: "Portal (local)",
        AddressTypes.PORTAL: "Portal",
    }.get(addr_type, "Unknown")


def getLockName(lock_type):
    if lock_type == TxLockTypes.SEQUENCE_LOCK_BLOCKS:
        return "Sequence lock, blocks"
    if lock_type == TxLockTypes.SEQUENCE_LOCK_TIME:
        return "Sequence lock, time"
    if lock_type == TxLockTypes.ABS_LOCK_BLOCKS:
        return "blocks"
    if lock_type == TxLockTypes.ABS_LOCK_TIME:
        return "time"


def describeEventEntry(event_type, event_msg):
    if event_type == EventLogTypes.FAILED_TX_B_LOCK_PUBLISH:
        return "Failed to publish lock tx B: " + event_msg
    if event_type == EventLogTypes.FAILED_TX_A_LOCK_PUBLISH:
        return "Failed to publish lock tx A"
    if event_type == EventLogTypes.LOCK_TX_A_PUBLISHED:
        return "Lock tx A published"
    if event_type == EventLogTypes.LOCK_TX_B_PUBLISHED:
        return "Lock tx B published"
    if event_type == EventLogTypes.FAILED_TX_B_SPEND:
        return "Failed to publish lock tx B spend: " + event_msg
    if event_type == EventLogTypes.LOCK_TX_A_IN_MEMPOOL:
        return "Lock tx A seen in mempool"
    if event_type == EventLogTypes.LOCK_TX_A_CONFLICTS:
        return "Lock tx A conflicting txn/s"
    if event_type == EventLogTypes.LOCK_TX_A_SEEN:
        return "Lock tx A seen in chain"
    if event_type == EventLogTypes.LOCK_TX_A_CONFIRMED:
        return "Lock tx A confirmed in chain"
    if event_type == EventLogTypes.LOCK_TX_B_SEEN:
        return "Lock tx B seen in chain"
    if event_type == EventLogTypes.LOCK_TX_B_CONFIRMED:
        return "Lock tx B confirmed in chain"
    if event_type == EventLogTypes.LOCK_TX_B_IN_MEMPOOL:
        return "Lock tx B seen in mempool"
    if event_type == EventLogTypes.DEBUG_TWEAK_APPLIED:
        return "Debug tweak applied " + event_msg
    if event_type == EventLogTypes.FAILED_TX_B_REFUND:
        return "Failed to publish lock tx B refund"
    if event_type == EventLogTypes.LOCK_TX_B_INVALID:
        return "Detected invalid lock Tx B"
    if event_type == EventLogTypes.LOCK_TX_B_RPC_ERROR:
        return "Temporary RPC error checking lock tx B: " + event_msg
    if event_type == EventLogTypes.LOCK_TX_A_REFUND_TX_PUBLISHED:
        return "Lock tx A pre-refund tx published"
    if event_type == EventLogTypes.LOCK_TX_A_REFUND_SPEND_TX_PUBLISHED:
        return "Lock tx A refund spend tx published"
    if event_type == EventLogTypes.LOCK_TX_A_REFUND_SWIPE_TX_PUBLISHED:
        return "Lock tx A refund swipe tx published"
    if event_type == EventLogTypes.LOCK_TX_B_REFUND_TX_PUBLISHED:
        return "Lock tx B refund tx published"
    if event_type == EventLogTypes.LOCK_TX_A_SPEND_TX_PUBLISHED:
        return "Lock tx A spend tx published"
    if event_type == EventLogTypes.LOCK_TX_B_SPEND_TX_PUBLISHED:
        return "Lock tx B spend tx published"
    if event_type == EventLogTypes.LOCK_TX_A_REFUND_TX_SEEN:
        return "Lock tx A pre-refund tx seen in chain"
    if event_type == EventLogTypes.LOCK_TX_A_REFUND_TX_CONFIRMED:
        return "Lock tx A pre-refund tx confirmed in chain"
    if event_type == EventLogTypes.LOCK_RELEASE_ABANDONED_LOCK_CLOSE:
        return "Lock tx A release abandoned, refund timelock too close"
    if event_type == EventLogTypes.LOCK_SPEND_ABANDONED_LOCK_CLOSE:
        return "Lock tx A spend abandoned, refund timelock too close"
    if event_type == EventLogTypes.LOCK_TX_B_ABANDONED_LOCK_CLOSE:
        return "Lock tx B send abandoned, refund timelock too close"
    if event_type == EventLogTypes.LOCK_TX_A_REFUND_SPEND_TX_SEEN:
        return "Lock tx A refund spend tx seen in chain"
    if event_type == EventLogTypes.SYSTEM_WARNING:
        return "Warning: " + event_msg
    if event_type == EventLogTypes.ERROR:
        return "Error: " + event_msg
    if event_type == EventLogTypes.AUTOMATION_CONSTRAINT:
        return "Failed auto accepting"
    if event_type == EventLogTypes.AUTOMATION_ACCEPTING_BID:
        return "Auto accepting"
    if event_type == EventLogTypes.AUTOMATION_RATE_CHECK:
        return "Rate check: " + event_msg
    if event_type == EventLogTypes.ITX_PUBLISHED:
        return "Initiate tx published"
    if event_type == EventLogTypes.ITX_REDEEM_PUBLISHED:
        return "Initiate tx redeem tx published"
    if event_type == EventLogTypes.ITX_REFUND_PUBLISHED:
        return "Initiate tx refund tx published"
    if event_type == EventLogTypes.PTX_PUBLISHED:
        return "Participate tx published"
    if event_type == EventLogTypes.PTX_REDEEM_PUBLISHED:
        return "Participate tx redeem tx published"
    if event_type == EventLogTypes.PTX_REFUND_PUBLISHED:
        return "Participate tx refund tx published"
    if event_type == EventLogTypes.MERCY_TX_FOUND:
        return "Mercy tx found"
    if event_type == EventLogTypes.MERCY_TX_PUBLISHED:
        return "Mercy tx published"
    if event_type == EventLogTypes.MERCY_TX_NOT_FOUND:
        return "Gave up waiting for a mercy tx"
    if event_type == EventLogTypes.MERCY_TX_NOT_SENT:
        return "Mercy tx not sent"
    if event_type == EventLogTypes.MERCY_TX_UNUSABLE:
        return "Mercy tx can't be used"
    if event_type == EventLogTypes.SWIPE_PAYOUT_SWEPT:
        return "Swipe payout swept to the wallet " + event_msg
    if event_type == EventLogTypes.LOCK_TX_A_SPEND_TX_SEEN:
        return "Lock tx A spend tx seen in chain"
    if event_type == EventLogTypes.LOCK_TX_B_SPEND_TX_SEEN:
        return "Lock tx B spend tx seen in chain"
    if event_type == EventLogTypes.LOCK_TX_B_REFUND_TX_SEEN:
        return "Lock tx B refund tx seen in chain"
    if event_type == EventLogTypes.LOCK_TX_B_SPEND_TX_MISSING:
        return "Lock tx B spend tx not found by daemon, resending"
    if event_type == EventLogTypes.LOCK_TX_B_SPEND_TX_CONFIRMED:
        return "Lock tx B spend tx confirmed in chain"
    if event_type == EventLogTypes.LOCK_TX_A_REFUND_SPEND_TX_CONFIRMED:
        return "Lock tx A refund spend tx confirmed in chain"
    if event_type == EventLogTypes.EVM_LOCK_TX_PUBLISHED:
        return "EVM escrow lock tx published"
    if event_type == EventLogTypes.EVM_LOCK_TX_SENT:
        return "EVM escrow lock tx sent"
    if event_type == EventLogTypes.EVM_LOCK_TX_SEEN:
        return "EVM escrow lock tx seen in chain"
    if event_type == EventLogTypes.EVM_LOCK_TX_READY:
        return "EVM escrow released for claim (ready)"
    if event_type == EventLogTypes.EVM_LOCK_SPEND_TX_PUBLISHED:
        return "EVM escrow claim tx published (spend key revealed)"
    if event_type == EventLogTypes.EVM_LOCK_REFUND_TX_PUBLISHED:
        return "EVM escrow refund tx published"
    if event_type == EventLogTypes.EVM_GAS_DRIP_TX_PUBLISHED:
        return "EVM claim gas sent to the XMR side"
    if event_type == EventLogTypes.SMSG_SEND_FAILED:
        return "Failed to send message: " + event_msg
    if event_type == EventLogTypes.LATE_COMPLETION:
        return "Late completion: " + event_msg
    if event_type == EventLogTypes.TX_CPFP_BUMPED:
        return "Fee bumped (CPFP): " + event_msg


def getVoutByAddress(txjs, p2sh):
    for o in txjs["vout"]:
        try:
            if "address" in o["scriptPubKey"] and o["scriptPubKey"]["address"] == p2sh:
                return o["n"]
            if p2sh in o["scriptPubKey"]["addresses"]:
                return o["n"]
        except Exception:
            pass
    raise ValueError("Address output not found in txn")


def getVoutByScriptPubKey(txjs, scriptPubKey_hex: str) -> int:
    for o in txjs["vout"]:
        try:
            if scriptPubKey_hex == o["scriptPubKey"]["hex"]:
                return o["n"]
        except Exception:
            pass
    raise ValueError("scriptPubKey output not found in txn")


def replaceAddrPrefix(addr, coin_type, chain_name, addr_type="pubkey_address"):
    return encodeAddress(
        bytes((chainparams[coin_type][chain_name][addr_type],))
        + decodeAddress(addr)[1:]
    )


def getOfferProofOfFundsHash(offer_msg, offer_addr):
    # TODO: Hash must not include proof_of_funds sig if it exists in offer_msg
    h = hashlib.sha256()
    h.update(offer_addr.encode("utf-8"))
    offer_bytes = offer_msg.to_bytes()
    h.update(offer_bytes)
    return h.digest()


def getLastBidState(packed_states):
    num_states = len(packed_states) // 12
    if num_states < 2:
        return BidStates.BID_STATE_UNKNOWN
    return struct.unpack_from("<i", packed_states[(num_states - 2) * 12 :])[0]
    try:
        num_states = len(packed_states) // 12
        if num_states < 2:
            return BidStates.BID_STATE_UNKNOWN
        return struct.unpack_from("<i", packed_states[(num_states - 2) * 12 :])[0]
    except Exception:
        return BidStates.BID_STATE_UNKNOWN


def strSwapType(swap_type) -> str:
    if swap_type == SwapTypes.SELLER_FIRST:
        return "seller_first"
    if swap_type == SwapTypes.XMR_SWAP:
        return "xmr_swap"
    if swap_type == SwapTypes.EVM_XMR_SWAP:
        return "evm_xmr_swap"
    return None


def strSwapDesc(swap_type) -> str:
    if swap_type == SwapTypes.SELLER_FIRST:
        return "Secret Hash"
    if swap_type == SwapTypes.XMR_SWAP:
        return "Adaptor Sig"
    if swap_type == SwapTypes.EVM_XMR_SWAP:
        return "Contract Escrow"
    return None


def fiatTicker(fiat_ind: int) -> str:
    try:
        return Fiat(fiat_ind).name
    except Exception as e:  # noqa: F841
        raise ValueError(f"Unknown fiat ind {fiat_ind}")


def fiatFromTicker(ticker: str) -> int:
    ticker_uc = ticker.upper()
    for entry in Fiat:
        if entry.name == ticker_uc:
            return entry
    raise ValueError(f"Unknown fiat {ticker}")


def get_api_key_setting(
    settings, setting_name: str, default_value: str = "", escape: bool = False
):
    setting_name_enc: str = setting_name + "_enc"
    if setting_name_enc in settings:
        rv = bytes.fromhex(settings[setting_name_enc]).decode("utf-8")
        return html_escape(rv) if escape else rv
    return settings.get(setting_name, default_value)


inactive_states = [
    BidStates.SWAP_COMPLETED,
    BidStates.BID_ERROR,
    BidStates.BID_REJECTED,
    BidStates.SWAP_TIMEDOUT,
    BidStates.BID_ABANDONED,
    BidStates.BID_EXPIRED,
    BidStates.BID_REVOKED,
    BidStates.XMR_SWAP_FAILED_SWIPED_USED_MERCY,
    BidStates.XMR_SWAP_FAILED_SWIPED_MERCY_UNUSED,
    BidStates.XMR_SWAP_FAILED_NOTHING_TO_RECOVER,
]

# Counted as a failed swap in a known identity's record
failed_swap_states = (
    BidStates.XMR_SWAP_FAILED_REFUNDED,
    BidStates.XMR_SWAP_FAILED_SWIPED,
    BidStates.XMR_SWAP_FAILED,
    BidStates.XMR_SWAP_FAILED_NOTHING_TO_RECOVER,
)

# A newcomer's accepted bid holds a newcomer slot in these states
newcomer_slot_states_leading = (
    BidStates.BID_ACCEPTED,
    BidStates.BID_REQUEST_ACCEPTED,
    BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_TX_SIGS,
    BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_SPEND_TX,
    BidStates.XMR_SWAP_HAVE_SCRIPT_COIN_SPEND_TX,
    BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED,
    BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED,
)
newcomer_slot_states_following = (
    BidStates.BID_ACCEPTED,
    BidStates.SWAP_INITIATED,
    BidStates.SWAP_PARTICIPATING,
    BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_TX_SIGS,
    BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_SPEND_TX,
    BidStates.XMR_SWAP_HAVE_SCRIPT_COIN_SPEND_TX,
    BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED,
    BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED,
    BidStates.XMR_SWAP_LOCK_RELEASED,
)


def canAcceptBidState(state):
    return state in (
        BidStates.BID_RECEIVED,
        BidStates.BID_AACCEPT_DELAY,
        BidStates.BID_AACCEPT_FAIL,
    )


def canExpireBidState(state):
    return state in (
        BidStates.BID_SENT,
        BidStates.BID_RECEIVING,
        BidStates.BID_RECEIVED,
        BidStates.BID_AACCEPT_DELAY,
        BidStates.BID_AACCEPT_FAIL,
        BidStates.BID_REQUEST_SENT,
    )


def canTimeoutBidState(state):
    return state in (
        BidStates.BID_ACCEPTED,
        BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_TX_SIGS,
        BidStates.XMR_SWAP_HAVE_SCRIPT_COIN_SPEND_TX,
        BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_SPEND_TX,
        BidStates.BID_REQUEST_ACCEPTED,
    )


def isActiveBidState(state):
    if state >= BidStates.BID_ACCEPTED and state < BidStates.SWAP_COMPLETED:
        return True
    return state in (
        BidStates.SWAP_DELAYING,
        BidStates.XMR_SWAP_HAVE_SCRIPT_COIN_SPEND_TX,
        BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED,
        BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED,
        BidStates.XMR_SWAP_LOCK_RELEASED,
        BidStates.XMR_SWAP_NOSCRIPT_TX_REDEEMED,
        BidStates.XMR_SWAP_SCRIPT_TX_REDEEMED,
        BidStates.XMR_SWAP_SCRIPT_TX_PREREFUND,
        BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_TX_SIGS,
        BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_SPEND_TX,
        BidStates.XMR_SWAP_FAILED,
        BidStates.XMR_SWAP_FAILED_SWIPED_SENDING_MERCY,
        BidStates.XMR_SWAP_FAILED_SWIPED_USING_MERCY,
        BidStates.BID_REQUEST_ACCEPTED,
    )


def isErrorBidState(state):
    return state in (
        BidStates.BID_STALLED_FOR_TEST,
        BidStates.BID_ERROR,
        BidStates.XMR_SWAP_FAILED_SWIPED_MERCY_UNUSED,
    )


def isFailingBidState(state):
    return state in (
        BidStates.BID_STALLED_FOR_TEST,
        BidStates.BID_ERROR,
        BidStates.XMR_SWAP_SCRIPT_TX_PREREFUND,
        BidStates.XMR_SWAP_NOSCRIPT_TX_RECOVERED,
        BidStates.XMR_SWAP_FAILED_REFUNDED,
        BidStates.XMR_SWAP_FAILED_SWIPED,
        BidStates.XMR_SWAP_FAILED_SWIPED_SENDING_MERCY,
        BidStates.XMR_SWAP_FAILED_SWIPED_USED_MERCY,
        BidStates.XMR_SWAP_FAILED_SWIPED_USING_MERCY,
        BidStates.XMR_SWAP_FAILED_SWIPED_MERCY_UNUSED,
        BidStates.XMR_SWAP_FAILED,
        BidStates.XMR_SWAP_FAILED_NOTHING_TO_RECOVER,
    )


def isFinalBidState(state):
    return state in inactive_states


def disableCoinSettings(cc: dict) -> None:
    cc["manage_daemon_prev"] = cc["manage_daemon"]
    cc["manage_daemon"] = False
    cc["connection_type_prev"] = cc["connection_type"]
    cc["connection_type"] = "none"
    if "manage_wallet_daemon" in cc:
        cc["manage_wallet_daemon_prev"] = cc["manage_wallet_daemon"]
        cc["manage_wallet_daemon"] = False


def enableCoinSettings(cc: dict) -> None:
    cc["connection_type"] = cc.pop("connection_type_prev")
    for key in ("manage_daemon", "manage_wallet_daemon"):
        if key + "_prev" in cc:
            cc[key] = cc.pop(key + "_prev")
