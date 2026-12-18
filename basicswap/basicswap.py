# -*- coding: utf-8 -*-

# Copyright (c) 2019-2024 tecnovert
# Copyright (c) 2024-2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import base64
import collections
import concurrent.futures
import copy
import datetime as dt
import json
import logging
import math
import os
import random
import secrets
import shutil
import sqlite3
import string
import struct
import sys
import threading
import time
import traceback
import urllib.error
import zmq


from . import __version__
from .base import BaseApp
from .basicswap_util import (
    ActionTypes,
    AddressTypes,
    AutomationOverrideOptions,
    BidStates,
    canAcceptBidState,
    ConnectionRequestTypes,
    DebugTypes,
    describeEventEntry,
    disableCoinSettings,
    enableCoinSettings,
    EventLogTypes,
    failed_swap_states,
    get_api_key_setting,
    getLastBidState,
    getVoutByAddress,
    getVoutByScriptPubKey,
    inactive_states,
    isActiveBidState,
    KeyTypes,
    knownIdentityRefusal,
    MessageNetworks,
    MessageNetworkLinkTypes,
    MessageTypes,
    NotificationTypes as NT,
    OfferStates,
    PRICE_TRADING_MAX_AGE,
    strBidState,
    strTxType,
    SwapTypes,
    TxLockTypes,
    TxStates,
    TxTypes,
    VisibilityOverrideOptions,
    XmrSplitMsgTypes,
)
from .chainparams import (
    electrum_coins,
    Coins,
    chainparams,
    evm_contract_coins,
    Fiat,
    ticker_map,
    coins_without_segwit,
    scriptless_coins,
    xmr_based_coins,
)
from .contrib.websocket_server import WebsocketServer
from .db_upgrades import upgradeDatabase, upgradeDatabaseData
from .offer_tracking import (
    OfferTrackingModes,
    complete_offer_fill,
    get_offer_tracking,
    init_offer_tracking,
    offer_budget_allows,
    offer_has_negotiating_bid,
    offer_in_flight_amount,
    offer_tracking_is_exhausted,
    offer_tracking_remaining,
    offerTrackingModeFromString,
    strOfferTrackingMode,
    validate_offer_budget,
)
from .oracles import (
    filterValidRates,
    getExchangeName,
    oracle_fetchers,
    priceCoin,
    rate_source_names,
    rate_sources_ordered,
    readPriceURL,
)
from .db_util import (
    remove_expired_data,
    remove_message_events,
    remove_unaccepted_bids,
)
from .http_server import HttpThread
from .rpc import RPCError, escape_rpcauth
from .rpc_xmr import make_xmr_rpc2_func
from .types import WatchedTransaction, WatchedScript, WatchedOutput
from .ui.app import UIApp, ownSMSGAddressesQuery
from .ui.util import getCoinName
from .util import (
    AutomationConstraint,
    AutomationConstraintTemporary,
    BalanceError,
    ChainNotSyncedError,
    DeserialiseNum,
    InactiveCoin,
    IncompatibleProtocol,
    LockedCoinError,
    RevokedOffer,
    TemporaryError,
    UnknownCoin,
    b2h,
    b2i,
    ensure,
    format_timestamp,
    h2b,
    i2b,
    make_int,
    toBool,
    zeroIfNone,
)
from .util.address import (
    toWIF,
    decodeWif,
    decodeAddress,
    pubkeyToAddress,
)
from .util.crypto import sha256
from .util.logging import LogCategories as LC
from .util.network import (
    is_private_ip_address,
    is_origin_allowed,
    normalize_allowed_hosts,
)
from .util.smsg import (
    SMSG_VERSION_HEADER_SIGNED,
    SMSG_VERSION_LEGACY,
    smsgGetID,
)
from .interface.base import Curves
from .interface.evm.base import (
    EvmTxStates,
    nodesWithSelected,
    normaliseNodes,
    validateRpcUrl,
)
from .interface.part.part import PARTInterface, PARTInterfaceAnon, PARTInterfaceBlind
from .script import OpCodes
from .contrib.test_framework.script import CScript
from .messages_npb import (
    ADSBidIntentAcceptMessage,
    ADSBidIntentMessage,
    BidAcceptMessage,
    BidMessage,
    ConnectReqMessage,
    OfferMessage,
    OfferRevokeMessage,
    XmrBidAcceptMessage,
    XmrBidLockReleaseMessage,
    XmrBidLockSpendTxMessage,
    XmrBidLockTxSigsMessage,
    XmrBidMessage,
    XmrSplitMessage,
)
from .db import (
    Action,
    AutomationLink,
    AutomationStrategy,
    Bid,
    Concepts,
    create_db,
    CURRENT_DB_VERSION,
    DirectMessageRouteLink,
    EventLog,
    EvmSignedTx,
    EvmXmrSwap,
    getOrderByStr,
    KnownIdentity,
    MessageLink,
    Notification,
    Offer,
    pack_state,
    PooledAddress,
    PrefundedTx,
    SentOffer,
    SmsgAddress,
    SwapTx,
    Wallets,
    XmrOffer,
    XmrSplitData,
    XmrSwap,
)
from .multibid import (
    CONFIRM_TAIL_SIGMAS,
    MAX_CONFIRM_WAIT_SECONDS,
    MIN_LEG_TIMEOUT_SECONDS,
    plan_batch_decision,
    plan_htlc_batch,
)
from .wallet_manager import WalletManager

from .explorers import (
    ExplorerInsight,
    ExplorerBitAps,
    ExplorerChainz,
)
from .network.nostr.nostr import newNostrRouteKey
from .network.nostr.client import MAX_POW_TARGET_BITS
from .network.nostr.prepare import prepare_module as nostr_prepare
from .network.nostr.routes import (
    prepareNostrMessageRoute,
    processConnectRequestAck,
    processNostrConnectRequest,
)
from .network.simplex.client import isValidSmpServerAddress
from .network.simplex.routes import (
    prepareSimplexMessageRoute,
    processSimplexConnectRequest,
)
from .network.simplex.simplex import encryptMsg
from .network.bsx_network import BSXNetwork, networkTypeToID
from .network.onion import Onion
from .network.util import getMsgPubkey
import basicswap.config as cfg
import basicswap.protocols.atomic_swap_1 as atomic_swap_1
import basicswap.protocols.xmr_swap_1 as xmr_swap_1
import basicswap.protocols.evm_xmr_swap_1 as evm_xmr_swap_1
import basicswap.earnest_burn as earnest_burn
import basicswap.funds_proof as funds_proof

PROTOCOL_VERSION_SECRET_HASH = 6
MINPROTO_VERSION_SECRET_HASH = 4

PROTOCOL_VERSION_ADAPTOR_SIG = 9
MINPROTO_VERSION_ADAPTOR_SIG = 8
# Split messages to a peer at this version or later carry parent_msg_id
PROTOCOL_VERSION_SPLIT_PARENT = 7
# secp256k1 coin B key share proofs and kal_sig at this version or later sign a hash that includes the key
PROTOCOL_VERSION_KEY_PROOFS = 8
# Peers at these versions or later read smsg 2.3
PROTOCOL_VERSION_SECRET_HASH_HEADER_SIGNED = 6
PROTOCOL_VERSION_ADAPTOR_SIG_HEADER_SIGNED = 9
PROTOCOL_VERSION_EARNEST_BURN = 11

MINPROTO_VERSION = min(
    MINPROTO_VERSION_SECRET_HASH,
    MINPROTO_VERSION_ADAPTOR_SIG,
    evm_xmr_swap_1.MINPROTO_VERSION_EVM_XMR,
)
MAXPROTO_VERSION = 11

MSG_TIME_LEEWAY = 2 * 60
LATE_PRICE_WAIT_SECONDS = 5 * 60
LATE_GRACE_MIN_SECONDS = 15 * 60
LATE_RETRY_SECONDS = 60
MAX_PROOF_ADDRESS_LEN = 128
WS_SEND_QUEUE_BYTES = 1024 * 1024
DEFAULT_MAX_DELAYED_BIDS = 100
DEFAULT_MAX_DELAYED_BIDS_PER_SENDER = 3
DEFAULT_MAX_RECEIVING_BIDS = 100
DEFAULT_MAX_RECEIVING_BIDS_PER_SENDER = 3

PRICE_REFRESH_MIN_GAP = 60
PRICE_IDLE_SECONDS = 15 * 60
PRICE_API_WAIT = 15


def validOfferStateToReceiveBid(offer_state):
    if offer_state == OfferStates.OFFER_RECEIVED:
        return True
    if offer_state == OfferStates.OFFER_SENT:
        return True
    return False


def checkAndNotifyBalanceChange(
    swap_client,
    coin_type,
    ci,
    cc,
    new_height,
    trigger_source="block",
    blockchain_info=None,
):
    if not swap_client.ws_server:
        return

    if swap_client._is_locked is True:
        return

    try:
        if blockchain_info is None:
            blockchain_info = ci.getBlockchainInfo()
        verification_progress = blockchain_info.get("verificationprogress", 1.0)
        if verification_progress < 0.99:
            return
    except Exception as e:
        swap_client.log.debug(
            f"checkAndNotifyBalanceChange {ci.ticker()}: getBlockchainInfo failed: {e}"
        )
        return

    try:
        balances = ci.getBalances()
        cached_balances = cc.get("cached_balances")
        if balances != cached_balances:
            cc["cached_balances"] = balances

            suppress = False
            if cached_balances is None:
                suppress = True
            elif hasattr(ci, "getBackend") and ci.useBackend():
                backend = ci.getBackend()
                if backend and hasattr(backend, "recentlyReconnected"):
                    if backend.recentlyReconnected(grace_seconds=30):
                        suppress = True

            if suppress:
                swap_client.log.debug(
                    f"{ci.ticker()} balance cache updated silently (trigger: {trigger_source})"
                )
            else:
                swap_client.log.debug(
                    f"{ci.ticker()} balance updated (trigger: {trigger_source})"
                )
                swap_client._updating_wallets_info[int(coin_type)] = True
                swap_client.updateWalletInfo(coin_type)
                balance_event = {
                    "event": "coin_balance_updated",
                    "coin": ci.ticker(),
                    "height": new_height,
                    "trigger": trigger_source,
                }
                swap_client.ws_server.send_message_to_all(json.dumps(balance_event))
    except Exception as e:
        swap_client.log.debug(
            f"checkAndNotifyBalanceChange {ci.ticker()}: balance check failed: {e}"
        )


def threadPollXMRChainState(swap_client, coin_type):
    ci = swap_client.ci(coin_type)
    cc = swap_client.coin_clients[coin_type]
    while not swap_client.chainstate_delay_event.is_set():
        try:
            new_height = ci.getChainHeight()
            block_changed = new_height != cc["chain_height"]
            if block_changed:
                swap_client.log.debug(
                    f"New {ci.ticker()} block at height: {new_height}"
                )
                with swap_client.mxDB:
                    cc["chain_height"] = new_height

            checkAndNotifyBalanceChange(
                swap_client,
                coin_type,
                ci,
                cc,
                new_height,
                "block" if block_changed else "poll",
            )

        except Exception as e:
            swap_client.log.warning(
                f"threadPollXMRChainState {ci.ticker()}, error: {e}"
            )
        swap_client.chainstate_delay_event.wait(
            random.randrange(20, 30)
        )  # Random to stagger updates


def threadPollEvmChainState(swap_client, coin_type):
    ci = swap_client.ci(coin_type)
    cc = swap_client.coin_clients[coin_type]
    reachable: bool = cc["core_version"] is not None
    while not swap_client.chainstate_delay_event.is_set():
        try:
            chain_state = ci.getBlockchainInfo()
            if not reachable:
                swap_client.log.info(f"{ci.coin_name()} node reachable again.")
                reachable = True
            new_height: int = chain_state["blocks"]
            block_changed = new_height != cc["chain_height"]
            if block_changed:
                with swap_client.mxDB:
                    cc["chain_height"] = new_height
            checkAndNotifyBalanceChange(
                swap_client,
                coin_type,
                ci,
                cc,
                new_height,
                "block" if block_changed else "poll",
                chain_state,
            )
        except Exception as e:
            if reachable:
                swap_client.log.warning(f"{ci.coin_name()} node unreachable: {e}")
                reachable = False
        swap_client.chainstate_delay_event.wait(random.randrange(20, 30))


def threadPollChainState(swap_client, coin_type):
    ci = swap_client.ci(coin_type)
    cc = swap_client.coin_clients[coin_type]

    if coin_type == Coins.PART and swap_client._zmq_queue_enabled:
        poll_delay_range = (40, 60)
    else:
        poll_delay_range = (20, 30)

    while not swap_client.chainstate_delay_event.is_set():
        try:
            chain_state = ci.getBlockchainInfo()
            new_height: int = chain_state["blocks"]
            block_changed = chain_state["bestblockhash"] != cc["chain_best_block"]
            if block_changed:
                swap_client.log.debug(
                    f"New {ci.ticker()} block at height: {new_height}"
                )
                with swap_client.mxDB:
                    cc["chain_height"] = new_height
                    cc["chain_best_block"] = chain_state["bestblockhash"]
                    if "mediantime" in chain_state:
                        cc["chain_median_time"] = chain_state["mediantime"]

            checkAndNotifyBalanceChange(
                swap_client,
                coin_type,
                ci,
                cc,
                new_height,
                "block" if block_changed else "poll",
                chain_state,
            )

        except Exception as e:
            swap_client.log.warning(f"threadPollChainState {ci.ticker()}, error: {e}")
        swap_client.chainstate_delay_event.wait(random.randrange(*poll_delay_range))


def threadSyncElectrumHeaders(swap_client, coin_type):
    ci = swap_client.ci(coin_type)
    cc = swap_client.coin_clients[coin_type]
    poll_interval = cc.get("electrum_poll_interval", 10)
    header_event = cc.setdefault("electrum_header_event", threading.Event())
    ci.getBackend()._server.register_height_callback(lambda height: header_event.set())

    while not swap_client.chainstate_delay_event.is_set():
        header_event.clear()
        try:
            ci.syncElectrumHeaders()
        except Exception as e:
            swap_client.log.warning(
                f"threadSyncElectrumHeaders {ci.ticker()}, error: {e}"
            )
        header_event.wait(timeout=poll_interval)


def threadPollElectrumChainState(swap_client, coin_type):
    ci = swap_client.ci(coin_type)
    cc = swap_client.coin_clients[coin_type]

    poll_interval = cc.get("electrum_poll_interval", 10)
    poll_delay_range = (poll_interval, poll_interval + 5)
    reconcile_interval = cc.get("electrum_reconcile_interval", 300)
    refresh_event = cc.setdefault("electrum_refresh_event", threading.Event())
    last_reconcile = time.time()
    subscribed = False
    polled = False
    consecutive_errors = 0
    backoff_seconds = 30
    max_backoff_seconds = 300

    swap_client.log.info(f"Electrum polling thread started for {ci.ticker()}")

    try:
        ci._electrum_scan_counter = 1
        if ci.getWalletManager() is not None:
            ci._queryElectrumWalletInfo(funded_only=True)
            swap_client.log.debug(
                f"Primed {ci.ticker()} wallet cache with funded addresses"
            )
    except Exception as e:
        swap_client.log.debug(f"Failed to prime wallet cache for {ci.ticker()}: {e}")

    while not swap_client.chainstate_delay_event.is_set():
        try:
            pushed = refresh_event.is_set()
            refresh_event.clear()

            chain_state = ci.getBlockchainInfo()
            new_height: int = chain_state["blocks"]

            if consecutive_errors > 0 and polled:
                swap_client.log.info(
                    f"threadPollElectrumChainState {ci.ticker()}: connection recovered"
                )
            polled = True
            consecutive_errors = 0
            backoff_seconds = 30

            block_changed = new_height != cc.get("chain_height", 0)
            if block_changed:
                swap_client.log.debug(
                    f"New {ci.ticker()} electrum block at height: {new_height}"
                )
                with swap_client.mxDB:
                    cc["chain_height"] = new_height
                    if "bestblockhash" in chain_state:
                        cc["chain_best_block"] = chain_state["bestblockhash"]

                if hasattr(ci, "getChainMedianTime"):
                    mtp = ci.getChainMedianTime()
                    if mtp is not None:
                        with swap_client.mxDB:
                            cc["chain_median_time"] = mtp

            do_reconcile = (time.time() - last_reconcile) >= reconcile_interval
            # A call per address: kept off startup and unlock, and rerun to pick
            # up addresses handed out since.
            if (do_reconcile or not subscribed) and ci.getWalletManager() is not None:
                backend = ci.getBackend()
                if not subscribed:
                    backend.enableRealtimeNotifications(
                        swap_client._handleElectrumNotification
                    )
                    subscribed = True
                swap_client._subscribeElectrumAddresses(coin_type, backend)

            if pushed or block_changed or do_reconcile:
                try:
                    ci.refreshElectrumWalletInfo(full_scan=pushed or do_reconcile)
                    checkAndNotifyBalanceChange(
                        swap_client,
                        coin_type,
                        ci,
                        cc,
                        new_height,
                        "electrum_poll",
                        chain_state,
                    )
                    if do_reconcile:
                        last_reconcile = time.time()
                except Exception as refresh_err:
                    swap_client.log.debug(
                        f"threadPollElectrumChainState {ci.ticker()} refresh error: {refresh_err}"
                    )

        except Exception as e:
            consecutive_errors += 1
            # The first header sync can finish after the first poll
            log_error = (
                swap_client.log.debug
                if not polled and isinstance(e, TemporaryError)
                else swap_client.log.warning
            )
            log_error(
                f"threadPollElectrumChainState {ci.ticker()}, error ({consecutive_errors}): {e}"
            )

            if consecutive_errors >= 3:
                jitter = random.randint(0, 10)
                wait_time = min(backoff_seconds + jitter, max_backoff_seconds)
                swap_client.log.warning(
                    f"threadPollElectrumChainState {ci.ticker()}: backing off {wait_time}s after {consecutive_errors} errors"
                )
                swap_client.chainstate_delay_event.wait(wait_time)

                backoff_seconds = min(backoff_seconds * 2, max_backoff_seconds)
                continue

        if swap_client.chainstate_delay_event.is_set():
            break
        refresh_event.wait(timeout=random.randrange(*poll_delay_range))

    swap_client.log.info(f"Electrum polling thread exiting for {ci.ticker()}")


class BasicSwap(BaseApp, BSXNetwork, Onion, UIApp):
    ws_server = None
    glue_server = None
    halted: bool = False
    protocolInterfaces = {
        SwapTypes.SELLER_FIRST: atomic_swap_1.AtomicSwapInterface(),
        SwapTypes.XMR_SWAP: xmr_swap_1.XmrSwapInterface(),
        SwapTypes.EVM_XMR_SWAP: evm_xmr_swap_1.EvmXmrSwapInterface(),
    }

    def __init__(
        self,
        data_dir,
        settings,
        chain,
        log_name="BasicSwap",
        transient_instance=False,
        extra_opts={},
    ):
        super().__init__(data_dir, settings, chain, log_name)

        v = __version__.split(".")
        self._version = struct.pack(">HHH", int(v[0]), int(v[1]), int(v[2]))

        self._transient_instance = transient_instance
        self.check_actions_seconds = self.get_int_setting(
            "check_actions_seconds", 10, 1, 10 * 60
        )
        self.check_expired_seconds = self.get_int_setting(
            "check_expired_seconds", 5 * 60, 1, 10 * 60
        )  # Expire DB records and smsg messages
        self.check_expiring_bids_offers_seconds = self.get_int_setting(
            "check_expiring_bids_offers_seconds", 60, 1, 10 * 60
        )  # Set offer and bid states to expired
        self.check_progress_seconds = self.get_int_setting(
            "check_progress_seconds", 60, 1, 10 * 60
        )
        self.check_smsg_send_queue_seconds = self.get_int_setting(
            "check_smsg_send_queue_seconds", 60, 1, 10 * 60
        )
        self._smsg_max_send_work = self.get_int_setting(
            "smsg_max_send_work", 127, 0, 0xFFFFFFFF
        )
        self.check_watched_seconds = self.get_int_setting(
            "check_watched_seconds", 60, 1, 10 * 60
        )
        self.check_split_messages_seconds = self.get_int_setting(
            "check_split_messages_seconds", 20, 1, 10 * 60
        )
        # Retry auto accept for bids at BID_AACCEPT_DELAY, also updates when bids complete
        self.check_delayed_auto_accept_seconds = self.get_int_setting(
            "check_delayed_auto_accept_seconds", 60, 1, 20 * 60
        )
        self.check_pending_routes_seconds = self.get_int_setting(
            "check_pending_routes_seconds", 30, 1, 10 * 60
        )
        self._connect_req_retry_seconds = self.get_int_setting(
            "connect_req_retry_seconds", 30, 5, 60 * 60
        )
        self._connect_req_max_retry_seconds = 10 * 60
        self._connect_req_max_attempts = self.get_int_setting(
            "connect_req_max_attempts", 6, 1, 20
        )
        if "allowed_hosts" in self.settings:
            self.settings["allowed_hosts"] = normalize_allowed_hosts(
                self.settings["allowed_hosts"]
            )

        self.debug_ui = self.settings.get("debug_ui", False)
        self._debug_cases = []
        self._last_checked_actions = 0
        self._last_checked_expired = 0
        self._last_checked_expiring_bids_offers = 0
        self._last_checked_progress = 0
        self._last_checked_watched = 0
        self._last_checked_split_messages = 0
        self._last_checked_delayed_auto_accept = 0
        self._last_checked_pending_routes = 0
        self._last_checked_pending_sweeps = 0
        self._pending_sweeps = {}
        self._possibly_revoked_offers = collections.deque([], maxlen=1000)
        self._expired_offer_revokes = collections.deque([], maxlen=1000)
        self._unread_ptx_spends = collections.deque([], maxlen=1000)
        self._expiring_bids = []  # List of bids expiring soon
        self._expiring_offers = []  # List of offers expiring soon
        self._updating_wallets_info = {}
        self._synced_addresses_from_full_node = set()
        self._cached_electrum_legacy_funds = {}

        self.check_updates_seconds = self.get_int_setting(
            "check_updates_seconds", 4 * 60 * 60, 60 * 60, 7 * 24 * 60 * 60
        )
        self._last_checked_updates = 0
        self._last_checked_onion = 0
        # Stops a concurrent update re-adding a removed client.
        self._onion_lock = threading.Lock()
        self._latest_version = None
        self._update_available = False
        self._notifications_enabled = self.settings.get("notifications_enabled", True)
        self._disabled_notification_types = self.settings.get(
            "disabled_notification_types", []
        )
        self._keep_notifications = self.settings.get("keep_notifications", 50)
        self._show_notifications = self.settings.get("show_notifications", 10)
        self._expire_unused_offers = self.settings.get("expire_unused_offers", True)
        self._expire_unused_offers_after = self.get_int_setting(
            "expire_unused_offers_after", 7 * 86400, 0, 315600000
        )  # Seconds
        self._check_electrum_legacy_funds = self.settings.get(
            "check_electrum_legacy_funds", False
        )
        self._expire_db_records = self.settings.get("expire_db_records", False)
        self._expire_db_records_after = self.get_int_setting(
            "expire_db_records_after", 7 * 86400, 0, 315600000
        )  # Seconds
        self._expire_message_events_after = self.get_int_setting(
            "expire_message_events_after", 7 * 86400, 0, 315600000
        )  # Seconds
        self._expire_unaccepted_bids_after = self.get_int_setting(
            "expire_unaccepted_bids_after", 7 * 86400, 0, 315600000
        )  # Seconds
        self._sc_lock_tx_timeout = self.get_int_setting(
            "sc_lock_tx_timeout", 1200, 1200, 48 * 3600
        )  # Seconds
        self._sc_lock_tx_mempool_timeout = self.get_int_setting(
            "sc_lock_tx_mempool_timeout", 12 * 3600, 3600, 48 * 3600
        )  # Seconds
        self._sc_lock_release_min_margin = self.get_int_setting(
            "sc_lock_release_min_margin", 3600, 600, 24 * 3600
        )  # Seconds
        self._evm_xmr_lock_wait = self.get_int_setting(
            "evm_xmr_lock_wait", 3600, 3600, 24 * 3600
        )  # Seconds the XMR side has to send its lock, its coin's confirm allowance is added
        self._redeem_rebroadcast_seconds = self.get_int_setting(
            "redeem_rebroadcast_seconds", 10 * 60, 1, 24 * 3600
        )  # Seconds
        self._sc_lock_spend_min_margin = self.get_int_setting(
            "sc_lock_spend_min_margin", 3600, 600, 24 * 3600
        )  # Seconds
        self._mercy_watch_timeout_blocks = self.get_int_setting(
            "mercy_watch_timeout_blocks", 100, 6, 10000
        )  # Blocks, the swiper waits blocks_confirmed before sending
        self._max_early_split_chunks_per_sender = self.get_int_setting(
            "max_early_split_chunks_per_sender", 60, 6, 10000
        )  # Rows stored before their bid arrives
        self._max_early_split_chunks = self.get_int_setting(
            "max_early_split_chunks", 1000, 6, 100000
        )  # Rows stored before their bid arrives
        self._max_split_chunks_per_bid = self.get_int_setting(
            "max_split_chunks_per_bid", 60, 6, 10000
        )  # Rows

        self._max_logfile_bytes = self.settings.get(
            "max_logfile_size", 100
        )  # In MB. Set to 0 to disable truncation
        if self._max_logfile_bytes > 0:
            self._max_logfile_bytes *= 1024 * 1024
        self._max_logfiles = self.get_int_setting("max_logfiles", 10, 1, 100)

        self._notifications_cache = {}
        self._is_encrypted = None
        self._is_locked = None
        self._amm_autostart_pending = False
        self._tx_cache = {}
        self._price_cache = {}
        self._volume_cache = {}
        self._pending_bid_notifications = set()
        self._price_cache_lock = threading.Lock()
        self._rate_limit_backoff = {}
        self._price_fetch_thread = None
        self._price_fetch_running = False
        self._last_price_fetch = 0
        self._last_price_fetch_attempt = 0
        self._last_price_fetch_done = 0
        self._last_price_read = int(time.time())
        self._price_refresh_requested = False
        self._price_wake = threading.Event()
        self._price_fetch_done = threading.Condition()
        self._price_fetch_count = 0
        self.price_fetch_interval = self.get_int_setting(
            "price_fetch_interval", 5 * 60, 60, 60 * 60
        )

        # Keep sensitive info out of the log file (WIP)
        self.log.safe_logs = self.settings.get("safe_logs", False)
        if self.log.safe_logs and self.debug_logs:
            raise ValueError('Safe logs mode is incompatible with "log_level" "debug"')

        if self.log.safe_logs:
            self.log.warning("Safe log enabled.")
            if "safe_logs_prefix" in self.settings:
                self.log.safe_logs_prefix = self.settings["safe_logs_prefix"].encode(
                    encoding="UTF-8"
                )
            else:
                self.log.warning('Using random "safe_logs_prefix".')
                self.log.safe_logs_prefix = random.randbytes(8)

        # TODO: Set dynamically
        self.balance_only_coins = (Coins.LTC_MWEB,)
        self.scriptless_coins = scriptless_coins
        self.adaptor_swap_only_coins = self.scriptless_coins + (
            Coins.PART_BLIND,
            Coins.BCH,
        )
        self.coins_without_segwit = coins_without_segwit
        self.xmr_based_coins = xmr_based_coins
        self.evm_contract_coins = evm_contract_coins

        # TODO: Adjust ranges
        self.min_delay_event = self.get_int_setting("min_delay_event", 10, 0, 20 * 60)
        self.max_receiving_bids = self.get_int_setting(
            "max_receiving_bids", DEFAULT_MAX_RECEIVING_BIDS, 1
        )
        self.max_receiving_bids_per_sender = self.get_int_setting(
            "max_receiving_bids_per_sender", DEFAULT_MAX_RECEIVING_BIDS_PER_SENDER, 1
        )
        self.max_delay_event = self.get_int_setting(
            "max_delay_event", 60, self.min_delay_event, 20 * 60
        )
        self.min_delay_event_short = self.get_int_setting(
            "min_delay_event_short", 2, 0, 10 * 60
        )
        self.max_delay_event_short = self.get_int_setting(
            "max_delay_event_short", 30, self.min_delay_event_short, 10 * 60
        )

        self.min_delay_retry = self.get_int_setting("min_delay_retry", 60, 0, 20 * 60)
        self.max_delay_retry = self.get_int_setting(
            "max_delay_retry", 5 * 60, self.min_delay_retry, 20 * 60
        )

        self.min_sequence_lock_seconds = self.get_int_setting(
            "min_sequence_lock_seconds", 60 if self.debug else (2 * 60 * 60)
        )
        self.max_sequence_lock_seconds = self.get_int_setting(
            "max_sequence_lock_seconds", 96 * 60 * 60
        )

        self._wallet_update_timeout = self.settings.get("wallet_update_timeout", 30)
        self._wallet_info_refresh_seconds = 10 if self.chain == "regtest" else 30

        self._restrict_unknown_seed_wallets = self.settings.get(
            "restrict_unknown_seed_wallets", True
        )
        self._max_check_loop_blocks = self.settings.get("max_check_loop_blocks", 100000)
        self._force_db_upgrade = self.settings.get(
            "force_db_upgrade", extra_opts.get("force_db_upgrade", False)
        )
        self._bid_expired_leeway = 5
        self._bid_accept_leeway = 30
        self._plan_leg_timeout = self.get_int_setting(
            "plan_leg_timeout",
            10 * 60,
            MIN_LEG_TIMEOUT_SECONDS,
            MAX_CONFIRM_WAIT_SECONDS,
        )

        self.swaps_in_progress = dict()
        self._activate_retry = set()
        self._activate_failed = set()
        self._redeem_published_at = dict()

        self.threads = []
        self.thread_pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=4, thread_name_prefix="bsp"
        )
        self._electrum_spend_check_futures = {}
        self._electrum_cert_pins = None

        # Encode key to match network
        wif_prefix = chainparams[Coins.PART][self.chain]["key_prefix"]
        self.network_key = toWIF(wif_prefix, decodeWif(self.settings["network_key"]))

        self.network_pubkey = self.settings["network_pubkey"]
        self.network_addr = pubkeyToAddress(
            chainparams[Coins.PART][self.chain]["pubkey_address"],
            bytes.fromhex(self.network_pubkey),
        )

        self.sqlite_file: str = os.path.join(
            self.data_dir,
            "db{}.sqlite".format("" if self.chain == "mainnet" else ("_" + self.chain)),
        )
        db_exists: bool = os.path.exists(self.sqlite_file)

        if not db_exists:
            self.log.info("First run")
            create_db(self.sqlite_file, self.log)

        cursor = self.openDB()
        try:
            self.db_version = self.getIntKV("db_version", cursor, CURRENT_DB_VERSION)
            self.db_data_version = self.getIntKV("db_data_version", cursor, 0)
            self._contract_count = self.getIntKV("contract_count", cursor, 0)
        finally:
            self.closeDB(cursor)

        self.with_coins_override = extra_opts.get("with_coins", set())
        self.without_coins_override = extra_opts.get("without_coins", set())

        # Coin setup already uses Tor, e.g. the XMR daemon probe.
        if self.use_tor_proxy and not self._transient_instance:
            self.waitForTor()

        for c in Coins:
            if c in chainparams:
                self.setCoinConnectParams(c)

        if self.chain == "mainnet":
            self.coin_clients[Coins.PART]["explorers"].append(
                ExplorerInsight(
                    self, Coins.PART, "https://explorer.particl.io/particl-insight-api"
                )
            )
            self.coin_clients[Coins.LTC]["explorers"].append(
                ExplorerBitAps(
                    self, Coins.LTC, "https://api.bitaps.com/ltc/v1/blockchain"
                )
            )
            self.coin_clients[Coins.LTC]["explorers"].append(
                ExplorerChainz(
                    self, Coins.LTC, "http://chainz.cryptoid.info/ltc/api.dws"
                )
            )
        elif self.chain == "testnet":
            self.coin_clients[Coins.PART]["explorers"].append(
                ExplorerInsight(
                    self,
                    Coins.PART,
                    "https://explorer-testnet.particl.io/particl-insight-api",
                )
            )
            self.coin_clients[Coins.LTC]["explorers"].append(
                ExplorerBitAps(
                    self, Coins.LTC, "https://api.bitaps.com/ltc/testnet/v1/blockchain"
                )
            )

            # non-segwit
            # https://testnet.litecore.io/insight-api

        random.seed(secrets.randbits(128))

        self._wallet_manager = WalletManager(self, self.log)

    def _save_settings(self):
        import shutil
        from basicswap import config as cfg

        settings_path = os.path.join(self.data_dir, cfg.CONFIG_FILENAME)
        settings_path_new = settings_path + ".new"
        try:
            if os.path.exists(settings_path):
                shutil.copyfile(settings_path, settings_path + ".last")
            with open(settings_path_new, "w") as fp:
                json.dump(self.settings, fp, indent=4)
            shutil.move(settings_path_new, settings_path)
            self.log.debug("Settings saved to basicswap.json")
        except Exception as e:
            self.log.error(f"Failed to save settings: {str(e)}")

    def finalise(self):
        self.log.info("Finalising")

        if self.ws_server:
            try:
                self.log.info("Stopping websocket server.")
                self.ws_server.shutdown_gracefully()
            except Exception as e:  # noqa: F841
                traceback.print_exc()
        if self.glue_server:
            try:
                self.log.info("Stopping glue websocket server.")
                self.glue_server.shutdown_gracefully()
            except Exception as e:  # noqa: F841
                traceback.print_exc()

        self._price_fetch_running = False
        self._price_wake.set()
        if self._price_fetch_thread and self._price_fetch_thread.is_alive():
            self._price_fetch_thread.join(timeout=5)
            self.log.info("Background price fetching stopped")

        try:
            from basicswap.ui.page_amm import stop_amm_process, get_amm_status

            amm_status = get_amm_status()
            if amm_status == "running":
                self.log.info("Stopping AMM process...")
                success, msg = stop_amm_process(self)
                if success:
                    self.log.info(f"AMM shutdown: {msg}")
                else:
                    self.log.warning(f"AMM shutdown warning: {msg}")
        except Exception as e:
            self.log.error(f"Error stopping AMM during shutdown: {e}")

        self.delay_event.set()
        self.chainstate_delay_event.set()
        self._smsg_send_event.set()

        for cc in self.coin_clients.values():
            for event_name in ("electrum_refresh_event", "electrum_header_event"):
                event = cc.get(event_name)
                if event is not None:
                    event.set()

        for coin_type, cc in self.coin_clients.items():
            interface = cc.get("interface")
            if (
                interface
                and hasattr(interface, "_backend")
                and interface._backend is not None
            ):
                try:
                    if hasattr(interface._backend, "_server"):
                        if hasattr(interface._backend._server, "shutdown"):
                            interface._backend._server.shutdown()
                        else:
                            interface._backend._server.disconnect()
                    self.log.debug(f"Disconnected electrum backend for {coin_type}")
                except Exception as e:
                    self.log.debug(f"Error disconnecting electrum backend: {e}")

        self.log.info("Stopping threads.")
        for t in self.threads:
            if hasattr(t, "stop") and callable(t.stop):
                t.stop()
            t.join(timeout=15)

        if sys.version_info[1] >= 9:
            self.thread_pool.shutdown(cancel_futures=True)
        else:
            self.thread_pool.shutdown()

        self.swaps_in_progress.clear()
        super().finalise()

    def logIDB(self, concept_id: bytes) -> str:
        return self.log.id(concept_id, prefix="B_")

    def logIDO(self, concept_id: bytes) -> str:
        return self.log.id(concept_id, prefix="O_")

    def logIDM(self, concept_id: bytes) -> str:
        return self.log.id(concept_id, prefix="M_")

    def logIDT(self, concept_id: bytes) -> str:
        return self.log.id(concept_id, prefix="T_")

    def handleSessionErrors(self, e, cursor, tag):
        if self.debug_logs:
            self.log.error(traceback.format_exc())

        self.log.error(f"Error: {tag} - {e}")
        self.rollbackDB()

    def setCoinConnectParams(self, coin):
        # Set anything that does not require the daemon to be running
        chain_client_settings = self.getChainClientSettings(coin)

        coin_chainparams = chainparams[coin]
        coin_name: str = coin_chainparams["name"]

        bindir = os.path.expanduser(chain_client_settings.get("bindir", ""))
        datadir = os.path.expanduser(
            chain_client_settings.get(
                "datadir", os.path.join(cfg.TEST_DATADIRS, coin_name)
            )
        )

        connection_type = chain_client_settings.get("connection_type", "none")
        if (
            len(self.with_coins_override) > 0
            and coin_name not in self.with_coins_override
        ) or coin_name in self.without_coins_override:
            connection_type = "none"
        rpcauth = None
        if connection_type == "rpc":
            if "rpcauth" in chain_client_settings:
                rpcauth = chain_client_settings["rpcauth"]
                self.log.debug(
                    f"Read {Coins(coin).name} rpc credentials from json settings"
                )
            elif "rpcpassword" in chain_client_settings:
                rpcauth = (
                    chain_client_settings["rpcuser"]
                    + ":"
                    + chain_client_settings["rpcpassword"]
                )
                self.log.debug(
                    f"Read {Coins(coin).name} rpc credentials from json settings"
                )

        try:
            cursor = self.openDB()
            last_height_checked = self.getIntKV(
                "last_height_checked_" + coin_name, cursor, 0
            )
            try:
                block_check_min_height = self.getIntKV(
                    "block_check_min_height_" + coin_name, cursor
                )
            except Exception as e:  # noqa: F841
                block_check_min_height = 0xFFFFFFFFFFFFFFFF
        finally:
            self.closeDB(cursor)

        default_segwit = coin_chainparams.get("has_segwit", False)
        default_csv = coin_chainparams.get("has_csv", True)
        self.coin_clients[coin] = {
            "coin": coin,
            "name": coin_name,
            "connection_type": connection_type,
            "bindir": bindir,
            "datadir": datadir,
            "rpchost": chain_client_settings.get("rpchost", "127.0.0.1"),
            "rpcport": chain_client_settings.get(
                "rpcport", coin_chainparams[self.chain]["rpcport"]
            ),
            "rpcauth": rpcauth,
            "blocks_confirmed": chain_client_settings.get("blocks_confirmed", 6),
            "conf_target": chain_client_settings.get("conf_target", 2),
            "watched_transactions": [],
            "watched_outputs": [],
            "watched_scripts": [],
            "last_height_checked": last_height_checked,
            "block_check_min_height": block_check_min_height,
            "use_segwit": chain_client_settings.get("use_segwit", default_segwit),
            "use_csv": chain_client_settings.get("use_csv", default_csv),
            "core_version_group": chain_client_settings.get("core_version_group", 0),
            "daemon": None,
            "core_version": None,
            "explorers": [],
            "chain_lookups": chain_client_settings.get("chain_lookups", "local"),
            "restore_height": chain_client_settings.get("restore_height", 0),
            "fee_priority": chain_client_settings.get("fee_priority", 0),
            # Chain state
            "chain_height": None,
            "chain_best_block": None,
            "chain_median_time": None,
        }

        # Passthrough settings
        for setting_name in (
            "altruistic",
            "use_descriptors",
            "use_legacy_key_paths",
            "wallet_name",
            "watch_wallet_name",
            "mweb_wallet_name",
            "electrum_clearnet_servers",
            "electrum_onion_servers",
            "electrum_host",
            "electrum_port",
            "electrum_ssl",
            "electrum_poll_interval",
            "max_electrum_servers",
            "rpc_url",
            "chain_id",
            "contract_address",
            "max_fee_per_gas",
            "remote_daemon_urls",
            "automatically_select_daemon",
            "account",
            "min_amount",
        ):
            if setting_name in chain_client_settings:
                self.coin_clients[coin][setting_name] = chain_client_settings[
                    setting_name
                ]

        if coin in (Coins.BTC, Coins.FIRO, Coins.LTC):
            if not chain_client_settings.get("min_relay_fee"):
                chain_client_settings["min_relay_fee"] = 0.00001

        if coin == Coins.PART:
            self.coin_clients[coin]["anon_tx_ring_size"] = chain_client_settings.get(
                "anon_tx_ring_size", 12
            )
            self.coin_clients[Coins.PART_ANON] = self.coin_clients[coin]
            self.coin_clients[Coins.PART_BLIND] = self.coin_clients[coin]

        if coin == Coins.LTC:
            self.coin_clients[Coins.LTC_MWEB] = self.coin_clients[coin]

        if self.coin_clients[coin]["connection_type"] == "rpc":
            if coin == Coins.DCR:
                self.coin_clients[coin]["walletrpcport"] = chain_client_settings[
                    "walletrpcport"
                ]
            elif coin in self.xmr_based_coins:
                self.coin_clients[coin]["rpctimeout"] = chain_client_settings.get(
                    "rpctimeout", 60
                )
                self.coin_clients[coin]["walletrpctimeout"] = chain_client_settings.get(
                    "walletrpctimeout", 120
                )
                self.coin_clients[coin]["walletrpctimeoutlong"] = (
                    chain_client_settings.get("walletrpctimeoutlong", 600)
                )

                if not self._transient_instance and chain_client_settings.get(
                    "automatically_select_daemon", False
                ):
                    self.selectXMRRemoteDaemon(coin)

                self.coin_clients[coin]["walletrpchost"] = chain_client_settings.get(
                    "walletrpchost", "127.0.0.1"
                )
                self.coin_clients[coin]["walletrpcport"] = chain_client_settings.get(
                    "walletrpcport", chainparams[coin][self.chain]["walletrpcport"]
                )
                if "walletrpcpassword" in chain_client_settings:
                    self.coin_clients[coin]["walletrpcauth"] = (
                        chain_client_settings["walletrpcuser"],
                        chain_client_settings["walletrpcpassword"],
                    )
                else:
                    raise ValueError("Missing XMR wallet rpc credentials.")

                self.coin_clients[coin]["rpcuser"] = chain_client_settings.get(
                    "rpcuser", ""
                )
                self.coin_clients[coin]["rpcpassword"] = chain_client_settings.get(
                    "rpcpassword", ""
                )

    def getXMRTrustedDaemon(self, coin, node_host: str) -> bool:
        coin = Coins(coin)  # Errors for invalid coin value
        chain_client_settings = self.getChainClientSettings(coin)
        trusted_daemon_setting = chain_client_settings.get("trusted_daemon", True)
        self.log.debug(
            f"'trusted_daemon' setting for {getCoinName(coin)}: {trusted_daemon_setting}."
        )
        if isinstance(trusted_daemon_setting, bool):
            return trusted_daemon_setting
        if trusted_daemon_setting == "auto":
            return is_private_ip_address(node_host)
        self.log.warning(
            f"Unknown 'trusted_daemon' setting for {getCoinName(coin)}: {trusted_daemon_setting}."
        )
        return False

    def getXMRWalletProxy(self, coin, node_host: str) -> (str | None, int | None):
        coin = Coins(coin)  # Errors for invalid coin value
        chain_client_settings = self.getChainClientSettings(coin)
        proxy_host = None
        proxy_port = None
        if self.use_tor_proxy:
            have_cc_tor_opt = "use_tor" in chain_client_settings
            if have_cc_tor_opt and chain_client_settings["use_tor"] is False:
                self.log.warning(
                    f"use_tor is true for system but false for {coin.name}."
                )
            elif have_cc_tor_opt is False and is_private_ip_address(node_host):
                self.log.warning(
                    f"Not using proxy for {coin.name} node at private ip address {node_host}."
                )
            else:
                proxy_host = self.tor_proxy_host
                proxy_port = self.tor_proxy_port
        return proxy_host, proxy_port

    def selectXMRRemoteDaemon(self, coin):
        self.log.info("Selecting remote XMR daemon.")
        chain_client_settings = self.getChainClientSettings(coin)
        remote_daemon_urls = chain_client_settings.get("remote_daemon_urls", [])

        coin_settings = self.coin_clients[coin]
        rpchost: str = coin_settings["rpchost"]
        rpcport: int = coin_settings["rpcport"]
        timeout: int = coin_settings["rpctimeout"]

        def get_rpc_func(rpcport, daemon_login, rpchost):

            proxy_host, proxy_port = self.getXMRWalletProxy(coin, rpchost)
            if proxy_host:
                self.log.info(f"Connecting through proxy at {proxy_host}.")

            if coin in self.xmr_based_coins:
                return make_xmr_rpc2_func(
                    rpcport,
                    daemon_login,
                    rpchost,
                    proxy_host=proxy_host,
                    proxy_port=proxy_port,
                )

        daemon_login = None
        if coin_settings.get("rpcuser", "") != "":
            daemon_login = (
                coin_settings.get("rpcuser", ""),
                coin_settings.get("rpcpassword", ""),
            )
        current_daemon_url = f"{rpchost}:{rpcport}"
        if current_daemon_url in remote_daemon_urls:
            self.log.info(f"Trying last used url {rpchost}:{rpcport}.")
            try:
                rpc2 = get_rpc_func(rpcport, daemon_login, rpchost)
                _ = rpc2("get_height", timeout=timeout)["height"]
                return True
            except Exception as e:
                self.log.warning(
                    f"Failed to set XMR remote daemon to {rpchost}:{rpcport}, {e}"
                )
        random.shuffle(remote_daemon_urls)
        for url in remote_daemon_urls:
            self.log.info(f"Trying url {url}.")
            try:
                rpchost, rpcport = url.rsplit(":", 1)
                rpc2 = get_rpc_func(rpcport, daemon_login, rpchost)
                _ = rpc2("get_height", timeout=timeout)["height"]
                coin_settings["rpchost"] = rpchost
                coin_settings["rpcport"] = rpcport
                data = {
                    "rpchost": rpchost,
                    "rpcport": rpcport,
                }
                self.editSettings(self.coin_clients[coin]["name"], data)
                return True
            except Exception as e:
                self.log.warning(f"Failed to set XMR remote daemon to {url}, {e}")

        raise ValueError("Failed to select a working XMR daemon url.")

    def isCoinActive(self, coin):
        use_coinid = coin
        interface_ind = "interface"
        if coin == Coins.PART_ANON:
            use_coinid = Coins.PART
            interface_ind = "interface_anon"
        if coin == Coins.PART_BLIND:
            use_coinid = Coins.PART
            interface_ind = "interface_blind"
        if coin == Coins.LTC_MWEB:
            use_coinid = Coins.LTC
            interface_ind = "interface_mweb"

        if use_coinid not in self.coin_clients:
            raise ValueError("Unknown coinid {}".format(int(coin)))
        return interface_ind in self.coin_clients[use_coinid]

    def ci(self, coin):  # Coin interface
        use_coinid = coin
        interface_ind = "interface"
        if coin == Coins.PART_ANON:
            use_coinid = Coins.PART
            interface_ind = "interface_anon"
        if coin == Coins.PART_BLIND:
            use_coinid = Coins.PART
            interface_ind = "interface_blind"
        if coin == Coins.LTC_MWEB:
            use_coinid = Coins.LTC
            interface_ind = "interface_mweb"

        if use_coinid not in self.coin_clients:
            raise ValueError("Unknown coinid {}".format(int(coin)))
        if interface_ind not in self.coin_clients[use_coinid]:
            raise InactiveCoin(int(coin))

        return self.coin_clients[use_coinid][interface_ind]

    def isBchXmrSwap(self, offer: Offer) -> bool:
        if offer.swap_type != SwapTypes.XMR_SWAP:
            return False
        if self.is_reverse_ads_bid(offer.coin_from, offer.coin_to):
            return offer.coin_to == Coins.BCH
        return offer.coin_from == Coins.BCH

    def pi(self, protocol_ind):
        if protocol_ind not in self.protocolInterfaces:
            raise ValueError(f"Unknown protocol_ind {protocol_ind}")
        return self.protocolInterfaces[protocol_ind]

    def getElectrumCertPins(self):
        # One store for every coin: separate stores would overwrite each
        # other's pins when saving.
        if self._electrum_cert_pins is None:
            from .interface.electrumx import CERT_PINS_FILENAME, CertPinStore

            self._electrum_cert_pins = CertPinStore(
                os.path.join(self.data_dir, CERT_PINS_FILENAME)
            )
        return self._electrum_cert_pins

    def createElectrumBackend(self, coin, max_servers: int | None = None):
        from .interface.electrumx import DEFAULT_MAX_ELECTRUM_SERVERS
        from .wallet_backend import ElectrumBackend

        cc = self.coin_clients[coin]
        if max_servers is None:
            max_servers = cc.get(
                "max_electrum_servers",
                self.settings.get("max_electrum_servers", DEFAULT_MAX_ELECTRUM_SERVERS),
            )
        return ElectrumBackend(
            coin,
            self.log,
            clearnet_servers=cc.get("electrum_clearnet_servers", None),
            onion_servers=cc.get("electrum_onion_servers", None),
            chain=self.chain,
            proxy_host=self.tor_proxy_host if self.use_tor_proxy else None,
            proxy_port=self.tor_proxy_port if self.use_tor_proxy else None,
            cert_pins=self.getElectrumCertPins(),
            max_servers=max_servers,
        )

    def _initElectrumBackend(self, coin, interface) -> bool:
        try:
            backend = self.createElectrumBackend(coin)
            interface.setBackend(backend)
            ticker = interface.ticker() if hasattr(interface, "ticker") else str(coin)
            self.log.info(
                f"{ticker} using ElectrumBackend{' via TOR' if self.use_tor_proxy else ''}"
            )
            return True
        except Exception as e:
            ticker = interface.ticker() if hasattr(interface, "ticker") else str(coin)
            self.log.error(f"Could not initialize {ticker} electrum backend: {e}")
            return False

    def createInterface(self, coin):
        if coin == Coins.PART:
            interface = PARTInterface(self.coin_clients[coin], self.chain, self)
            self.coin_clients[coin]["interface_anon"] = PARTInterfaceAnon(
                self.coin_clients[coin], self.chain, self
            )
            self.coin_clients[coin]["interface_blind"] = PARTInterfaceBlind(
                self.coin_clients[coin], self.chain, self
            )
            return interface
        elif coin == Coins.BTC:
            from .interface.btc.btc import BTCInterface

            connection_type = self.coin_clients[coin].get("connection_type", "rpc")
            interface = BTCInterface(self.coin_clients[coin], self.chain, self)

            if connection_type == "electrum":
                self._initElectrumBackend(coin, interface)

            return interface
        elif coin == Coins.BCH:
            from .interface.bch.bch import BCHInterface

            return BCHInterface(self.coin_clients[coin], self.chain, self)
        elif coin == Coins.LTC:
            from .interface.ltc.ltc import LTCInterface, LTCInterfaceMWEB

            connection_type = self.coin_clients[coin].get("connection_type", "rpc")
            interface = LTCInterface(self.coin_clients[coin], self.chain, self)

            if connection_type == "electrum":
                self._initElectrumBackend(coin, interface)
            else:
                self.coin_clients[coin]["interface_mweb"] = LTCInterfaceMWEB(
                    self.coin_clients[coin], self.chain, self
                )

            return interface
        elif coin == Coins.DOGE:
            from .interface.doge.doge import DOGEInterface

            return DOGEInterface(self.coin_clients[coin], self.chain, self)
        elif coin == Coins.DCR:
            from .interface.dcr.dcr import DCRInterface

            return DCRInterface(self.coin_clients[coin], self.chain, self)
        elif coin == Coins.NMC:
            from .interface.nmc.nmc import NMCInterface

            return NMCInterface(self.coin_clients[coin], self.chain, self)
        elif coin == Coins.XMR:
            from .interface.xmr.xmr import XMRInterface

            return XMRInterface(self.coin_clients[coin], self.chain, self)
        elif coin == Coins.WOW:
            from .interface.wow.wow import WOWInterface

            return WOWInterface(self.coin_clients[coin], self.chain, self)
        elif coin == Coins.PIVX:
            from .interface.pivx.pivx import PIVXInterface

            return PIVXInterface(self.coin_clients[coin], self.chain, self)
        elif coin == Coins.DASH:
            from .interface.dash.dash import DASHInterface

            return DASHInterface(self.coin_clients[coin], self.chain, self)
        elif coin == Coins.FIRO:
            from .interface.firo.firo import FIROInterface

            return FIROInterface(self.coin_clients[coin], self.chain, self)
        elif coin == Coins.ETH:
            from .interface.eth.eth import ETHInterface

            return ETHInterface(self.coin_clients[coin], self.chain, self)
        elif coin == Coins.STABLE:
            from .interface.stable.stable import STABLEInterface

            return STABLEInterface(self.coin_clients[coin], self.chain, self)
        elif coin == Coins.ARC:
            from .interface.arc.arc import ARCInterface

            return ARCInterface(self.coin_clients[coin], self.chain, self)
        else:
            raise ValueError("Unknown coin type")

    def createPassthroughInterface(self, coin):
        if coin == Coins.BTC:
            from .interface.passthrough_btc import PassthroughBTCInterface

            return PassthroughBTCInterface(self.coin_clients[coin], self.chain)
        else:
            raise ValueError("Unknown coin type")

    def setCoinRunParams(self, coin):
        cc = self.coin_clients[coin]
        if coin in self.xmr_based_coins:
            return
        if cc["connection_type"] == "rpc" and cc["rpcauth"] is None:
            authcookiepath = os.path.join(self.getChainDatadirPath(coin), ".cookie")

            pidfilename = cc["name"]
            if cc["name"] in (
                "bitcoin",
                "litecoin",
                "dogecoin",
                "namecoin",
                "dash",
                "firo",
                "bitcoincash",
            ):
                pidfilename += "d"

            pidfilepath = os.path.join(
                self.getChainDatadirPath(coin), pidfilename + ".pid"
            )
            self.log.debug(
                f"Reading {Coins(coin).name} rpc credentials from auth cookie {authcookiepath}",
            )
            daemon = cc["daemon"]
            daemon_pid = None if daemon is None else daemon.handle.pid
            # Wait for daemon to start
            # Test pids to ensure authcookie is read for the correct process
            datadir_pid = -1
            for i in range(20):
                try:
                    if os.name == "nt" and cc["core_version_group"] <= 17:
                        # Older core versions don't write a pid file on windows
                        pass
                    else:
                        with open(pidfilepath, "rb") as fp:
                            datadir_pid = int(fp.read().decode("UTF-8"))
                        ensure(datadir_pid == daemon_pid, "Mismatched pid")
                    ensure(os.path.exists(authcookiepath), "Missing auth cookie file")
                    break
                except Exception as e:
                    if daemon is not None and daemon.handle.poll() is not None:
                        self.log.error(
                            f"{daemon.name} exited during startup with code {daemon.handle.returncode}:\n{daemon.readOutput()}"
                        )
                        raise ValueError("Error, terminating")
                    if self.debug_logs:
                        self.log.warning(f"Error, iteration {i}: {e}")
                    self.delay_event.wait(0.5)
            try:
                if (
                    os.name != "nt" or cc["core_version_group"] > 17
                ):  # Litecoin on windows doesn't write a pid file
                    ensure(datadir_pid == daemon_pid, "Mismatched pid")
                with open(authcookiepath, "rb") as fp:
                    cc["rpcauth"] = escape_rpcauth(fp.read().decode("UTF-8"))
            except Exception as e:
                self.log.error(
                    "Unable to read authcookie for %s, %s, datadir pid %d, daemon pid %s. Error: %s",
                    Coins(coin).name,
                    authcookiepath,
                    datadir_pid,
                    daemon_pid,
                    str(e),
                )
                raise ValueError("Error, terminating")

    def createCoinInterface(self, coin):
        if self.coin_clients[coin]["connection_type"] in ("rpc", "electrum", "web3"):
            self.coin_clients[coin]["interface"] = self.createInterface(coin)
        elif self.coin_clients[coin]["connection_type"] == "passthrough":
            self.coin_clients[coin]["interface"] = self.createPassthroughInterface(coin)

    def _cleanupOldSettings(self):
        settings_changed = False
        deprecated_keys = ["chart_api_key", "chart_api_key_enc"]

        for key in deprecated_keys:
            if key in self.settings:
                self.log.info(f"Removing deprecated setting: {key}")
                self.settings.pop(key)
                settings_changed = True

        if "networks" not in self.settings and self.chain == "mainnet":
            self.log.info("Enabling the nostr network alongside SMSG")
            self.settings["networks"] = [
                {"type": "smsg", "enabled": True},
                nostr_prepare.getNewConfig(),
            ]
            settings_changed = True

        if settings_changed:
            self._save_settings()

    def start(self):
        import platform
        import coincurve

        self.log.info(
            f"Starting BasicSwap {__version__}, database v{self.db_version}\n\n"
        )
        self.log.info(f"Python version: {platform.python_version()}")
        self.log.info(f"SQLite version: {sqlite3.sqlite_version}")
        coincurve_version: str = getattr(coincurve, "__version__", "")
        self.log.info(f"Coincurve version: {coincurve_version}")
        self.log.debug(f"Timezone offset: {time.timezone} ({time.tzname[0]})")
        gil_status: bool = True
        if sys.version_info >= (3, 13):
            gil_status = sys._is_gil_enabled()
        self.log.debug(f"GIL enabled: {gil_status}")

        MIN_SQLITE_VERSION = (3, 35, 0)  # Upsert
        if sqlite3.sqlite_version_info < MIN_SQLITE_VERSION:
            raise RuntimeError(
                "SQLite {} or higher required.".format(
                    ".".join(map(str, MIN_SQLITE_VERSION))
                )
            )

        # 21.0.6 fixes a remotely triggered abort in secp256k1
        MIN_COINCURVE_VERSION = (21, 0, 6)
        try:
            coincurve_version_info = tuple(
                int(p) for p in coincurve_version.split(".")[:3]
            )
        except ValueError:
            coincurve_version_info = ()
        if coincurve_version_info < MIN_COINCURVE_VERSION:
            raise RuntimeError(
                f"coincurve 21.0.6 or higher required, found {coincurve_version}. "
                "Update with: pip3 install -r requirements.txt --require-hashes"
            )

        self._ensureOnion()

        self._cleanupOldSettings()

        upgradeDatabase(self, self.db_version)
        upgradeDatabaseData(self, self.db_data_version)

        for c in Coins:
            if c not in chainparams:
                continue
            self.setCoinRunParams(c)
            self.createCoinInterface(c)

            if self.coin_clients[c]["connection_type"] == "rpc":
                ci = self.ci(c)
                self.waitForDaemonRPC(c)

                core_version = ci.getDaemonVersion()
                self.log.info(f"{ci.coin_name()} Core version {core_version}")
                self.coin_clients[c]["core_version"] = core_version

                thread_func = {
                    Coins.XMR: threadPollXMRChainState,
                    Coins.WOW: threadPollXMRChainState,
                }.get(
                    c, threadPollChainState
                )  # default case

                t = threading.Thread(target=thread_func, args=(self, c))
                self.threads.append(t)
                t.start()

                if c == Coins.PART:
                    self.coin_clients[c]["have_spent_index"] = ci.haveSpentIndex()

                    try:
                        # Sanity checks
                        rv = self.callcoinrpc(c, "extkey")
                        if "result" in rv and "No keys to list." in rv["result"]:
                            raise ValueError("No keys loaded.")

                        if (
                            self.callcoinrpc(c, "getstakinginfo")["enabled"]
                            is not False
                        ):
                            self.log.warning(
                                f"{ci.coin_name()} staking is not disabled."
                            )
                    except Exception as e:
                        self.log.error(f"Sanity checks failed: {e}")

                elif c in self.xmr_based_coins:
                    try:
                        ci.ensureWalletExists()
                    except Exception as e:
                        if "invalid signature" in str(e):  # wallet is corrupt
                            raise
                        self.log.warning(
                            f"Can't open {ci.coin_name()} wallet, could be locked."
                        )
                        continue
                elif c == Coins.LTC:
                    ci_mweb = self.ci(Coins.LTC_MWEB)
                    is_encrypted, _ = self.getLockedState()
                    if not is_encrypted and not ci_mweb.has_mweb_wallet():
                        ci_mweb.init_wallet()

                self.checkWalletSeed(c)

                if c in electrum_coins:
                    self._syncLiteWalletToRPCOnStartup(c)

            elif self.coin_clients[c]["connection_type"] == "electrum":
                ci = self.ci(c)
                self.log.info(f"{ci.coin_name()} using Electrum light wallet mode")

            elif self.coin_clients[c]["connection_type"] == "web3":
                ci = self.ci(c)
                try:
                    core_version = ci.getDaemonVersion()
                    self.log.info(f"{ci.coin_name()} node connected ({core_version})")
                except Exception as e:
                    core_version = None
                    self.log.warning(f"{ci.coin_name()} node unreachable: {e}")
                self.coin_clients[c]["core_version"] = core_version

                t = threading.Thread(target=threadPollEvmChainState, args=(self, c))
                self.threads.append(t)
                t.start()

        self._initializeElectrumWallets()

        is_locked = False
        try:
            _, is_locked = self.getLockedState()
        except Exception:
            pass

        for c in self.activeCoins():
            if self.coin_clients[c]["connection_type"] == "electrum":
                if is_locked:
                    continue
                self.checkWalletSeed(c)

        for c in self.activeCoins():
            if self.coin_clients[c]["connection_type"] == "electrum":
                try:
                    ci = self.ci(c)
                    electrum_version = ci.getDaemonVersion()
                    self.coin_clients[c]["core_version"] = electrum_version
                    self.log.info(f"{ci.coin_name()} connected to {electrum_version}")
                except Exception as e:
                    self.coin_clients[c]["core_version"] = "Electrum"
                    self.log.debug(
                        f"Could not get electrum server version for {c}: {e}"
                    )

        for c in self.activeCoins():
            if self.coin_clients[c]["connection_type"] == "electrum":
                ci = self.ci(c)
                self.log.info(f"Starting electrum polling thread for {ci.coin_name()}")
                for target, name in (
                    (threadSyncElectrumHeaders, "electrum_headers"),
                    (threadPollElectrumChainState, "electrum_poll"),
                ):
                    t = threading.Thread(
                        target=target, args=(self, c), name=f"{name}_{ci.ticker()}"
                    )
                    self.threads.append(t)
                    t.start()

        self.log.debug(
            f"network_pubkey {self.network_pubkey}\nnetwork_addr {self.network_addr}"
        )

        self.startNetworks()

        # Initialise locked state
        _, _ = self.getLockedState()

        # Re-load in-progress bids
        self.loadFromDB()

        # Catch offer fills missed while the node was down
        self.reconcileOfferTracking()

        # Scan inbox
        # TODO: Redundant? small window for zmq messages to go unnoticed during startup?
        options = {
            "encoding": "hex",
            "max_results": self._smsg_rpc_bulk_limit,
            "offset": 0,
            "pubkey_from": True,
        }
        nm: int = 0
        while True:
            # Reading an smsg sets it read, but only if it decrypted ("hex" present).
            inbox_messages = self.callrpc(
                "smsginbox",
                ["unread", "", options],
                timeout=self._smsg_rpc_bulk_timeout,
            )["messages"]
            for msg in inbox_messages:
                self.processMsg(msg)
                nm += 1
                if (
                    "hex" not in msg
                ):  # undecrypted messages are not set read and do not return hex
                    options["offset"] += 1
            if len(inbox_messages) < self._smsg_rpc_bulk_limit:
                break
        self.log.info(f"Scanned {nm} unread messages.")

        autostart_setting = self.settings.get("amm_autostart", False)
        self.log.info(f"Checking AMM autostart setting: {autostart_setting}")

        if not autostart_setting:
            self.log.info("AMM autostart is disabled")
        elif not self.isSystemUnlocked():
            self.log.info(
                "AMM autostart is enabled but the system is locked, deferring AMM start until unlock"
            )
            self._amm_autostart_pending = True
        else:
            self._autostartAMM()

        if self.settings.get("fetchpricesthread", True):
            self._price_fetch_running = True
            self._price_fetch_thread = threading.Thread(
                target=self._backgroundPriceFetchLoop, daemon=True
            )
            self._price_fetch_thread.start()
        self.log.info(
            "Background price fetching {}".format(
                "started" if self._price_fetch_running else "is disabled"
            )
        )

        if "htmlhost" in self.settings:
            self.log.info(
                "Starting HTTP server at http://{}:{}".format(
                    self.settings["htmlhost"], self.settings["htmlport"]
                )
            )
            allow_cors: bool = (
                self.settings["allowcors"]
                if "allowcors" in self.settings
                else cfg.DEFAULT_ALLOW_CORS
            )
            thread_http = HttpThread(
                self.settings["htmlhost"],
                self.settings["htmlport"],
                allow_cors,
                self,
            )
            self.threads.append(thread_http)
            thread_http.start()

            allowed_hosts = self.settings.get("allowed_hosts", []) or []
            if "*" in allowed_hosts:
                if not self.settings.get("unsafe_allow_any_host_without_auth"):
                    ensure(
                        self.settings.get("client_auth_hash"),
                        "'allowed_hosts' contains '*' (HTTP Host-header check disabled), "
                        "which requires 'client_auth_hash' to be set to prevent "
                        "DNS-rebinding attacks.",
                    )
                if not self.settings.get("client_auth_hash"):
                    self.log.warning(
                        "HTTP Host-header check is disabled ('*' in allowed_hosts) "
                        "with no 'client_auth_hash' set and limit disabled with "
                        "'unsafe_allow_any_host_without_auth';"
                        "Only use on a trusted, isolated "
                        "network or behind an authenticating reverse proxy. The "
                        "Origin/CSRF check stays enforced, so list any reverse-proxy "
                        "origin (e.g. 'https://host') in allowed_hosts."
                    )
                else:
                    self.log.warning(
                        "HTTP Host-header check is disabled ('*' in allowed_hosts); "
                        "relying on client_auth_hash for DNS-rebinding protection. The "
                        "Origin/CSRF check stays enforced, so list any reverse-proxy "
                        "origin (e.g. 'https://host') in allowed_hosts."
                    )
            elif (
                self.settings["htmlhost"] not in ("127.0.0.1", "localhost", "::1")
                and not allowed_hosts
            ):
                self.log.warning(
                    "HTTP server bound to non-loopback host '{}' with no 'allowed_hosts' "
                    "configured; access via a LAN IP/hostname will be rejected. Add the "
                    "hostname(s) you browse to under 'allowed_hosts'.".format(
                        self.settings["htmlhost"]
                    )
                )

        if "wshost" in self.settings:
            ws_url = "ws://{}:{}".format(
                self.settings["wshost"], self.settings["wsport"]
            )
            self.log.info(f"Starting WebSocket server at {ws_url}")

            # Reject cross-site WebSocket hijacking: unlike fetch(), a ws://
            # connection is not blocked by the same-origin policy, so any web
            # page can open one to loopback. origin_check (required) validates the
            # handshake Origin against the same allowlist the HTTP server uses.
            self.ws_server = WebsocketServer(
                self._ws_origin_allowed,
                host=self.settings["wshost"],
                port=self.settings["wsport"],
            )
            self.ws_server.client_port = self.settings.get(
                "wsclientport", self.settings["wsport"]
            )
            self.ws_server.send_queue_bytes = WS_SEND_QUEUE_BYTES
            self.ws_server.max_clients = self.get_int_setting("ws_max_clients", 64, 0)
            self.ws_server.set_fn_new_client(self.ws_new_client)
            self.ws_server.set_fn_client_left(self.ws_client_left)
            self.ws_server.set_fn_message_received(self.ws_message_received)
            self.ws_server.run_forever(threaded=True)

        glue_settings = self.settings.get("glue_server", {})
        if "host" in glue_settings:
            if "provider" in glue_settings:
                from basicswap.glue.provider import ProviderServer as GlueServer
            else:
                from basicswap.glue.server_hub import HubServer as GlueServer

            glue_tls_key = glue_settings.get("tls_key")
            glue_tls_cert = glue_settings.get("tls_cert")
            glue_url = "{}://{}:{}".format(
                "wss" if glue_tls_cert else "ws",
                glue_settings["host"],
                glue_settings["port"],
            )
            self.log.info(f"Starting glue server at {glue_url}")

            self.glue_server = GlueServer(
                glue_settings["host"],
                glue_settings["port"],
                self,
                key=glue_tls_key,
                cert=glue_tls_cert,
            )
            self.glue_server.run_forever(threaded=True)

    def stopDaemon(self, coin) -> None:
        if coin in self.xmr_based_coins + (Coins.DCR,):
            return
        num_tries = 10
        authcookiepath = os.path.join(self.getChainDatadirPath(coin), ".cookie")
        stopping = False
        try:
            for i in range(num_tries):
                self.callcoincli(coin, "stop", timeout=10)
                self.log.debug(f"Trying to stop {Coins(coin).name}")
                stopping = True
                # self.delay_event will be set here
                time.sleep(i + 1)
        except Exception as ex:
            str_ex = str(ex)
            if (
                "Could not connect" in str_ex
                or "Could not locate RPC credentials" in str_ex
                or "couldn't connect to server" in str_ex
            ):
                if stopping:
                    for i in range(30):
                        # The lock file doesn't get deleted
                        # Using .cookie is a temporary workaround, will only work if rpc password is unset.
                        # TODO: Query lock on .lock properly
                        if os.path.exists(authcookiepath):
                            self.log.debug(
                                f"Waiting on .cookie file {Coins(coin).name}"
                            )
                            time.sleep(i + 1)
                    time.sleep(4)  # Extra time to settle
                return
            self.log.error(f"stopDaemon {ex}")
            self.log.error(traceback.format_exc())
        raise ValueError(f"Could not stop {Coins(coin).name}")

    def stopDaemons(self) -> None:
        for c in self.activeCoins():
            chain_client_settings = self.getChainClientSettings(c)
            if chain_client_settings["manage_daemon"] is True:
                self.stopDaemon(c)

    def waitForDaemonRPC(self, coin_type, with_wallet: bool = True) -> None:
        if with_wallet:
            self.waitForDaemonRPC(coin_type, with_wallet=False)
            if coin_type in self.xmr_based_coins:
                return

            check_coin_types = [
                coin_type,
            ]
            if coin_type == Coins.PART:
                check_coin_types += [Coins.PART_ANON, Coins.PART_BLIND]
            for check_coin_type in check_coin_types:
                ci = self.ci(check_coin_type)
                # checkWallets can adjust the wallet name.
                if ci.checkWallets() < 1:
                    self.log.error(f"No wallets found for coin {ci.coin_name()}.")
                    # systemd will try to restart the process if fail_code != 0
                    self.stopRunning(1)

        time_limit: int = self.getStartupTimeout(coin_type)
        started_at: float = time.time()
        last_logged_err: str = ""
        last_logged_at: float = 0.0
        while True:
            if self.delay_event.is_set():
                return
            try:
                self.coin_clients[coin_type]["interface"].testDaemonRPC(with_wallet)
                return
            except Exception as ex:
                now: float = time.time()
                waited: int = int(now - started_at)
                if waited >= time_limit:
                    break
                err: str = ex.message if isinstance(ex, RPCError) else str(ex)
                is_loading: bool = any(
                    log in err
                    for log in [
                        "Verifying",
                        "Loading",
                        "Rewinding",
                        "Starting",
                        "Upgrading",
                        "Reaccepting",
                    ]
                )
                if err != last_logged_err or now - last_logged_at >= 30:
                    last_logged_err, last_logged_at = err, now
                    if is_loading:
                        self.log.info(
                            f"Waiting for {Coins(coin_type).name} RPC: {err}, {waited}/{time_limit}s."
                        )
                    else:
                        self.log.warning(
                            f"Can't connect to {Coins(coin_type).name} RPC: {err}, {waited}/{time_limit}s."
                        )
                self.delay_event.wait(1)
        self.log.error(f"Can't connect to {Coins(coin_type).name} RPC, exiting.")
        self.stopRunning(1)  # systemd will try to restart the process if fail_code != 0

    def getStartupTimeout(self, coin_type) -> int:
        chain_client_settings = self.getChainClientSettings(coin_type)
        for settings in (chain_client_settings, self.settings):
            if "startup_timeout" in settings:
                return self.get_clamped_int_from(settings, "startup_timeout", 600, 1)
            # Deprecated, replaced by startup_timeout.
            if "startup_tries" in settings or "startup_delay" in settings:
                startup_tries: int = self.get_clamped_int_from(
                    chain_client_settings,
                    "startup_tries",
                    self.get_int_setting("startup_tries", 15, 1, 100),
                    1,
                    100,
                )
                startup_delay: int = self.get_clamped_int_from(
                    chain_client_settings,
                    "startup_delay",
                    self.get_int_setting("startup_delay", 5, 1, 100),
                    1,
                    100,
                )
                return startup_delay * startup_tries * (startup_tries + 1) // 2
        return 600

    def checkCoinsReady(self, coin_from, coin_to) -> None:
        check_coins = (coin_from, coin_to)
        for c in check_coins:
            ci = self.ci(c)
            if self._restrict_unknown_seed_wallets and not ci.knownWalletSeed():
                try:
                    self.checkWalletSeed(c)
                except Exception as e:
                    self.log.debug(f"checkWalletSeed failed for {ci.coin_name()}: {e}")
                if not ci.knownWalletSeed():
                    raise ValueError(
                        f'{ci.coin_name()} has an unexpected wallet seed and "restrict_unknown_seed_wallets" is enabled.'
                    )
            if self.coin_clients[c]["connection_type"] not in ("rpc", "electrum"):
                continue
            if c in self.xmr_based_coins:
                ci.ensureWalletSynced()
                continue
            if self.coin_clients[c]["connection_type"] == "electrum":
                continue
            synced = round(ci.getBlockchainInfo()["verificationprogress"], 3)
            if synced < 1.0:
                raise TemporaryError(
                    f"{ci.coin_name()} chain is still syncing, currently at {synced}."
                )

    def _autostartAMM(self) -> None:
        self.log.info("AMM autostart is enabled, starting AMM process...")
        self._amm_autostart_pending = False
        try:
            from basicswap.ui.page_amm import (
                start_amm_process,
                start_amm_process_force,
                check_existing_amm_processes,
            )

            self.log.info("Waiting 2 seconds for BasicSwap to fully initialize...")
            time.sleep(2)

            basicswap_host = self.settings.get("htmlhost", "127.0.0.1")
            amm_host = (
                "127.0.0.1"
                if basicswap_host in ("0.0.0.0", "::", "")
                else basicswap_host
            )
            amm_port = self.settings.get("htmlport", 12700)
            amm_debug = False

            self.log.info(
                f"Starting AMM with host={amm_host}, port={amm_port}, debug={amm_debug}"
            )

            existing_pids = check_existing_amm_processes()
            if existing_pids:
                self.log.warning(
                    f"Found existing AMM processes: {existing_pids}. Using force start to clean up..."
                )
                success, msg = start_amm_process_force(
                    self, amm_host, amm_port, debug=amm_debug
                )
                if success:
                    self.log.info(f"AMM autostart force successful: {msg}")
                else:
                    self.log.warning(f"AMM autostart force failed: {msg}")
            else:
                success, msg = start_amm_process(
                    self, amm_host, amm_port, debug=amm_debug
                )
                if success:
                    self.log.info(f"AMM autostart successful: {msg}")
                else:
                    self.log.warning(f"AMM autostart failed: {msg}")
        except Exception as e:
            self.log.error(f"AMM autostart error: {str(e)}")
            import traceback

            self.log.error(traceback.format_exc())

    def isSystemUnlocked(self) -> bool:
        # A partial unlock leaves _is_locked True.
        if self._is_locked is True:
            return False
        ci = self.ci(Coins.PART)
        return not ci.isWalletLocked()

    def checkSystemStatus(self) -> None:
        if self._is_locked is True:
            raise LockedCoinError(Coins.PART)
        ci = self.ci(Coins.PART)
        try:
            if ci.isWalletLocked():
                raise LockedCoinError(Coins.PART)
        except Exception as e:
            if "not exist or is not loaded" in str(e):
                raise LockedCoinError(Coins.PART)
            raise

    def checkForUpdates(self) -> None:
        if not self.settings.get("check_updates", True):
            return

        now = time.time()
        if now - self._last_checked_updates < self.check_updates_seconds:
            return

        self._last_checked_updates = now
        self.log.info("Checking for BasicSwap updates...")

        try:
            url = "https://api.github.com/repos/basicswap/basicswap/tags"
            response_data = self.readURL(url, timeout=30)
            tags_data = json.loads(response_data.decode("utf-8"))

            if not tags_data or not isinstance(tags_data, list) or len(tags_data) == 0:
                self.log.warning("Could not determine latest version from GitHub tags")
                return

            latest_tag = tags_data[0].get("name", "").lstrip("v")
            if not all(p.isascii() and p.isdigit() for p in latest_tag.split(".")):
                self.log.warning("Could not determine latest version from GitHub tags")
                return

            self._latest_version = latest_tag
            current_version = __version__

            def version_tuple(v):
                return tuple(map(int, v.split(".")))

            try:
                if version_tuple(latest_tag) > version_tuple(current_version):
                    self._latest_version = latest_tag
                    if not self._update_available:
                        self._update_available = True
                        self.log.info(
                            f"Update available: v{latest_tag} (current: v{current_version})"
                        )

                        self.notify(
                            NT.UPDATE_AVAILABLE,
                            {
                                "current_version": current_version,
                                "latest_version": latest_tag,
                                "release_url": f"https://github.com/basicswap/basicswap/releases/tag/v{latest_tag}",
                                "release_notes": f"New version v{latest_tag} is available. Click to view details on GitHub.",
                            },
                        )
                    else:
                        self.log.info(f"Update v{latest_tag} already notified")
                else:
                    self._update_available = False
                    self._latest_version = None
                    self.log.info(f"BasicSwap is up to date (v{current_version})")
            except ValueError as e:
                self.log.warning(f"Error comparing versions: {e}")

        except Exception as e:
            self.log.warning(f"Failed to check for updates: {e}")

    def isBaseCoinActive(self, c) -> bool:
        if c not in chainparams:
            return False
        if self.coin_clients[c]["connection_type"] in ("rpc", "electrum", "web3"):
            return True
        return False

    def activeCoins(self):
        for c in Coins:
            if self.isBaseCoinActive(c):
                yield c

    def getListOfWalletCoins(self):
        # Always unlock Particl first
        coins_list = [
            Coins.PART,
        ] + [c for c in self.activeCoins() if c != Coins.PART]
        if Coins.LTC in coins_list:
            if self.coin_clients[Coins.LTC].get("connection_type") != "electrum":
                coins_list.insert(coins_list.index(Coins.LTC) + 1, Coins.LTC_MWEB)
        return coins_list

    def changeWalletPasswords(
        self, old_password: str, new_password: str, coin=None
    ) -> None:
        # Only the main wallet password is changed for monero, avoid issues by preventing until active swaps are complete
        if len(self.swaps_in_progress) > 0:
            raise ValueError("Can't change passwords while swaps are in progress")

        if old_password == new_password:
            raise ValueError("Passwords must differ")

        if len(new_password) < 4:
            raise ValueError("New password is too short")

        coins_list = self.getListOfWalletCoins()

        # Unlock wallets to ensure they all have the same password.
        for c in coins_list:
            if coin and c != coin:
                continue
            ci = self.ci(c)
            try:
                ci.unlockWallet(old_password)
            except Exception as e:  # noqa: F841
                raise ValueError("Failed to unlock {}".format(ci.coin_name()))

        changed = []
        try:
            for c in coins_list:
                if coin and c != coin:
                    continue
                try:
                    self.ci(c).changeWalletPassword(old_password, new_password)
                except Exception as e:
                    self.log.error(
                        f"Failed to change password for {getCoinName(c)}: {e}"
                    )
                    if old_password != "":
                        self._revertWalletPasswords(changed, old_password, new_password)
                    raise
                changed.append(c)
        finally:
            # Update cached state
            if coin is None or coin == Coins.PART:
                self._is_encrypted, self._is_locked = self.ci(
                    Coins.PART
                ).isWalletEncryptedLocked()

    def _revertWalletPasswords(
        self, coins_list, old_password: str, new_password: str
    ) -> None:
        for c in reversed(coins_list):
            try:
                self.ci(c).changeWalletPassword(new_password, old_password)
            except Exception as e:
                self.log.error(
                    f"Failed to revert password for {getCoinName(c)}, it uses the new password: {e}"
                )

    def unlockWallets(self, password: str, coin=None) -> None:
        try:
            self._read_zmq_queue = False
            # Set once Particl has verified the password
            encrypt_if_unencrypted: bool = False
            for c in self.getListOfWalletCoins():
                if coin and c != coin:
                    continue
                try:
                    self.ci(c).unlockWallet(
                        password, encrypt_if_unencrypted=encrypt_if_unencrypted
                    )
                except Exception as e:  # noqa: F841
                    self.log.warning(f"Failed to unlock wallet {getCoinName(c)}")
                    raise
                if c == Coins.PART:
                    encrypt_if_unencrypted = self.ci(c).isWalletEncrypted()

            if coin is None or coin == Coins.PART:
                self._is_locked = False
                self.requestPriceRefresh()

            self.loadFromDB()

            self._initializeElectrumWallets()

            for c in self.activeCoins():
                if self.coin_clients[c].get("connection_type") == "electrum":
                    self.checkWalletSeed(c)

            for c in self.activeCoins():
                if c in electrum_coins:
                    if self.coin_clients[c].get("connection_type") == "rpc":
                        try:
                            self._syncLiteWalletToRPCOnStartup(c)
                        except Exception as e:
                            self.log.debug(
                                f"Lite wallet sweep failed for {getCoinName(c)}: {e}"
                            )

        finally:
            self._read_zmq_queue = True

        if self._amm_autostart_pending and coin is None:
            self._autostartAMM()

    def _initializeElectrumWallets(self) -> None:
        try:
            is_encrypted, is_locked = self.getLockedState()
            if is_locked:
                self.log.debug(
                    "PART wallet is locked, skipping electrum wallet initialization"
                )
                return
        except Exception as e:
            self.log.warning(f"Could not check locked state: {e}")
            return

        for c in electrum_coins:
            if c in self.getListOfWalletCoins():
                cc = self.coin_clients.get(c)
                if cc and cc.get("connection_type") == "electrum":
                    self.initializeWalletManager(c)

    def _subscribeElectrumAddresses(self, coin_type, backend) -> None:
        try:
            ci = self.ci(coin_type)
            wm = self._wallet_manager
            num_subscribed: int = 0
            addresses = [
                addr
                for addr, scripthash in wm.getAddressesForSubscription(coin_type)
                if not backend.isSubscribed(scripthash)
            ]
            while True:
                if addresses:
                    statuses = backend.subscribeAddresses(addresses)
                    # A subscribe status is null only for an address with no history.
                    wm.markAddressesUsed(
                        coin_type, [addr for addr, status in statuses.items() if status]
                    )
                    num_subscribed += len(statuses)
                highest_proven = [
                    next((a for a in chain if ci.hasBuriedHistoryElectrum(a)), None)
                    for chain in wm.usedAddressesAtPoolHead(coin_type)
                ]
                addresses = [
                    addr
                    for addr, _ in wm.extendAddressPool(
                        coin_type, [a for a in highest_proven if a is not None]
                    )
                ]
                if not addresses:
                    break

            if num_subscribed:
                self.log.info(
                    f"Subscribed to {num_subscribed} {Coins(coin_type).name} "
                    "addresses for real-time updates"
                )
        except Exception as e:
            self.log.debug(f"Error subscribing electrum addresses: {e}")

    def _handleElectrumNotification(
        self, coin_type, address, scripthash, event_type
    ) -> None:
        # Runs on the socket listener thread, so it must not make Electrum
        # calls (that would deadlock waiting on the same thread to read the
        # reply). Just wake the poll worker, which refreshes and notifies.
        try:
            cc = self.coin_clients[coin_type]
            cc.setdefault("electrum_refresh_event", threading.Event()).set()
        except Exception as e:
            self.log.debug(f"Error handling electrum notification: {e}")

    def _getCachedAddressesFromDB(self, coin_type: Coins) -> list:
        addresses = []
        try:
            ci = self.ci(coin_type)
            coin_name = ci.coin_name().lower()
            hrp = ci.chainparams_network().get("hrp", "")

            cursor = self.openDB()
            try:
                query = "SELECT key, value FROM kv_string WHERE key LIKE ?"
                rows = cursor.execute(query, (f"%addr%{coin_name}%",)).fetchall()
                for key, value in rows:
                    if value and isinstance(value, str):
                        if hrp and value.startswith(hrp):
                            addresses.append(value)
                        elif not hrp and value:
                            addresses.append(value)

                if hrp:
                    rows = cursor.execute(
                        "SELECT key, value FROM kv_string WHERE key LIKE 'receive_addr_%'"
                    ).fetchall()
                    for key, value in rows:
                        if value and isinstance(value, str) and value.startswith(hrp):
                            addresses.append(value)
            finally:
                self.closeDB(cursor, commit=False)

            addresses = list(set(addresses))
            if addresses:
                self.log.info(
                    f"Found {len(addresses)} cached addresses for {getCoinName(coin_type)}"
                )
        except Exception as e:
            self.log.debug(f"_getCachedAddressesFromDB error: {e}")
        return addresses

    def walletHasActiveSwap(self, coin_type: Coins) -> bool:
        if any(
            coin_type in (offer.coin_from, offer.coin_to)
            for _, offer in list(self.swaps_in_progress.values())
        ):
            return True
        cursor = self.openDB()
        try:
            cursor.execute(
                """SELECT 1 FROM bids b JOIN offers o ON o.offer_id = b.offer_id
                   WHERE :coin IN (o.coin_from, o.coin_to)
                   AND (b.in_progress = 1 OR b.state = :receiving_accept
                        OR b.state IN (SELECT state_id FROM bidstates WHERE in_progress = 1))
                   LIMIT 1""",
                {
                    "coin": int(coin_type),
                    "receiving_accept": int(BidStates.BID_RECEIVING_ACC),
                },
            )
            return cursor.fetchone() is not None
        finally:
            self.closeDB(cursor, commit=False)

    def _migrateWalletToLiteMode(self, coin_type: Coins) -> dict:
        result = {"success": False, "count": 0, "error": None}

        if coin_type not in electrum_coins:
            result["error"] = "Coin not supported for lite wallet"
            return result

        try:
            if not self._wallet_manager.isInitialized(coin_type):
                try:
                    root_key = self.getWalletKey(coin_type, 1)
                    self._wallet_manager.initialize(coin_type, root_key)
                except Exception as e:
                    result["error"] = f"Failed to initialize WalletManager: {e}"
                    return result

            rpc_addresses = self._extractAllAddressesFromRPC(coin_type)

            keys_imported = 0
            try:
                ci = self.ci(coin_type)
                ci.checkWallets()
                keys_imported = self._wallet_manager.importKeysFromRPC(
                    coin_type, lambda method, params: ci.rpc_wallet(method, params)
                )
                if keys_imported > 0:
                    self.log.info(
                        f"Imported {keys_imported} private keys from RPC for {getCoinName(coin_type)}"
                    )
            except Exception as e:
                self.log.warning(f"Could not import keys from RPC: {e}")

            added = self._wallet_manager.runMigration(
                coin_type,
                full_node_addresses=rpc_addresses if rpc_addresses else None,
            )

            total_addresses = len(self._wallet_manager.getAllAddresses(coin_type))
            self.log.debug(
                f"Migration: added {added} new, total {total_addresses} addresses for {getCoinName(coin_type)}"
            )

            self._clearCachedAddresses(coin_type)

            root_key = self.getWalletKey(coin_type, 1)
            self.storeSeedIDForCoin(root_key, coin_type)
            self.log.debug(f"Updated seed ID formats for {getCoinName(coin_type)}")

            result["success"] = True
            result["count"] = total_addresses
            result["keys_imported"] = keys_imported
            self.log.info(
                f"Lite wallet ready for {getCoinName(coin_type)} with {total_addresses} addresses, {keys_imported} keys imported"
            )

        except Exception as e:
            result["error"] = str(e)
            self.log.error(f"_migrateWalletToLiteMode error: {e}")

        return result

    def importWIFKey(self, coin_type: Coins, wif_key: str, label: str = "") -> dict:
        result = {"success": False, "address": None, "error": None}

        if coin_type not in electrum_coins:
            result["error"] = "Coin not supported for lite wallet"
            return result

        if not self._wallet_manager.isInitialized(coin_type):
            result["error"] = "WalletManager not initialized for this coin"
            return result

        try:
            privkey = self._wallet_manager._decodeWIF(wif_key, coin_type)
            if not privkey:
                result["error"] = "Invalid WIF key format"
                return result

            from coincurve import PrivateKey

            pk = PrivateKey(privkey)
            pubkey = pk.public_key.format()

            ci = self.ci(coin_type)
            pkh = ci.pkh(pubkey)
            address = ci.pkh_to_address(pkh)

            if self._wallet_manager.importAddressWithKey(
                coin_type, address, privkey, label=label, source="wif_import"
            ):
                result["success"] = True
                result["address"] = address
                self.log.info(f"Imported WIF key for address {address}")
            else:
                result["error"] = "Address already exists in wallet"
                result["address"] = address

        except Exception as e:
            result["error"] = str(e)
            self.log.error(f"importWIFKey error: {e}")

        return result

    def _checkElectrumWalletEmpty(self, coin_type: Coins) -> dict:
        try:
            if coin_type in electrum_coins:
                try:
                    cursor = self.openDB()
                    try:
                        row = cursor.execute(
                            "SELECT SUM(cached_balance) as total FROM wallet_addresses "
                            "WHERE coin_type = ? AND cached_balance > 0",
                            (int(coin_type),),
                        ).fetchone()
                        if row and row[0] and row[0] > 0:
                            balance_sats = row[0]
                            balance_btc = balance_sats / 1e8
                            coin_name = getCoinName(coin_type)
                            self.log.warning(
                                f"Lite wallet has {balance_btc:.8f} {coin_name} - "
                                f"will sync keypool and trigger rescan in full node"
                            )
                            return {
                                "empty": False,
                                "reason": "has_balance",
                                "has_balance": True,
                                "balance_sats": balance_sats,
                                "message": (
                                    f"Lite wallet has {balance_btc:.8f} {coin_name}. "
                                    f"Keypool will be expanded and rescan triggered."
                                ),
                            }
                    finally:
                        self.closeDB(cursor, commit=False)
                except Exception as e:
                    self.log.debug(f"Error checking lite wallet balance: {e}")

            return {"empty": True}

        except Exception as e:
            self.log.error(f"_checkElectrumWalletEmpty error: {e}")
            return {"empty": True}

    def _extractAllAddressesFromRPC(self, coin_type: Coins) -> list:
        addresses = []
        try:
            cc = self.coin_clients[coin_type]
            rpchost = cc.get("rpchost", "127.0.0.1")
            rpcport = cc.get("rpcport")
            if not rpcport:
                self.log.debug(
                    f"_extractAllAddressesFromRPC: no rpcport for {getCoinName(coin_type)}"
                )
                return addresses

            from basicswap.rpc import make_rpc_func

            rpcauth = cc.get("rpcauth")
            wallet_name = cc.get("wallet_name", "wallet.dat")
            rpc_func = make_rpc_func(rpcport, rpcauth, None, rpchost)

            try:
                wallets = rpc_func("listwallets", [])
                if wallets and wallet_name not in wallets:
                    for w in wallets:
                        if w not in ("mweb",):  # Skip mweb wallet (todo)
                            wallet_name = w
                            self.log.debug(
                                f"_extractAllAddressesFromRPC: discovered wallet '{wallet_name}'"
                            )
                            break
            except Exception as e:
                self.log.debug(f"_extractAllAddressesFromRPC: listwallets failed: {e}")

            self.log.debug(
                f"_extractAllAddressesFromRPC: querying {getCoinName(coin_type)} "
                f"wallet={wallet_name} port={rpcport}"
            )

            wallet_path = f"/wallet/{wallet_name}"

            try:
                received = rpc_func("listreceivedbyaddress", [0, True], wallet_path)
                for entry in received:
                    if "address" in entry:
                        addresses.append(entry["address"])
                self.log.debug(
                    f"_extractAllAddressesFromRPC: listreceivedbyaddress returned "
                    f"{len(addresses)} addresses"
                )
            except Exception as e:
                self.log.debug(
                    f"_extractAllAddressesFromRPC: listreceivedbyaddress with wallet failed: {e}"
                )
                try:
                    received = rpc_func("listreceivedbyaddress", [0, True])
                    for entry in received:
                        if "address" in entry:
                            addresses.append(entry["address"])
                except Exception as e2:
                    self.log.debug(
                        f"_extractAllAddressesFromRPC: listreceivedbyaddress failed: {e2}"
                    )

            try:
                groupings = rpc_func("listaddressgroupings", [], wallet_path)
                count_before = len(addresses)
                for group in groupings:
                    for item in group:
                        if len(item) >= 1:
                            addresses.append(item[0])
                self.log.debug(
                    f"_extractAllAddressesFromRPC: listaddressgroupings added "
                    f"{len(addresses) - count_before} addresses"
                )
            except Exception as e:
                self.log.debug(
                    f"_extractAllAddressesFromRPC: listaddressgroupings with wallet failed: {e}"
                )
                try:
                    groupings = rpc_func("listaddressgroupings", [])
                    for group in groupings:
                        for item in group:
                            if len(item) >= 1:
                                addresses.append(item[0])
                except Exception as e2:
                    self.log.debug(
                        f"_extractAllAddressesFromRPC: listaddressgroupings failed: {e2}"
                    )

            addresses = list(set(addresses))

            if addresses:
                self.log.info(
                    f"Extracted {len(addresses)} addresses from {getCoinName(coin_type)} RPC"
                )
            else:
                self.log.debug(
                    f"_extractAllAddressesFromRPC: no addresses found for {getCoinName(coin_type)}"
                )

        except Exception as e:
            self.log.debug(f"_extractAllAddressesFromRPC error: {e}")

        return addresses

    def _syncWalletIndicesToRPC(self, coin_type: Coins) -> dict:
        result = {"success": False, "last_index": 0, "error": None}

        if coin_type not in electrum_coins:
            result["error"] = "Coin not supported"
            return result

        try:
            if not self._wallet_manager.isInitialized(coin_type):
                result["success"] = True
                result["error"] = "WalletManager not initialized, nothing to sync"
                return result

            from basicswap.db_wallet import WalletState

            cursor = self.openDB()
            try:
                state = self.queryOne(
                    WalletState, cursor, {"coin_type": int(coin_type)}
                )
                state_last_index = 0
                if state:
                    state_last_index = max(
                        state.last_external_index or 0, state.last_internal_index or 0
                    )

                actual_max_external = 0
                actual_max_internal = 0
                try:
                    row = cursor.execute(
                        "SELECT MAX(derivation_index) as max_idx FROM wallet_addresses "
                        "WHERE coin_type = ? AND is_internal = 0",
                        (int(coin_type),),
                    ).fetchone()
                    if row and row[0] is not None:
                        actual_max_external = row[0]

                    row = cursor.execute(
                        "SELECT MAX(derivation_index) as max_idx FROM wallet_addresses "
                        "WHERE coin_type = ? AND is_internal = 1",
                        (int(coin_type),),
                    ).fetchone()
                    if row and row[0] is not None:
                        actual_max_internal = row[0]
                except Exception as e:
                    self.log.debug(f"Error querying wallet_addresses: {e}")

                actual_max_index = max(actual_max_external, actual_max_internal)
                last_index = max(state_last_index, actual_max_index)
                result["last_index"] = last_index

                if last_index != state_last_index:
                    self.log.warning(
                        f"wallet_state index ({state_last_index}) differs from actual "
                        f"max index ({last_index}) for {getCoinName(coin_type)}"
                    )

                if last_index > 0:
                    try:
                        cc = self.coin_clients[coin_type]
                        rpcport = cc.get("rpcport")
                        if rpcport:
                            from basicswap.rpc import make_rpc_func

                            rpcauth = cc.get("rpcauth")
                            rpchost = cc.get("rpchost", "127.0.0.1")
                            wallet_name = cc.get("wallet_name", "wallet.dat")
                            rpc_func = make_rpc_func(rpcport, rpcauth, None, rpchost)
                            wallet_path = f"/wallet/{wallet_name}"
                            keypool_size = last_index + 100
                            try:
                                rpc_func("keypoolrefill", [keypool_size], wallet_path)
                                self.log.info(
                                    f"Expanded {getCoinName(coin_type)} keypool to {keypool_size}"
                                )
                                result["keypool_expanded"] = keypool_size
                            except Exception as e:
                                self.log.debug(f"keypoolrefill failed: {e}")

                            try:
                                try:
                                    rpc_func("rescanblockchain", [], wallet_path)
                                    self.log.info(
                                        f"Triggered blockchain rescan for {getCoinName(coin_type)}"
                                    )
                                    result["rescan_triggered"] = True
                                except Exception as e:
                                    if "pruned" in str(e).lower():
                                        try:
                                            info = rpc_func("getblockchaininfo", [])
                                            pruned_height = info.get("pruneheight", 0)
                                            if pruned_height > 0:
                                                self.log.info(
                                                    f"Node is pruned, rescanning from height {pruned_height}"
                                                )
                                                rpc_func(
                                                    "rescanblockchain",
                                                    [pruned_height],
                                                    wallet_path,
                                                )
                                                result["rescan_triggered"] = True
                                        except Exception as e2:
                                            self.log.debug(
                                                f"Pruned rescan failed: {e2}"
                                            )
                                            result["rescan_triggered"] = False
                                    else:
                                        raise
                            except Exception as e:
                                self.log.debug(f"rescanblockchain failed: {e}")
                                result["rescan_triggered"] = False
                    except Exception as e:
                        self.log.debug(f"Could not sync keypool: {e}")

                result["success"] = True
            finally:
                self.closeDB(cursor, commit=False)

            self._clearCachedAddresses(coin_type)

        except Exception as e:
            result["error"] = str(e)
            self.log.error(f"_syncWalletIndicesToRPC error: {e}")

        return result

    def _syncLiteWalletToRPCOnStartup(self, coin_type: Coins) -> None:
        try:
            cursor = self.openDB()
            try:
                row = cursor.execute(
                    """SELECT COUNT(*) as cnt, MAX(derivation_index) as max_idx,
                              SUM(cached_balance) as total_balance
                       FROM wallet_addresses
                       WHERE coin_type = ? AND cached_balance > 0""",
                    (int(coin_type),),
                ).fetchone()

                if not row or row[0] <= 0:
                    self.log.debug(
                        f"No funded lite wallet addresses for {getCoinName(coin_type)}, skipping electrum connection"
                    )
                    return

                count = row[0]
                _max_idx = row[1] or 0  # noqa: F841
                total_balance = row[2] or 0
                balance_display = total_balance / 1e8
                coin_name = getCoinName(coin_type)

                self.log.info(
                    f"Found {count} funded lite wallet addresses for {coin_name} "
                    f"with balance {balance_display:.8f}. Starting background sweep..."
                )

                if not self._wallet_manager.isInitialized(coin_type):
                    try:
                        self.initializeWalletManager(coin_type)
                    except Exception:
                        self.log.warning(
                            f"Cannot sweep {coin_name} lite wallet: wallet is locked. "
                            f"Unlock wallet via UI to automatically sweep funds."
                        )
                        return

                sweep_thread = threading.Thread(
                    target=self._sweepLiteWalletBackground,
                    args=(coin_type, coin_name),
                    name=f"SweepLiteWallet-{coin_name}",
                    daemon=True,
                )
                sweep_thread.start()
                self.log.info(
                    f"Sweep started in background for {coin_name}. Check logs for progress."
                )

            finally:
                self.closeDB(cursor, commit=False)
        except Exception as e:
            self.log.error(f"_syncLiteWalletToRPCOnStartup error: {e}")

    def _sweepLiteWalletBackground(self, coin_type: Coins, coin_name: str) -> None:
        try:
            result = self._transferLiteWalletBalanceToRPC(coin_type)
            if result:
                if result.get("skipped"):
                    reason = result.get("reason")
                    if reason == "pending_transactions":
                        self.log.warning(
                            f"Sweep skipped for {coin_name}: pending transactions. "
                            f"Wait for confirmations, then restart or lock/unlock wallet."
                        )
                    else:
                        self.log.warning(f"Sweep skipped for {coin_name}: {reason}")
                elif result.get("txid"):
                    pass
                elif result.get("error"):
                    self.log.warning(
                        f"Sweep failed for {coin_name}: {result.get('error')}"
                    )
        except Exception as e:
            self.log.error(f"Background sweep error for {coin_name}: {e}")

    def _transferLiteWalletBalanceToRPC(self, coin_type: Coins) -> dict:
        own_backend = None
        try:
            if self.walletHasActiveSwap(coin_type):
                self.log.warning(
                    f"Skipping transfer: active swap uses {getCoinName(coin_type)}"
                )
                self._pending_sweeps[coin_type] = self.getTime()
                return {"skipped": True, "reason": "active_swap"}

            if not self._wallet_manager.isInitialized(coin_type):
                return None

            coin_name = getCoinName(coin_type)
            cc = self.coin_clients[coin_type]
            ci = cc.get("interface")
            if not ci or not hasattr(ci, "_backend") or ci._backend is None:
                self.log.info(f"[Sweep {coin_name}] Connecting to electrum server...")
                backend = self.createElectrumBackend(coin_type, max_servers=1)
                own_backend = backend
            else:
                backend = ci._backend

            addresses = self._wallet_manager.getAllAddresses(
                coin_type, include_watch_only=False
            )
            self.log.info(
                f"[Sweep {coin_name}] Querying balance for {len(addresses)} lite wallet addresses..."
            )

            confirmed_balance = 0
            unconfirmed_balance = 0

            try:
                detailed_balances = backend.getDetailedBalance(addresses)
                for addr, bal in detailed_balances.items():
                    confirmed_balance += bal.get("confirmed", 0)
                    unconfirmed_balance += bal.get("unconfirmed", 0)
            except Exception as e:
                self.log.warning(
                    f"Skipping transfer: {getCoinName(coin_type)} balance unavailable: {e}"
                )
                self._pending_sweeps[coin_type] = self.getTime()
                return {"skipped": True, "reason": "balance_unavailable"}

            if unconfirmed_balance != 0:
                self.log.warning(
                    f"Skipping transfer: {getCoinName(coin_type)} has unconfirmed balance ({unconfirmed_balance}). "
                    f"Will retry automatically when transactions confirm."
                )
                self._pending_sweeps[coin_type] = self.getTime()
                return {"skipped": True, "reason": "pending_transactions"}

            if confirmed_balance <= 0:
                self.log.debug(
                    f"No lite wallet balance to transfer for {getCoinName(coin_type)}"
                )
                return None

            rpcport = cc.get("rpcport")
            if not rpcport:
                self.log.warning("No RPC port for transfer destination")
                self._pending_sweeps.pop(coin_type, None)
                return {"error": "No RPC port for transfer destination"}

            from basicswap.rpc import make_rpc_func

            rpcauth = cc.get("rpcauth")
            rpchost = cc.get("rpchost", "127.0.0.1")
            wallet_name = cc.get("wallet_name", "wallet.dat")
            rpc_func = make_rpc_func(rpcport, rpcauth, wallet_name, rpchost)

            try:
                rpc_address = rpc_func("getnewaddress", [])
            except Exception as e:
                self.log.error(f"Could not get RPC address: {e}")
                self._queueSweepRetry(coin_type, e)
                return {"error": f"Could not get RPC address: {e}"}

            balance_display = confirmed_balance / 1e8

            self.log.info(
                f"Transferring {balance_display} {getCoinName(coin_type)} from lite wallet to RPC wallet: {rpc_address}"
            )

            try:
                from coincurve import PrivateKey
                from basicswap.contrib.test_framework.messages import (
                    CTransaction,
                    CTxIn,
                    CTxOut,
                    COutPoint,
                )
                from basicswap.util.crypto import hash160
                from basicswap.contrib.test_framework.script import (
                    CScript,
                    SIGHASH_ALL,
                    SegwitV0SignatureHash,
                )

                self.log.info(
                    f"[Sweep {coin_name}] Fetching UTXOs from electrum server..."
                )
                try:
                    utxos = backend.getUnspentOutputs(addresses, min_confirmations=0)
                except Exception as e:
                    self.log.error(f"[Sweep {coin_name}] Error getting UTXOs: {e}")
                    self._queueSweepRetry(coin_type, e)
                    return {"error": f"Error getting UTXOs: {e}"}

                if not utxos:
                    self.log.info(f"[Sweep {coin_name}] No UTXOs found")
                    return None

                total_input = sum(u.get("value", 0) for u in utxos)
                self.log.info(
                    f"[Sweep {coin_name}] Found {len(utxos)} UTXOs totaling {total_input} sats"
                )

                estimated_size = len(utxos) * 150 + 40
                fee_rate = 5
                fee = estimated_size * fee_rate
                send_amount = total_input - fee

                if send_amount <= 546:
                    self.log.info(
                        f"[Sweep {coin_name}] Amount after fees ({send_amount} sats) below dust threshold"
                    )
                    return None

                self.log.info(
                    f"[Sweep {coin_name}] Creating transaction: {len(utxos)} inputs -> {send_amount} sats + {fee} fee"
                )

                tx = CTransaction()
                tx.nVersion = 2

                for u in utxos:
                    txid_bytes = bytes.fromhex(u["txid"])[::-1]
                    outpoint = COutPoint(
                        int.from_bytes(txid_bytes, "little"), u["vout"]
                    )
                    tx.vin.append(CTxIn(outpoint, b"", 0xFFFFFFFF))

                output_script = self.ci(coin_type).getDestForAddress(rpc_address)
                tx.vout.append(CTxOut(send_amount, output_script))

                from basicswap.contrib.test_framework.messages import (
                    CTxInWitness,
                    CScriptWitness,
                )
                from basicswap.contrib.test_framework.script import (
                    OP_DUP,
                    OP_HASH160,
                    OP_EQUALVERIFY,
                    OP_CHECKSIG,
                )

                self.log.info(f"[Sweep {coin_name}] Signing {len(utxos)} inputs...")
                for i, u in enumerate(utxos):
                    addr = u["address"]
                    privkey_bytes = self._wallet_manager.getPrivateKey(coin_type, addr)
                    if privkey_bytes is None:
                        self.log.error(
                            f"[Sweep {coin_name}] No private key for address {addr[:20]}..."
                        )
                        self._pending_sweeps[coin_type] = self.getTime()
                        return {"error": f"No private key for address {addr}"}

                    privkey = PrivateKey(privkey_bytes)
                    pubkey = privkey.public_key.format()
                    pubkey_hash = hash160(pubkey)

                    script_code = CScript(
                        [OP_DUP, OP_HASH160, pubkey_hash, OP_EQUALVERIFY, OP_CHECKSIG]
                    )

                    sighash = SegwitV0SignatureHash(
                        script_code, tx, i, SIGHASH_ALL, u["value"]
                    )

                    signature = privkey.sign(sighash, hasher=None)
                    signature_der = signature + bytes([SIGHASH_ALL])

                    witness = CTxInWitness()
                    witness.scriptWitness = CScriptWitness()
                    witness.scriptWitness.stack = [signature_der, pubkey]
                    tx.wit.vtxinwit.append(witness)

                tx.rehash()
                tx_hex = tx.serialize().hex()

                self.log.info(
                    f"[Sweep {coin_name}] Broadcasting transaction to network..."
                )
                txid_hex = backend.broadcastTransaction(tx_hex)
                if not txid_hex:
                    self._pending_sweeps[coin_type] = self.getTime()
                    return {"error": "Broadcast returned no txid"}
                self._pending_sweeps.pop(coin_type, None)
                self.log.info(
                    f"[Sweep {coin_name}] SUCCESS! Swept {balance_display} {coin_name} to RPC wallet"
                )
                self.log.info(
                    f"[Sweep {coin_name}] TXID: {txid_hex} (1 confirmation required)"
                )

                try:
                    self._clearCachedAddresses(coin_type)
                    self.notify(
                        NT.SWEEP_COMPLETED,
                        {
                            "coin_type": int(coin_type),
                            "coin_name": coin_name,
                            "ticker": chainparams[coin_type]["ticker"],
                            "amount": send_amount / 1e8,
                            "fee": fee / 1e8,
                            "txid": txid_hex,
                            "address": rpc_address,
                        },
                    )
                except Exception as e:
                    self.log.warning(
                        f"[Sweep {coin_name}] Post-sweep update failed: {e}"
                    )

                return {
                    "txid": txid_hex,
                    "amount": send_amount,
                    "fee": fee,
                    "address": rpc_address,
                }

            except Exception as e:
                self.log.error(f"Failed to transfer to RPC wallet: {e}")
                import traceback

                self.log.debug(traceback.format_exc())
                self._queueSweepRetry(coin_type, e)
                return {"error": f"Failed to transfer to RPC wallet: {e}"}

        except Exception as e:
            self.log.error(f"_transferLiteWalletBalanceToRPC error: {e}")
            self._queueSweepRetry(coin_type, e)
            return {"error": str(e)}
        finally:
            if own_backend:
                own_backend.getServer().shutdown()

    def _queueSweepRetry(self, coin_type: Coins, ex) -> None:
        if self.is_transient_error(ex):
            self._pending_sweeps[coin_type] = self.getTime()
        else:
            self._pending_sweeps.pop(coin_type, None)

    def sweepLiteWalletFunds(self, coin_type: Coins) -> dict:
        try:
            coin_name = getCoinName(coin_type)
            self.log.info(f"Manual sweep requested for {coin_name}")

            if coin_type in electrum_coins:
                if not self._wallet_manager.isInitialized(coin_type):
                    try:
                        self.initializeWalletManager(coin_type)
                    except Exception as e:
                        return {
                            "success": False,
                            "error": f"Wallet locked: {e}",
                        }

            result = self._transferLiteWalletBalanceToRPC(coin_type)
            if result is None:
                return {"skipped": True, "reason": "No balance to sweep"}
            if result.get("skipped"):
                return result
            if result.get("txid"):
                return {
                    "success": True,
                    "txid": result["txid"],
                    "amount": result.get("amount", 0) / 1e8,
                    "fee": result.get("fee", 0) / 1e8,
                    "address": result.get("address", ""),
                }
            if result.get("error"):
                return {"success": False, "error": result["error"]}
            return {"skipped": True, "reason": "Unknown result"}
        except Exception as e:
            self.log.error(
                f"sweepLiteWalletFunds error for {getCoinName(coin_type)}: {e}"
            )
            return {"success": False, "error": str(e)}

    def _consolidateLegacyFundsToSegwit(self, coin_type: Coins) -> dict:
        try:
            coin_name = getCoinName(coin_type)
            cc = self.coin_clients[coin_type]
            ci = cc.get("interface")
            if not ci:
                return {"skipped": True, "reason": "No coin interface"}

            try:
                unspent = ci.rpc_wallet("listunspent")
            except Exception as e:
                return {"error": f"Failed to list UTXOs: {e}"}

            bip84_addresses = set()
            wm = ci.getWalletManager()
            if wm:
                try:
                    all_addrs = wm.getAllAddresses(coin_type, include_watch_only=False)
                    bip84_addresses = set(all_addrs)
                except Exception as e:
                    self.log.debug(f"Error getting BIP84 addresses: {e}")

            legacy_utxos = []
            total_legacy_sats = 0

            for u in unspent:
                if "address" not in u or "txid" not in u:
                    continue
                if "vout" not in u and "n" not in u:
                    continue
                addr = u["address"]
                if addr not in bip84_addresses:
                    if "vout" not in u and "n" in u:
                        u["vout"] = u["n"]
                    legacy_utxos.append(u)
                    total_legacy_sats += ci.make_int(u.get("amount", 0))

            if not legacy_utxos:
                return {"skipped": True, "reason": "No legacy funds found"}

            if total_legacy_sats <= 0:
                return {"skipped": True, "reason": "No balance on legacy addresses"}

            est_vsize = len(legacy_utxos) * 150 + 40
            fee_rate, _ = ci.get_fee_rate(ci._conf_target)
            if not isinstance(fee_rate, int):
                fee_rate = ci.make_int(fee_rate, r=1)
            estimated_fee_sats = max(est_vsize, ci.feeForVSize(fee_rate, est_vsize))

            if total_legacy_sats <= estimated_fee_sats * 2:
                return {
                    "skipped": True,
                    "reason": f"Legacy balance ({total_legacy_sats}) too low for fee ({estimated_fee_sats})",
                }

            new_address = None
            if wm:
                try:
                    new_address = wm.getNewAddress(coin_type, internal=False)
                    self.log.info(
                        f"[Consolidate {coin_name}] Using BIP84 address: {new_address}"
                    )
                except Exception as e:
                    self.log.warning(f"Failed to get BIP84 address: {e}")

            if not new_address:
                try:
                    new_address = ci.rpc_wallet(
                        "getnewaddress", ["consolidate", "bech32"]
                    )
                    self.log.warning(
                        f"[Consolidate {coin_name}] Using Core address (not BIP84): {new_address}"
                    )
                except Exception as e:
                    return {"error": f"Failed to get new address: {e}"}

            send_amount_sats = total_legacy_sats - estimated_fee_sats
            send_amount_btc = ci.format_amount(send_amount_sats)

            self.log.info(
                f"[Consolidate {coin_name}] Moving {ci.format_amount(total_legacy_sats)} from "
                f"{len(legacy_utxos)} legacy UTXOs to {new_address}"
            )

            inputs = [{"txid": u["txid"], "vout": u["vout"]} for u in legacy_utxos]

            try:
                raw_tx = ci.rpc_wallet(
                    "createrawtransaction",
                    [inputs, {new_address: float(send_amount_btc)}],
                )
            except Exception as e:
                return {"error": f"Failed to create transaction: {e}"}

            try:
                signed = ci.rpc_wallet("signrawtransactionwithwallet", [raw_tx])
                if not signed.get("complete"):
                    return {"error": "Failed to sign transaction"}
                txid = ci.rpc_wallet("sendrawtransaction", [signed["hex"]])
            except Exception as e:
                return {"error": f"Failed to broadcast transaction: {e}"}

            self.log.info(f"[Consolidate {coin_name}] SUCCESS! TXID: {txid}")

            return {
                "success": True,
                "txid": txid,
                "amount": send_amount_sats / 1e8,
                "fee": estimated_fee_sats / 1e8,
                "address": new_address,
                "num_inputs": len(legacy_utxos),
            }

        except Exception as e:
            self.log.error(f"_consolidateLegacyFundsToSegwit error: {e}")
            import traceback

            self.log.debug(traceback.format_exc())
            return {"error": str(e)}

    def _retryPendingSweeps(self) -> None:
        if not self._pending_sweeps:
            return

        now = self.getTime()
        coins_to_retry = []

        for coin_type, last_attempt in list(self._pending_sweeps.items()):
            if now - last_attempt >= 300:
                coins_to_retry.append(coin_type)

        for coin_type in coins_to_retry:
            if self.coin_clients[coin_type].get("connection_type") != "rpc":
                self._pending_sweeps.pop(coin_type, None)
                continue
            try:
                coin_name = getCoinName(coin_type)
                self.log.info(f"Retrying pending sweep for {coin_name}...")

                result = self._transferLiteWalletBalanceToRPC(coin_type)
                if result:
                    if result.get("skipped") or result.get("error"):
                        self.log.debug(
                            f"Sweep not done for {coin_name}: {result.get('reason') or result.get('error')}"
                        )
                    elif result.get("txid"):
                        self.log.info(
                            f"Pending sweep completed for {coin_name}. TXID: {result.get('txid')}"
                        )
                else:
                    self._pending_sweeps.pop(coin_type, None)
            except Exception as e:
                self.log.error(
                    f"Error retrying sweep for {getCoinName(coin_type)}: {e}"
                )

    def getLiteWalletBalanceInfo(self, coin_type: Coins) -> dict:
        try:
            if not self._wallet_manager:
                return None

            cc = self.coin_clients.get(coin_type)
            if not cc:
                return None

            if cc.get("connection_type") == "electrum":
                return None

            ci = self.ci(coin_type)
            if not hasattr(ci, "_backend") or not ci._backend:
                return None

            backend = ci._backend
            addresses = self._wallet_manager.getAllAddresses(
                coin_type, include_watch_only=False
            )

            if not addresses:
                return None

            confirmed_balance = 0
            unconfirmed_balance = 0

            try:
                detailed_balances = backend.getDetailedBalance(addresses)
                for addr, bal in detailed_balances.items():
                    confirmed_balance += bal.get("confirmed", 0)
                    unconfirmed_balance += bal.get("unconfirmed", 0)
            except Exception as e:
                self.log.debug(f"Error getting lite wallet balance: {e}")
                return None

            total_balance = confirmed_balance + unconfirmed_balance
            if total_balance <= 0:
                return None

            is_pending = coin_type in self._pending_sweeps

            return {
                "confirmed": confirmed_balance / 1e8,
                "unconfirmed": unconfirmed_balance / 1e8,
                "total": total_balance / 1e8,
                "is_pending_sweep": is_pending,
                "address_count": len(addresses),
            }
        except Exception as e:
            self.log.debug(f"getLiteWalletBalanceInfo error: {e}")
            return None

    def getElectrumLegacyFundsInfo(self, coin_type: Coins) -> dict:
        cached = self._cached_electrum_legacy_funds.get(int(coin_type))
        if cached is not None:
            return cached
        return self._computeElectrumLegacyFundsInfo(coin_type)

    def _computeElectrumLegacyFundsInfo(self, coin_type: Coins) -> dict:
        try:
            cc = self.coin_clients.get(coin_type)
            if not cc or cc.get("connection_type") != "electrum":
                return {"has_legacy_funds": False}

            if not self._wallet_manager:
                return {"has_legacy_funds": False}

            ci = self.ci(coin_type)
            hrp = ci.chainparams_network()["hrp"]

            # Legacy addresses only enter the wallet through a full node wallet
            # migration.  Filter before querying, a wallet with none needs no
            # electrum traffic at all.
            addresses = self._wallet_manager.getAllAddresses(coin_type)
            legacy_addresses = [
                addr for addr in addresses if not addr.startswith(hrp + "1")
            ]
            if not legacy_addresses:
                return {"has_legacy_funds": False}

            backend = ci.getBackend()
            if not backend:
                return {"has_legacy_funds": False}

            balances = backend.getBalance(legacy_addresses)
            legacy_balance_sats = sum(v for v in balances.values() if v)

            if legacy_balance_sats > 0:
                return {
                    "has_legacy_funds": True,
                    "legacy_balance_sats": legacy_balance_sats,
                    "legacy_balance": ci.format_amount(legacy_balance_sats),
                    "legacy_address_count": len(legacy_addresses),
                    "coin": ci.ticker_mainnet(),
                }
            return {"has_legacy_funds": False}
        except Exception as e:
            self.log.debug(f"_computeElectrumLegacyFundsInfo error: {e}")
            return {"has_legacy_funds": False}

    def _tryGetFullNodeAddresses(self, coin_type: Coins) -> list:
        addresses = []
        try:
            cc = self.coin_clients[coin_type]

            if cc.get("connection_type") == "electrum":
                return addresses

            rpchost = cc.get("rpchost", "127.0.0.1")
            rpcport = cc.get("rpcport")
            if not rpcport:
                return addresses

            from basicswap.rpc import make_rpc_func

            rpcauth = cc.get("rpcauth")
            wallet_name = cc.get("wallet_name", "wallet.dat")

            rpc_func = make_rpc_func(rpcport, rpcauth, None, rpchost)

            try:
                wallet_path = f"/wallet/{wallet_name}"
                received = rpc_func("listreceivedbyaddress", [0, True], wallet_path)
                for entry in received:
                    if "address" in entry:
                        addresses.append(entry["address"])
            except Exception:
                try:
                    received = rpc_func("listreceivedbyaddress", [0, True])
                    for entry in received:
                        if "address" in entry:
                            addresses.append(entry["address"])
                except Exception:
                    pass

            if addresses:
                self.log.debug(
                    f"Found {len(addresses)} addresses from {Coins(coin_type).name} full node"
                )
        except Exception as e:
            self.log.debug(f"Full node not accessible for {Coins(coin_type).name}: {e}")

        return addresses

    def initializeWalletManager(self, coin_type: Coins) -> bool:
        if coin_type not in electrum_coins:
            return False

        if self._wallet_manager.isInitialized(coin_type):
            return True

        try:
            is_encrypted, is_locked = self.getLockedState()
            if is_locked:
                self.log.debug(
                    f"PART wallet is locked, cannot initialize WalletManager for {Coins(coin_type).name}"
                )
                return False
        except Exception as e:
            self.log.warning(f"Could not check locked state: {e}")
            return False

        try:
            root_key = self.getWalletKey(coin_type, 1)
            self._wallet_manager.initialize(coin_type, root_key)
            self.log.info(f"WalletManager initialized for {Coins(coin_type).name}")
            return True
        except Exception as e:
            self.log.error(
                f"Failed to initialize WalletManager for {Coins(coin_type).name}: {e}"
            )
            if self.debug_logs:
                self.log.error(traceback.format_exc())
            return False

    def getWalletManager(self) -> WalletManager:
        return self._wallet_manager

    def lockWallets(self, coin=None) -> None:
        try:
            self._read_zmq_queue = False
            self.swaps_in_progress.clear()

            for c in self.getListOfWalletCoins():
                if coin and c != coin:
                    continue
                self.ci(c).lockWallet()
                if c == Coins.PART:
                    self._is_locked = True
        finally:
            self._read_zmq_queue = True

    def storeSeedIDForCoin(self, root_key: bytes, coin_type, cursor=None) -> None:
        ci = self.ci(coin_type)
        db_key_coin_name = ci.coin_name().lower()
        seed_id: bytes = ci.getSeedHash(root_key)

        key_str = "main_wallet_seedid_" + db_key_coin_name
        self.setStringKV(key_str, seed_id.hex(), cursor)

        if coin_type == Coins.DCR:
            # TODO: How to force getmasterpubkey to always return the new slip44 (42) key
            key_str = "main_wallet_seedid_alt_" + db_key_coin_name
            legacy_root_hash = ci.getSeedHash(root_key, 20)
            self.setStringKV(key_str, legacy_root_hash.hex(), cursor)

        if coin_type in electrum_coins:
            from basicswap.contrib.test_framework.script import hash160
            from basicswap.util.extkey import ExtKeyPair

            ek = ExtKeyPair()
            ek.set_seed(root_key)
            electrum_seed_id = hash160(ek.encode_p()).hex()

            rpc_seed_id = ci.getAddressHashFromKey(root_key)[::-1].hex()

            if seed_id.hex() == electrum_seed_id:
                alt_seed_id = rpc_seed_id
            else:
                alt_seed_id = electrum_seed_id

            key_str = "main_wallet_seedid_alt_" + db_key_coin_name
            self.setStringKV(key_str, alt_seed_id, cursor)
            self.log.debug(
                f"Stored both seed ID formats for {ci.coin_name()}: primary={seed_id.hex()[:16]}..., alt={alt_seed_id[:16]}..."
            )

    def initialiseWallet(
        self,
        interface_type,
        raise_errors: bool = False,
        restore_time: int = -1,
        verify_seed: bool = True,
    ) -> None:
        if interface_type == Coins.PART:
            return
        ci = self.ci(interface_type)
        db_key_coin_name = ci.coin_name().lower()
        self.log.info(f"Initialising {ci.coin_name()} wallet.")

        if interface_type in self.xmr_based_coins:
            key_view = self.getWalletKey(interface_type, 1, for_ed25519=True)
            key_spend = self.getWalletKey(interface_type, 2, for_ed25519=True)
            ci.initialiseWallet(key_view, key_spend)
            root_address = ci.getAddressFromKeys(key_view, key_spend)

            if ci.getMainWalletAddress() != root_address:
                raise ValueError("Wallet main address mismatch!")

            key_str = "main_wallet_addr_" + db_key_coin_name
            self.setStringKV(key_str, root_address)
            return

        root_key: bytes = self.getWalletKey(interface_type, 1)
        try:
            ci.initialiseWallet(root_key, restore_time)
        except Exception as e:
            # <  0.21: sethdseed cannot set a new HD seed while still in Initial Block Download.
            self.log.error(f"initialiseWallet failed: {e}")
            if raise_errors:
                raise
            if self.debug_logs:
                self.log.error(traceback.format_exc())
            return

        # verify_seed is unset when the wallet is created pre-seeded with no
        # daemon running to verify against, the seed is verified at first
        # startup by checkWalletSeed.
        if verify_seed and ci._connection_type != "electrum":
            expect_seed_id: bytes = ci.getSeedHash(root_key)
            wallet_seed_id = ci.getWalletSeedID()
            if expect_seed_id.hex() != wallet_seed_id:
                raise ValueError("Wallet seed id mismatch!")

        try:
            cursor = self.openDB()
            self.storeSeedIDForCoin(root_key, interface_type, cursor)

            # Clear any saved addresses
            self.clearStringKV("receive_addr_" + db_key_coin_name, cursor)
            self.clearStringKV("stealth_addr_" + db_key_coin_name, cursor)

            coin_id = int(interface_type)
            info_type = 1  # wallet
            query_str = "DELETE FROM wallets WHERE coin_id = ? AND balance_type = ?"
            cursor.execute(query_str, (coin_id, info_type))
        finally:
            self.closeDB(cursor)

    def updateIdentityBidState(self, cursor, bid) -> None:
        offer = self.getOffer(bid.offer_id, cursor)
        addresses_to_update = [offer.addr_from, bid.bid_addr]
        for addr in addresses_to_update:
            identity_stats = self.queryOne(KnownIdentity, cursor, {"address": addr})
            if not identity_stats:
                identity_stats = KnownIdentity(
                    active_ind=1, address=addr, created_at=self.getTime()
                )
            is_offer_creator = addr == offer.addr_from
            if bid.state == BidStates.SWAP_COMPLETED:
                if is_offer_creator:
                    old_value = zeroIfNone(identity_stats.num_recv_bids_successful)
                    identity_stats.num_recv_bids_successful = old_value + 1
                else:
                    old_value = zeroIfNone(identity_stats.num_sent_bids_successful)
                    identity_stats.num_sent_bids_successful = old_value + 1
            elif bid.state in failed_swap_states:
                if not is_offer_creator:
                    old_value = zeroIfNone(identity_stats.num_sent_bids_failed)
                    identity_stats.num_sent_bids_failed = old_value + 1
                # An unpaid earnest burn is the bidder's failure, not the offerer's
                elif bid.state != BidStates.XMR_SWAP_FAILED_EARNEST_BURN_UNPAID:
                    old_value = zeroIfNone(identity_stats.num_recv_bids_failed)
                    identity_stats.num_recv_bids_failed = old_value + 1
            elif bid.state == BidStates.BID_REJECTED:
                if is_offer_creator:
                    old_value = zeroIfNone(identity_stats.num_recv_bids_rejected)
                    identity_stats.num_recv_bids_rejected = old_value + 1
                else:
                    old_value = zeroIfNone(identity_stats.num_sent_bids_rejected)
                    identity_stats.num_sent_bids_rejected = old_value + 1
            completed: bool = bid.state == BidStates.SWAP_COMPLETED
            if not is_offer_creator and (completed or bid.state in failed_swap_states):
                value = earnest_burn.swapUsdValue(self, offer, bid)
                if value is not None:
                    earnest_burn.updateReputation(
                        identity_stats,
                        value,
                        completed,
                        earnest_burn.failureWeight(bid.state),
                    )
            self.add(identity_stats, cursor, upsert=True)

    def getPreFundedTx(
        self, linked_type: int, linked_id: bytes, tx_type: int, cursor=None
    ) -> bytes | None:
        try:
            use_cursor = self.openDB(cursor)
            tx = self.queryOne(
                PrefundedTx,
                use_cursor,
                {
                    "linked_type": linked_type,
                    "linked_id": linked_id,
                    "tx_type": tx_type,
                    "used_by": None,
                },
            )
            if tx is None:
                return None
            tx.used_by = linked_id
            self.add(tx, use_cursor, upsert=True)
            return tx.tx_data
        finally:
            if cursor is None:
                self.closeDB(use_cursor)

    def activateBid(self, cursor, bid) -> None:
        if bid.bid_id in self.swaps_in_progress:
            self.log.debug(f"Bid {self.log.id(bid.bid_id)} is already in progress")

        self.log.debug(f"Loading active bid {self.log.id(bid.bid_id)}")

        offer = self.getOffer(bid.offer_id, cursor=cursor)
        if not offer:
            raise ValueError("Offer not found")

        recv_addr: str = bid.bid_addr if bid.was_sent else offer.addr_from
        if cursor.execute(
            "SELECT 1 FROM smsgaddresses WHERE addr = :addr AND active_ind = 0",
            {"addr": recv_addr},
        ).fetchone():
            try:
                self.editSMSGAddress(recv_addr, 1, cursor=cursor)
            except Exception as e:
                self.log.warning(
                    f"Receive address not re-enabled for bid {self.log.id(bid.bid_id)}: {e}"
                )
        self.loadBidTxns(bid, cursor)

        coin_from = Coins(offer.coin_from)
        coin_to = Coins(offer.coin_to)

        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        ci_to = self.ci(offer.coin_from if reverse_bid else offer.coin_to)

        if offer.swap_type == SwapTypes.EVM_XMR_SWAP:
            self.swaps_in_progress[bid.bid_id] = (bid, offer)
            self.relockRecordedBLockTx(
                self.ci(evm_xmr_swap_1.xmrCoin(self, offer.coin_from, offer.coin_to)),
                bid.bid_id,
                cursor,
            )
        elif offer.swap_type == SwapTypes.XMR_SWAP:
            xmr_swap = self.queryOne(XmrSwap, cursor, {"bid_id": bid.bid_id})
            self.watchXmrSwap(bid, offer, xmr_swap, cursor)
            self.relockRecordedBLockTx(ci_to, bid.bid_id, cursor)
            if (
                ci_to.watch_blocks_for_scripts()
                and bid.xmr_a_lock_tx
                and bid.xmr_a_lock_tx.chain_height
            ):
                if not bid.xmr_b_lock_tx or not bid.xmr_b_lock_tx.txid:
                    dest_script = ci_to.getPkDest(xmr_swap.pkbs)
                    self.setLastHeightCheckedStart(
                        ci_to.coin_type(), bid.chain_b_height_start, cursor
                    )
                    self.addWatchedScript(
                        ci_to.coin_type(),
                        bid.bid_id,
                        dest_script,
                        TxTypes.XMR_SWAP_B_LOCK,
                    )
        else:
            self.swaps_in_progress[bid.bid_id] = (bid, offer)

            if bid.initiate_tx and bid.initiate_tx.txid:
                self.addWatchedOutput(
                    coin_from,
                    bid.bid_id,
                    bid.initiate_tx.txid.hex(),
                    bid.initiate_tx.vout,
                    BidStates.SWAP_INITIATED,
                )
            if bid.participate_tx and bid.participate_tx.txid:
                self.addWatchedOutput(
                    coin_to,
                    bid.bid_id,
                    bid.participate_tx.txid.hex(),
                    bid.participate_tx.vout,
                    BidStates.SWAP_PARTICIPATING,
                )

            if (
                ci_to.watch_blocks_for_scripts()
                and bid.participate_tx
                and bid.participate_tx.txid is None
            ):
                self.setLastHeightCheckedStart(
                    coin_to, bid.chain_b_height_start, cursor
                )
                self.addWatchedScript(
                    coin_to,
                    bid.bid_id,
                    ci_to.getScriptDest(bid.participate_tx.script),
                    TxTypes.PTX,
                )

            if self.coin_clients[coin_from]["last_height_checked"] < 1:
                if bid.initiate_tx and bid.initiate_tx.chain_height:
                    self.setLastHeightCheckedStart(
                        coin_from, bid.initiate_tx.chain_height, cursor
                    )
            if self.coin_clients[coin_to]["last_height_checked"] < 1:
                if bid.participate_tx and bid.participate_tx.chain_height:
                    self.setLastHeightCheckedStart(
                        coin_to, bid.participate_tx.chain_height, cursor
                    )

        # TODO process addresspool if bid has previously been abandoned

    def unlockPlanReservedOutputs(self, bid_id: bytes, coin_type, cursor) -> None:
        """Release the outputs a plan or a funds proof reserved for one leg. The
        other unlock paths work from a transaction, and a leg whose bid was never
        accepted has not built one."""
        key: str = f"bid_prevouts:{bid_id.hex()}"
        raw_prevouts = self.getStringKV(key, cursor)
        if not raw_prevouts:
            return
        ci = self.ci(coin_type)
        for prevout in json.loads(raw_prevouts):
            try:
                ci.unlockPrevout(prevout, cursor=cursor)
            except Exception as e:
                self.log.warning(f"Plan reserved output unlock failed {e}")
        self.clearStringKV(key, cursor)

    def heldPrevouts(self, cursor) -> list:
        """Every output reserved for a leg, by a plan or a funds proof."""
        rows = cursor.execute(
            "SELECT value FROM kv_string WHERE key LIKE 'bid_prevouts:%'"
        ).fetchall()
        return [prevout for (value,) in rows for prevout in json.loads(value)]

    def makeBidFundsProof(
        self, offer, xmr_offer, msg, extra_options: dict, cursor
    ) -> bytes:
        """A plan leg proves the outputs the plan reserved to fund its lock."""
        ci = self.ci(offer.coin_to)
        ci.releaseUnheldOutputs(self.heldPrevouts(cursor))
        only = None
        if "reserved_prevouts" in extra_options:
            only = {
                (bytes.fromhex(p["txid"]), p["vout"])
                for p in extra_options["reserved_prevouts"]
            }
        return funds_proof.makeFundsProof(
            ci,
            msg,
            ci.feeForVSize(xmr_offer.b_fee_rate, ci.est_lock_tx_vsize()),
            ci.lockedOutpoints(),
            only,
        )

    def holdFundsProofOutputs(self, bid, offer, cursor) -> None:
        prevouts: list = self.ci(offer.coin_to).holdOwnershipProofOutputs(
            bid.funds_proof, bid.bid_id, cursor
        )
        self.setStringKV(
            f"bid_prevouts:{bid.bid_id.hex()}", json.dumps(prevouts), cursor
        )

    def heldLockPrevouts(self, bids_offers, cursor) -> list | None:
        """The held outputs that fund these bids' lock, unless one has none."""
        prevouts: list = []
        for bid, offer in bids_offers:
            raw = (
                self.getStringKV(f"bid_prevouts:{bid.bid_id.hex()}", cursor)
                if offer.funds_proof
                else None
            )
            if not raw:
                return None
            prevouts += json.loads(raw)
        return prevouts

    def unlockPrefundedTxInputs(self, bid_id: bytes, coin_to, cursor) -> None:
        for tx_type, type_str in (
            (TxTypes.ITX_PRE_FUNDED, "ITx"),
            (TxTypes.PTX_PRE_FUNDED, "PTx"),
        ):
            prefunded_tx = self.getPreFundedTx(
                Concepts.BID, bid_id, tx_type, cursor=cursor
            )
            if prefunded_tx is None:
                continue
            try:
                ci = self.ci(coin_to)
                ci.unlockInputs(prefunded_tx, cursor=cursor)
                if ci.useBackend():
                    ci.releaseChangeAddresses(ci.loadTx(prefunded_tx), cursor)
            except Exception as e:
                self.log.warning(f"Prefunded {type_str} unlockInputs failed {e}")

    def deactivateBid(self, cursor, offer, bid) -> None:
        # Remove from in progress
        self.log.debug(f"Removing bid from in-progress: {self.log.id(bid.bid_id)}")
        self.swaps_in_progress.pop(bid.bid_id, None)

        bid.in_progress = 0
        if cursor is None:
            self.saveBid(bid.bid_id, bid)

        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        ci_from = self.ci(offer.coin_to if reverse_bid else offer.coin_from)
        self._unlockMercyPrevout(ci_from, bid, cursor)

        # Remove any watched outputs
        self.removeWatchedOutput(Coins(offer.coin_from), bid.bid_id, None)
        self.removeWatchedOutput(Coins(offer.coin_to), bid.bid_id, None)

        self.removeWatchedScript(Coins(offer.coin_from), bid.bid_id, None)
        self.removeWatchedScript(Coins(offer.coin_to), bid.bid_id, None)

        if bid.state in (BidStates.BID_ABANDONED, BidStates.SWAP_COMPLETED):
            # Return unused addrs to pool
            itx_state = bid.getITxState()
            ptx_state = bid.getPTxState()
            if itx_state is not None and itx_state != TxStates.TX_REDEEMED:
                self.returnAddressToPool(bid.bid_id, TxTypes.ITX_REDEEM)
            if itx_state is not None and itx_state != TxStates.TX_REFUNDED:
                self.returnAddressToPool(bid.bid_id, TxTypes.ITX_REFUND)
            if ptx_state is not None and ptx_state != TxStates.TX_REDEEMED:
                self.returnAddressToPool(bid.bid_id, TxTypes.PTX_REDEEM)
            if ptx_state is not None and ptx_state != TxStates.TX_REFUNDED:
                self.returnAddressToPool(bid.bid_id, TxTypes.PTX_REFUND)

        try:
            use_cursor = self.openDB(cursor)

            # Remove any delayed events
            query: str = "DELETE FROM actions WHERE linked_id = :bid_id "
            if self.debug:
                query = "UPDATE actions SET active_ind = 2 WHERE linked_id = :bid_id "
            use_cursor.execute(query, {"bid_id": bid.bid_id})

            for coin_type in (Coins(offer.coin_from), Coins(offer.coin_to)):
                try:
                    ci = self.ci(coin_type)
                    wm = (
                        ci.getWalletManager()
                        if hasattr(ci, "getWalletManager")
                        else None
                    )
                    if wm:
                        unlocked = wm.unlockUTXOsForBid(
                            coin_type, bid.bid_id, cursor=use_cursor
                        )
                        if unlocked > 0:
                            self.log.debug(
                                f"Unlocked {unlocked} electrum UTXOs for {coin_type.name} on bid deactivation"
                            )
                except Exception as e:
                    self.log.debug(
                        f"Failed to unlock electrum UTXOs for {coin_type}: {e}"
                    )

            reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
            # Unlock locked inputs (TODO)
            if offer.swap_type == SwapTypes.XMR_SWAP:
                ci_leader = self.ci(offer.coin_to if reverse_bid else offer.coin_from)
                we_are_leader: bool = bid.was_sent if reverse_bid else bid.was_received
                rows = use_cursor.execute(
                    "SELECT a_lock_tx FROM xmr_swaps WHERE bid_id = :bid_id",
                    {"bid_id": bid.bid_id},
                ).fetchall()
                if we_are_leader and len(rows) > 0:
                    xmr_swap_a_lock_tx = rows[0][0]
                    try:
                        ci_leader.unlockInputs(xmr_swap_a_lock_tx, cursor=use_cursor)
                    except Exception as e:
                        self.log.warning(f"unlockInputs failed {e}")
                burn_tx = bid.txns.get(TxTypes.EARNEST_BURN)
                if (
                    bid.was_sent
                    and burn_tx is not None
                    and burn_tx.tx_data is not None
                    and burn_tx.state == TxStates.TX_NONE
                ):
                    try:
                        self.ci(Coins.PART).unlockInputs(
                            burn_tx.tx_data, cursor=use_cursor
                        )
                    except Exception as e:
                        self.log.warning(f"unlockInputs failed {e}")

                # Check prefunded txns
                # The prefunded itx should already be unlocked above (a_lock_tx), repeat to catch edge cases
                self.unlockPrefundedTxInputs(bid.bid_id, offer.coin_to, use_cursor)
                self.unlockPlanReservedOutputs(bid.bid_id, offer.coin_to, use_cursor)
                self.returnUnpaidXmrSwapAddresses(
                    bid.bid_id, bid.state == BidStates.SWAP_COMPLETED, use_cursor
                )
            elif SwapTypes.SELLER_FIRST:
                pass  # No prevouts are locked

            # Update identity stats
            if bid.state == BidStates.SWAP_COMPLETED or bid.state in failed_swap_states:
                self.updateIdentityBidState(use_cursor, bid)

        finally:
            if cursor is None:
                self.closeDB(use_cursor)

    def loadFromDB(self) -> None:
        if self.isSystemUnlocked() is False:
            self.log.info("Not loading from db.  System is locked.")
            return
        self.log.info("Loading data from db")
        self.swaps_in_progress.clear()
        self._activate_retry.clear()
        self._activate_failed.clear()
        bid_cursor = None
        try:
            cursor = self.openDB()
            bridged_bid_ids = set()
            if cursor.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'glue_swap_bridges'"
            ).fetchone():
                bridged_bid_ids = {
                    bytes(row[0])
                    for row in cursor.execute(
                        "SELECT bid_id FROM glue_swap_bridges"
                    ).fetchall()
                }
            bid_cursor = self.getNewDBCursor()
            for bid in self.query(Bid, bid_cursor):
                if bid.bid_id in bridged_bid_ids:
                    self.log.debug(
                        f"Not activating bridged bid {self.log.id(bid.bid_id)}"
                    )
                    continue
                activate_bid = bid.in_progress == 1 or (
                    bid.state
                    and bid.state > BidStates.BID_RECEIVED
                    and bid.state < BidStates.SWAP_COMPLETED
                )
                if activate_bid:
                    self.activateBidOrRetry(cursor, bid)
            self.buildNotificationsCache(cursor)
        finally:
            self.closeDBCursor(bid_cursor)
            self.closeDB(cursor)

    def activateBidOrRetry(self, cursor, bid) -> None:
        try:
            self.activateBid(cursor, bid)
            self._activate_retry.discard(bid.bid_id)
            self._activate_failed.discard(bid.bid_id)
        except Exception as ex:
            # The bid and its queued actions stay as they are until it activates
            self.swaps_in_progress.pop(bid.bid_id, None)
            if self.isBidTransientError(bid.bid_id, ex, cursor):
                self._activate_retry.add(bid.bid_id)
                self.log.warning(
                    f"Activating bid {self.log.id(bid.bid_id)} failed, will retry: {ex}"
                )
                return
            self._activate_retry.discard(bid.bid_id)
            self._activate_failed.add(bid.bid_id)
            self.logException(f"Failed to activate bid! Error: {ex}")
            self.logEvent(
                Concepts.BID,
                bid.bid_id,
                EventLogTypes.ERROR,
                f"Failed to activate: {ex}",
                cursor,
            )

    def retryBidActivation(self) -> None:
        try:
            cursor = self.openDB()
            for bid_id in list(self._activate_retry):
                bid = self.queryOne(Bid, cursor, {"bid_id": bid_id})
                if bid is None:
                    self._activate_retry.discard(bid_id)
                    continue
                self.activateBidOrRetry(cursor, bid)
        finally:
            self.closeDB(cursor)

    def getActiveBidMsgValidTime(self) -> int:
        return self.SMSG_SECONDS_IN_HOUR * 48

    def getAcceptBidMsgValidTime(self, bid) -> int:
        now: int = self.getTime()
        smsg_max_valid = self.SMSG_SECONDS_IN_HOUR * 48
        smsg_min_valid = self.SMSG_SECONDS_IN_HOUR * 1
        bid_valid = (bid.expire_at - now) + 10 * 60  # Add 10 minute buffer
        return max(smsg_min_valid, min(smsg_max_valid, bid_valid))

    def is_reverse_ads_bid(self, coin_from, coin_to) -> bool:
        # EVM coins only swap via EVM_XMR_SWAP, which has no reverse form
        if coin_from in self.evm_contract_coins or coin_to in self.evm_contract_coins:
            return False
        return coin_from in self.scriptless_coins + self.coins_without_segwit

    def is_coin_from_b_lock(self, coin_from, coin_to) -> bool:
        # The XMR side of an EVM swap, like a reverse bid's, is a coin B lock
        return (
            self.is_reverse_ads_bid(coin_from, coin_to)
            or coin_to in self.evm_contract_coins
        )

    def validateSwapType(self, coin_from, coin_to, swap_type):

        for coin in (coin_from, coin_to):
            if coin in self.balance_only_coins:
                raise ValueError(f"Invalid coin: {coin.name}")

        # EVM contract-escrow coins are only swappable via EVM_XMR_SWAP.
        if swap_type != SwapTypes.EVM_XMR_SWAP:
            for coin in (coin_from, coin_to):
                if coin in self.evm_contract_coins:
                    raise ValueError(
                        f"Coin {coin.name} requires the EVM_XMR_SWAP swap type"
                    )

        if swap_type == SwapTypes.EVM_XMR_SWAP:
            coins = {coin_from, coin_to}
            if not (len(coins) == 2 and len(coins & set(self.evm_contract_coins)) == 1):
                raise ValueError(
                    f"Invalid swap type for: {coin_from.name} -> {coin_to.name}"
                )
            return

        if swap_type == SwapTypes.XMR_SWAP:
            reverse_bid: bool = self.is_reverse_ads_bid(coin_from, coin_to)
            itx_coin = coin_to if reverse_bid else coin_from
            ptx_coin = coin_from if reverse_bid else coin_to
            if itx_coin in self.coins_without_segwit + self.scriptless_coins:
                if ptx_coin in self.coins_without_segwit + self.scriptless_coins:
                    raise ValueError(
                        f"{coin_from.name} -> {coin_to.name} is not currently supported"
                    )
                raise ValueError(
                    f"Invalid swap type for: {coin_from.name} -> {coin_to.name}"
                )
        else:
            if (
                coin_from in self.adaptor_swap_only_coins
                or coin_to in self.adaptor_swap_only_coins
            ):
                raise ValueError(
                    f"Invalid swap type for: {coin_from.name} -> {coin_to.name}"
                )
            strict_swap_type: bool = self.settings.get(
                "strict_swap_type", False if self.chain == "regtest" else True
            )
            if strict_swap_type and (
                coin_from not in self.coins_without_segwit
                or coin_to not in self.coins_without_segwit
            ):
                raise ValueError(
                    f"Coin pair should use adaptor sig swap type: {coin_from.name} -> {coin_to.name}"
                )

    def _process_notification_safe(self, event_type, event_data) -> None:
        try:
            show_event = event_type not in self._disabled_notification_types
            if event_type == NT.OFFER_RECEIVED:
                offer_id: bytes = bytes.fromhex(event_data["offer_id"])
                self.log.debug(f"Received new offer {self.log.id(offer_id)}")
                if self.ws_server and show_event:
                    event_data["event"] = "new_offer"
                    self.ws_server.send_message_to_all(json.dumps(event_data))
            elif event_type == NT.BID_RECEIVED:
                offer_id: bytes = bytes.fromhex(event_data["offer_id"])
                offer_type: str = event_data["type"]
                bid_id: bytes = bytes.fromhex(event_data["bid_id"])
                self.log.info(
                    f"Received valid bid {self.log.id(bid_id)} for {offer_type} offer {self.log.id(offer_id)}"
                )
                if self.ws_server and show_event:
                    event_data["event"] = "new_bid"
                    self.ws_server.send_message_to_all(json.dumps(event_data))
            elif event_type == NT.BID_ACCEPTED:
                bid_id: bytes = bytes.fromhex(event_data["bid_id"])
                self.log.info(f"Received valid bid accept for {self.log.id(bid_id)}")
                if self.ws_server and show_event:
                    event_data["event"] = "bid_accepted"
                    self.ws_server.send_message_to_all(json.dumps(event_data))
            elif event_type == NT.SWAP_COMPLETED:
                bid_id: bytes = bytes.fromhex(event_data["bid_id"])
                self.log.info(f"Swap completed for bid {self.log.id(bid_id)}")
                event_data["event"] = "swap_completed"

                self.completeOfferTrackingForBid(bid_id)

                if self.ws_server and show_event:
                    self.ws_server.send_message_to_all(json.dumps(event_data))
            elif event_type == NT.UPDATE_AVAILABLE:
                self.log.info(
                    f"Update available: v{event_data.get('latest_version', 'unknown')}"
                )
                if self.ws_server and show_event:
                    event_data["event"] = "update_available"
                    self.ws_server.send_message_to_all(json.dumps(event_data))
            elif event_type == NT.SWEEP_COMPLETED:
                coin_name = event_data.get("coin_name", "Unknown")
                amount = event_data.get("amount", 0)
                self.log.info(
                    f"Sweep completed: {amount} {coin_name} swept to RPC wallet"
                )
                if self.ws_server and show_event:
                    event_data["event"] = "sweep_completed"
                    self.ws_server.send_message_to_all(json.dumps(event_data))
            else:
                self.log.warning(f"Unknown notification {event_type}")

            now: int = self.getTime()
            use_cursor = self.openDB(None)
            try:
                self.add(
                    Notification(
                        active_ind=1,
                        created_at=now,
                        event_type=int(event_type),
                        event_data=bytes(json.dumps(event_data), "UTF-8"),
                    ),
                    use_cursor,
                )

                use_cursor.execute(
                    "DELETE FROM notifications WHERE record_id NOT IN (SELECT record_id FROM notifications WHERE active_ind=1 ORDER BY created_at ASC LIMIT ?)",
                    (self._keep_notifications,),
                )

                if show_event:
                    self._notifications_cache[now] = (event_type, event_data)
                while len(self._notifications_cache) > self._show_notifications:
                    # dicts preserve insertion order in Python 3.7+
                    self._notifications_cache.pop(next(iter(self._notifications_cache)))

            finally:
                self.closeDB(use_cursor)

        except Exception as ex:
            self.log.error(
                f"Notification processing failed for event_type {event_type}: {ex}"
            )

    def notify(self, event_type, event_data, cursor=None) -> None:
        """Submit notification for processing in isolated thread."""
        try:
            self.thread_pool.submit(
                self._process_notification_safe, event_type, event_data
            )
        except Exception as ex:
            self.log.error(f"Failed to submit notification to thread pool: {ex}")
            try:
                self._process_notification_safe(event_type, event_data)
            except Exception as ex2:
                self.log.error(f"Notification fallback also failed: {ex2}")

    def buildNotificationsCache(self, cursor):
        self._notifications_cache.clear()
        q = cursor.execute(
            "SELECT created_at, event_type, event_data FROM notifications WHERE active_ind = 1 ORDER BY created_at ASC LIMIT ?",
            (self._keep_notifications,),
        )
        for entry in q:
            self._notifications_cache[entry[0]] = (
                entry[1],
                json.loads(entry[2].decode("UTF-8")),
            )

    def getNotifications(self):
        rv = []
        for k, v in self._notifications_cache.items():
            rv.append(
                (time.strftime("%d-%m-%y %H:%M:%S", time.localtime(k)), int(v[0]), v[1])
            )
        return rv

    def setIdentityData(self, filters, data):
        address = filters["address"]
        ci = self.ci(Coins.PART)
        ensure(ci.isValidAddress(address), "Invalid identity address")

        try:
            now: int = self.getTime()
            cursor = self.openDB()
            q = cursor.execute(
                "SELECT COUNT(*) FROM knownidentities WHERE address = :address",
                {"address": address},
            ).fetchone()
            if q[0] < 1:
                cursor.execute(
                    "INSERT INTO knownidentities (active_ind, address, created_at) VALUES (1, :address, :now)",
                    {"address": address, "now": now},
                )

            if "label" in data:
                cursor.execute(
                    "UPDATE knownidentities SET label = :label WHERE address = :address",
                    {"address": address, "label": data["label"]},
                )

            if "automation_override" in data:
                new_value: int = 0
                data_value = data["automation_override"]
                if isinstance(data_value, int):
                    new_value = data_value
                elif isinstance(data_value, str):
                    if data_value.isdigit():
                        new_value = int(data_value)
                    elif data_value == "default":
                        new_value = 0
                    elif data_value == "always_accept":
                        new_value = int(AutomationOverrideOptions.ALWAYS_ACCEPT)
                    elif data_value == "never_accept":
                        new_value = int(AutomationOverrideOptions.NEVER_ACCEPT)
                    else:
                        raise ValueError("Unknown automation_override value")
                else:
                    raise ValueError("Unknown automation_override type")

                cursor.execute(
                    "UPDATE knownidentities SET automation_override = :new_value WHERE address = :address",
                    {"address": address, "new_value": new_value},
                )

            if "visibility_override" in data:
                new_value: int = 0
                data_value = data["visibility_override"]
                if isinstance(data_value, int):
                    new_value = data_value
                elif isinstance(data_value, str):
                    if data_value.isdigit():
                        new_value = int(data_value)
                    elif data_value == "default":
                        new_value = 0
                    elif data_value == "hide":
                        new_value = int(VisibilityOverrideOptions.HIDE)
                    elif data_value == "block":
                        new_value = int(VisibilityOverrideOptions.BLOCK)
                    else:
                        raise ValueError("Unknown visibility_override value")
                else:
                    raise ValueError("Unknown visibility_override type")

                cursor.execute(
                    "UPDATE knownidentities SET visibility_override = :new_value WHERE address = :address",
                    {"address": address, "new_value": new_value},
                )

            if "note" in data:
                cursor.execute(
                    "UPDATE knownidentities SET note = :note WHERE address = :address",
                    {"address": address, "note": data["note"]},
                )

        finally:
            self.closeDB(cursor)

    def listIdentities(self, filters={}):
        try:
            cursor = self.openDB()

            query_str: str = (
                "SELECT address, label, num_sent_bids_successful, num_recv_bids_successful, "
                + "       num_sent_bids_rejected, num_recv_bids_rejected, num_sent_bids_failed, num_recv_bids_failed, "
                + "       automation_override, visibility_override, note "
                + " FROM knownidentities "
                + " WHERE active_ind = 1 "
            )
            query_data: dict = {}

            address: str = filters.get("address", None)
            if address is not None:
                query_str += " AND address = :address "
                query_data["address"] = address

            own = filters.get("own", None)
            if own is not None:
                own_query, own_data = ownSMSGAddressesQuery()
                query_str += f" AND address {'' if own else 'NOT '}IN ({own_query}) "
                query_data.update(own_data)

            # A maker received our bids, a taker sent us theirs
            side = {"maker": "recv", "taker": "sent"}.get(filters.get("role"))
            if side is not None:
                query_str += (
                    f" AND COALESCE(num_{side}_bids_successful, 0)"
                    + f" + COALESCE(num_{side}_bids_failed, 0) > 0 "
                )

            if filters.get("sort_by") == "num_successful":
                if side is None:
                    successful = "COALESCE(num_sent_bids_successful, 0) + COALESCE(num_recv_bids_successful, 0)"
                    failed = "COALESCE(num_sent_bids_failed, 0) + COALESCE(num_recv_bids_failed, 0)"
                else:
                    successful = f"COALESCE(num_{side}_bids_successful, 0)"
                    failed = f"COALESCE(num_{side}_bids_failed, 0)"
                query_str += (
                    f" ORDER BY {successful} DESC, {failed} ASC, created_at DESC"
                )
            else:
                query_str += getOrderByStr(filters)

            limit = filters.get("limit", None)
            if limit is not None:
                query_str += " LIMIT :limit"
                query_data["limit"] = limit
            offset = filters.get("offset", None)
            if offset is not None:
                query_str += " OFFSET :offset"
                query_data["offset"] = offset

            q = cursor.execute(query_str, query_data)
            rv = []
            for row in q:
                identity = {
                    "address": row[0] if row[0] is not None else "",
                    "label": row[1] if row[1] is not None else "",
                    "num_sent_bids_successful": zeroIfNone(row[2]),
                    "num_recv_bids_successful": zeroIfNone(row[3]),
                    "num_sent_bids_rejected": zeroIfNone(row[4]),
                    "num_recv_bids_rejected": zeroIfNone(row[5]),
                    "num_sent_bids_failed": zeroIfNone(row[6]),
                    "num_recv_bids_failed": zeroIfNone(row[7]),
                    "automation_override": zeroIfNone(row[8]),
                    "visibility_override": zeroIfNone(row[9]),
                    "note": row[10],
                }
                rv.append(identity)
            return rv
        finally:
            self.closeDB(cursor, commit=False)

    def vacuumDB(self):
        try:
            cursor = self.openDB()
            return cursor.execute("VACUUM")
        finally:
            self.closeDB(cursor)

    def validateOfferAmounts(
        self, coin_from, coin_to, amount: int, amount_to: int, min_bid_amount: int
    ) -> None:
        ci_from = self.ci(coin_from)
        ci_to = self.ci(coin_to)
        ensure(amount >= min_bid_amount, "amount < min_bid_amount")
        ensure(amount >= ci_from.min_amount(), "From amount below min value for chain")
        ensure(amount <= ci_from.max_amount(), "From amount above max value for chain")

        ensure(amount_to >= ci_to.min_amount(), "To amount below min value for chain")
        ensure(amount_to <= ci_to.max_amount(), "To amount above max value for chain")

    def validateOfferLockValue(
        self, swap_type, coin_from, coin_to, lock_type, lock_value: int
    ) -> None:
        if swap_type == SwapTypes.EVM_XMR_SWAP:
            ensure(
                lock_type == TxLockTypes.SEQUENCE_LOCK_TIME
                and lock_value >= self.min_sequence_lock_seconds
                and lock_value <= self.max_sequence_lock_seconds,
                "Invalid lock_value time",
            )
            # Leave the XMR side time to lock before the EVM side gives up
            min_lock: int = max(
                evm_xmr_swap_1.MIN_LOCK_SECONDS,
                evm_xmr_swap_1.xmrLockMinMargin(
                    self, self.ci(evm_xmr_swap_1.xmrCoin(self, coin_from, coin_to))
                )
                + self._sc_lock_release_min_margin,
            )
            ensure(
                lock_value >= min_lock,
                f"lock_value too short for an EVM swap, minimum {min_lock}s",
            )
            return

        coin_from_has_csv = self.coin_clients[coin_from]["use_csv"]
        coin_to_has_csv = self.coin_clients[coin_to]["use_csv"]

        if lock_type == TxLockTypes.SEQUENCE_LOCK_TIME:
            ensure(
                lock_value >= self.min_sequence_lock_seconds
                and lock_value <= self.max_sequence_lock_seconds,
                "Invalid lock_value time",
            )
            if swap_type == SwapTypes.XMR_SWAP:
                reverse_bid: bool = self.is_reverse_ads_bid(coin_from, coin_to)
                itx_coin_has_csv = coin_to_has_csv if reverse_bid else coin_from_has_csv
                ensure(itx_coin_has_csv, "ITX coin needs CSV activated")
                min_lock: int = self.getAdaptorSigMinLock(coin_from, coin_to)
                ensure(
                    lock_value >= min_lock,
                    f"lock_value too short to lock both coins, minimum {min_lock}s",
                )
            else:
                ensure(
                    coin_from_has_csv and coin_to_has_csv,
                    "Both coins need CSV activated",
                )
        elif lock_type == TxLockTypes.SEQUENCE_LOCK_BLOCKS:
            ensure(self.chain == "regtest", "SEQUENCE_LOCK_BLOCKS is for testing only")
            ensure(lock_value >= 5 and lock_value <= 1000, "Invalid lock_value blocks")
            if swap_type == SwapTypes.XMR_SWAP:
                reverse_bid: bool = self.is_reverse_ads_bid(coin_from, coin_to)
                itx_coin_has_csv = coin_to_has_csv if reverse_bid else coin_from_has_csv
                ensure(itx_coin_has_csv, "ITX coin needs CSV activated")
            else:
                ensure(
                    coin_from_has_csv and coin_to_has_csv,
                    "Both coins need CSV activated",
                )
        elif lock_type == TxLockTypes.ABS_LOCK_TIME:
            # TODO: range?
            ensure(not coin_from_has_csv or not coin_to_has_csv, "Should use CSV")
            ensure(
                lock_value >= 4 * 60 * 60 and lock_value <= 96 * 60 * 60,
                "Invalid lock_value time",
            )
        elif lock_type == TxLockTypes.ABS_LOCK_BLOCKS:
            # TODO: range?
            ensure(self.chain == "regtest", "ABS_LOCK_BLOCKS is for testing only")
            ensure(not coin_from_has_csv or not coin_to_has_csv, "Should use CSV")
            ensure(lock_value >= 10 and lock_value <= 1000, "Invalid lock_value blocks")
        else:
            raise ValueError("Unknown locktype")

    def validateOfferValidTime(
        self, offer_type, coin_from, coin_to, valid_for_seconds: int
    ) -> None:
        # TODO: adjust
        if valid_for_seconds < 10 * 60:
            raise ValueError("Offer TTL too low")
        if valid_for_seconds > 48 * 60 * 60:
            raise ValueError("Offer TTL too high")

    def validateBidValidTime(
        self, offer_type, coin_from, coin_to, valid_for_seconds: int
    ) -> None:
        # TODO: adjust
        if valid_for_seconds < 10 * 60:
            raise ValueError("Bid TTL too low")
        if valid_for_seconds > 24 * 60 * 60:
            raise ValueError("Bid TTL too high")

    def calculateRateTolerance(self, offer_rate: int) -> int:
        return max(1, offer_rate // 10000)

    def ratesMatch(self, rate1: int, rate2: int, offer_rate: int) -> bool:
        tolerance = self.calculateRateTolerance(offer_rate)
        return abs(rate1 - rate2) <= tolerance

    def validateBidAmount(self, offer, bid_amount: int, bid_rate: int) -> None:
        ensure(bid_rate > 0, "Bid rate must be greater than zero")
        ensure(bid_amount >= offer.min_bid_amount, "Bid amount below minimum")
        ensure(bid_amount <= offer.amount_from, "Bid amount above offer amount")
        if not offer.amount_negotiable:
            ensure(
                offer.amount_from == bid_amount, "Bid amount must match offer amount."
            )
        if not offer.rate_negotiable:
            ensure(
                self.ratesMatch(bid_rate, offer.rate, offer.rate),
                "Rate mismatch.",
            )

    def validateMessageNets(self, message_nets: str) -> None:
        try:
            self.expandMessageNets(message_nets)
        except Exception as e:
            raise ValueError(f"Invalid message networks: {e}")

    def isValidSwapDest(self, ci, dest: bytes):
        ensure(isinstance(dest, bytes), "Swap destination must be bytes")
        if ci.interface_type() in (Coins.PART_BLIND,):
            return ci.verifyPubkey(dest)
        if ci.isValidAddressHash(dest):
            return True
        if ci.isValidTxoDest(dest):
            return True
        return False

    def ensureWalletCanSend(
        self, ci, swap_type, ensure_balance: int, estimated_fee: int, for_offer=True
    ) -> None:
        if ci.coin_type() in self.xmr_based_coins:
            estimated_fee = ci.estLockTxsFee(ensure_balance, 1)
        balance_msg: str = (
            f"{ci.format_amount(ensure_balance)} {ci.coin_name()} with estimated fee {ci.format_amount(estimated_fee)}"
        )
        self.log.debug(f"Ensuring wallet can send {balance_msg}.")
        try:
            if (
                ci.interface_type() in self.scriptless_coins
                or ci.interface_type() == Coins.PART_BLIND
            ):
                ci.ensureFunds(ensure_balance + estimated_fee)
            elif ci.interface_type() in self.evm_contract_coins:
                evm_xmr_swap_1.ensureEvmFunds(
                    self, ci.coin_type(), ensure_balance + estimated_fee
                )
            elif swap_type == SwapTypes.EVM_XMR_SWAP:
                # The follower's lock is a plain send to the joint address
                ci.ensureFunds(ensure_balance + estimated_fee)
            elif ci.useBackend():
                self.log.debug(
                    f"Electrum mode: skipping balance check for {ci.coin_name()}"
                )
                pass
            else:
                pi = self.pi(swap_type)
                _ = pi.getFundedInitiateTxTemplate(
                    ci, ensure_balance, False, preview=True
                )
                # TODO: Save the prefunded tx so the fee can't change, complicates multiple offers at the same time.
        except TemporaryError:
            raise
        except Exception as e:
            type_str = "offer" if for_offer else "bid"
            err_msg = f"Insufficient funds for {type_str} of {balance_msg}."
            if self.debug_logs:
                self.log.error(f"ensureWalletCanSend failed {e}")
                current_balance: int = ci.getSpendableBalance()
                err_msg += (
                    f" Debug: Spendable balance: {ci.format_amount(current_balance)}."
                )
            self.log.error(err_msg)
            raise BalanceError(err_msg) from None

    def getOfferAddressTo(self, extra_options) -> str:
        if "addr_send_to" in extra_options:
            return extra_options["addr_send_to"]
        return self.network_addr

    def postOffer(
        self,
        coin_from,
        coin_to,
        amount: int,
        rate: int,
        min_bid_amount: int,
        swap_type,
        lock_type=TxLockTypes.SEQUENCE_LOCK_TIME,
        lock_value: int = 48 * 60 * 60,
        auto_accept_bids: bool = False,
        addr_send_from: str = None,
        extra_options={},
    ) -> bytes:
        # Offer to send offer.amount_from of coin_from in exchange for offer.amount_from * offer.rate of coin_to

        ensure(coin_from != coin_to, "coin_from == coin_to")
        try:
            coin_from_t = Coins(coin_from)
            ci_from = self.ci(coin_from_t)
        except Exception:
            raise ValueError("Unknown coin from type")
        try:
            coin_to_t = Coins(coin_to)
            ci_to = self.ci(coin_to_t)
        except Exception:
            raise ValueError("Unknown coin to type")

        self.validateSwapType(coin_from_t, coin_to_t, swap_type)
        if swap_type == SwapTypes.EVM_XMR_SWAP:
            # Fails without a deployed contract, before a bid could
            evm_coin = evm_xmr_swap_1.evmCoin(self, coin_from_t, coin_to_t)
            evm_contract_address: str = self.ci(evm_coin).getContractAddress()
        self.validateOfferLockValue(
            swap_type, coin_from_t, coin_to_t, lock_type, lock_value
        )
        self.validateRedeemMargin(swap_type, coin_to_t, lock_type, lock_value)

        valid_for_seconds: int = extra_options.get("valid_for_seconds", 60 * 60)
        self.validateOfferValidTime(
            swap_type, coin_from_t, coin_to_t, valid_for_seconds
        )

        amount_to: int = extra_options.get(
            "amount_to", int((amount * rate) // ci_from.COIN())
        )
        self.validateOfferAmounts(
            coin_from_t, coin_to_t, amount, amount_to, min_bid_amount
        )
        # Recalculate the rate so it will match the bid rate
        rate: int = ci_from.make_int(amount_to / amount, r=1)

        offer_addr_to = self.getOfferAddressTo(extra_options)

        reverse_bid: bool = self.is_reverse_ads_bid(coin_from, coin_to)

        try:
            cursor = self.openDB()
            self.checkCoinsReady(coin_from_t, coin_to_t)
            offer_addr: str = self.prepareSMSGAddress(
                addr_send_from, AddressTypes.OFFER, cursor
            )

            offer_created_at = self.getTime()

            msg_buf = OfferMessage()

            offer_mode = offerTrackingModeFromString(
                extra_options.get("offer_mode", None)
            )
            tracking_per_swap: int = int(extra_options.get("per_swap_amount", amount))
            tracking_total_budget: int = int(extra_options.get("total_budget", 0))
            tracking_max_fills: int = int(extra_options.get("max_fills", 0))
            tracking_min_reserve: int = int(extra_options.get("min_wallet_reserve", 0))
            if offer_mode == OfferTrackingModes.ONE_TIME:
                tracking_total_budget = tracking_per_swap
                tracking_max_fills = 1
            elif offer_mode == OfferTrackingModes.STANDING:
                tracking_total_budget = 0
                tracking_max_fills = 0

            if swap_type == SwapTypes.XMR_SWAP:
                msg_buf.protocol_version = PROTOCOL_VERSION_ADAPTOR_SIG
            elif swap_type == SwapTypes.EVM_XMR_SWAP:
                msg_buf.protocol_version = evm_xmr_swap_1.PROTOCOL_VERSION_EVM_XMR
                msg_buf.contract_address = evm_contract_address
                evm_xmr_swap_1.ensureContractUnblocked(
                    self.ci(evm_coin), msg_buf.contract_address
                )
            else:
                msg_buf.protocol_version = PROTOCOL_VERSION_SECRET_HASH
            earnest_burn_amount: int = int(extra_options.get("earnest_burn_amount", 0))
            if earnest_burn_amount:
                ensure(
                    swap_type == SwapTypes.XMR_SWAP and not reverse_bid,
                    "An earnest burn needs a forward adaptor-sig offer",
                )
                ensure(
                    0 < earnest_burn_amount <= self.ci(Coins.PART).max_amount(),
                    "Earnest burn amount out of range",
                )
                msg_buf.protocol_version = PROTOCOL_VERSION_EARNEST_BURN
                msg_buf.earnest_burn_amount = earnest_burn_amount
            funds_proof_required: bool = toBool(extra_options.get("funds_proof", False))
            if funds_proof_required:
                ensure(
                    swap_type == SwapTypes.XMR_SWAP,
                    "A funds proof needs an adaptor-sig offer",
                )
                ensure(
                    ci_to.canProveFunds(),
                    f"{ci_to.coin_name()} bids can't prove their funds",
                )
                msg_buf.protocol_version = PROTOCOL_VERSION_EARNEST_BURN
                msg_buf.funds_proof = 1
            msg_buf.coin_from = int(coin_from)
            msg_buf.coin_to = int(coin_to)
            msg_buf.amount_from = int(amount)
            msg_buf.amount_to = int(amount_to)
            msg_buf.min_bid_amount = int(min_bid_amount)

            msg_buf.time_valid = valid_for_seconds
            msg_buf.lock_type = lock_type
            msg_buf.lock_value = lock_value
            msg_buf.swap_type = swap_type
            msg_buf.amount_negotiable = extra_options.get("amount_negotiable", False)
            msg_buf.rate_negotiable = extra_options.get("rate_negotiable", False)

            msg_buf.message_nets = self.getMessageNetsString()

            if msg_buf.amount_negotiable or msg_buf.rate_negotiable:
                ensure(
                    auto_accept_bids is False,
                    "Auto-accept unavailable when amount or rate are variable",
                )

            # EVM gas is priced per tx; no offer fee rate applies
            if swap_type != SwapTypes.EVM_XMR_SWAP:
                if "from_fee_override" in extra_options:
                    msg_buf.fee_rate_from = ci_from.make_int(
                        extra_options["from_fee_override"]
                    )
                else:
                    conf_target, extra_percent = self.getOfferFeeDefaults(coin_from)
                    fee_rate, fee_src = self.getOfferFeeRate(
                        coin_from,
                        extra_options.get("from_fee_conf_target", conf_target),
                        extra_options.get("from_fee_multiplier_percent", extra_percent),
                    )
                    msg_buf.fee_rate_from = ci_from.make_int(fee_rate)

                if "to_fee_override" in extra_options:
                    msg_buf.fee_rate_to = ci_to.make_int(
                        extra_options["to_fee_override"]
                    )
                else:
                    conf_target, extra_percent = self.getOfferFeeDefaults(coin_to)
                    fee_rate, fee_src = self.getOfferFeeRate(
                        coin_to,
                        extra_options.get("to_fee_conf_target", conf_target),
                        extra_options.get("to_fee_multiplier_percent", extra_percent),
                    )
                    msg_buf.fee_rate_to = ci_to.make_int(fee_rate)

            if swap_type == SwapTypes.XMR_SWAP:
                ci_from.validateFeeRate(msg_buf.fee_rate_from, Concepts.OFFER)
                ci_to.validateFeeRate(msg_buf.fee_rate_to, Concepts.OFFER)

                xmr_offer = XmrOffer()

                chain_a_ci = ci_to if reverse_bid else ci_from
                lock_value_2 = (
                    lock_value + 1000
                    if (None, DebugTypes.OFFER_LOCK_2_VALUE_INC) in self._debug_cases
                    else lock_value
                )
                # Delay before the chain a lock refund tx can be mined
                xmr_offer.lock_time_1 = chain_a_ci.getExpectedSequence(
                    lock_type, lock_value
                )
                # Delay before the follower can spend from the chain a lock refund tx
                xmr_offer.lock_time_2 = chain_a_ci.getExpectedSequence(
                    lock_type, lock_value_2
                )

                xmr_offer.a_fee_rate = msg_buf.fee_rate_from
                xmr_offer.b_fee_rate = (
                    msg_buf.fee_rate_to
                )  # Unused: TODO - Set priority?

            # Set auto-accept type
            automation_id = extra_options.get("automation_id", -1)
            if automation_id == -1 and auto_accept_bids:
                automation_id = 1  # Default strategy

            if automation_id != -1:
                strategy = self.queryOne(
                    AutomationStrategy,
                    cursor,
                    {"active_ind": 1, "record_id": automation_id},
                )
                if strategy:
                    msg_buf.auto_accept_type = (
                        2 if strategy.only_known_identities else 1
                    )
            else:
                msg_buf.auto_accept_type = 0

            # If a prefunded txn is not used, check that the wallet balance can cover the tx fee.
            if "prefunded_itx" not in extra_options:
                if swap_type == SwapTypes.EVM_XMR_SWAP:
                    estimated_fee: int = 0
                    if coin_from_t not in self.evm_contract_coins:
                        estimated_fee = evm_xmr_swap_1.followerLockFee(self, ci_from)
                    self.ensureWalletCanSend(
                        ci_from, swap_type, int(amount), estimated_fee
                    )
                else:
                    # TODO: Better tx size estimate, xmr_swap_b_lock_tx_vsize could be larger than xmr_swap_b_lock_spend_tx_vsize
                    estimated_fee: int = ci_from.feeForVSize(
                        msg_buf.fee_rate_from, ci_from.est_lock_tx_vsize()
                    )
                    self.ensureWalletCanSend(
                        ci_from, swap_type, int(amount), estimated_fee
                    )
            elif ci_from.useBackend():
                ci_from.claimChangeAddresses(
                    ci_from.loadTx(extra_options["prefunded_itx"]), cursor
                )

            # TODO: Send proof of funds with offer
            # proof_of_funds_hash = getOfferProofOfFundsHash(msg_buf, offer_addr)
            # proof_addr, proof_sig, proof_utxos = self.getProofOfFunds(
            #     coin_from_t, ensure_balance, proof_of_funds_hash
            # )

            offer_bytes: bytes = msg_buf.to_bytes()
            payload_hex: str = (
                str.format("{:02x}", MessageTypes.OFFER) + offer_bytes.hex()
            )
            msg_valid: int = max(self.SMSG_SECONDS_IN_HOUR, valid_for_seconds)
            # Send offers to active and bridged networks
            offer_id: bytes = self.sendMessage(
                offer_addr,
                offer_addr_to,
                payload_hex,
                msg_valid,
                cursor,
                linked_type=Concepts.OFFER,
                header_signed=self.headerSignedForAll(swap_type),
                expire_at=offer_created_at + valid_for_seconds,
            )

            security_token = extra_options.get("security_token", None)
            if security_token is not None and len(security_token) != 20:
                raise ValueError("Security token must be 20 bytes long.")

            bid_reversed: bool = (
                msg_buf.swap_type == SwapTypes.XMR_SWAP
                and self.is_reverse_ads_bid(msg_buf.coin_from, msg_buf.coin_to)
            )
            offer = Offer(
                offer_id=offer_id,
                active_ind=1,
                protocol_version=msg_buf.protocol_version,
                coin_from=msg_buf.coin_from,
                coin_to=msg_buf.coin_to,
                amount_from=msg_buf.amount_from,
                amount_to=msg_buf.amount_to,
                rate=rate,
                min_bid_amount=msg_buf.min_bid_amount,
                time_valid=msg_buf.time_valid,
                lock_type=int(msg_buf.lock_type),
                lock_value=msg_buf.lock_value,
                swap_type=msg_buf.swap_type,
                amount_negotiable=msg_buf.amount_negotiable,
                rate_negotiable=msg_buf.rate_negotiable,
                addr_to=offer_addr_to,
                addr_from=offer_addr,
                created_at=offer_created_at,
                expire_at=offer_created_at + msg_buf.time_valid,
                was_sent=True,
                bid_reversed=bid_reversed,
                security_token=security_token,
                from_feerate=msg_buf.fee_rate_from,
                to_feerate=msg_buf.fee_rate_to,
                pk_from=self.getPubkeyForAddress(cursor, offer_addr),
                auto_accept_type=msg_buf.auto_accept_type,
                message_nets=msg_buf.message_nets,
                earnest_burn_amount=earnest_burn_amount,
                funds_proof=funds_proof_required,
            )
            offer.setState(OfferStates.OFFER_SENT)

            if swap_type == SwapTypes.XMR_SWAP:
                xmr_offer.offer_id = offer_id
                self.add(xmr_offer, cursor)

            automation_id = extra_options.get("automation_id", -1)
            if automation_id == -1 and auto_accept_bids:
                # Use default strategy
                automation_id = 1
            if automation_id != -1:
                rate_check = extra_options.get("rate_check")
                auto_link = AutomationLink(
                    active_ind=1,
                    linked_type=Concepts.OFFER,
                    linked_id=offer_id,
                    strategy_id=automation_id,
                    data=(
                        json.dumps({"rate_check": rate_check}).encode("UTF-8")
                        if rate_check
                        else None
                    ),
                    created_at=offer_created_at,
                    repeat_limit=1,
                    repeat_count=0,
                )
                self.add(auto_link, cursor)

            if "prefunded_itx" in extra_options:
                prefunded_tx = PrefundedTx(
                    active_ind=1,
                    created_at=offer_created_at,
                    linked_type=Concepts.OFFER,
                    linked_id=offer_id,
                    tx_type=TxTypes.ITX_PRE_FUNDED,
                    tx_data=extra_options["prefunded_itx"],
                )
                self.add(prefunded_tx, cursor)

            self.add(offer, cursor)
            self.add(SentOffer(offer_id=offer_id), cursor)

            if offer_mode != OfferTrackingModes.LEGACY:
                init_offer_tracking(
                    self,
                    offer_id,
                    offer_mode,
                    tracking_per_swap,
                    cursor,
                    total_budget=tracking_total_budget,
                    max_fills=tracking_max_fills,
                    min_wallet_reserve=tracking_min_reserve,
                    now=offer_created_at,
                )
        finally:
            self.closeDB(cursor)
        self.log.info(f"Sent OFFER {self.log.id(offer_id)}")

        if self.ws_server:
            self.ws_server.send_message_to_all(
                json.dumps(
                    {
                        "event": "offer_created",
                        "coin_from": int(coin_from),
                        "coin_to": int(coin_to),
                    }
                )
            )

        return offer_id

    def revokeOffer(
        self, offer_id, security_token=None, refuse_if_negotiating: bool = False
    ) -> None:
        self.log.info(f"Revoking offer {self.log.id(offer_id)}")

        cursor = self.openDB()
        try:
            offer = self.queryOne(Offer, cursor, {"offer_id": offer_id})
            ensure(offer, f"Offer not found: {self.log.id(offer_id)}.")
            ensure(offer.expire_at > self.getTime(), "Offer has expired")
            ensure(offer.active_ind == 1, "Offer not active")
            # Don't revoke if negotiating
            if refuse_if_negotiating:
                ensure(
                    offer_has_negotiating_bid(cursor, offer_id) is False,
                    "Offer has a bid in negotiation",
                )

            if (
                offer.security_token is not None
                and offer.security_token != security_token
            ):
                raise ValueError("Mismatched security token")

            msg_buf = OfferRevokeMessage()
            msg_buf.offer_msg_id = offer_id

            signature_enc = self.ci(Coins.PART).signMessage(
                offer.addr_from, offer_id.hex() + "_revoke"
            )

            msg_buf.signature = base64.b64decode(signature_enc)

            msg_bytes = msg_buf.to_bytes()
            payload_hex = (
                str.format("{:02x}", MessageTypes.OFFER_REVOKE) + msg_bytes.hex()
            )

            msg_valid: int = max(self.SMSG_SECONDS_IN_HOUR, offer.time_valid)
            msg_id = self.sendMessage(
                offer.addr_from,
                self.network_addr,
                payload_hex,
                msg_valid,
                cursor,
                linked_type=Concepts.OFFER,
                linked_id=offer_id,
                header_signed=self.headerSignedForAll(offer.swap_type),
                expire_at=offer.expire_at,
                always_smsg=True,
            )
            self.log.debug(
                f"Revoked offer {self.log.id(offer_id)} in msg {self.log.id(msg_id)}"
            )

            offer.active_ind = 2
            self.updateDB(offer, cursor, ["offer_id"])
        finally:
            self.closeDB(cursor)

        if self.ws_server:
            self.ws_server.send_message_to_all(
                json.dumps({"event": "offer_revoked", "offer_id": offer_id.hex()})
            )

    def completeOfferTrackingForBid(self, bid_id: bytes) -> None:
        exhausted: bool = False
        offer_id = None
        was_sent: bool = False
        try:
            cursor = self.openDB()
            try:
                bid, offer = self.getBidAndOffer(bid_id, cursor, with_txns=False)
                if bid is None or offer is None:
                    return
                if not offer.was_sent:
                    return
                if get_offer_tracking(self, offer.offer_id, cursor) is None:
                    return
                offer_id = offer.offer_id
                was_sent = bool(offer.was_sent)
                active = offer.active_ind == 1
                reverse_bid: bool = self.is_reverse_ads_bid(
                    offer.coin_from, offer.coin_to
                )
                budget_amount: int = bid.amount_to if reverse_bid else bid.amount
                exhausted = complete_offer_fill(
                    self, offer.offer_id, budget_amount, cursor
                )
            finally:
                self.closeDB(cursor)
        except Exception as e:
            self.log.error(f"Offer tracking completion failed: {e}")
            return

        if exhausted and was_sent and active and offer_id is not None:
            try:
                self.log.info(f"Auto-revoking exhausted offer {self.log.id(offer_id)}")
                self.revokeOffer(offer_id)
            except Exception as e:
                self.log.warning(f"Auto-revoke after fill failed: {e}")

    def checkStandingOfferWalletFloors(self) -> None:
        to_check = []
        try:
            cursor = self.openDB()
            try:
                rows = cursor.execute(
                    """SELECT otr.offer_id, o.coin_from, otr.min_wallet_reserve
                       FROM offer_tracking otr
                       JOIN offers o ON o.offer_id = otr.offer_id
                       WHERE otr.mode = :standing AND otr.min_wallet_reserve > 0
                         AND o.active_ind = 1 AND o.was_sent = 1
                         AND o.state = :offer_sent AND o.expire_at > :now""",
                    {
                        "standing": int(OfferTrackingModes.STANDING),
                        "offer_sent": int(OfferStates.OFFER_SENT),
                        "now": self.getTime(),
                    },
                ).fetchall()
                for row in rows:
                    to_check.append((row[0], row[1], row[2]))
            finally:
                self.closeDB(cursor)
        except Exception as e:
            self.log.debug(f"checkStandingOfferWalletFloors query failed: {e}")
            return

        balances = {}
        for coin_from in dict.fromkeys(row[1] for row in to_check):
            try:
                balances[coin_from] = self.ci(Coins(coin_from)).getSpendableBalance()
            except Exception as e:
                self.log.debug(
                    f"Standing offer floor check failed for {Coins(coin_from).name}: {e}"
                )

        for offer_id, coin_from, min_reserve in to_check:
            if coin_from not in balances:
                continue
            balance: int = balances[coin_from]
            if balance > min_reserve:
                continue
            try:
                ci = self.ci(Coins(coin_from))
                self.log.info(
                    "Revoking standing offer {}, wallet balance {} <= floor {}".format(
                        self.log.id(offer_id),
                        ci.format_amount(balance),
                        ci.format_amount(min_reserve),
                    )
                )
                self.revokeOffer(offer_id)
            except Exception as e:
                self.log.debug(
                    f"Standing offer revoke failed for {self.log.id(offer_id)}: {e}"
                )

    def getOfferTrackingSummary(self, offer, cursor=None) -> dict:
        if not offer.was_sent:
            return None
        use_cursor = self.openDB(cursor)
        try:
            row = get_offer_tracking(self, offer.offer_id, use_cursor)
            if row is None:
                return None
            in_flight: int = self.getOfferInFlightAmount(offer, use_cursor)
            remaining = offer_tracking_remaining(row, in_flight)
            exhausted = offer_tracking_is_exhausted(row, in_flight)
            return {
                "mode": int(row.mode),
                "mode_str": strOfferTrackingMode(row.mode),
                "per_swap_amount": int(row.per_swap_amount or 0),
                "total_budget": int(row.total_budget or 0),
                "filled_amount": int(row.filled_amount or 0),
                "fills_completed": int(row.fills_completed or 0),
                "max_fills": int(row.max_fills or 0),
                "min_wallet_reserve": int(row.min_wallet_reserve or 0),
                "in_flight_amount": int(in_flight),
                "remaining": None if remaining is None else int(remaining),
                "exhausted": bool(exhausted),
            }
        finally:
            self.closeDB(use_cursor, commit=False)

    def validateOfferWalletFloor(
        self, offer, bid_amount: int, cursor, exclude_bid_id=None
    ) -> None:
        if not offer.was_sent:
            return
        row = get_offer_tracking(self, offer.offer_id, cursor)
        if row is None or int(row.mode) != OfferTrackingModes.STANDING:
            return
        floor: int = row.min_wallet_reserve or 0
        if floor <= 0:
            return
        try:
            ci = self.ci(Coins(offer.coin_from))
            balance: int = ci.getSpendableBalance()
        except TemporaryError:
            raise
        except Exception as e:
            self.log.warning(f"Wallet floor check unavailable: {e}")
            return
        in_flight: int = self.getOfferInFlightAmount(offer, cursor, exclude_bid_id)
        if balance - in_flight - int(bid_amount) < floor:
            raise ValueError("Bid would take wallet below the offer's reserve floor")

    def reconcileOfferTracking(self) -> None:
        to_revoke = []
        try:
            cursor = self.openDB()
            try:
                rows = cursor.execute(
                    """SELECT b.offer_id, SUM(b.amount), SUM(b.amount_to), COUNT(*),
                              o.coin_from, o.coin_to FROM bids b
                       JOIN offer_tracking otr ON otr.offer_id = b.offer_id
                       JOIN offers o ON o.offer_id = b.offer_id AND o.was_sent = 1
                       WHERE b.active_ind = 1 AND b.state = :completed
                       GROUP BY b.offer_id""",
                    {"completed": int(BidStates.SWAP_COMPLETED)},
                ).fetchall()
                for (
                    offer_id,
                    total_amount,
                    total_amount_to,
                    num_fills,
                    coin_from,
                    coin_to,
                ) in rows:
                    if self.is_reverse_ads_bid(coin_from, coin_to):
                        total_amount = total_amount_to
                    row = get_offer_tracking(self, offer_id, cursor)
                    if row is None:
                        continue
                    if (row.filled_amount or 0) >= int(total_amount) and (
                        row.fills_completed or 0
                    ) >= int(num_fills):
                        continue
                    self.log.warning(
                        f"Reconciling missed fills for offer {self.log.id(offer_id)}"
                    )
                    row.filled_amount = max(row.filled_amount or 0, int(total_amount))
                    row.fills_completed = max(row.fills_completed or 0, int(num_fills))
                    row.updated_at = int(time.time())
                    self.updateDB(row, cursor, ["offer_id"])
                    if offer_tracking_is_exhausted(row, in_flight=0):
                        offer = self.queryOne(Offer, cursor, {"offer_id": offer_id})
                        if offer is not None and offer.active_ind == 1:
                            to_revoke.append(offer_id)
            finally:
                self.closeDB(cursor)
        except Exception as e:
            self.log.warning(f"reconcileOfferTracking failed: {e}")
            return

        for offer_id in to_revoke:
            try:
                self.log.info(
                    f"Auto-revoking exhausted offer {self.log.id(offer_id)} after reconciliation"
                )
                self.revokeOffer(offer_id)
            except Exception as e:
                self.log.warning(f"Auto-revoke after reconciliation failed: {e}")

    def archiveOffer(self, offer_id) -> None:
        self.log.info(f"Archiving offer {self.log.id(offer_id)}")
        cursor = self.openDB()
        try:
            offer = self.queryOne(Offer, cursor, {"offer_id": offer_id})

            if offer.active_ind != 1:
                raise ValueError("Offer is not active")

            offer.active_ind = 3
            self.updateDB(
                offer,
                cursor,
                [
                    "offer_id",
                ],
            )
        finally:
            self.closeDB(cursor)

    def editOffer(self, offer_id, data) -> None:
        self.log.info(f"Editing offer {self.log.id(offer_id)}")
        cursor = self.openDB()
        try:
            offer = self.queryOne(Offer, cursor, {"offer_id": offer_id})
            ensure(offer, f"Offer not found: {self.log.id(offer_id)}.")
            if "automation_strat_id" in data:
                new_automation_strat_id = data["automation_strat_id"]
                link = self.queryOne(
                    AutomationLink,
                    cursor,
                    {
                        "linked_type": int(Concepts.OFFER),
                        "linked_id": offer.offer_id,
                    },
                )
                if link is None:
                    if new_automation_strat_id < 1:
                        return
                    link = AutomationLink(
                        active_ind=1,
                        linked_type=Concepts.OFFER,
                        linked_id=offer_id,
                        strategy_id=new_automation_strat_id,
                        created_at=self.getTime(),
                    )
                else:
                    if new_automation_strat_id < 1:
                        link.active_ind = 0
                    else:
                        link.strategy_id = new_automation_strat_id
                        link.active_ind = 1
                self.add(link, cursor, upsert=True)
        finally:
            self.closeDB(cursor)

    def grindForEd25519Key(self, coin_type, evkey, key_path_base) -> bytes:
        ci = self.ci(coin_type)
        nonce = 1
        while True:
            key_path = key_path_base + "/{}".format(nonce)
            extkey = self.callcoinrpc(Coins.PART, "extkey", ["info", evkey, key_path])[
                "key_info"
            ]["result"]
            privkey = decodeWif(
                self.callcoinrpc(Coins.PART, "extkey", ["info", extkey])["key_info"][
                    "privkey"
                ]
            )

            if ci.verifyKey(privkey):
                return privkey
            nonce += 1
            if nonce > 1000:
                raise ValueError("grindForEd25519Key failed")

    def getWalletKey(self, coin_type, key_num, for_ed25519=False) -> bytes:
        key_path_base = "44445555h/1h/{}/{}".format(int(coin_type), key_num)

        if not for_ed25519:
            return self.getWalletKeyAtPath(key_path_base)

        evkey = self.callcoinrpc(Coins.PART, "extkey", ["account", "default", "true"])[
            "evkey"
        ]
        return self.grindForEd25519Key(coin_type, evkey, key_path_base)

    def getWalletKeyAtPath(self, key_path: str) -> bytes:
        evkey = self.callcoinrpc(Coins.PART, "extkey", ["account", "default", "true"])[
            "evkey"
        ]
        extkey = self.callcoinrpc(Coins.PART, "extkey", ["info", evkey, key_path])[
            "key_info"
        ]["result"]
        return decodeWif(
            self.callcoinrpc(Coins.PART, "extkey", ["info", extkey])["key_info"][
                "privkey"
            ]
        )

    def getPathKey(
        self,
        coin_from,
        coin_to,
        bid_created_at: int,
        contract_count: int,
        key_no: int,
        for_ed25519: bool = False,
    ) -> bytes:
        evkey = self.callcoinrpc(Coins.PART, "extkey", ["account", "default", "true"])[
            "evkey"
        ]

        days = bid_created_at // 86400
        secs = bid_created_at - days * 86400
        key_path_base = "44445555h/999999/{}/{}/{}/{}/{}/{}".format(
            int(coin_from), int(coin_to), days, secs, contract_count, key_no
        )

        if not for_ed25519:
            extkey = self.callcoinrpc(
                Coins.PART, "extkey", ["info", evkey, key_path_base]
            )["key_info"]["result"]
            return decodeWif(
                self.callcoinrpc(Coins.PART, "extkey", ["info", extkey])["key_info"][
                    "privkey"
                ]
            )

        return self.grindForEd25519Key(coin_to, evkey, key_path_base)

    def getContractPubkey(self, date, contract_count):

        # Derive an address to use for a contract
        evkey = self.callcoinrpc(Coins.PART, "extkey", ["account", "default", "true"])[
            "evkey"
        ]

        # Should the coin path be included?
        path = "44445555h"
        path += "/" + str(date.year) + "/" + str(date.month) + "/" + str(date.day)
        path += "/" + str(contract_count)

        extkey = self.callcoinrpc(Coins.PART, "extkey", ["info", evkey, path])[
            "key_info"
        ]["result"]
        pubkey = self.callcoinrpc(Coins.PART, "extkey", ["info", extkey])["key_info"][
            "pubkey"
        ]
        return bytes.fromhex(pubkey)

    def getContractPrivkey(self, date: dt.datetime, contract_count: int) -> bytes:
        # Derive an address to use for a contract
        evkey = self.callcoinrpc(Coins.PART, "extkey", ["account", "default", "true"])[
            "evkey"
        ]

        path = "44445555h"
        path += "/" + str(date.year) + "/" + str(date.month) + "/" + str(date.day)
        path += "/" + str(contract_count)

        extkey = self.callcoinrpc(Coins.PART, "extkey", ["info", evkey, path])[
            "key_info"
        ]["result"]
        privkey = self.callcoinrpc(Coins.PART, "extkey", ["info", extkey])["key_info"][
            "privkey"
        ]
        raw = decodeAddress(privkey)[1:]
        if len(raw) > 32:
            raw = raw[:32]
        return raw

    def getContractSecret(self, date: dt.datetime, contract_count: int) -> bytes:
        # Derive a key to use for a contract secret
        evkey = self.callcoinrpc(Coins.PART, "extkey", ["account", "default", "true"])[
            "evkey"
        ]

        path = "44445555h/99999"
        path += "/" + str(date.year) + "/" + str(date.month) + "/" + str(date.day)
        path += "/" + str(contract_count)

        return sha256(
            bytes(
                self.callcoinrpc(Coins.PART, "extkey", ["info", evkey, path])[
                    "key_info"
                ]["result"],
                "UTF-8",
            )
        )

    def getReceiveAddressFromPool(self, coin_type, bid_id: bytes, tx_type, cursor=None):
        self.log.debug(
            f"Get address from pool bid_id {self.log.id(bid_id)}, type {tx_type}, coin {coin_type}"
        )
        try:
            use_cursor = self.openDB(cursor)

            record = self.queryOne(
                PooledAddress,
                use_cursor,
                {"coin_type": int(coin_type), "bid_id": None},
            )
            if not record:
                ci = self.ci(coin_type)
                wm = ci.getWalletManager() if hasattr(ci, "getWalletManager") else None
                if wm and ci._connection_type == "electrum":
                    address = wm.getNewAddress(
                        coin_type, internal=False, cursor=use_cursor
                    )
                else:
                    address = self.getReceiveAddressForCoin(coin_type)
                self.log.debug(
                    f"getReceiveAddressFromPool: got new address {self.log.addr(address)}"
                )
                record = PooledAddress(addr=address, coin_type=int(coin_type))
            record.bid_id = bid_id
            record.tx_type = tx_type
            addr = record.addr
            self.add(record, use_cursor, upsert=True)
            self.commitDB()
        finally:
            if cursor is None:
                self.closeDB(use_cursor, commit=False)
        return addr

    def returnAddressToPool(self, bid_id: bytes, tx_type, cursor=None):
        self.log.debug(
            f"Return address to pool bid_id {self.log.id(bid_id)}, type {tx_type}"
        )
        try:
            use_cursor = self.openDB(cursor)
            try:
                record = self.queryOne(
                    PooledAddress,
                    use_cursor,
                    {"tx_type": int(tx_type), "bid_id": bid_id},
                )
                self.log.debug(f"Returning address to pool addr {record.addr}")

                # unset PooledAddress.bid_id
                query = "UPDATE addresspool SET bid_id = NULL WHERE bid_id = :bid_id AND tx_type = :tx_type"
                use_cursor.execute(query, {"bid_id": bid_id, "tx_type": tx_type})

                if cursor is None:
                    self.commitDB()
            except Exception as e:  # noqa: F841
                pass
        finally:
            if cursor is None:
                self.closeDB(use_cursor, commit=False)

    def returnUnpaidXmrSwapAddresses(
        self, bid_id: bytes, completed: bool, cursor
    ) -> None:
        # Only addresses no swap tx can still pay go back. They stay marked
        # used, so only another swap can be handed them.
        a_lock = self.queryOne(
            SwapTx, cursor, {"bid_id": bid_id, "tx_type": int(TxTypes.XMR_SWAP_A_LOCK)}
        )
        a_lock_unsent: bool = a_lock is None or a_lock.state in (None, TxStates.TX_NONE)
        if a_lock_unsent:
            self.returnAddressToPool(bid_id, TxTypes.XMR_SWAP_A_LOCK, cursor)
        if a_lock_unsent or completed:
            self.returnAddressToPool(
                bid_id, TxTypes.XMR_SWAP_A_LOCK_REFUND_SPEND, cursor
            )

    def getReceiveAddressForCoin(self, coin_type):
        new_addr = self.ci(coin_type).getNewAddress(
            self.coin_clients[coin_type]["use_segwit"]
        )
        self.log.debug(
            f"Generated new receive address {self.log.addr(new_addr)} for {Coins(coin_type).name}"
        )
        return new_addr

    def getFeeRateForCoin(self, coin_type, conf_target: int = 2):
        return self.ci(coin_type).get_fee_rate(conf_target)

    def getOfferFeeDefaults(self, coin_type) -> tuple[int, int]:
        """(conf_target, extra_percent) an offer's fee rate for coin_type uses
        unless the offer sets its own."""
        if coin_type in self.xmr_based_coins:
            return 2, 0
        return (
            self.ci(coin_type).getConfTarget(),
            self.getChainClientSettings(coin_type).get("fee_extra_percent", 0),
        )

    def getOfferFeeRate(self, coin_type, conf_target: int, extra_percent: int):
        fee_rate, fee_src = self.getFeeRateForCoin(coin_type, conf_target)
        return fee_rate * (1.0 + extra_percent / 100.0), fee_src

    def estimateWithdrawFee(self, coin_type, fee_rate):
        if coin_type in self.xmr_based_coins:
            # Fee estimate must be manually initiated
            return None
        ci = self.ci(coin_type)
        if coin_type in self.evm_contract_coins:
            return ci.make_int(fee_rate * ci.WITHDRAW_GAS, r=1)
        return ci.feeForVSize(ci.make_int(fee_rate, r=1), ci.getHTLCSpendTxVSize())

    def withdrawCoin(self, coin_type, value, addr_to, subfee: bool) -> str:
        ci = self.ci(coin_type)
        info_str: str = ""
        if self.log.safe_logs is False:
            if subfee and coin_type in self.xmr_based_coins:
                info_str = f" sweep all to {addr_to}"
            else:
                info_str = " {} to {}{}".format(
                    value, addr_to, " subfee" if subfee else ""
                )
        self.log.info(f"withdrawCoin {ci.ticker()}{info_str}")

        if coin_type in self.evm_contract_coins:
            free: int = evm_xmr_swap_1.evmFree(self, coin_type)
            fee: int = 0 if subfee else ci.fromWei(ci.withdrawFeeWei(), round_up=True)
            ensure(
                ci.make_int(value) + fee <= free,
                f"At most {ci.format_amount(max(0, free - fee))} {ci.ticker()} "
                "can be withdrawn, the rest is held for open swaps",
            )

        txid = ci.withdrawCoin(value, addr_to, subfee)
        self.log.info_s(f"In txn: {txid}")
        return txid

    def withdrawCoinExtended(
        self, coin_type, type_from, value, addr_to, subfee: bool
    ) -> str:
        ci = self.ci(coin_type)
        self.log.info(
            "withdrawCoinExtended{}".format(
                ""
                if self.log.safe_logs
                else " {} {} to {} {}".format(
                    value, type_from, addr_to, " subfee" if subfee else ""
                )
            )
        )
        txid = ci.withdrawCoin(value, type_from, addr_to, subfee)
        self.log.info_s(f"In txn: {txid}")
        return txid

    def withdrawParticl(
        self, type_from: str, type_to: str, value, addr_to: str, subfee: bool
    ) -> str:
        self.log.info(
            "withdrawParticl{}".format(
                ""
                if self.log.safe_logs
                else " {} {} to {} {} {}".format(
                    value, type_from, type_to, addr_to, " subfee" if subfee else ""
                )
            )
        )

        if type_from == "plain":
            type_from = "part"
        if type_to == "plain":
            type_to = "part"

        ci = self.ci(Coins.PART)
        txid = ci.sendTypeTo(type_from, type_to, value, addr_to, subfee)
        self.log.info_s(f"In txn: {txid}")
        return txid

    def cacheNewAddressForCoin(self, coin_type, cursor=None):
        self.log.debug(f"cacheNewAddressForCoin {Coins(coin_type).name}")
        key_str = "receive_addr_" + self.ci(coin_type).coin_name().lower()
        addr = self.getReceiveAddressForCoin(coin_type)
        self.setStringKV(key_str, addr, cursor)
        return addr

    def _clearCachedAddresses(self, coin_type: Coins) -> None:
        ci = self.ci(coin_type)
        coin_name = ci.coin_name().lower()

        key_str = "receive_addr_" + coin_name
        self.clearStringKV(key_str)
        self.log.debug(f"Cleared cached receive address for {coin_name}")

        main_key = "main_wallet_addr_" + coin_name
        self.clearStringKV(main_key)
        self.log.debug(f"Cleared cached main wallet address for {coin_name}")

        try:
            cursor = self.openDB()
            try:
                cursor.execute(
                    "UPDATE wallet_addresses SET cached_balance = 0 WHERE coin_type = ?",
                    (int(coin_type),),
                )
                self.log.debug(
                    f"Cleared cached balances in wallet_addresses for {coin_name}"
                )
            finally:
                self.closeDB(cursor, commit=True)
        except Exception as e:
            self.log.debug(f"Error clearing cached balances: {e}")

    def getCachedMainWalletAddress(self, ci, cursor=None):
        db_key = "main_wallet_addr_" + ci.coin_name().lower()
        cached_addr = self.getStringKV(db_key, cursor)
        if cached_addr is not None:
            return cached_addr
        self.log.warning(f"Setting {db_key}")
        main_address = ci.getMainWalletAddress()
        self.setStringKV(db_key, main_address, cursor)
        return main_address

    def checkWalletSeed(self, c) -> bool:
        ci = self.ci(c)
        if c == Coins.PART:
            ci.setWalletSeedWarning(
                False
            )  # All keys should be be derived from the Particl mnemonic
            return True  # TODO
        if c in self.xmr_based_coins:
            expect_address = self.getCachedMainWalletAddress(ci)
            if expect_address is None:
                self.log.warning(
                    f"Can't find expected main wallet address for coin {ci.coin_name()}"
                )
                return False
            ci._have_checked_seed = True
            wallet_address: str = ci.getMainWalletAddress()
            if expect_address == wallet_address:
                ci.setWalletSeedWarning(False)
                return True
            msg: str = f"Wallet for coin {ci.coin_name()} not derived from swap seed."
            if not self.log.safe_logs:
                msg += f"\n  Expected {expect_address}\n  Have     {wallet_address}"
            self.log.warning(msg)
            return False

        if hasattr(ci, "useBackend") and ci.useBackend() and self._wallet_manager:
            if self._wallet_manager.isInitialized(c):
                ci.setWalletSeedWarning(False)
                self.log.debug(
                    f"checkWalletSeed {ci.coin_name()}: electrum mode, seed derived from master key"
                )
                return True

        seed_key: str = "main_wallet_seedid_" + ci.coin_name().lower()
        expect_seedid: str = self.getStringKV(seed_key)
        if expect_seedid is None:
            self.log.warning(
                f"Can't find expected wallet seed id for coin {ci.coin_name()}."
            )
            _, is_locked = self.getLockedState()
            if is_locked is False:
                self.log.warning(
                    f"Setting seed ID for coin {ci.coin_name()} from master key."
                )
                root_key = self.getWalletKey(c, 1)
                self.storeSeedIDForCoin(root_key, c)
                expect_seedid: str = self.getStringKV(seed_key)
            else:
                self.log.warning("Node is locked.")
                return False

        if c == Coins.BTC and not ci.useBackend():
            if len(ci.rpc("listwallets")) < 1:
                self.log.warning(f"Missing wallet for coin {ci.coin_name()}")
                return False

        if ci.checkExpectedSeed(expect_seedid):
            ci.setWalletSeedWarning(False)
            return True
        if c == Coins.DCR or c in electrum_coins:
            alt_seedid = self.getStringKV(
                "main_wallet_seedid_alt_" + ci.coin_name().lower()
            )
            if alt_seedid and ci.checkExpectedSeed(alt_seedid):
                ci.setWalletSeedWarning(False)
                return True

            _, is_locked = self.getLockedState()
            if not is_locked and c in electrum_coins:
                try:
                    from basicswap.contrib.test_framework.script import hash160
                    from basicswap.util.extkey import ExtKeyPair

                    root_key = self.getWalletKey(c, 1)

                    ek = ExtKeyPair()
                    ek.set_seed(root_key)
                    electrum_seedid = hash160(ek.encode_p()).hex()
                    rpc_seedid = ci.getAddressHashFromKey(root_key)[::-1].hex()

                    self.log.debug(
                        f"checkWalletSeed {ci.coin_name()}: computed electrum={electrum_seedid[:16]}..., rpc={rpc_seedid[:16]}..."
                    )
                    try:
                        wallet_seedid = ci.getWalletSeedID()
                    except Exception:
                        wallet_seedid = None
                    if wallet_seedid in (electrum_seedid, rpc_seedid):
                        self.log.info(
                            f"Auto-fixing seed ID for {ci.coin_name()} - wallet matches computed format"
                        )
                        self.storeSeedIDForCoin(root_key, c)
                        ci.setWalletSeedWarning(False)
                        return True
                except Exception as e:
                    self.log.debug(f"Auto-fix seed ID failed: {e}")

        self.log.warning(
            f"Wallet for coin {ci.coin_name()} not derived from swap seed."
        )
        return False

    def reseedWallet(self, coin_type):
        ci = self.ci(coin_type)
        self.log.info(f"reseedWallet {ci.coin_name()}")
        if ci.knownWalletSeed():
            raise ValueError(
                f"{ci.coin_name()} wallet seed is already derived from the particl mnemonic"
            )

        self.initialiseWallet(coin_type, raise_errors=True)

        # TODO: How to scan pruned blocks?

        if not self.checkWalletSeed(coin_type):
            if coin_type in self.xmr_based_coins:
                raise ValueError("TODO: How to reseed XMR wallet?")
            else:
                raise ValueError("Wallet seed doesn't match expected.")

    def getCachedAddressForCoin(self, coin_type, cursor=None):
        # TODO: auto refresh after used

        ci = self.ci(coin_type)

        key_str = "receive_addr_" + ci.coin_name().lower()
        use_cursor = self.openDB(cursor)
        try:
            addr = self.getStringKV(key_str, use_cursor)
            if addr is None:
                addr = self.getReceiveAddressForCoin(coin_type)
                self.setStringKV(key_str, addr, use_cursor)
        finally:
            if cursor is None:
                self.closeDB(use_cursor)
        return addr

    def cacheNewStealthAddressForCoin(self, coin_type):
        self.log.debug(f"cacheNewStealthAddressForCoin {Coins(coin_type).name}")

        if coin_type == Coins.LTC_MWEB:
            coin_type = Coins.LTC
        ci = self.ci(coin_type)
        key_str = "stealth_addr_" + ci.coin_name().lower()
        addr = ci.getNewStealthAddress()
        self.setStringKV(key_str, addr)
        return addr

    def getCachedStealthAddressForCoin(self, coin_type, cursor=None):

        if coin_type == Coins.LTC_MWEB:
            coin_type = Coins.LTC
        ci = self.ci(coin_type)
        key_str = "stealth_addr_" + ci.coin_name().lower()
        use_cursor = self.openDB(cursor)
        try:
            addr = self.getStringKV(key_str, use_cursor)
            if addr is None:
                addr = ci.getNewStealthAddress()
                self.log.info(f"Generated new stealth address for {ci.coin_name()}")
                self.setStringKV(key_str, addr, use_cursor)
        finally:
            if cursor is None:
                self.closeDB(use_cursor)
        return addr

    def getCachedWalletRestoreHeight(self, ci, cursor=None):
        self.log.debug(f"getCachedWalletRestoreHeight {ci.coin_name()}")

        key_str = "restore_height_" + ci.coin_name().lower()
        use_cursor = self.openDB(cursor)
        try:
            try:
                wrh = self.getIntKV(key_str, use_cursor)
            except Exception:
                wrh = ci.getWalletRestoreHeight()
                self.log.info(f"Found restore height for {ci.coin_name()}, block {wrh}")
                self.setIntKV(key_str, wrh, use_cursor)
        finally:
            if cursor is None:
                self.closeDB(use_cursor)
        return wrh

    def getWalletRestoreHeight(self, ci, cursor=None):
        wrh = ci._restore_height
        if wrh is not None:
            return wrh
        found_height = self.getCachedWalletRestoreHeight(ci, cursor=cursor)
        ci.setWalletRestoreHeight(found_height)
        return found_height

    def getChainBHeightStart(self, ci, cursor=None) -> int:
        """Height to scan for a swap's coin B lock from, at least the wallet's restore height."""
        height: int = ci.getChainHeight()
        wallet_restore_height: int = self.getWalletRestoreHeight(ci, cursor)
        if height < wallet_restore_height:
            self.log.warning(
                f"{ci.coin_name()} swap restore height clamped to {wallet_restore_height}."
            )
            return wallet_restore_height
        return height

    def getNewContractId(self, cursor):
        self._contract_count += 1
        cursor.execute(
            'UPDATE kv_int SET value = :value WHERE KEY="contract_count"',
            {"value": self._contract_count},
        )
        return self._contract_count

    def getProofOfFunds(self, coin_type, amount_for: int, extra_commit_bytes):
        ci = self.ci(coin_type)
        self.log.debug(
            f"getProofOfFunds {ci.coin_name()} {ci.format_amount(amount_for)}"
        )

        if self.coin_clients[coin_type]["connection_type"] not in ("rpc", "electrum"):
            return (None, None, None)

        return ci.getProofOfFunds(amount_for, extra_commit_bytes)

    def saveBidInSession(
        self,
        bid_id: bytes,
        bid,
        cursor,
        xmr_swap=None,
        save_in_progress=None,
        notify: bool = True,
    ) -> None:
        self.add(bid, cursor, upsert=True)
        if bid.initiate_tx:
            self.add(bid.initiate_tx, cursor, upsert=True)
        if bid.participate_tx:
            self.add(bid.participate_tx, cursor, upsert=True)
        if bid.xmr_a_lock_tx:
            self.add(bid.xmr_a_lock_tx, cursor, upsert=True)
        if bid.xmr_a_lock_spend_tx:
            self.add(bid.xmr_a_lock_spend_tx, cursor, upsert=True)
        if bid.xmr_b_lock_tx:
            self.add(bid.xmr_b_lock_tx, cursor, upsert=True)
        for tx_type, tx in bid.txns.items():
            self.add(tx, cursor, upsert=True)
        if xmr_swap is not None:
            self.add(xmr_swap, cursor, upsert=True)

        if save_in_progress is not None:
            if not isinstance(save_in_progress, Offer):
                raise ValueError("Must specify offer for save_in_progress")
            self.swaps_in_progress[bid_id] = (bid, save_in_progress)  # (bid, offer)

        if notify:
            self.notifyBidChanged(bid_id)

    def saveBid(self, bid_id: bytes, bid, xmr_swap=None, cursor=None) -> None:
        try:
            use_cursor = self.openDB(cursor)
            self.saveBidInSession(bid_id, bid, use_cursor, xmr_swap)
        finally:
            if cursor is None:
                self.closeDB(use_cursor)

    def createActionInSession(
        self, delay: int, action_type: int, linked_id: bytes, cursor
    ) -> None:
        self.log.debug(f"createAction {action_type} {self.log.id(linked_id)}")
        now: int = self.getTime()
        action = Action(
            active_ind=1,
            created_at=now,
            trigger_at=now + delay,
            action_type=action_type,
            linked_id=linked_id,
        )
        self.add(action, cursor)
        for debug_case in self._debug_cases:
            bid_id, debug_ind = debug_case
            if bid_id == linked_id and debug_ind == DebugTypes.DUPLICATE_ACTIONS:
                action = Action(
                    active_ind=1,
                    created_at=now,
                    trigger_at=now + delay + 3,
                    action_type=action_type,
                    linked_id=linked_id,
                )
                self.add(action, cursor)

    def createAction(self, delay: int, action_type: int, linked_id: bytes) -> None:
        cursor = self.openDB()
        try:
            self.createActionInSession(delay, action_type, linked_id, cursor)
        finally:
            self.closeDB(cursor)

    def logEvent(
        self,
        linked_type: int,
        linked_id: bytes,
        event_type: int,
        event_msg: str,
        cursor,
    ) -> None:
        entry = EventLog(
            active_ind=1,
            created_at=self.getTime(),
            linked_type=linked_type,
            linked_id=linked_id,
            event_type=int(event_type),
            event_msg=event_msg,
        )

        use_cursor = self.openDB(cursor)
        try:
            self.add(entry, use_cursor)
        finally:
            if cursor is None:
                self.closeDB(use_cursor)

    def logBidEvent(
        self, bid_id: bytes, event_type: int, event_msg: str, cursor
    ) -> None:
        self.log.debug(f"logBidEvent {self.log.id(bid_id)} {event_type} {event_msg}")
        self.logEvent(Concepts.BID, bid_id, event_type, event_msg, cursor)
        self.notifyBidChanged(bid_id)

    def notifyBidChanged(self, bid_id: bytes) -> None:
        if not self.ws_server:
            return
        if self._db_lock_held():
            self._pending_bid_notifications.add(bid_id)
        else:
            self._broadcastBidChanged(bid_id)

    def _broadcastBidChanged(self, bid_id: bytes) -> None:
        if not self.ws_server:
            return
        try:
            self.ws_server.send_message_to_all(
                json.dumps({"event": "bid_changed", "bid_id": bid_id.hex()})
            )
        except Exception as e:  # noqa: F841
            self.log.debug(f"notifyBidChanged failed: {e}")

    def _onDBCommitted(self) -> None:
        pending = self._pending_bid_notifications
        if not pending:
            return
        self._pending_bid_notifications = set()
        for bid_id in pending:
            self._broadcastBidChanged(bid_id)

    def _onDBRolledBack(self) -> None:
        self._pending_bid_notifications.clear()

    def countEvents(
        self, linked_type: int, linked_id: bytes, event_type: int, cursor
    ) -> int:
        q = cursor.execute(
            "SELECT COUNT(*) FROM eventlog WHERE linked_type = :linked_type AND linked_id = :linked_id AND event_type = :event_type",
            {
                "linked_type": int(Concepts.BID),
                "linked_id": linked_id,
                "event_type": int(event_type),
            },
        ).fetchone()
        return q[0]

    def countBidEvents(self, bid, event_type: int, cursor) -> int:
        return self.countEvents(int(Concepts.BID), bid.bid_id, int(event_type), cursor)

    def getEvents(self, linked_type: int, linked_id: bytes):
        events = []
        cursor = self.openDB()
        try:
            for entry in self.query(
                EventLog, cursor, {"linked_type": linked_type, "linked_id": linked_id}
            ):
                events.append(entry)
            return events
        finally:
            self.closeDB(cursor, commit=False)

    def addMessageLink(
        self,
        linked_type: int,
        linked_id: int,
        msg_type: int,
        msg_id: bytes,
        msg_sequence: int = 0,
        cursor=None,
    ) -> None:
        entry = MessageLink(
            active_ind=1,
            created_at=self.getTime(),
            linked_type=linked_type,
            linked_id=linked_id,
            msg_type=int(msg_type),
            msg_sequence=msg_sequence,
            msg_id=msg_id,
        )

        use_cursor = self.openDB(cursor)
        try:
            self.add(entry, use_cursor)
        finally:
            if cursor is None:
                self.closeDB(use_cursor)

    def getLinkedMessageId(
        self,
        linked_type: int,
        linked_id: int,
        msg_type: int,
        msg_sequence: int = 0,
        cursor=None,
    ) -> bytes:
        try:
            use_cursor = self.openDB(cursor)
            q = use_cursor.execute(
                "SELECT msg_id FROM message_links WHERE linked_type = :linked_type AND linked_id = :linked_id AND msg_type = :msg_type AND msg_sequence = :msg_sequence",
                {
                    "linked_type": linked_type,
                    "linked_id": linked_id,
                    "msg_type": msg_type,
                    "msg_sequence": msg_sequence,
                },
            ).fetchone()
            return q[0]
        finally:
            if cursor is None:
                self.closeDB(use_cursor, commit=False)

    def countMessageLinks(
        self,
        linked_type: int,
        linked_id: int,
        msg_type: int,
        msg_sequence: int = 0,
        cursor=None,
    ) -> int:
        try:
            use_cursor = self.openDB(cursor)
            q = use_cursor.execute(
                "SELECT COUNT(*) FROM message_links WHERE linked_type = :linked_type AND linked_id = :linked_id AND msg_type = :msg_type AND msg_sequence = :msg_sequence",
                {
                    "linked_type": linked_type,
                    "linked_id": linked_id,
                    "msg_type": msg_type,
                    "msg_sequence": msg_sequence,
                },
            ).fetchone()
            return q[0]
        finally:
            if cursor is None:
                self.closeDB(use_cursor, commit=False)

    def setBidAmounts(
        self, amount: int, offer, extra_options, ci_from
    ) -> (int, int, int):
        if "amount_to" in extra_options:
            amount_to: int = extra_options["amount_to"]
        elif "bid_rate" in extra_options:
            bid_rate = extra_options["bid_rate"]
            amount_to: int = int((amount * bid_rate) // ci_from.COIN())
            if not offer.rate_negotiable:
                self.log.warning(
                    "Fixed-rate offer bids should set amount to instead of bid rate."
                )
        else:
            amount_to: int = (
                offer.amount_to
                if amount == offer.amount_from
                else (amount * offer.rate) // ci_from.COIN()
            )
        bid_rate: int = ci_from.make_int(amount_to / amount, r=1)

        if offer.amount_negotiable and not offer.rate_negotiable:

            if extra_options.get("adjust_amount_for_rate", True):
                self.log.debug(
                    "Attempting to reduce amount to match offer rate within tolerance."
                )

                adjust_tries: int = min(
                    10000 if ci_from.exp() > 8 else 1000,
                    amount - offer.min_bid_amount + 1,
                )
                best_amount = amount
                best_amount_to = amount_to
                best_bid_rate = bid_rate
                best_diff = abs(bid_rate - offer.rate)

                for i in range(adjust_tries):
                    test_amount = amount - i
                    test_amount_to: int = int(
                        (test_amount * offer.rate) // ci_from.COIN()
                    )
                    test_bid_rate: int = ci_from.make_int(
                        test_amount_to / test_amount, r=1
                    )
                    test_diff = abs(test_bid_rate - offer.rate)

                    if test_diff < best_diff and self.ratesMatch(
                        test_bid_rate, offer.rate, offer.rate
                    ):
                        best_amount = test_amount
                        best_amount_to = test_amount_to
                        best_bid_rate = test_bid_rate
                        best_diff = test_diff

                        if test_diff == 0:
                            break

                    if not self.ratesMatch(test_bid_rate, offer.rate, offer.rate):
                        test_amount_to -= 1
                        test_bid_rate: int = ci_from.make_int(
                            test_amount_to / test_amount, r=1
                        )
                        test_diff = abs(test_bid_rate - offer.rate)

                        if test_diff < best_diff and self.ratesMatch(
                            test_bid_rate, offer.rate, offer.rate
                        ):
                            best_amount = test_amount
                            best_amount_to = test_amount_to
                            best_bid_rate = test_bid_rate
                            best_diff = test_diff

                            if test_diff == 0:
                                break

                        if amount == test_amount and amount_to == test_amount_to:
                            break

                        if best_diff == abs(bid_rate - offer.rate):
                            best_amount = test_amount
                            best_amount_to = test_amount_to
                            best_bid_rate = test_bid_rate
                        break
                if best_amount != amount or best_amount_to != amount_to:
                    if amount != best_amount:
                        msg: str = "Reducing bid amount-from"
                        if not self.log.safe_logs:
                            msg += f" from {amount} to {best_amount} to match offer rate (diff: {best_diff})."
                        self.log.info(msg)
                    elif amount_to != best_amount_to:
                        msg: str = "Reducing bid amount-to"
                        if not self.log.safe_logs:
                            msg += f" from {amount_to} to {best_amount_to} to match offer rate (diff: {best_diff})."
                        self.log.info(msg)
                    amount = best_amount
                    amount_to = best_amount_to
                    bid_rate = best_bid_rate
        return amount, amount_to, bid_rate

    def createSubfeeBidTx(self, offer_id: bytes, amount_to: int, rate: int) -> dict:
        self.log.debug(
            f"createSubfeeBidTx for offer: {self.log.id(offer_id)}, amount to: {amount_to}"
        )

        offer, xmr_offer = self.getXmrOffer(offer_id)
        ensure(offer, f"Offer not found: {self.log.id(offer_id)}.")
        ensure(xmr_offer, f"Adaptor-sig offer not found: {self.log.id(offer_id)}.")
        ensure(
            offer.amount_negotiable,
            f"Offer amounts are final: {self.log.id(offer_id)}.",
        )
        if offer.swap_type != SwapTypes.XMR_SWAP:
            raise ValueError("TODO")
        ci_to = self.ci(offer.coin_to)
        ci_from = self.ci(offer.coin_from)
        pi = self.pi(SwapTypes.XMR_SWAP)
        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)

        if not reverse_bid and offer.coin_to in self.xmr_based_coins + (
            Coins.PART_ANON,
            Coins.PART_BLIND,
        ):
            raise ValueError("TODO")

        feerate: int = xmr_offer.b_fee_rate
        if reverse_bid:
            # Create ITX
            lock_txa: bytes = pi.getFundedInitiateTxTemplate(
                ci_to, amount_to, sub_fee=True, feerate=feerate
            )
            tx_obj = ci_to.loadTx(lock_txa, allow_witness=False)
            lock_vout: int = pi.getMockITxSwapVout(ci_to, tx_obj)
            amount_to_out: int = ci_to.getVoutValue(tx_obj.vout[lock_vout])
        else:
            # Create PTX
            mock_pk: bytes = pi.getMockPubkey(ci_to)
            lock_txb: bytes = ci_to.createBLockTx(mock_pk, amount_to)
            lock_txb = ci_to.fundTx(lock_txb, feerate, lock_unspents=False, subfee=True)
            tx_obj = ci_to.loadTx(lock_txb, allow_witness=False)
            lock_vout: int = pi.getMockPTxSwapVout(ci_to, tx_obj)
            amount_to_out: int = ci_to.getVoutValue(tx_obj.vout[lock_vout])

        amount_from_out: int = (amount_to_out * (10 ** ci_from.exp())) // rate
        extra_options = {"bid_rate": rate}
        amount_adjusted, amount_to_adjusted, bid_rate = self.setBidAmounts(
            amount_from_out, offer, extra_options, ci_from
        )
        if amount_to_adjusted < amount_to_out:
            ci_to.setVoutValue(tx_obj.vout[lock_vout], amount_to_adjusted)

        self.log.debug(
            f"Amounts after subfee: to {ci_to.format_amount(amount_to_adjusted)} {ci_to.ticker()}, from {ci_from.format_amount(amount_adjusted)} {ci_from.ticker()}"
        )
        tx_data: bytes = tx_obj.serialize_without_witness()
        return {
            "amount_from": amount_adjusted,
            "amount_to": amount_to_adjusted,
            "bid_tx": tx_data,
        }

    def postBid(
        self, offer_id: bytes, amount: int, addr_send_from: str = None, extra_options={}
    ) -> bytes:
        # Bid to send bid.amount * bid.rate of coin_to in exchange for bid.amount of coin_from
        self.log.debug(f"postBid for offer: {self.log.id(offer_id)}")

        offer = self.getOffer(offer_id)
        ensure(offer, f"Offer not found: {self.log.id(offer_id)}.")
        ensure(offer.expire_at > self.getTime(), "Offer has expired")
        ensure(offer.active_ind == 1, "Offer not active")

        if offer.swap_type == SwapTypes.XMR_SWAP:
            return self.postXmrBid(offer_id, amount, addr_send_from, extra_options)

        if offer.swap_type == SwapTypes.EVM_XMR_SWAP:
            ensure(
                "dest_af" not in extra_options and "dest_bl" not in extra_options,
                "EVM swaps pay this wallet, a destination is not supported",
            )
            return evm_xmr_swap_1.postEvmXmrBid(
                self, offer_id, amount, addr_send_from, extra_options
            )

        ensure(
            offer.protocol_version >= MINPROTO_VERSION_SECRET_HASH,
            "Incompatible offer protocol version",
        )
        valid_for_seconds = extra_options.get("valid_for_seconds", 60 * 10)
        self.validateBidValidTime(
            offer.swap_type, offer.coin_from, offer.coin_to, valid_for_seconds
        )

        if not isinstance(amount, int):
            amount = int(amount)
            self.log.warning("postBid amount should be an integer type.")

        coin_from = Coins(offer.coin_from)
        coin_to = Coins(offer.coin_to)
        ci_from = self.ci(coin_from)
        ci_to = self.ci(coin_to)

        amount, amount_to, bid_rate = self.setBidAmounts(
            amount, offer, extra_options, ci_from
        )
        self.validateBidAmount(offer, amount, bid_rate)

        try:
            cursor = self.openDB()
            self.checkCoinsReady(coin_from, coin_to)

            now: int = self.getTime()
            encoded_proof_utxos = None
            if offer.swap_type == SwapTypes.SELLER_FIRST:
                proof_addr, proof_sig, proof_utxos = self.getProofOfFunds(
                    coin_to, amount_to, offer_id
                )
                if len(proof_utxos) > 0:
                    encoded_proof_utxos = ci_to.encodeProofUtxos(proof_utxos)
            else:
                raise ValueError("TODO")

            bid_addr: str = self.prepareSMSGAddress(
                addr_send_from, AddressTypes.BID, cursor
            )
            request_data = {
                "offer_id": offer_id.hex(),
                "amount_from": amount,
                "amount_to": amount_to,
            }
            bid_message_nets = self.selectMessageNetStringForConcept(
                Concepts.OFFER, offer_id, offer.message_nets, cursor
            )
            route_id, route_established = self.prepareMessageRoute(
                bid_message_nets,
                request_data,
                bid_addr,
                offer.addr_from,
                cursor,
                valid_for_seconds,
            )

            contract_count = self.getNewContractId(cursor)
            contract_pubkey = self.getContractPubkey(
                dt.datetime.fromtimestamp(now).date(), contract_count
            )

            bid = Bid(
                protocol_version=self.bidProtocolVersion(PROTOCOL_VERSION_SECRET_HASH),
                active_ind=1,
                offer_id=offer_id,
                amount=amount,  # amount of coin_from
                amount_to=amount_to,
                rate=bid_rate,
                pkhash_buyer=ci_from.pkh(contract_pubkey),
                proof_address=proof_addr,
                proof_signature=proof_sig,
                proof_utxos=encoded_proof_utxos,
                created_at=now,
                contract_count=contract_count,
                expire_at=now + valid_for_seconds,
                bid_addr=bid_addr,
                was_sent=True,
                chain_a_height_start=ci_from.getChainHeight(),
                chain_b_height_start=ci_to.getChainHeight(),
                message_nets=bid_message_nets,
            )

            pkhash_buyer_to = ci_to.pkh(contract_pubkey)
            if pkhash_buyer_to != bid.pkhash_buyer:
                # Different pubkey hash
                bid.pkhash_buyer_to = pkhash_buyer_to

            if route_id and route_established is False:
                msg_buf = self.getBidMessage(bid, offer)
                msg_valid: int = max(self.SMSG_SECONDS_IN_HOUR, valid_for_seconds)
                encrypted_msg = encryptMsg(
                    self,
                    bid.bid_addr,
                    offer.addr_from,
                    bytes((MessageTypes.BID,)) + msg_buf.to_bytes(),
                    msg_valid,
                    cursor,
                    timestamp=bid.created_at,
                    deterministic=True,
                    difficulty_target=self.routeSmsgDifficulty(),
                    smsg_version=(
                        SMSG_VERSION_HEADER_SIGNED
                        if self.headerSignedForPeers(offer, bid)
                        else SMSG_VERSION_LEGACY
                    ),
                )
                bid_id = smsgGetID(encrypted_msg)
                bid.setState(BidStates.CONNECT_REQ_SENT)
            else:
                bid_id = self.sendBidMessage(bid, offer, cursor)
                bid.setState(BidStates.BID_SENT)
            if route_id:
                message_route_link = DirectMessageRouteLink(
                    active_ind=2 if route_established else 1,
                    direct_message_route_id=route_id,
                    linked_type=Concepts.BID,
                    linked_id=bid_id,
                    created_at=bid.created_at,
                )
                self.add(message_route_link, cursor)

            bid.bid_id = bid_id

            self.saveBidInSession(bid_id, bid, cursor)

            if bid.state == BidStates.CONNECT_REQ_SENT:
                self.log.info(
                    f"BID {self.log.id(bid_id)} waiting for direct message route"
                )
            else:
                self.log.info(f"Sent BID {self.log.id(bid_id)}")
            return bid_id
        finally:
            self.closeDB(cursor)

    def getOffer(self, offer_id: bytes, cursor=None):
        try:
            use_cursor = self.openDB(cursor)
            return self.queryOne(Offer, use_cursor, {"offer_id": offer_id})
        finally:
            if cursor is None:
                self.closeDB(use_cursor, commit=False)

    def setTxBlockInfoFromHeight(self, ci, tx, height: int) -> None:
        try:
            tx.block_height = height
            block_header = ci.getBlockHeaderFromHeight(height)
            tx.block_hash = bytes.fromhex(block_header["hash"])
            tx.block_time = block_header["time"]  # Or median_time?
        except Exception as e:
            self.log.warning(f"setTxBlockInfoFromHeight failed {e}")

    def loadBidTxns(self, bid, cursor) -> None:
        bid.txns = {}
        for stx in self.query(SwapTx, cursor, {"bid_id": bid.bid_id}):
            if stx.tx_type == TxTypes.ITX:
                bid.initiate_tx = stx
            elif stx.tx_type == TxTypes.PTX:
                bid.participate_tx = stx
            elif stx.tx_type == TxTypes.XMR_SWAP_A_LOCK:
                bid.xmr_a_lock_tx = stx
            elif stx.tx_type == TxTypes.XMR_SWAP_A_LOCK_SPEND:
                bid.xmr_a_lock_spend_tx = stx
            elif stx.tx_type == TxTypes.XMR_SWAP_B_LOCK:
                bid.xmr_b_lock_tx = stx
            else:
                bid.txns[stx.tx_type] = stx

    def getXmrBidFromSession(self, cursor, bid_id: bytes, swap_cls=XmrSwap):
        bid = self.queryOne(Bid, cursor, {"bid_id": bid_id})
        xmr_swap = None
        if bid:
            xmr_swap = self.queryOne(swap_cls, cursor, {"bid_id": bid_id})
            self.loadBidTxns(bid, cursor)
        return bid, xmr_swap

    def getPlanReadyTimeout(self, plan_id: bytes, cursor) -> int:
        stored = self.getStringKV(f"plan_leg_timeout:{plan_id.hex()}", cursor)
        return int(stored) if stored else self._plan_leg_timeout

    def getPlanLegs(self, plan_id: bytes, cursor):
        legs = list(self.query(Bid, cursor, {"plan_id": plan_id}))
        for leg in legs:
            self.loadBidTxns(leg, cursor)
            # Only a retried leg stores a cohort, earlier placements share the plan.
            raw_cohort = self.getStringKV(f"bid_cohort:{leg.bid_id.hex()}", cursor)
            leg.cohort = bytes.fromhex(raw_cohort) if raw_cohort else plan_id
            leg.coin_a_seen = (
                leg.xmr_a_lock_tx is not None
                and leg.xmr_a_lock_tx.state
                in (
                    TxStates.TX_IN_MEMPOOL,
                    TxStates.TX_IN_CHAIN,
                    TxStates.TX_CONFIRMED,
                )
            )
            leg.xmr_swap = self.queryOne(XmrSwap, cursor, {"bid_id": leg.bid_id})
            leg.is_adaptor = leg.xmr_swap is not None
            # Only the coin B payer may lock a leg; on a reverse bid that is the receiver.
            leg_offer = self.queryOne(Offer, cursor, {"offer_id": leg.offer_id})
            if leg_offer is not None and leg_offer.swap_type == SwapTypes.EVM_XMR_SWAP:
                leg.offer = leg_offer
                leg.evm_swap = self.queryOne(EvmXmrSwap, cursor, {"bid_id": leg.bid_id})
                leg.is_adaptor = leg.evm_swap is not None
                leg.locks_coin_b = leg.is_adaptor and not evm_xmr_swap_1.weAreEvmSide(
                    self, leg_offer, leg
                )
                leg.coin_a_seen = (
                    leg.is_adaptor and leg.evm_swap.evm_lock_tx_id is not None
                )
                leg.lock_remaining_seconds = (
                    evm_xmr_swap_1.xmrLockRemaining(
                        self,
                        self.ci(
                            evm_xmr_swap_1.xmrCoin(
                                self, leg_offer.coin_from, leg_offer.coin_to
                            )
                        ),
                        leg.evm_swap,
                    )
                    if leg.locks_coin_b
                    else None
                )
                continue
            reverse_bid: bool = leg_offer is not None and self.is_reverse_ads_bid(
                leg_offer.coin_from, leg_offer.coin_to
            )
            leg.locks_coin_b = leg_offer is not None and (
                leg.was_received if reverse_bid else leg.was_sent
            )
            leg.lock_remaining_seconds = self.getLegLockRemaining(
                leg, leg_offer, reverse_bid, cursor
            )
        return legs

    def getPlanConfirmTimeout(self, ci_from, ready_timeout: int) -> int:
        """How long a ready cohort waits for a seen coin A lock to confirm,
        sized from coin A's own block time."""
        if "blocks_target" not in ci_from.chainparams():
            return ready_timeout
        expected: int = self.getConfirmAllowance(ci_from)
        return min(max(expected, ready_timeout), MAX_CONFIRM_WAIT_SECONDS)

    def getConfirmAllowance(self, ci) -> int:
        """Seconds to allow for a txn to reach blocks_confirmed."""
        n: int = ci.blocks_confirmed
        return int(
            (n + CONFIRM_TAIL_SIGMAS * math.sqrt(n)) * ci.chainparams()["blocks_target"]
        )

    def getAdaptorSigMinLock(self, coin_from, coin_to) -> int:
        """Shortest refund timelock that leaves the coin B lock its margin once
        the coin A lock has confirmed."""
        reverse_bid: bool = self.is_reverse_ads_bid(coin_from, coin_to)
        ci_a = self.ci(coin_to if reverse_bid else coin_from)
        ci_b = self.ci(coin_from if reverse_bid else coin_to)
        return self.getBLockMinMargin(ci_b) + self.getConfirmAllowance(ci_a)

    def getBLockMinMargin(self, ci_to) -> int:
        """Least time left on the coin A refund timelock to send a coin B lock
        with, the release and spend margins are checked again once it confirms."""
        return max(
            self._sc_lock_release_min_margin, self._sc_lock_spend_min_margin
        ) + self.getConfirmAllowance(ci_to)

    def getLegLockRemaining(self, leg, leg_offer, reverse_bid: bool, cursor):
        """Seconds left on a ready leg's coin A lock refund timelock, or None
        when it cannot be determined."""
        if leg.state != BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED or leg_offer is None:
            return None
        leg_xmr_offer = self.queryOne(
            XmrOffer, cursor, {"offer_id": leg_offer.offer_id}
        )
        if leg_xmr_offer is None:
            return None
        chain_a_ci = self.ci(leg_offer.coin_to if reverse_bid else leg_offer.coin_from)
        return self.coinALockRemaining(
            chain_a_ci, leg_offer, leg_xmr_offer.lock_time_1, leg.xmr_a_lock_tx
        )

    def coinALockRemaining(self, ci_from, offer, lock_time: int, tx) -> int | None:
        """Seconds until the lock_time CSV on tx's output matures, None for
        block count locks or while tx's block is unknown."""
        if offer.lock_type != TxLockTypes.SEQUENCE_LOCK_TIME or tx is None:
            return None
        return ci_from.csvLockRemaining(
            offer.lock_type, lock_time, tx.block_height, tx.block_time
        )

    def getCoinALockChainInfo(self, bid, xmr_swap, ci_from):
        """Live-check the leader's coin A lock tx against the node. Returns the
        node's view of the tx, None if unseen, and whether that view carries a
        verified value/index to validate against."""
        a_lock_tx_addr = ci_from.getSCLockScriptAddress(xmr_swap.a_lock_tx_script)
        double_check_value: bool = (
            ci_from.get_connection_type() == "rpc"
            and ci_from.interface_type() != Coins.PART_BLIND
        )
        lock_tx_chain_info = ci_from.getLockTxHeight(
            bid.xmr_a_lock_tx.txid,
            a_lock_tx_addr,
            bid.amount,
            bid.chain_a_height_start,
            vout=bid.xmr_a_lock_tx.vout,
            find_index=double_check_value,
        )
        return lock_tx_chain_info, double_check_value

    def coinALockSeen(self, bid, cursor) -> bool:
        """Whether the leader's coin A lock is on chain or in the mempool right
        now, checked live rather than from the persisted tx state."""
        if bid.xmr_a_lock_tx is None or bid.xmr_a_lock_tx.txid is None:
            return False
        xmr_swap = self.queryOne(XmrSwap, cursor, {"bid_id": bid.bid_id})
        offer, _ = self.getXmrOfferFromSession(cursor, bid.offer_id)
        if xmr_swap is None or offer is None:
            return False
        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        ci_from = self.ci(offer.coin_to if reverse_bid else offer.coin_from)
        lock_tx_chain_info, _ = self.getCoinALockChainInfo(bid, xmr_swap, ci_from)
        return lock_tx_chain_info is not None

    def getXmrBid(self, bid_id: bytes, cursor=None):
        try:
            use_cursor = self.openDB(cursor)
            return self.getXmrBidFromSession(use_cursor, bid_id)
        finally:
            if cursor is None:
                self.closeDB(use_cursor, commit=False)

    def getXmrOfferFromSession(self, cursor, offer_id: bytes):
        offer = self.queryOne(Offer, cursor, {"offer_id": offer_id})
        xmr_offer = None
        if offer:
            xmr_offer = self.queryOne(XmrOffer, cursor, {"offer_id": offer_id})
        return offer, xmr_offer

    def getXmrOffer(self, offer_id: bytes, cursor=None):
        try:
            use_cursor = self.openDB(cursor)
            return self.getXmrOfferFromSession(use_cursor, offer_id)
        finally:
            if cursor is None:
                self.closeDB(use_cursor, commit=False)

    def getBid(self, bid_id: bytes, cursor=None, with_txns=True):
        try:
            use_cursor = self.openDB(cursor)
            bid = self.queryOne(Bid, use_cursor, {"bid_id": bid_id})
            if bid and with_txns:
                self.loadBidTxns(bid, use_cursor)
            return bid
        finally:
            if cursor is None:
                self.closeDB(use_cursor, commit=False)

    def getBidAndOffer(self, bid_id: bytes, cursor=None, with_txns=True):
        try:
            use_cursor = self.openDB(cursor)
            bid = self.queryOne(Bid, use_cursor, {"bid_id": bid_id})
            offer = None
            if bid:
                offer = self.queryOne(Offer, use_cursor, {"offer_id": bid.offer_id})
                if with_txns:
                    self.loadBidTxns(bid, use_cursor)
            return bid, offer
        finally:
            if cursor is None:
                self.closeDB(use_cursor, commit=False)

    def getXmrBidAndOffer(self, bid_id: bytes, list_events=True):
        try:
            cursor = self.openDB()
            xmr_swap = None
            offer = None
            xmr_offer = None
            events = []

            bid = self.queryOne(Bid, cursor, {"bid_id": bid_id})
            if bid:
                offer = self.queryOne(Offer, cursor, {"offer_id": bid.offer_id})
                if offer and offer.swap_type == SwapTypes.XMR_SWAP:
                    xmr_swap = self.queryOne(XmrSwap, cursor, {"bid_id": bid.bid_id})
                    xmr_offer = self.queryOne(
                        XmrOffer, cursor, {"offer_id": bid.offer_id}
                    )
                elif offer and offer.swap_type == SwapTypes.EVM_XMR_SWAP:
                    xmr_swap = self.queryOne(EvmXmrSwap, cursor, {"bid_id": bid.bid_id})
                self.loadBidTxns(bid, cursor)
                if list_events:
                    events = self.list_bid_events(bid.bid_id, cursor)

            return bid, xmr_swap, offer, xmr_offer, events
        finally:
            self.closeDB(cursor, commit=False)

    def getIdentity(self, address: str):
        try:
            cursor = self.openDB()
            identity = self.queryOne(KnownIdentity, cursor, {"address": address})
            return identity
        finally:
            self.closeDB(cursor, commit=False)

    def list_bid_events(self, bid_id: bytes, cursor):
        query_str = (
            "SELECT created_at, event_type, event_msg FROM eventlog "
            + "WHERE active_ind = 1 AND linked_type = :linked_type AND linked_id = :linked_id "
        )
        q = cursor.execute(
            query_str, {"linked_type": int(Concepts.BID), "linked_id": bid_id}
        )
        events = []
        for row in q:
            events.append({"at": row[0], "desc": describeEventEntry(row[1], row[2])})

        query_str = (
            "SELECT created_at, trigger_at FROM actions "
            + "WHERE active_ind = 1 AND linked_id = :linked_id "
        )
        q = cursor.execute(query_str, {"linked_id": bid_id})
        for row in q:
            events.append(
                {
                    "at": row[0],
                    "desc": "Delaying until: {}".format(
                        format_timestamp(row[1], with_seconds=True)
                    ),
                }
            )

        return events

    def acceptBid(self, bid_id: bytes, cursor=None) -> None:
        self.log.info(f"Accepting bid {self.log.id(bid_id)}")

        try:
            use_cursor = self.openDB(cursor)

            bid, offer = self.getBidAndOffer(bid_id, use_cursor)
            ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
            ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")

            # With the initiate txn in the wallet the funds are out, the checks on committing them no longer apply
            funds_committed: bool = False
            if bid.initiate_tx is not None and bid.initiate_tx.tx_data is not None:
                funds_committed = self.ci(offer.coin_from).isWalletTransaction(
                    bid.initiate_tx.tx_data
                )
            ensure(funds_committed or offer.active_ind == 1, "Offer not active")

            # Ensure bid is still valid
            now: int = self.getTime()
            ensure(
                funds_committed or bid.expire_at > now + self._bid_accept_leeway,
                "Bid expired",
            )
            ensure(
                canAcceptBidState(bid.state),
                "Wrong bid state: {}".format(BidStates(bid.state).name),
            )
            if not funds_committed:
                self.validateRedeemMargin(
                    offer.swap_type, offer.coin_to, offer.lock_type, offer.lock_value
                )

            if offer.swap_type == SwapTypes.XMR_SWAP:
                ensure(
                    bid.protocol_version >= MINPROTO_VERSION_ADAPTOR_SIG,
                    "Incompatible bid protocol version",
                )
                reverse_bid: bool = self.is_reverse_ads_bid(
                    offer.coin_from, offer.coin_to
                )
                if reverse_bid:
                    return self.acceptADSReverseBid(bid_id, use_cursor)
                return self.acceptXmrBid(bid_id, use_cursor)

            if offer.swap_type == SwapTypes.EVM_XMR_SWAP:
                return evm_xmr_swap_1.acceptEvmXmrBid(self, bid_id, use_cursor)

            ensure(
                bid.protocol_version >= MINPROTO_VERSION_SECRET_HASH,
                "Incompatible bid protocol version",
            )

            reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
            budget_amount: int = bid.amount_to if reverse_bid else bid.amount
            if not funds_committed:
                self.checkCoinsReady(offer.coin_from, offer.coin_to)
                validate_offer_budget(
                    self,
                    offer,
                    budget_amount,
                    use_cursor,
                    in_flight=self.getOfferInFlightAmount(offer, use_cursor, bid_id),
                )
                self.validateOfferWalletFloor(offer, budget_amount, use_cursor, bid_id)

            if bid.contract_count is None:
                bid.contract_count = self.getNewContractId(use_cursor)

            coin_from = Coins(offer.coin_from)
            ci_from = self.ci(coin_from)
            ci_to = self.ci(offer.coin_to)
            bid_date = dt.datetime.fromtimestamp(bid.created_at).date()

            secret = self.getContractSecret(bid_date, bid.contract_count)
            secret_hash = sha256(secret)

            pubkey_refund = self.getContractPubkey(bid_date, bid.contract_count)
            pkhash_refund = ci_from.pkh(pubkey_refund)

            if coin_from in (Coins.DCR,):
                op_hash = OpCodes.OP_SHA256_DECRED
            else:
                op_hash = OpCodes.OP_SHA256

            if bid.initiate_tx is not None:
                txid = bid.initiate_tx.txid.hex()
                script = bid.initiate_tx.script
                self.log.warning(
                    f"Initiate txn {self.log.id(bid.initiate_tx.txid)} already exists for bid {self.log.id(bid_id)}"
                )
                # It was saved before its first publish, which may not have reached the node
                if bid.initiate_tx.tx_data is not None:
                    try:
                        answered: bool = (
                            ci_from.publishTx(bid.initiate_tx.tx_data) is not None
                        )
                    except Exception as e:
                        if not ci_from.isTxExistsError(str(e)):
                            raise
                        answered = True
                    if not answered:
                        raise TemporaryError(
                            f"No answer publishing the initiate txn for bid {self.log.id(bid_id)}."
                        )
                    if bid.getITxState() is None:
                        bid.setITxState(TxStates.TX_SENT)
                        if not self.countBidEvents(
                            bid, EventLogTypes.ITX_PUBLISHED, use_cursor
                        ):
                            self.logEvent(
                                Concepts.BID,
                                bid.bid_id,
                                EventLogTypes.ITX_PUBLISHED,
                                "",
                                use_cursor,
                            )
            else:
                if offer.lock_type < TxLockTypes.ABS_LOCK_BLOCKS:
                    sequence = ci_from.getExpectedSequence(
                        offer.lock_type, offer.lock_value
                    )
                    script = atomic_swap_1.buildContractScript(
                        sequence,
                        secret_hash,
                        bid.pkhash_buyer,
                        pkhash_refund,
                        op_hash=op_hash,
                    )
                else:
                    if offer.lock_type == TxLockTypes.ABS_LOCK_BLOCKS:
                        lock_value = ci_from.getChainHeight() + offer.lock_value
                    else:
                        lock_value = self.getTime() + offer.lock_value
                    self.log.debug(
                        f"Initiate {ci_from.coin_name()} lock_value {offer.lock_value} {lock_value}",
                    )
                    script = atomic_swap_1.buildContractScript(
                        lock_value,
                        secret_hash,
                        bid.pkhash_buyer,
                        pkhash_refund,
                        OpCodes.OP_CHECKLOCKTIMEVERIFY,
                        op_hash=op_hash,
                    )

                bid.pkhash_seller = ci_to.pkh(pubkey_refund)

                prefunded_tx = self.getPreFundedTx(
                    Concepts.OFFER,
                    offer.offer_id,
                    TxTypes.ITX_PRE_FUNDED,
                    cursor=use_cursor,
                )
                txn, lock_tx_vout = self.createInitiateTxn(
                    coin_from, bid_id, bid, script, prefunded_tx
                )

                # Store the signed refund txn in case wallet is locked when refund is possible
                refund_txn = self.createRefundTxn(
                    coin_from, txn, offer, bid, script, cursor=use_cursor
                )
                bid.initiate_txn_refund = bytes.fromhex(refund_txn)
                bid.initiate_tx = SwapTx(
                    bid_id=bid_id,
                    tx_type=TxTypes.ITX,
                    txid=ci_from.getTxid(bytes.fromhex(txn)),
                    vout=lock_tx_vout,
                    tx_data=bytes.fromhex(txn),
                    script=script,
                )
                # The refund txn must be on record before the initiate txn can be on chain
                self.saveBidInSession(bid_id, bid, use_cursor, notify=False)
                self.commitDB()

                txid = ci_from.publishTx(bytes.fromhex(txn))
                if txid is None:
                    raise TemporaryError(
                        f"No answer publishing the initiate txn for bid {self.log.id(bid_id)}."
                    )
                self.log.debug(
                    f"Submitted initiate txn {self.logIDT(txid)} to {ci_from.coin_name()} chain for bid {self.log.id(bid_id)}",
                )
                bid.setITxState(TxStates.TX_SENT)
                self.logEvent(
                    Concepts.BID,
                    bid.bid_id,
                    EventLogTypes.ITX_PUBLISHED,
                    "",
                    use_cursor,
                )

                # Check non-bip68 final
                if not ci_from.useBackend():
                    try:
                        txid = ci_from.publishTx(bid.initiate_txn_refund)
                        self.log.error(
                            f"Submit refund_txn unexpectedly worked {self.logIDT(bytes.fromhex(txid))}"
                        )
                    except Exception as e:
                        if ci_from.isTxNonFinalError(str(e)) is False:
                            self.log.error(f"Submit refund_txn unexpected error: {e}")
                            raise

            if txid is not None:
                msg_buf = BidAcceptMessage()
                msg_buf.bid_msg_id = bid_id
                msg_buf.initiate_txid = bytes.fromhex(txid)
                msg_buf.contract_script = bytes(script)

                # pkh sent in script is hashed with sha256, Decred expects blake256
                if bid.pkhash_seller != pkhash_refund:
                    msg_buf.pkhash_seller = bid.pkhash_seller

                bid_bytes = msg_buf.to_bytes()
                payload_hex = (
                    str.format("{:02x}", MessageTypes.BID_ACCEPT) + bid_bytes.hex()
                )

                msg_valid: int = self.getAcceptBidMsgValidTime(bid)
                accept_msg_id = self.sendMessage(
                    offer.addr_from,
                    bid.bid_addr,
                    payload_hex,
                    msg_valid,
                    use_cursor,
                    linked_type=Concepts.BID,
                    linked_id=bid_id,
                    message_nets=bid.message_nets,
                    header_signed=self.headerSignedForPeers(offer, bid),
                )

                self.addMessageLink(
                    Concepts.BID,
                    bid_id,
                    MessageTypes.BID_ACCEPT,
                    accept_msg_id,
                    cursor=use_cursor,
                )
                self.log.info(f"Sent BID_ACCEPT {self.logIDM(accept_msg_id)}")

                bid.setState(BidStates.BID_ACCEPTED)

                self.saveBidInSession(bid_id, bid, use_cursor)
                self.swaps_in_progress[bid_id] = (bid, offer)

        finally:
            if cursor is None:
                self.closeDB(use_cursor)

    def sendXmrSplitMessages(
        self,
        msg_type,
        addr_from: str,
        addr_to: str,
        xmr_swap,
        dleag: bytes,
        msg_valid: int,
        bid_msg_ids,
        cursor,
        message_nets,
        parent_msg_id: bytes = b"",
        header_signed: bool = False,
    ) -> None:

        dleag_split_size_init, dleag_split_size = xmr_swap.getMsgSplitInfo()
        sent_bytes = dleag_split_size_init

        num_sent = 1
        while sent_bytes < len(dleag):
            size_to_send: int = min(dleag_split_size, len(dleag) - sent_bytes)
            msg_buf = XmrSplitMessage(
                msg_id=xmr_swap.bid_id,
                msg_type=msg_type,
                sequence=num_sent,
                dleag=dleag[sent_bytes : sent_bytes + size_to_send],
                parent_msg_id=parent_msg_id,
            )
            msg_bytes = msg_buf.to_bytes()
            payload_hex = (
                str.format("{:02x}", MessageTypes.XMR_BID_SPLIT) + msg_bytes.hex()
            )
            bid_msg_ids[num_sent] = self.sendMessage(
                addr_from,
                addr_to,
                payload_hex,
                msg_valid,
                cursor,
                linked_type=Concepts.BID,
                linked_id=xmr_swap.bid_id,
                message_nets=message_nets,
                header_signed=header_signed,
            )
            num_sent += 1
            sent_bytes += size_to_send

    def getADSBidIntentMessage(self, bid, offer) -> bytes:
        valid_for_seconds: int = bid.expire_at - bid.created_at
        msg_buf = ADSBidIntentMessage()
        msg_buf.protocol_version = bid.protocol_version
        msg_buf.offer_msg_id = bid.offer_id
        msg_buf.time_valid = valid_for_seconds
        msg_buf.amount_from = bid.amount_to
        msg_buf.amount_to = bid.amount

        # Set msg_buf.message_nets to let the remote node know what networks to respond on.
        # bid.message_nets is a local field denoting the network/s to send to
        msg_buf.message_nets = self.getMessageNetsString()
        if bid.funds_proof:
            msg_buf.funds_proof = bid.funds_proof

        return msg_buf

    def sendADSBidIntentMessage(self, bid, offer, cursor) -> bytes:
        valid_for_seconds: int = bid.expire_at - bid.created_at
        msg_buf = self.getADSBidIntentMessage(bid, offer)
        msg_valid: int = max(self.SMSG_SECONDS_IN_HOUR, valid_for_seconds)
        payload_hex = (
            str.format("{:02x}", MessageTypes.ADS_BID_LF) + msg_buf.to_bytes().hex()
        )

        self.logD(
            LC.NET,
            f"sendADSBidIntentMessage offer.message_nets {offer.message_nets}, bid.message_nets {bid.message_nets}, msg_buf.message_nets {msg_buf.message_nets}",
        )
        return self.sendMessage(
            bid.bid_addr,
            offer.addr_from,
            payload_hex,
            msg_valid,
            cursor,
            linked_type=Concepts.BID,
            linked_id=bid.bid_id,
            timestamp=bid.created_at,
            deterministic=(False if bid.bid_id is None else True),
            message_nets=bid.message_nets,
            header_signed=self.headerSignedForPeers(offer, bid),
        )

    def getXmrBidMessage(self, bid, xmr_swap, offer) -> XmrBidMessage:
        valid_for_seconds: int = bid.expire_at - bid.created_at
        msg_buf = XmrBidMessage()
        msg_buf.protocol_version = bid.protocol_version
        msg_buf.offer_msg_id = bid.offer_id
        msg_buf.time_valid = valid_for_seconds
        msg_buf.amount = bid.amount
        msg_buf.amount_to = bid.amount_to

        msg_buf.dest_af = xmr_swap.dest_af
        msg_buf.pkaf = xmr_swap.pkaf
        msg_buf.kbvf = xmr_swap.vkbvf

        dleag_split_size_init, _ = xmr_swap.getMsgSplitInfo()
        if len(xmr_swap.kbsf_dleag) > dleag_split_size_init:
            msg_buf.kbsf_dleag = xmr_swap.kbsf_dleag[:dleag_split_size_init]
        else:
            msg_buf.kbsf_dleag = xmr_swap.kbsf_dleag

        # Set msg_buf.message_nets to let the remote node know what networks to respond on.
        # bid.message_nets is a local field denoting the network/s to send to
        msg_buf.message_nets = self.getMessageNetsString()
        if bid.funds_proof:
            msg_buf.funds_proof = bid.funds_proof

        return msg_buf

    def sendXmrBidMessage(self, bid, xmr_swap, offer, cursor) -> bytes:
        valid_for_seconds: int = bid.expire_at - bid.created_at

        ci_to = self.ci(offer.coin_to)

        msg_buf = self.getXmrBidMessage(bid, xmr_swap, offer)

        payload_hex = (
            str.format("{:02x}", MessageTypes.XMR_BID_FL) + msg_buf.to_bytes().hex()
        )
        msg_valid: int = max(self.SMSG_SECONDS_IN_HOUR, valid_for_seconds)

        self.logD(
            LC.NET,
            f"sendXmrBidMessage offer.message_nets {offer.message_nets}, bid.message_nets {bid.message_nets}, msg_buf.message_nets {msg_buf.message_nets}",
        )
        bid_msg_id = self.sendMessage(
            bid.bid_addr,
            offer.addr_from,
            payload_hex,
            msg_valid,
            cursor,
            linked_type=Concepts.BID,
            linked_id=bid.bid_id,
            timestamp=bid.created_at,
            deterministic=(False if bid.bid_id is None else True),
            message_nets=bid.message_nets,
            header_signed=self.headerSignedForPeers(offer, bid),
        )
        bid_id = bid_msg_id
        if bid.bid_id and bid_msg_id != bid.bid_id:
            self.log.warning(
                f"sendXmrBidMessage: Mismatched bid ids: {bid.bid_id.hex()}, {bid_msg_id.hex()}."
            )

        bid_msg_ids = {}
        if xmr_swap.bid_id is None:
            xmr_swap.bid_id = bid_id
        if ci_to.curve_type() == Curves.ed25519:
            self.sendXmrSplitMessages(
                XmrSplitMsgTypes.BID,
                bid.bid_addr,
                offer.addr_from,
                xmr_swap,
                xmr_swap.kbsf_dleag,
                msg_valid,
                bid_msg_ids,
                cursor,
                message_nets=bid.message_nets,
                parent_msg_id=(
                    bid_id
                    if offer.protocol_version >= PROTOCOL_VERSION_SPLIT_PARENT
                    else b""
                ),
                header_signed=self.headerSignedForPeers(offer, bid),
            )
        for k, msg_id in bid_msg_ids.items():
            self.addMessageLink(
                Concepts.BID,
                bid_id,
                MessageTypes.BID,
                msg_id,
                msg_sequence=k,
                cursor=cursor,
            )

        return bid_msg_id

    def getBidMessage(self, bid, offer) -> BidMessage:
        valid_for_seconds: int = bid.expire_at - bid.created_at
        msg_buf = BidMessage()
        msg_buf.protocol_version = bid.protocol_version
        msg_buf.offer_msg_id = bid.offer_id
        msg_buf.time_valid = valid_for_seconds
        msg_buf.amount = bid.amount
        msg_buf.amount_to = bid.amount_to

        msg_buf.pkhash_buyer = bid.pkhash_buyer
        if bid.pkhash_buyer_to:
            msg_buf.pkhash_buyer_to = bid.pkhash_buyer_to

        msg_buf.proof_address = bid.proof_address
        msg_buf.proof_signature = bid.proof_signature

        if bid.proof_utxos:
            msg_buf.proof_utxos = bid.proof_utxos

        # Set msg_buf.message_nets to let the remote node know what networks to respond on.
        # bid.message_nets is a local field denoting the network/s to send to
        msg_buf.message_nets = self.getMessageNetsString()

        return msg_buf

    def sendBidMessage(self, bid, offer, cursor) -> bytes:
        valid_for_seconds: int = bid.expire_at - bid.created_at

        msg_buf = self.getBidMessage(bid, offer)

        payload_hex = str.format("{:02x}", MessageTypes.BID) + msg_buf.to_bytes().hex()
        msg_valid: int = max(self.SMSG_SECONDS_IN_HOUR, valid_for_seconds)

        self.logD(
            LC.NET,
            f"sendBidMessage offer.message_nets {offer.message_nets}, bid.message_nets {bid.message_nets}, msg_buf.message_nets {msg_buf.message_nets}",
        )
        bid_msg_id = self.sendMessage(
            bid.bid_addr,
            offer.addr_from,
            payload_hex,
            msg_valid,
            cursor,
            linked_type=Concepts.BID,
            linked_id=bid.bid_id,
            timestamp=bid.created_at,
            deterministic=(False if bid.bid_id is None else True),
            message_nets=bid.message_nets,
            header_signed=self.headerSignedForPeers(offer, bid),
        )
        if bid.bid_id and bid_msg_id != bid.bid_id:
            self.log.warning(
                f"sendBidMessage: Mismatched bid ids: {self.log.id(bid.bid_id)}, {self.log.id(bid_msg_id)}."
            )
        return bid_msg_id

    def prepareMessageRoute(
        self,
        message_nets,
        req_data,
        addr_from: str,
        addr_to: str,
        cursor,
        valid_for_seconds,
    ) -> (int, bool):
        if self._use_direct_message_routes is False:
            return None, False

        # message_nets contains the network selected to use:
        # TODO: allow multiple networks
        self.logD(LC.NET, f"prepareMessageRoute message_nets {message_nets}")

        if message_nets.startswith("b."):
            # TODO: get direct messages working through portals
            self.logD(LC.NET, "Not using route - bridged networks.")
            return None, False
        if len(message_nets) == 0:
            if len(self.active_networks) == 1:
                network_id: int = networkTypeToID(
                    self.active_networks[0].get("type", "smsg")
                )
            else:
                self.logD(LC.NET, "Not using route - Multiple networks.")
                return None, False
                # raise RuntimeError(
                #     "Network must be specified if multiple networks are active."
                # )
        else:
            network_id: int = networkTypeToID(message_nets)
        if network_id not in (MessageNetworks.SIMPLEX, MessageNetworks.NOSTR):
            return None, False
        try:
            net_i = self.getActiveNetworkInterface(network_id)
        except Exception as e:  # noqa: F841
            self.logD(
                LC.NET,
                f"Not using route - network interface not found for {network_id}.",
            )
            return None, False

        if network_id == MessageNetworks.NOSTR:
            return prepareNostrMessageRoute(
                self,
                net_i,
                req_data,
                addr_from,
                addr_to,
                cursor,
                valid_for_seconds,
                message_nets,
            )

        return prepareSimplexMessageRoute(
            self,
            net_i,
            req_data,
            addr_from,
            addr_to,
            cursor,
            valid_for_seconds,
            message_nets,
        )

    def earnestBurnFeeRate(self) -> int:
        ci_part = self.ci(Coins.PART)
        return ci_part.make_int(ci_part.get_fee_rate(ci_part._conf_target)[0])

    def postXmrBid(
        self, offer_id: bytes, amount: int, addr_send_from: str = None, extra_options={}
    ) -> bytes:
        # Bid to send bid.amount * bid.rate of coin_to in exchange for bid.amount of coin_from
        # Send MSG1L F -> L or MSG0F L -> F
        self.log.debug(f"postXmrBid {self.logIDO(offer_id)}")

        bypass_fee_validation: bool = extra_options.get("bypass_fee_validation", False)
        if bypass_fee_validation:
            self.log.warning("Post bid: Bypassing fee checks!")

        try:
            cursor = self.openDB()
            offer, xmr_offer = self.getXmrOffer(offer_id, cursor=cursor)

            ensure(offer, f"Offer not found: {self.log.id(offer_id)}.")
            ensure(xmr_offer, f"Adaptor-sig offer not found: {self.log.id(offer_id)}.")
            ensure(
                offer.protocol_version >= MINPROTO_VERSION_ADAPTOR_SIG,
                "Incompatible offer protocol version",
            )
            ensure(offer.expire_at > self.getTime(), "Offer has expired")
            ensure(offer.active_ind == 1, "Offer not active")
            if offer.swap_type != SwapTypes.XMR_SWAP:
                raise ValueError(f"TODO: Unknown swap type {offer.swap_type.name}")

            coin_from = Coins(offer.coin_from)
            coin_to = Coins(offer.coin_to)
            ci_from = self.ci(coin_from)
            ci_to = self.ci(coin_to)
            reverse_bid: bool = self.is_reverse_ads_bid(coin_from, coin_to)

            self.checkCoinsReady(coin_from, coin_to)

            ci_from.validateFeeRate(
                xmr_offer.a_fee_rate, Concepts.BID, bypass_fee_validation
            )
            ci_to.validateFeeRate(
                xmr_offer.b_fee_rate, Concepts.BID, bypass_fee_validation
            )

            if offer.earnest_burn_amount:
                earnest_burn.checkBurnAmount(self, offer, ci_from, xmr_offer.a_fee_rate)
                ci_part = self.ci(Coins.PART)
                burn_fee: int = ci_part.feeForVSize(
                    self.earnestBurnFeeRate(), ci_part.est_lock_tx_vsize()
                )
                ensure(
                    ci_part.getSpendableBalance()
                    >= offer.earnest_burn_amount + burn_fee,
                    f"Insufficient PART for the offer's earnest burn of {ci_part.format_amount(offer.earnest_burn_amount)}",
                )

            bid_created_at: int = self.getTime()
            valid_for_seconds: int = extra_options.get("valid_for_seconds", 60 * 10)

            if "prefunded_tx" in extra_options:
                pi = self.pi(SwapTypes.XMR_SWAP)
                prefunded_tx_data: bytes = extra_options["prefunded_tx"]
                if reverse_bid:
                    amount_to = pi.getMockITxSwapValue(ci_to, prefunded_tx_data)
                else:
                    amount_to = pi.getMockPTxSwapValue(ci_to, prefunded_tx_data)
                bid_rate: int = ci_from.make_int(amount_to / amount, r=1)

                prefunded_txid, prefunded_tx_fee_rate = (
                    ci_to.validatePrefundedTxAmounts(prefunded_tx_data)
                )
                self.log.info(f"Using prefunded tx: {self.log.id(prefunded_txid)}")
                ci_to.validateFeeRate(
                    prefunded_tx_fee_rate, Concepts.BID, bypass_fee_validation
                )
                if ci_to.useBackend():
                    ci_to.claimChangeAddresses(ci_to.loadTx(prefunded_tx_data), cursor)
            else:
                amount, amount_to, bid_rate = self.setBidAmounts(
                    amount, offer, extra_options, ci_from
                )

            if not (self.debug and extra_options.get("debug_skip_validation", False)):
                self.validateBidValidTime(
                    offer.swap_type, coin_from, coin_to, valid_for_seconds
                )
                self.validateBidAmount(offer, amount, bid_rate)

            # TODO: Better tx size estimate
            fee_rate_to = xmr_offer.b_fee_rate
            estimated_fee: int = ci_to.feeForVSize(
                fee_rate_to, ci_to.est_lock_tx_vsize()
            )

            # Reserved outputs fund a plan leg's lock, and the peer a bridged bid's
            if (
                "prefunded_tx" not in extra_options
                and "reserved_prevouts" not in extra_options
                and not extra_options.get("lock_funded_by_peer", False)
            ):
                self.ensureWalletCanSend(
                    ci_to,
                    offer.swap_type,
                    int(amount_to),
                    estimated_fee,
                    for_offer=False,
                )

            bid_addr: str = self.prepareSMSGAddress(
                addr_send_from, AddressTypes.BID, cursor
            )

            # Return id of route waiting to be established
            request_data = {
                "offer_id": offer_id.hex(),
                "amount_from": amount,
                "amount_to": amount_to,
            }
            bid_message_nets = self.selectMessageNetStringForConcept(
                Concepts.OFFER, offer.offer_id, offer.message_nets, cursor
            )
            route_id, route_established = self.prepareMessageRoute(
                bid_message_nets,
                request_data,
                bid_addr,
                offer.addr_from,
                cursor,
                valid_for_seconds,
            )

            if reverse_bid:
                reversed_rate: int = ci_to.make_int(amount / amount_to, r=1)

                xmr_swap = XmrSwap()
                xmr_swap.contract_count = self.getNewContractId(cursor)
                self.setMsgSplitInfo(xmr_swap)
                if "dest_bl" in extra_options:
                    xmr_swap.dest_bl = extra_options["dest_bl"]
                    ensure(
                        isinstance(xmr_swap.dest_bl, str),
                        "Swap destination must be string",
                    )
                    ensure(
                        ci_from.isValidAddress(xmr_swap.dest_bl),
                        f"Swap destination must be a valid {ci_from.ticker()} address",
                    )
                    self.log.info("Using supplied destination")
                    self.log.debug(f"Destination {xmr_swap.dest_bl}")

                bid = Bid(
                    protocol_version=self.bidProtocolVersion(
                        PROTOCOL_VERSION_ADAPTOR_SIG
                    ),
                    active_ind=1,
                    offer_id=offer_id,
                    amount=amount_to,
                    amount_to=amount,
                    rate=reversed_rate,
                    created_at=bid_created_at,
                    contract_count=xmr_swap.contract_count,
                    expire_at=bid_created_at + valid_for_seconds,
                    bid_addr=bid_addr,
                    was_sent=True,
                    was_received=False,
                    message_nets=bid_message_nets,
                )

                if offer.funds_proof:
                    bid.funds_proof = self.makeBidFundsProof(
                        offer,
                        xmr_offer,
                        self.getADSBidIntentMessage(bid, offer),
                        extra_options,
                        cursor,
                    )
                if route_id and route_established is False:
                    msg_buf = self.getADSBidIntentMessage(bid, offer)
                    msg_valid: int = max(self.SMSG_SECONDS_IN_HOUR, valid_for_seconds)
                    encrypted_msg = encryptMsg(
                        self,
                        bid.bid_addr,
                        offer.addr_from,
                        bytes((MessageTypes.ADS_BID_LF,)) + msg_buf.to_bytes(),
                        msg_valid,
                        cursor,
                        timestamp=bid.created_at,
                        deterministic=True,
                        difficulty_target=self.routeSmsgDifficulty(),
                        smsg_version=(
                            SMSG_VERSION_HEADER_SIGNED
                            if self.headerSignedForPeers(offer, bid)
                            else SMSG_VERSION_LEGACY
                        ),
                    )
                    bid_id = smsgGetID(encrypted_msg)
                    bid.setState(BidStates.CONNECT_REQ_SENT)
                else:
                    bid_id = self.sendADSBidIntentMessage(bid, offer, cursor)
                    bid.setState(BidStates.BID_REQUEST_SENT)
                if route_id:
                    message_route_link = DirectMessageRouteLink(
                        active_ind=2 if route_established else 1,
                        direct_message_route_id=route_id,
                        linked_type=Concepts.BID,
                        linked_id=bid_id,
                        created_at=bid_created_at,
                    )
                    self.add(message_route_link, cursor)
                bid.bid_id = bid_id
                xmr_swap.bid_id = bid.bid_id

                if "prefunded_tx" in extra_options:
                    prefunded_tx = PrefundedTx(
                        active_ind=1,
                        created_at=bid_created_at,
                        linked_type=Concepts.BID,
                        linked_id=bid.bid_id,
                        tx_type=TxTypes.ITX_PRE_FUNDED,
                        tx_data=extra_options["prefunded_tx"],
                    )
                    self.add(prefunded_tx, cursor)
                    ci_to.lockPrefundedTxInputs(
                        extra_options["prefunded_tx"], bid_id=bid.bid_id, cursor=cursor
                    )

                if bid.funds_proof and "reserved_prevouts" not in extra_options:
                    self.holdFundsProofOutputs(bid, offer, cursor)
                self.saveBidInSession(xmr_swap.bid_id, bid, cursor, xmr_swap)
                self.commitDB()

                if bid.state == BidStates.CONNECT_REQ_SENT:
                    self.log.info(
                        f"ADS_BID_LF {self.logIDB(xmr_swap.bid_id)} waiting for direct message route"
                    )
                else:
                    self.log.info(f"Sent ADS_BID_LF {self.logIDB(xmr_swap.bid_id)}")
                return xmr_swap.bid_id

            xmr_swap = XmrSwap()
            xmr_swap.contract_count = self.getNewContractId(cursor)
            self.setMsgSplitInfo(xmr_swap)

            if "dest_af" in extra_options:
                xmr_swap.dest_af = extra_options["dest_af"]
                ensure(
                    isinstance(xmr_swap.dest_af, bytes),
                    "Swap destination must be bytes",
                )
                self.log.info("Using supplied destination")
                self.log.debug(f"Destination {xmr_swap.dest_af.hex()}")
            else:
                address_out = self.getReceiveAddressFromPool(
                    coin_from, offer_id, TxTypes.XMR_SWAP_A_LOCK, cursor=cursor
                )
                if coin_from in (Coins.PART_BLIND,):
                    addrinfo = ci_from.rpc("getaddressinfo", [address_out])
                    xmr_swap.dest_af = bytes.fromhex(addrinfo["pubkey"])
                else:
                    xmr_swap.dest_af = ci_from.decodeAddress(address_out)
            ensure(
                self.isValidSwapDest(ci_from, xmr_swap.dest_af),
                "Invalid follower swap dest for coin from",
            )

            for_ed25519: bool = True if ci_to.curve_type() == Curves.ed25519 else False

            kbsf = None
            if "vkbvf" in extra_options:
                xmr_swap.vkbvf = extra_options["vkbvf"]
                ensure(ci_to.verifyKey(xmr_swap.vkbvf), "Invalid vkbvf supplied")
                xmr_swap.pkbvf = ci_to.getPubkey(xmr_swap.vkbvf)
            else:
                kbvf = self.getPathKey(
                    coin_from,
                    coin_to,
                    bid_created_at,
                    xmr_swap.contract_count,
                    KeyTypes.KBVF,
                    for_ed25519,
                )
                xmr_swap.vkbvf = kbvf
                xmr_swap.pkbvf = ci_to.getPubkey(xmr_swap.vkbvf)
            if "pkbsf" in extra_options:
                xmr_swap.pkbsf = extra_options["pkbsf"]
                ensure(ci_to.verifyPubkey(xmr_swap.pkbsf), "Invalid pkbsf supplied")
            else:
                kbsf = self.getPathKey(
                    coin_from,
                    coin_to,
                    bid_created_at,
                    xmr_swap.contract_count,
                    KeyTypes.KBSF,
                    for_ed25519,
                )
                xmr_swap.pkbsf = ci_to.getPubkey(kbsf)
            if "pkaf" in extra_options:
                xmr_swap.pkaf = extra_options["pkaf"]
                ensure(ci_from.verifyPubkey(xmr_swap.pkaf), "Invalid pkaf supplied")
            else:
                kaf = self.getPathKey(
                    coin_from,
                    coin_to,
                    bid_created_at,
                    xmr_swap.contract_count,
                    KeyTypes.KAF,
                )
                xmr_swap.pkaf = ci_from.getPubkey(kaf)

            if "kbsf_dleag" in extra_options:
                xmr_swap.kbsf_dleag = extra_options["kbsf_dleag"]
            elif ci_to.curve_type() == Curves.ed25519:
                xmr_swap.kbsf_dleag = ci_to.proveDLEAG(kbsf)
            elif ci_to.curve_type() == Curves.secp256k1:
                xmr_swap.kbsf_dleag = ci_to.signKeyProof(
                    kbsf, "proof kbsf owned for swap", offer_id
                )
            else:
                raise ValueError("Unknown curve")

            if ci_to.curve_type() == Curves.ed25519:
                ensure(
                    ci_to.verifyDLEAG(xmr_swap.kbsf_dleag), "kbsf invalid DLEAG proof"
                )
                xmr_swap.pkasf = xmr_swap.kbsf_dleag[0:33]
            elif ci_to.curve_type() == Curves.secp256k1:
                pk_proven = ci_to.verifyKeyProof(
                    xmr_swap.kbsf_dleag, "proof kbsf owned for swap", offer_id
                )
                ensure(pk_proven == xmr_swap.pkbsf, "kbsf proof pubkey mismatch")
                xmr_swap.pkasf = xmr_swap.pkbsf
            else:
                raise ValueError("Unknown curve")

            if kbsf:
                ensure(xmr_swap.pkasf == ci_from.getPubkey(kbsf), "pkasf != kbsf")

            bid = Bid(
                protocol_version=self.bidProtocolVersion(PROTOCOL_VERSION_ADAPTOR_SIG),
                active_ind=1,
                offer_id=offer_id,
                amount=amount,
                amount_to=amount_to,
                rate=bid_rate,
                created_at=bid_created_at,
                contract_count=xmr_swap.contract_count,
                expire_at=bid_created_at + valid_for_seconds,
                bid_addr=bid_addr,
                was_sent=True,
                message_nets=bid_message_nets,
            )

            if offer.funds_proof:
                xmr_swap.msg_split_info = funds_proof.splitInfoWithFullSplits(
                    xmr_swap, len(xmr_swap.kbsf_dleag)
                )
                bid.funds_proof = self.makeBidFundsProof(
                    offer,
                    xmr_offer,
                    self.getXmrBidMessage(bid, xmr_swap, offer),
                    extra_options,
                    cursor,
                )
            if route_id and route_established is False:
                msg_buf = self.getXmrBidMessage(bid, xmr_swap, offer)
                msg_valid: int = max(self.SMSG_SECONDS_IN_HOUR, valid_for_seconds)
                encrypted_msg = encryptMsg(
                    self,
                    bid.bid_addr,
                    offer.addr_from,
                    bytes((MessageTypes.XMR_BID_FL,)) + msg_buf.to_bytes(),
                    msg_valid,
                    cursor,
                    timestamp=bid.created_at,
                    deterministic=True,
                    difficulty_target=self.routeSmsgDifficulty(),
                    smsg_version=(
                        SMSG_VERSION_HEADER_SIGNED
                        if self.headerSignedForPeers(offer, bid)
                        else SMSG_VERSION_LEGACY
                    ),
                )
                bid_id = smsgGetID(encrypted_msg)
                bid.setState(BidStates.CONNECT_REQ_SENT)
            else:
                bid_id = self.sendXmrBidMessage(bid, xmr_swap, offer, cursor)
                bid.setState(BidStates.BID_SENT)
            if route_id:
                message_route_link = DirectMessageRouteLink(
                    active_ind=2 if route_established else 1,
                    direct_message_route_id=route_id,
                    linked_type=Concepts.BID,
                    linked_id=bid_id,
                    created_at=bid_created_at,
                )
                self.add(message_route_link, cursor)
            bid.bid_id = bid_id
            xmr_swap.bid_id = bid.bid_id
            if "dest_af" not in extra_options:
                cursor.execute(
                    "UPDATE addresspool SET bid_id = :bid_id"
                    " WHERE addr = :addr AND tx_type = :tx_type",
                    {
                        "bid_id": bid_id,
                        "addr": address_out,
                        "tx_type": int(TxTypes.XMR_SWAP_A_LOCK),
                    },
                )

            bid.chain_a_height_start = ci_from.getChainHeight()
            bid.chain_b_height_start = self.getChainBHeightStart(ci_to, cursor)
            if "prefunded_tx" in extra_options:
                prefunded_tx = PrefundedTx(
                    active_ind=1,
                    created_at=bid_created_at,
                    linked_type=Concepts.BID,
                    linked_id=bid.bid_id,
                    tx_type=TxTypes.PTX_PRE_FUNDED,
                    tx_data=extra_options["prefunded_tx"],
                )
                self.add(prefunded_tx, cursor)
                ci_to.lockPrefundedTxInputs(
                    extra_options["prefunded_tx"], bid_id=bid.bid_id, cursor=cursor
                )

            if bid.funds_proof and "reserved_prevouts" not in extra_options:
                self.holdFundsProofOutputs(bid, offer, cursor)
            self.saveBidInSession(bid.bid_id, bid, cursor, xmr_swap)
            if bid.state == BidStates.CONNECT_REQ_SENT:
                self.log.info(
                    f"XMR_BID_FL {self.logIDB(xmr_swap.bid_id)} waiting for direct message route"
                )
            else:
                self.log.info(f"Sent XMR_BID_FL {self.logIDB(xmr_swap.bid_id)}")
            return xmr_swap.bid_id
        finally:
            self.closeDB(cursor)

    def acceptXmrBid(self, bid_id: bytes, cursor=None) -> None:
        # MSG1F and MSG2F L -> F
        self.log.info(f"Accepting adaptor-sig bid {self.log.id(bid_id)}")

        now: int = self.getTime()
        funded_a_lock_tx = None
        try:
            use_cursor = self.openDB(cursor)
            bid, xmr_swap = self.getXmrBidFromSession(use_cursor, bid_id)
            ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
            ensure(xmr_swap, f"Adaptor-sig swap not found: {self.log.id(bid_id)}.")
            ensure(bid.expire_at > now + self._bid_accept_leeway, "Bid expired")

            last_bid_state = bid.state
            if last_bid_state == BidStates.SWAP_DELAYING:
                last_bid_state = getLastBidState(bid.states)

            ensure(
                canAcceptBidState(last_bid_state),
                "Wrong bid state: {}".format(str(BidStates(last_bid_state))),
            )
            ensure(
                bid.protocol_version >= MINPROTO_VERSION_ADAPTOR_SIG,
                "Incompatible bid protocol version",
            )

            offer, xmr_offer = self.getXmrOffer(bid.offer_id, cursor=use_cursor)
            ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
            ensure(
                xmr_offer, f"Adaptor-sig offer not found: {self.log.id(bid.offer_id)}."
            )
            reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
            # A reverse bid's taker is finishing a swap the maker already accepted
            if not reverse_bid:
                ensure(offer.expire_at > now, "Offer has expired")
                ensure(offer.active_ind == 1, "Offer not active")
            coin_from = Coins(offer.coin_to if reverse_bid else offer.coin_from)
            coin_to = Coins(offer.coin_from if reverse_bid else offer.coin_to)
            ci_from = self.ci(coin_from)
            ci_to = self.ci(coin_to)

            if xmr_swap.accept_prepared_at is not None:
                self.log.info(
                    f"Resending the prepared accept for bid {self.log.id(bid_id)}"
                )
                return self.sendXmrBidAccept(
                    bid, xmr_swap, offer, reverse_bid, ci_to, use_cursor
                )

            budget_amount: int = bid.amount_to if reverse_bid else bid.amount
            self.checkCoinsReady(offer.coin_from, offer.coin_to)
            validate_offer_budget(
                self,
                offer,
                budget_amount,
                use_cursor,
                in_flight=self.getOfferInFlightAmount(offer, use_cursor, bid_id),
            )
            self.validateOfferWalletFloor(offer, budget_amount, use_cursor, bid_id)

            a_fee_rate: int = (
                xmr_offer.b_fee_rate if reverse_bid else xmr_offer.a_fee_rate
            )

            if xmr_swap.contract_count is None:
                xmr_swap.contract_count = self.getNewContractId(use_cursor)

            for_ed25519: bool = True if ci_to.curve_type() == Curves.ed25519 else False
            kbvl = self.getPathKey(
                coin_from,
                coin_to,
                bid.created_at,
                xmr_swap.contract_count,
                KeyTypes.KBVL,
                for_ed25519,
            )
            kbsl = self.getPathKey(
                coin_from,
                coin_to,
                bid.created_at,
                xmr_swap.contract_count,
                KeyTypes.KBSL,
                for_ed25519,
            )

            kal = self.getPathKey(
                coin_from,
                coin_to,
                bid.created_at,
                xmr_swap.contract_count,
                KeyTypes.KAL,
            )

            xmr_swap.vkbvl = kbvl
            xmr_swap.pkbvl = ci_to.getPubkey(kbvl)
            xmr_swap.pkbsl = ci_to.getPubkey(kbsl)

            # Bids received before 0.19.5 stored vkbvf without a length check
            ensure(ci_to.verifyKey(xmr_swap.vkbvf), "Invalid key, vkbvf")
            xmr_swap.vkbv = ci_to.sumKeys(kbvl, xmr_swap.vkbvf)
            ensure(ci_to.verifyKey(xmr_swap.vkbv), "Invalid key, vkbv")
            xmr_swap.pkbv = ci_to.sumPubkeys(xmr_swap.pkbvl, xmr_swap.pkbvf)
            xmr_swap.pkbs = ci_to.sumPubkeys(xmr_swap.pkbsl, xmr_swap.pkbsf)

            xmr_swap.pkal = ci_from.getPubkey(kal)

            # MSG2F
            pi = self.pi(SwapTypes.XMR_SWAP)

            pkh_refund_to = ci_from.decodeAddress(
                self.getReceiveAddressFromPool(
                    coin_from,
                    bid_id,
                    TxTypes.XMR_SWAP_A_LOCK_REFUND_SPEND,
                    cursor=use_cursor,
                )
            )
            refundExtraArgs = dict()
            lockExtraArgs = dict()
            if self.isBchXmrSwap(offer):
                pkh_dest = xmr_swap.dest_af
                # refund script
                refundExtraArgs["mining_fee"] = a_fee_rate
                refundExtraArgs["out_1"] = ci_from.getScriptForPubkeyHash(pkh_refund_to)
                refundExtraArgs["out_2"] = ci_from.getScriptForPubkeyHash(pkh_dest)
                refundExtraArgs["public_key"] = xmr_swap.pkaf
                refundExtraArgs["timelock"] = xmr_offer.lock_time_2
                refund_lock_tx_script = ci_from.genScriptLockTxScript(
                    ci_from, xmr_swap.pkal, xmr_swap.pkaf, **refundExtraArgs
                )
                # will make use of this in `createSCLockRefundTx`
                refundExtraArgs["refund_lock_tx_script"] = refund_lock_tx_script

                # lock script
                lockExtraArgs["mining_fee"] = a_fee_rate
                lockExtraArgs["out_1"] = ci_from.getScriptForPubkeyHash(pkh_dest)
                lockExtraArgs["out_2"] = ci_from.scriptToP2SH32LockingBytecode(
                    refund_lock_tx_script
                )
                lockExtraArgs["public_key"] = xmr_swap.pkal
                lockExtraArgs["timelock"] = xmr_offer.lock_time_1

            xmr_swap.a_lock_tx_script = pi.genScriptLockTxScript(
                ci_from, xmr_swap.pkal, xmr_swap.pkaf, **lockExtraArgs
            )
            if reverse_bid and bid.was_sent:
                prefunded_tx = self.getPreFundedTx(
                    Concepts.BID,
                    bid_id,
                    TxTypes.ITX_PRE_FUNDED,
                    cursor=use_cursor,
                )
            else:
                prefunded_tx = self.getPreFundedTx(
                    Concepts.OFFER,
                    bid.offer_id,
                    TxTypes.ITX_PRE_FUNDED,
                    cursor=use_cursor,
                )

            if bid.debug_ind == DebugTypes.CREATE_INVALID_COIN_A_LOCK:
                bid.amount -= int(bid.amount * 0.1)
                self.log.debug(
                    f"Adaptor-sig bid {self.log.id(bid_id)}: Debug {bid.debug_ind} - Reducing lock a txn amount by 10% to {ci_from.format_amount(bid.amount)}.",
                )
                self.logBidEvent(
                    bid.bid_id,
                    EventLogTypes.DEBUG_TWEAK_APPLIED,
                    f"ind {bid.debug_ind}",
                    cursor,
                )

            if prefunded_tx:
                xmr_swap.a_lock_tx = pi.promoteMockTx(
                    ci_from, prefunded_tx, xmr_swap.a_lock_tx_script
                )
                self.log.info(f"Using pre-funded {ci_from.ticker()} tx")
            else:
                stored_prevouts = self.getStringKV(
                    f"bid_prevouts:{bid_id.hex()}", use_cursor
                )
                xmr_swap.a_lock_tx = ci_from.createSCLockTx(
                    bid.amount, xmr_swap.a_lock_tx_script, xmr_swap.vkbv
                )
                xmr_swap.a_lock_tx = ci_from.fundSCLockTx(
                    xmr_swap.a_lock_tx,
                    a_fee_rate,
                    xmr_swap.vkbv,
                    bid_id=bid.bid_id,
                    cursor=use_cursor,
                    prevouts=json.loads(stored_prevouts) if stored_prevouts else None,
                )
                funded_a_lock_tx = xmr_swap.a_lock_tx

            xmr_swap.a_lock_tx_id = ci_from.getTxid(xmr_swap.a_lock_tx)
            (
                xmr_swap.a_lock_refund_tx,
                xmr_swap.a_lock_refund_tx_script,
                xmr_swap.a_swap_refund_value,
            ) = ci_from.createSCLockRefundTx(
                xmr_swap.a_lock_tx,
                xmr_swap.a_lock_tx_script,
                xmr_swap.pkal,
                xmr_swap.pkaf,
                xmr_offer.lock_time_1,
                xmr_offer.lock_time_2,
                a_fee_rate,
                xmr_swap.vkbv,
                **refundExtraArgs,
            )
            xmr_swap.a_lock_refund_tx_id = ci_from.getTxid(xmr_swap.a_lock_refund_tx)
            prevout_amount = ci_from.getLockTxSwapOutputValue(bid, xmr_swap)
            xmr_swap.al_lock_refund_tx_sig = ci_from.signTx(
                kal,
                xmr_swap.a_lock_refund_tx,
                0,
                xmr_swap.a_lock_tx_script,
                prevout_amount,
            )
            v = ci_from.verifyTxSig(
                xmr_swap.a_lock_refund_tx,
                xmr_swap.al_lock_refund_tx_sig,
                xmr_swap.pkal,
                0,
                xmr_swap.a_lock_tx_script,
                prevout_amount,
            )
            ensure(v, "Invalid coin A lock refund tx leader sig")
            xmr_swap.a_lock_refund_spend_tx = ci_from.createSCLockRefundSpendTx(
                xmr_swap.a_lock_refund_tx,
                xmr_swap.a_lock_refund_tx_script,
                pkh_refund_to,
                a_fee_rate,
                xmr_swap.vkbv,
                **refundExtraArgs,
            )
            xmr_swap.a_lock_refund_spend_tx_id = ci_from.getTxid(
                xmr_swap.a_lock_refund_spend_tx
            )

            # Double check txns before sending
            self.log.debug(
                f"Bid: {self.log.id(bid_id)} - Double checking chain A lock txns are valid before sending bid accept."
            )
            check_lock_tx_inputs = False  # TODO: check_lock_tx_inputs without txindex
            _, xmr_swap.a_lock_tx_vout = ci_from.verifySCLockTx(
                xmr_swap.a_lock_tx,
                xmr_swap.a_lock_tx_script,
                bid.amount,
                xmr_swap.pkal,
                xmr_swap.pkaf,
                a_fee_rate,
                check_lock_tx_inputs,
                xmr_swap.vkbv,
                **lockExtraArgs,
            )

            _, _, lock_refund_vout = ci_from.verifySCLockRefundTx(
                xmr_swap.a_lock_refund_tx,
                xmr_swap.a_lock_tx,
                xmr_swap.a_lock_refund_tx_script,
                xmr_swap.a_lock_tx_id,
                xmr_swap.a_lock_tx_vout,
                xmr_offer.lock_time_1,
                xmr_swap.a_lock_tx_script,
                xmr_swap.pkal,
                xmr_swap.pkaf,
                xmr_offer.lock_time_2,
                bid.amount,
                a_fee_rate,
                xmr_swap.vkbv,
                **refundExtraArgs,
            )

            ci_from.verifySCLockRefundSpendTx(
                xmr_swap.a_lock_refund_spend_tx,
                xmr_swap.a_lock_refund_tx,
                xmr_swap.a_lock_refund_tx_id,
                xmr_swap.a_lock_refund_tx_script,
                xmr_swap.pkal,
                lock_refund_vout,
                xmr_swap.a_swap_refund_value,
                a_fee_rate,
                xmr_swap.vkbv,
                **refundExtraArgs,
            )

            if ci_to.curve_type() == Curves.ed25519:
                xmr_swap.kbsl_dleag = ci_to.proveDLEAG(kbsl)
            elif ci_to.curve_type() == Curves.secp256k1:
                xmr_swap.kbsl_dleag = ci_to.signKeyProof(
                    kbsl, "proof kbsl owned for swap", bid.bid_id
                )
                pk_proven = ci_to.verifyKeyProof(
                    xmr_swap.kbsl_dleag, "proof kbsl owned for swap", bid.bid_id
                )
                ensure(pk_proven == xmr_swap.pkbsl, "kbsl proof pubkey mismatch")
            else:
                raise ValueError("Unknown curve")

            if offer.earnest_burn_amount and not bid.was_sent:
                identity = self.queryOne(
                    KnownIdentity, use_cursor, {"address": bid.bid_addr}
                )
                xmr_swap.earnest_burn = not earnest_burn.isWaived(
                    self, identity, bid, offer, use_cursor
                )
                if xmr_swap.earnest_burn:
                    burn_tx = SwapTx(
                        bid_id=bid_id,
                        tx_type=TxTypes.EARNEST_BURN,
                        scan_height=self.ci(Coins.PART).getChainHeight(),
                    )
                    burn_tx.setState(TxStates.TX_NONE)
                    bid.txns[TxTypes.EARNEST_BURN] = burn_tx

            xmr_swap.accept_prepared_at = now
            self.saveBidInSession(
                bid_id, bid, use_cursor, xmr_swap=xmr_swap, notify=False
            )
            self.commitDB()
            funded_a_lock_tx = None

            return self.sendXmrBidAccept(
                bid, xmr_swap, offer, reverse_bid, ci_to, use_cursor
            )
        except Exception:
            if funded_a_lock_tx is not None:
                # a_lock_tx was not saved, nothing else will unlock these
                try:
                    ci_from.unlockInputs(funded_a_lock_tx, cursor=use_cursor)
                except Exception as e:
                    self.log.warning(f"unlockInputs failed {e}")
            raise
        finally:
            if cursor is None:
                self.closeDB(use_cursor)

    def sendXmrBidAccept(
        self, bid, xmr_swap, offer, reverse_bid: bool, ci_to, cursor
    ) -> bytes:
        bid_id: bytes = bid.bid_id
        msg_buf = XmrBidAcceptMessage()
        msg_buf.bid_msg_id = bid_id
        msg_buf.pkal = xmr_swap.pkal
        msg_buf.kbvl = xmr_swap.vkbvl
        if ci_to.curve_type() == Curves.ed25519:
            dleag_split_size_init, _ = xmr_swap.getMsgSplitInfo()
            msg_buf.kbsl_dleag = xmr_swap.kbsl_dleag[:dleag_split_size_init]
        else:
            msg_buf.kbsl_dleag = xmr_swap.kbsl_dleag

        # MSG2F
        msg_buf.a_lock_tx = xmr_swap.a_lock_tx
        msg_buf.a_lock_tx_script = xmr_swap.a_lock_tx_script
        msg_buf.a_lock_refund_tx = xmr_swap.a_lock_refund_tx
        msg_buf.a_lock_refund_tx_script = bytes(xmr_swap.a_lock_refund_tx_script)
        msg_buf.a_lock_refund_spend_tx = xmr_swap.a_lock_refund_spend_tx
        msg_buf.al_lock_refund_tx_sig = xmr_swap.al_lock_refund_tx_sig
        msg_buf.earnest_burn = bool(xmr_swap.earnest_burn)

        msg_bytes = msg_buf.to_bytes()
        payload_hex = (
            str.format("{:02x}", MessageTypes.XMR_BID_ACCEPT_LF) + msg_bytes.hex()
        )

        addr_from: str = bid.bid_addr if reverse_bid else offer.addr_from
        addr_to: str = offer.addr_from if reverse_bid else bid.bid_addr

        msg_valid: int = self.getAcceptBidMsgValidTime(bid)
        bid_msg_ids = {}
        bid_msg_ids[0] = self.sendMessage(
            addr_from,
            addr_to,
            payload_hex,
            msg_valid,
            cursor,
            linked_type=Concepts.BID,
            linked_id=bid_id,
            message_nets=bid.message_nets,
            header_signed=self.headerSignedForPeers(offer, bid),
        )

        if ci_to.curve_type() == Curves.ed25519:
            self.sendXmrSplitMessages(
                XmrSplitMsgTypes.BID_ACCEPT,
                addr_from,
                addr_to,
                xmr_swap,
                xmr_swap.kbsl_dleag,
                msg_valid,
                bid_msg_ids,
                cursor,
                bid.message_nets,
                parent_msg_id=(
                    bid_msg_ids[0]
                    if (offer if reverse_bid else bid).protocol_version
                    >= PROTOCOL_VERSION_SPLIT_PARENT
                    else b""
                ),
                header_signed=self.headerSignedForPeers(offer, bid),
            )

        with self.dbSavepoint(cursor, "accept_xmr_bid"):
            bid.setState(BidStates.BID_ACCEPTED)  # ADS
            self.saveBidInSession(bid_id, bid, cursor, xmr_swap=xmr_swap, notify=False)
            for k, msg_id in bid_msg_ids.items():
                self.addMessageLink(
                    Concepts.BID,
                    bid_id,
                    MessageTypes.BID_ACCEPT,
                    msg_id,
                    msg_sequence=k,
                    cursor=cursor,
                )
        self.notifyBidChanged(bid_id)

        # Add to swaps_in_progress only when waiting on txns
        self.log.info(f"Sent XMR_BID_ACCEPT_LF {self.log.id(bid_id)}")
        return bid_id

    def acceptADSReverseBid(self, bid_id: bytes, cursor=None) -> None:
        self.log.info(f"Accepting reverse adaptor-sig bid {self.log.id(bid_id)}")

        now: int = self.getTime()
        try:
            use_cursor = self.openDB(cursor)
            bid, xmr_swap = self.getXmrBidFromSession(use_cursor, bid_id)
            ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
            ensure(xmr_swap, f"Adaptor-sig swap not found: {self.log.id(bid_id)}.")
            ensure(bid.expire_at > now + self._bid_accept_leeway, "Bid expired")

            last_bid_state = bid.state
            if last_bid_state == BidStates.SWAP_DELAYING:
                last_bid_state = getLastBidState(bid.states)

            ensure(
                canAcceptBidState(last_bid_state),
                "Wrong bid state: {}".format(str(BidStates(last_bid_state))),
            )
            ensure(
                bid.protocol_version >= MINPROTO_VERSION_ADAPTOR_SIG,
                "Incompatible bid protocol version",
            )

            offer, xmr_offer = self.getXmrOffer(bid.offer_id, cursor=use_cursor)
            ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
            ensure(
                xmr_offer, f"Adaptor-sig offer not found: {self.log.id(bid.offer_id)}."
            )
            ensure(offer.expire_at > now, "Offer has expired")
            ensure(offer.active_ind == 1, "Offer not active")

            # Bid is reversed
            coin_from = Coins(offer.coin_to)
            coin_to = Coins(offer.coin_from)
            ci_from = self.ci(coin_from)
            ci_to = self.ci(coin_to)

            if xmr_swap.intent_accept_prepared_at is not None:
                self.log.info(
                    f"Resending the prepared accept for bid {self.log.id(bid_id)}"
                )
                self.sendADSBidIntentAccept(bid, xmr_swap, offer, ci_to, use_cursor)
                return

            self.checkCoinsReady(offer.coin_from, offer.coin_to)
            validate_offer_budget(
                self,
                offer,
                bid.amount_to,
                use_cursor,
                in_flight=self.getOfferInFlightAmount(offer, use_cursor, bid_id),
            )
            self.validateOfferWalletFloor(offer, bid.amount_to, use_cursor, bid_id)

            # TODO: Better tx size estimate
            fee_rate, fee_src = self.getFeeRateForCoin(coin_to, conf_target=2)
            fee_rate_from = ci_to.make_int(fee_rate)
            estimated_fee: int = ci_to.feeForVSize(
                fee_rate_from, ci_to.est_lock_tx_vsize()
            )
            self.ensureWalletCanSend(
                ci_to,
                offer.swap_type,
                bid.amount_to,
                estimated_fee,
                for_offer=False,
            )

            if xmr_swap.contract_count is None:
                xmr_swap.contract_count = self.getNewContractId(use_cursor)

            for_ed25519: bool = True if ci_to.curve_type() == Curves.ed25519 else False
            kbvf = self.getPathKey(
                coin_from,
                coin_to,
                bid.created_at,
                xmr_swap.contract_count,
                KeyTypes.KBVF,
                for_ed25519,
            )
            kbsf = self.getPathKey(
                coin_from,
                coin_to,
                bid.created_at,
                xmr_swap.contract_count,
                KeyTypes.KBSF,
                for_ed25519,
            )

            kaf = self.getPathKey(
                coin_from,
                coin_to,
                bid.created_at,
                xmr_swap.contract_count,
                KeyTypes.KAF,
            )

            address_out = self.getReceiveAddressFromPool(
                coin_from, bid_id, TxTypes.XMR_SWAP_A_LOCK, cursor=use_cursor
            )
            if coin_from == Coins.PART_BLIND:
                addrinfo = ci_from.rpc("getaddressinfo", [address_out])
                xmr_swap.dest_af = bytes.fromhex(addrinfo["pubkey"])
            else:
                xmr_swap.dest_af = ci_from.decodeAddress(address_out)

            xmr_swap.vkbvf = kbvf
            xmr_swap.pkbvf = ci_to.getPubkey(kbvf)
            xmr_swap.pkbsf = ci_to.getPubkey(kbsf)

            xmr_swap.pkaf = ci_from.getPubkey(kaf)

            xmr_swap_1.setDLEAG(xmr_swap, ci_to, kbsf, bid.offer_id)
            ensure(xmr_swap.pkasf == ci_from.getPubkey(kbsf), "pkasf != kbsf")

            xmr_swap.intent_accept_prepared_at = now
            self.saveBidInSession(
                bid_id, bid, use_cursor, xmr_swap=xmr_swap, notify=False
            )
            self.commitDB()

            self.sendADSBidIntentAccept(bid, xmr_swap, offer, ci_to, use_cursor)
        finally:
            if cursor is None:
                self.closeDB(use_cursor)

    def sendADSBidIntentAccept(self, bid, xmr_swap, offer, ci_to, cursor) -> None:
        bid_id: bytes = bid.bid_id
        dleag_split_size_init, _ = xmr_swap.getMsgSplitInfo()
        msg_buf = ADSBidIntentAcceptMessage()
        msg_buf.bid_msg_id = bid_id
        msg_buf.dest_af = xmr_swap.dest_af
        msg_buf.pkaf = xmr_swap.pkaf
        msg_buf.kbvf = xmr_swap.vkbvf
        msg_buf.kbsf_dleag = (
            xmr_swap.kbsf_dleag
            if len(xmr_swap.kbsf_dleag) < dleag_split_size_init
            else xmr_swap.kbsf_dleag[:dleag_split_size_init]
        )

        bid_bytes = msg_buf.to_bytes()
        payload_hex = (
            str.format("{:02x}", MessageTypes.ADS_BID_ACCEPT_FL) + bid_bytes.hex()
        )

        addr_from: str = offer.addr_from
        addr_to: str = bid.bid_addr
        msg_valid: int = self.getAcceptBidMsgValidTime(bid)
        bid_msg_ids = {}
        bid_msg_ids[0] = self.sendMessage(
            addr_from,
            addr_to,
            payload_hex,
            msg_valid,
            cursor,
            linked_type=Concepts.BID,
            linked_id=bid.bid_id,
            message_nets=bid.message_nets,
            header_signed=self.headerSignedForPeers(offer, bid),
        )

        if ci_to.curve_type() == Curves.ed25519:
            self.sendXmrSplitMessages(
                XmrSplitMsgTypes.BID,
                addr_from,
                addr_to,
                xmr_swap,
                xmr_swap.kbsf_dleag,
                msg_valid,
                bid_msg_ids,
                cursor,
                message_nets=bid.message_nets,
                parent_msg_id=(
                    bid_msg_ids[0]
                    if bid.protocol_version >= PROTOCOL_VERSION_SPLIT_PARENT
                    else b""
                ),
                header_signed=self.headerSignedForPeers(offer, bid),
            )

        bid.setState(BidStates.BID_REQUEST_ACCEPTED)

        for k, msg_id in bid_msg_ids.items():
            self.addMessageLink(
                Concepts.BID,
                bid_id,
                MessageTypes.ADS_BID_ACCEPT_FL,
                msg_id,
                msg_sequence=k,
                cursor=cursor,
            )
        self.log.info(f"Sent ADS_BID_ACCEPT_FL {self.logIDM(bid_msg_ids[0])}")
        self.saveBidInSession(bid_id, bid, cursor, xmr_swap=xmr_swap)

    def deactivateBidForReason(self, bid_id: bytes, new_state, cursor=None) -> None:
        try:
            use_cursor = self.openDB(cursor)
            bid, offer = self.getBidAndOffer(bid_id, use_cursor, with_txns=False)
            ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
            ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")

            bid.setState(new_state)
            self.deactivateBid(use_cursor, offer, bid)
            self.updateDB(
                bid,
                use_cursor,
                [
                    "bid_id",
                ],
            )
            self.commitDB()
        finally:
            if cursor is None:
                self.closeDB(use_cursor)

    def bidHasLockTx(self, bid, cursor) -> bool:
        for tx in (
            bid.initiate_tx,
            bid.participate_tx,
            bid.xmr_a_lock_tx,
            bid.xmr_b_lock_tx,
        ):
            # TX_NONE is a lock tx still awaited
            if tx is not None and tx.state != TxStates.TX_NONE:
                return True
        evm_swap = self.queryOne(EvmXmrSwap, cursor, {"bid_id": bid.bid_id})
        if evm_swap is not None and (evm_swap.evm_lock_tx_id or evm_swap.b_lock_tx_id):
            return True
        evm_lock = self.queryOne(
            EvmSignedTx, cursor, {"bid_id": bid.bid_id, "kind": "lock"}
        )
        return evm_lock is not None

    def abandonBid(self, bid_id: bytes) -> None:
        if not self.debug:
            cursor = self.openDB()
            try:
                bid = self.getBid(bid_id, cursor)
                ensure(bid is not None, "Bid not found")
                has_lock_tx: bool = self.bidHasLockTx(bid, cursor)
            finally:
                self.closeDB(cursor, commit=False)
            if has_lock_tx:
                raise ValueError(
                    "the bid has a lock tx, and abandoning it stops the refund; that needs debug mode"
                )
        self.log.info(f"Abandoning Bid {self.log.id(bid_id)}")
        self.deactivateBidForReason(bid_id, BidStates.BID_ABANDONED)

    def timeoutBid(self, bid_id: bytes, cursor=None) -> None:
        self.log.info(f"Bid {self.log.id(bid_id)} timed-out")
        self.deactivateBidForReason(bid_id, BidStates.SWAP_TIMEDOUT, cursor=cursor)

    def setBidError(
        self,
        bid,
        error_str: str,
        save_bid: bool = True,
        xmr_swap=None,
        cursor=None,
    ) -> None:
        self.log.error(f"Bid {self.log.id(bid.bid_id)} - {error_str}")
        self.logEvent(Concepts.BID, bid.bid_id, EventLogTypes.ERROR, error_str, cursor)
        bid.setState(BidStates.BID_ERROR)
        if save_bid:
            self.saveBid(bid.bid_id, bid, xmr_swap=xmr_swap, cursor=cursor)

    def createInitiateTxn(
        self, coin_type, bid_id: bytes, bid, initiate_script, prefunded_tx=None
    ) -> (str | None, int | None):
        if self.coin_clients[coin_type]["connection_type"] not in ("rpc", "electrum"):
            return None, None
        ci = self.ci(coin_type)

        if ci.using_segwit():
            p2wsh = ci.getScriptDest(initiate_script)
            addr_to = ci.encodeScriptDest(p2wsh)
        else:
            addr_to = ci.encode_p2sh(initiate_script)

        if prefunded_tx:
            self.log.debug(
                f"Using pre-funded initiate txn for coin {ci.coin_name()} to {addr_to} for bid {self.log.id(bid_id)}"
            )
            pi = self.pi(SwapTypes.SELLER_FIRST)
            txn_signed = pi.promoteMockTx(ci, prefunded_tx, initiate_script).hex()
        else:
            self.log.debug(
                f"Create initiate txn for coin {ci.coin_name()} to {addr_to} for bid {self.log.id(bid_id)}"
            )
            amount_from: int = bid.amount
            if bid.debug_ind == DebugTypes.MAKE_INVALID_ITX:
                amount_from -= 100
                self.logBidEvent(
                    bid.bid_id,
                    EventLogTypes.DEBUG_TWEAK_APPLIED,
                    f"Make invalid ITx for testing: {bid.debug_ind}",
                    None,
                )
            txn_signed = ci.createRawSignedTransaction(addr_to, amount_from)

        txjs = ci.describeTx(txn_signed)
        vout = getVoutByAddress(txjs, addr_to)
        ensure(vout is not None, "ITX vout not found")

        return txn_signed, vout

    def deriveParticipateScript(self, bid_id: bytes, bid, offer) -> bytearray:
        self.log.debug(f"deriveParticipateScript for bid {self.log.id(bid_id)}")

        coin_to = Coins(offer.coin_to)
        ci_to = self.ci(coin_to)

        secret_hash = atomic_swap_1.extractScriptSecretHash(bid.initiate_tx.script)
        pkhash_seller = bid.pkhash_seller

        if bid.pkhash_buyer_to and len(bid.pkhash_buyer_to) > 0:
            pkhash_buyer_refund = bid.pkhash_buyer_to
        else:
            pkhash_buyer_refund = bid.pkhash_buyer

        if coin_to in (Coins.DCR,):
            op_hash = OpCodes.OP_SHA256_DECRED
        else:
            op_hash = OpCodes.OP_SHA256

        # Participate txn is locked for half the time of the initiate txn
        lock_value = offer.lock_value // 2
        if offer.lock_type < TxLockTypes.ABS_LOCK_BLOCKS:
            sequence = ci_to.getExpectedSequence(offer.lock_type, lock_value)
            participate_script = atomic_swap_1.buildContractScript(
                sequence,
                secret_hash,
                pkhash_seller,
                pkhash_buyer_refund,
                op_hash=op_hash,
            )
        else:
            # Lock from the height or time of the block containing the initiate txn
            ci_from = self.ci(offer.coin_from)
            block_header = ci_from.getBlockHeaderFromHeight(
                bid.initiate_tx.chain_height
            )
            initiate_tx_block_hash = block_header["hash"]
            initiate_tx_block_time = block_header["time"]
            if offer.lock_type == TxLockTypes.ABS_LOCK_BLOCKS:
                # Walk the coin_to chain back until block time matches
                block_header_at = ci_to.getBlockHeaderAt(
                    initiate_tx_block_time, block_after=True
                )
                cblock_hash = block_header_at["hash"]
                cblock_height = block_header_at["height"]

                self.log.debug(
                    f"Setting lock value from height of block {ci_to.coin_name()} {cblock_hash}"
                )
                contract_lock_value = cblock_height + lock_value
            else:
                self.log.debug(
                    f"Setting lock value from time of block {ci_from.coin_name()} {initiate_tx_block_hash}"
                )
                contract_lock_value = initiate_tx_block_time + lock_value
            self.log.debug(
                f"participate {ci_to.coin_name()} lock_value {lock_value} {contract_lock_value}"
            )
            participate_script = atomic_swap_1.buildContractScript(
                contract_lock_value,
                secret_hash,
                pkhash_seller,
                pkhash_buyer_refund,
                OpCodes.OP_CHECKLOCKTIMEVERIFY,
                op_hash=op_hash,
            )
        return participate_script

    def createParticipateTxn(
        self, bid_id: bytes, bid, offer, participate_script: bytearray
    ):
        self.log.debug("createParticipateTxn")

        coin_to = Coins(offer.coin_to)

        if self.coin_clients[coin_to]["connection_type"] not in ("rpc", "electrum"):
            return None
        ci = self.ci(coin_to)

        amount_to: int = bid.amount_to

        if bid.debug_ind == DebugTypes.MAKE_INVALID_PTX:
            amount_to -= 1
            self.logBidEvent(
                bid.bid_id,
                EventLogTypes.DEBUG_TWEAK_APPLIED,
                f"Make invalid PTx for testing: {bid.debug_ind}",
                None,
            )

        if ci.using_segwit():
            p2wsh = ci.getScriptDest(participate_script)
            addr_to = ci.encodeScriptDest(p2wsh)
        else:
            addr_to = ci.encode_p2sh(participate_script)

        txn_signed = ci.createRawSignedTransaction(addr_to, amount_to)
        self.recordParticipateTxn(bid_id, bid, offer, participate_script, txn_signed)

        return txn_signed

    def getPlanHTLCLegs(self, plan_id: bytes, cursor):
        """Plan legs whose participate txn we owe, tagged with what the batch
        decision reads: whether each has sent one, whether its initiate txn has
        been seen, and how long its contract has left. Readiness itself is
        decided from the bid state."""
        legs = list(self.query(Bid, cursor, {"plan_id": plan_id}))
        for leg in legs:
            self.loadBidTxns(leg, cursor)
            raw_cohort = self.getStringKV(f"bid_cohort:{leg.bid_id.hex()}", cursor)
            leg.cohort = bytes.fromhex(raw_cohort) if raw_cohort else plan_id
            leg.sends_ptx = leg.was_sent
            leg.ptx_sent = (
                leg.participate_tx is not None and leg.participate_tx.txid is not None
            )
            leg.itx_seen = leg.initiate_tx is not None and leg.initiate_tx.state in (
                TxStates.TX_IN_MEMPOOL,
                TxStates.TX_IN_CHAIN,
                TxStates.TX_CONFIRMED,
            )
            leg_offer = self.queryOne(Offer, cursor, {"offer_id": leg.offer_id})
            leg.lock_value = leg_offer.lock_value if leg_offer else 0
            leg.lock_remaining_seconds = self.getITxLockRemaining(
                leg, leg_offer, cursor
            )
        return legs

    def getITxLockRemaining(self, leg, leg_offer, cursor):
        """Seconds left on a leg's initiate txn refund timelock, or None when it
        cannot be determined."""
        if leg_offer is None or leg_offer.lock_type != TxLockTypes.SEQUENCE_LOCK_TIME:
            return None
        if leg.initiate_tx is None or leg.initiate_tx.block_height is None:
            return None
        ci_from = self.ci(leg_offer.coin_from)
        # csvLockRemaining decodes a sequence, it is not given a lock value.
        return ci_from.csvLockRemaining(
            leg_offer.lock_type,
            ci_from.getExpectedSequence(leg_offer.lock_type, leg_offer.lock_value),
            leg.initiate_tx.block_height,
            leg.initiate_tx.block_time,
        )

    def getPTxLockMargin(self, bid, offer, participate_script: bytearray) -> int | None:
        """Seconds the initiate txn refund stays locked after the participate txn
        refund unlocks, or None for the block lock types."""
        if offer.lock_type == TxLockTypes.SEQUENCE_LOCK_TIME:
            itx_remaining = self.getITxLockRemaining(bid, offer, None)
            if itx_remaining is None:
                raise TemporaryError("Initiate txn lock remaining unknown")
            # The participate txn refund timelock starts once it confirms
            return (
                itx_remaining
                - offer.lock_value // 2
                - self.getConfirmAllowance(self.ci(offer.coin_to))
            )
        if offer.lock_type == TxLockTypes.ABS_LOCK_TIME:
            ptx_unlock: int = max(
                atomic_swap_1.extractScriptLockValue(participate_script),
                self.getTime(),
            )
            return (
                atomic_swap_1.extractScriptLockValue(bid.initiate_tx.script)
                - ptx_unlock
            )
        return None

    def validateRedeemMargin(
        self, swap_type, coin_to, lock_type, lock_value: int
    ) -> None:
        if swap_type in (
            SwapTypes.XMR_SWAP,
            SwapTypes.XMR_BCH_SWAP,
            SwapTypes.EVM_XMR_SWAP,
        ) or lock_type not in (
            TxLockTypes.SEQUENCE_LOCK_TIME,
            TxLockTypes.ABS_LOCK_TIME,
        ):
            return
        # The seller redeems the participate txn, locked for half the offer's lock, only while its refund is further off than the confirm allowance
        ci_to = self.ci(coin_to)
        confirm_time: int = (
            ci_to.blocks_confirmed * ci_to.chainparams()["blocks_target"]
        )
        min_ptx_lock: int = self.getConfirmAllowance(ci_to) + confirm_time
        ensure(
            lock_value // 2 > min_ptx_lock,
            f"lock_value too short for blocks_confirmed {ci_to.blocks_confirmed} on {ci_to.coin_name()}, minimum {2 * (min_ptx_lock + 1)}s",
        )

    def getPTxRefundRemaining(self, bid, offer) -> int | None:
        """Seconds until the participate txn refund unlocks, or None for the block
        lock types."""
        ptx = bid.participate_tx
        if offer.lock_type == TxLockTypes.SEQUENCE_LOCK_TIME:
            ci_to = self.ci(offer.coin_to)
            remaining = ci_to.csvLockRemaining(
                offer.lock_type,
                ci_to.getExpectedSequence(offer.lock_type, offer.lock_value // 2),
                ptx.block_height,
                ptx.block_time,
            )
            if remaining is None:
                raise TemporaryError("Participate txn refund lock remaining unknown")
            return remaining
        if offer.lock_type == TxLockTypes.ABS_LOCK_TIME:
            return atomic_swap_1.extractScriptLockValue(ptx.script) - self.getTime()
        return None

    def ensurePTxLockMargin(self, bid, offer, participate_script: bytearray) -> None:
        """Refuse a participate txn the seller could still redeem after refunding
        the initiate txn."""
        margin = self.getPTxLockMargin(bid, offer, participate_script)
        ensure(
            margin is None
            or margin > self.getConfirmAllowance(self.ci(offer.coin_from)),
            f"Initiate txn refund too close to the participate txn refund: {margin}s",
        )

    def sendPlanParticipateTx(self, bid_id: bytes, cursor) -> None:
        """Send this leg's participate txn together with every sibling leg of the
        same plan that is also waiting to send one, as a single transaction."""
        bid, offer = self.getBidAndOffer(bid_id, cursor)
        ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")

        if bid.participate_tx is not None and bid.participate_tx.txid is not None:
            self.log.warning(
                f"Participate tx {self.log.id(bid.participate_tx.txid)} exists for bid {self.log.id(bid_id)}."
            )
            return

        ci_to = self.ci(offer.coin_to)
        participate_script = self.deriveParticipateScript(bid_id, bid, offer)
        self.ensurePTxLockMargin(bid, offer, participate_script)

        ready_timeout: int = self.getPlanReadyTimeout(bid.plan_id, cursor)

        plan = plan_htlc_batch(
            self.getPlanHTLCLegs(bid.plan_id, cursor),
            bid_id,
            cap=ci_to.max_batched_lock_outputs(),
            now=self.getTime(),
            ready_timeout=ready_timeout,
            confirm_timeout=self.getPlanConfirmTimeout(
                self.ci(offer.coin_from), ready_timeout
            ),
        )
        if plan.wait:
            self.log.info(
                f"Holding the participate tx for bid {self.log.id(bid_id)}, the rest of its cohort is not ready yet."
            )
            self.createActionInSession(
                self.get_delay_event_seconds(),
                ActionTypes.SEND_PARTICIPATE_TX,
                bid_id,
                cursor,
            )
            return

        legs = []
        for leg in plan.batch:
            leg_offer = self.queryOne(Offer, cursor, {"offer_id": leg.offer_id})
            if leg_offer is None or leg_offer.coin_to != offer.coin_to:
                continue
            leg_script = self.deriveParticipateScript(leg.bid_id, leg, leg_offer)
            try:
                self.ensurePTxLockMargin(leg, leg_offer, leg_script)
            except ValueError as e:
                self.log.warning(
                    f"Leaving bid {self.log.id(leg.bid_id)} out of the participate tx: {e}"
                )
                continue
            legs.append((leg, leg_offer, leg_script))

        htlcs = [(participate_script, bid.amount_to)] + [
            (script, leg.amount_to) for leg, _, script in legs
        ]
        fee_rate, fee_src = ci_to.get_fee_rate(ci_to._conf_target)
        ci_to._ensureFeeRateWithinMax(fee_rate, fee_src)
        txn_signed: str = ci_to.fundHTLCTxs(htlcs, ci_to.make_int(fee_rate)).hex()

        self.recordParticipateTxn(bid_id, bid, offer, participate_script, txn_signed)
        for leg, leg_offer, script in legs:
            self.recordParticipateTxn(leg.bid_id, leg, leg_offer, script, txn_signed)

        txid = ci_to.publishTx(bytes.fromhex(txn_signed))
        self.log.debug(
            f"Submitted participate tx {self.logIDT(txid)} to {ci_to.coin_name()} chain for {len(htlcs)} plan legs"
        )

        bid.setPTxState(TxStates.TX_SENT)
        self.saveBidInSession(bid_id, bid, cursor, save_in_progress=offer)
        for leg, leg_offer, script in legs:
            leg.setPTxState(TxStates.TX_SENT)
            self.saveBidInSession(leg.bid_id, leg, cursor, save_in_progress=leg_offer)

        for leg_bid_id in [bid_id] + [leg.bid_id for leg, _, _ in legs]:
            self.logEvent(
                Concepts.BID, leg_bid_id, EventLogTypes.PTX_PUBLISHED, "", cursor
            )

    def recordParticipateTxn(
        self, bid_id: bytes, bid, offer, participate_script: bytearray, txn_signed: str
    ) -> None:
        """Attach a leg's output of a participate txn to its bid. The txn may
        carry an output per leg, so the vout is found by this leg's script."""
        coin_to = Coins(offer.coin_to)
        ci = self.ci(coin_to)

        refund_txn = self.createRefundTxn(
            coin_to,
            txn_signed,
            offer,
            bid,
            participate_script,
            tx_type=TxTypes.PTX_REFUND,
        )
        bid.participate_txn_refund = bytes.fromhex(refund_txn)

        chain_height = ci.getChainHeight()
        txjs = ci.decodeRawTransaction(txn_signed)

        if ci.using_segwit():
            vout = getVoutByScriptPubKey(
                txjs, ci.getScriptDest(participate_script).hex()
            )
        else:
            vout = getVoutByAddress(txjs, ci.encode_p2sh(participate_script))
        self.addParticipateTxn(bid_id, bid, coin_to, txjs["txid"], vout, chain_height)
        bid.participate_tx.script = participate_script
        bid.participate_tx.tx_data = bytes.fromhex(txn_signed)

    def createRedeemTxn(
        self,
        coin_type,
        bid,
        for_txn_type="participate",
        addr_redeem_out=None,
        fee_rate=None,
        cursor=None,
    ):
        self.log.debug(f"createRedeemTxn for coin {Coins(coin_type).name}")
        ci = self.ci(coin_type)

        if for_txn_type == "participate":
            prev_txnid = bid.participate_tx.txid.hex()
            prev_n = bid.participate_tx.vout
            txn_script = bid.participate_tx.script
            prev_amount = bid.amount_to
        else:
            prev_txnid = bid.initiate_tx.txid.hex()
            prev_n = bid.initiate_tx.vout
            txn_script = bid.initiate_tx.script
            prev_amount = bid.amount

        if ci.using_segwit():
            prev_p2wsh = ci.getScriptDest(txn_script)
            script_pub_key = prev_p2wsh.hex()
        else:
            script_pub_key = ci.get_p2sh_script_pubkey(txn_script).hex()

        prevout = {
            "txid": prev_txnid,
            "vout": prev_n,
            "scriptPubKey": script_pub_key,
            "redeemScript": txn_script.hex(),
            "amount": ci.format_amount(prev_amount),
        }

        bid_date = dt.datetime.fromtimestamp(bid.created_at).date()
        privkey = self.getContractPrivkey(bid_date, bid.contract_count)
        pubkey = ci.getPubkey(privkey)

        secret = bid.recovered_secret
        if secret is None:
            secret = self.getContractSecret(bid_date, bid.contract_count)
        ensure(len(secret) == 32, "Bad secret length")

        if self.coin_clients[coin_type]["connection_type"] not in ("rpc", "electrum"):
            return None

        if fee_rate is None:
            fee_rate, fee_src = self.getFeeRateForCoin(coin_type)

        tx_vsize = ci.getHTLCSpendTxVSize()
        tx_fee = ci.feeForVSize(ci.make_int(fee_rate, r=1), tx_vsize)

        self.log.debug(f"Redeem tx fee {ci.format_amount(tx_fee)}, rate {fee_rate}")

        amount_out = prev_amount - tx_fee
        ensure(amount_out > 0, "Amount out <= 0")

        if addr_redeem_out is None:
            addr_redeem_out = self.getReceiveAddressFromPool(
                coin_type,
                bid.bid_id,
                (
                    TxTypes.PTX_REDEEM
                    if for_txn_type == "participate"
                    else TxTypes.ITX_REDEEM
                ),
                cursor,
            )
        ensure(addr_redeem_out is not None, "Failed to get redeem address")

        self.log.debug(f"addr_redeem_out {addr_redeem_out}")

        redeem_txn = ci.createRedeemTxn(
            prevout, addr_redeem_out, amount_out, txn_script
        )
        options = {}
        if ci.using_segwit():
            options["force_segwit"] = True

        if coin_type == Coins.DCR:
            privkey_wif = self.ci(coin_type).encodeKey(privkey)
            redeem_sig = ci.getTxSignature(redeem_txn, prevout, privkey_wif)
        else:
            privkey_wif = self.ci(Coins.PART).encodeKey(privkey)
            redeem_sig = self.callcoinrpc(
                Coins.PART,
                "createsignaturewithkey",
                [redeem_txn, prevout, privkey_wif, "ALL", options],
            )

        if coin_type == Coins.PART or ci.using_segwit():
            witness_stack = [
                bytes.fromhex(redeem_sig),
                pubkey,
                secret,
                bytes((1,)),  # Converted to OP_1 in Decred push_script_data
                txn_script,
            ]
            redeem_txn = ci.setTxSignature(
                bytes.fromhex(redeem_txn), witness_stack
            ).hex()
        else:
            script = (len(redeem_sig) // 2).to_bytes(1, "big") + bytes.fromhex(
                redeem_sig
            )
            script += (33).to_bytes(1, "big") + pubkey
            script += (32).to_bytes(1, "big") + secret
            script += (OpCodes.OP_1).to_bytes(1, "big")
            script += (
                (OpCodes.OP_PUSHDATA1).to_bytes(1, "big")
                + (len(txn_script)).to_bytes(1, "big")
                + txn_script
            )
            redeem_txn = ci.setTxScriptSig(bytes.fromhex(redeem_txn), 0, script).hex()

        if coin_type == Coins.DCR:
            # Only checks signature
            ro = ci.verifyRawTransaction(redeem_txn, [prevout])
        else:
            ro = self.callcoinrpc(
                Coins.PART, "verifyrawtransaction", [redeem_txn, [prevout]]
            )

        ensure(ro["inputs_valid"] is True, "inputs_valid is false")
        # outputs_valid will be false if not a Particl txn
        # ensure(ro['complete'] is True, 'complete is false')
        ensure(ro["validscripts"] == 1, "validscripts != 1")

        if self.debug:
            # Check fee
            if ci.get_connection_type() == "rpc":
                redeem_txjs = self.callcoinrpc(
                    coin_type, "decoderawtransaction", [redeem_txn]
                )
                if coin_type in (Coins.DCR,):
                    txsize = len(redeem_txn) // 2
                    self.log.debug(f"size paid, actual size {tx_vsize} {txsize}")
                    ensure(tx_vsize >= txsize, "underpaid fee")
                elif ci.use_tx_vsize():
                    self.log.debug(
                        "vsize paid, actual vsize %d %d", tx_vsize, redeem_txjs["vsize"]
                    )
                    ensure(tx_vsize >= redeem_txjs["vsize"], "underpaid fee")
                else:
                    self.log.debug(
                        "size paid, actual size %d %d", tx_vsize, redeem_txjs["size"]
                    )
                    ensure(tx_vsize >= redeem_txjs["size"], "underpaid fee")

            redeem_txid = ci.getTxid(bytes.fromhex(redeem_txn))
            self.log.debug(
                f"Have valid redeem tx {self.log.id(redeem_txid)} for contract {for_txn_type} tx {self.log.id(prev_txnid)}"
            )
        return redeem_txn

    def createRefundTxn(
        self,
        coin_type,
        txn,
        offer,
        bid,
        txn_script: bytearray,
        addr_refund_out=None,
        tx_type=TxTypes.ITX_REFUND,
        cursor=None,
    ):
        self.log.debug(f"createRefundTxn for coin {Coins(coin_type).name}")
        if self.coin_clients[coin_type]["connection_type"] not in ("rpc", "electrum"):
            return None

        ci = self.ci(coin_type)
        if coin_type == Coins.DCR:
            prevout = ci.find_prevout_info(txn, txn_script)
        else:
            # TODO: Sign in bsx for all coins
            txjs = self.callcoinrpc(Coins.PART, "decoderawtransaction", [txn])
            if ci.using_segwit():
                p2wsh = ci.getScriptDest(txn_script)
                vout = getVoutByScriptPubKey(txjs, p2wsh.hex())
            else:
                addr_to = self.ci(Coins.PART).encode_p2sh(txn_script)
                vout = getVoutByAddress(txjs, addr_to)

            prevout = {
                "txid": txjs["txid"],
                "vout": vout,
                "scriptPubKey": txjs["vout"][vout]["scriptPubKey"]["hex"],
                "redeemScript": txn_script.hex(),
                "amount": txjs["vout"][vout]["value"],
            }

        bid_date = dt.datetime.fromtimestamp(bid.created_at).date()

        privkey = self.getContractPrivkey(bid_date, bid.contract_count)
        pubkey = ci.getPubkey(privkey)

        lock_value = DeserialiseNum(txn_script, 64)
        sequence: int = 1
        if offer.lock_type < TxLockTypes.ABS_LOCK_BLOCKS:
            sequence = lock_value

        fee_rate, fee_src = self.getFeeRateForCoin(coin_type)

        tx_vsize = ci.getHTLCSpendTxVSize(False)
        tx_fee = ci.feeForVSize(ci.make_int(fee_rate, r=1), tx_vsize)

        self.log.debug(f"Refund tx fee {ci.format_amount(tx_fee)}, rate {fee_rate}")

        amount_out = ci.make_int(prevout["amount"], r=1) - tx_fee
        if amount_out <= 0:
            raise ValueError("Refund amount out <= 0")

        if addr_refund_out is None:
            addr_refund_out = self.getReceiveAddressFromPool(
                coin_type, bid.bid_id, tx_type, cursor
            )
        ensure(addr_refund_out is not None, "addr_refund_out is null")
        self.log.debug(f"addr_refund_out {addr_refund_out}")

        locktime: int = 0
        if (
            offer.lock_type == TxLockTypes.ABS_LOCK_BLOCKS
            or offer.lock_type == TxLockTypes.ABS_LOCK_TIME
        ):
            locktime = lock_value

        refund_txn = ci.createRefundTxn(
            prevout, addr_refund_out, amount_out, locktime, sequence, txn_script
        )

        options = {}
        if self.coin_clients[coin_type]["use_segwit"]:
            options["force_segwit"] = True
        if coin_type == Coins.DCR:
            privkey_wif = ci.encodeKey(privkey)
            refund_sig = ci.getTxSignature(refund_txn, prevout, privkey_wif)
        else:
            privkey_wif = self.ci(Coins.PART).encodeKey(privkey)
            refund_sig = self.callcoinrpc(
                Coins.PART,
                "createsignaturewithkey",
                [refund_txn, prevout, privkey_wif, "ALL", options],
            )
        if (
            coin_type in (Coins.PART, Coins.DCR)
            or self.coin_clients[coin_type]["use_segwit"]
        ):
            witness_stack = [bytes.fromhex(refund_sig), pubkey, b"", txn_script]
            refund_txn = ci.setTxSignature(
                bytes.fromhex(refund_txn), witness_stack
            ).hex()
        else:
            script = (len(refund_sig) // 2).to_bytes(1, "big") + bytes.fromhex(
                refund_sig
            )
            script += (33).to_bytes(1, "big") + pubkey
            script += (OpCodes.OP_0).to_bytes(1, "big")
            script += (
                (OpCodes.OP_PUSHDATA1).to_bytes(1, "big")
                + (len(txn_script)).to_bytes(1, "big")
                + txn_script
            )
            refund_txn = ci.setTxScriptSig(bytes.fromhex(refund_txn), 0, script).hex()

        if coin_type == Coins.DCR:
            # Only checks signature
            ro = ci.verifyRawTransaction(refund_txn, [prevout])
        else:
            ro = self.callcoinrpc(
                Coins.PART, "verifyrawtransaction", [refund_txn, [prevout]]
            )

        ensure(ro["inputs_valid"] is True, "inputs_valid is false")
        # outputs_valid will be false if not a Particl txn
        # ensure(ro['complete'] is True, 'complete is false')
        ensure(ro["validscripts"] == 1, "validscripts != 1")

        if self.debug:
            # Check fee
            if ci.get_connection_type() == "rpc":
                refund_txjs = self.callcoinrpc(
                    coin_type,
                    "decoderawtransaction",
                    [
                        refund_txn,
                    ],
                )
                if coin_type in (Coins.DCR,):
                    txsize = len(refund_txn) // 2
                    self.log.debug(f"size paid, actual size {tx_vsize} {txsize}")
                    ensure(tx_vsize >= txsize, "underpaid fee")
                elif ci.use_tx_vsize():
                    self.log.debug(
                        "vsize paid, actual vsize %d %d", tx_vsize, refund_txjs["vsize"]
                    )
                    ensure(tx_vsize >= refund_txjs["vsize"], "underpaid fee")
                else:
                    self.log.debug(
                        "size paid, actual size %d %d", tx_vsize, refund_txjs["size"]
                    )
                    ensure(tx_vsize >= refund_txjs["size"], "underpaid fee")

            refund_txid = ci.getTxid(bytes.fromhex(refund_txn))
            prev_txid = ci.getTxid(bytes.fromhex(txn))
            self.log.debug(
                f"Have valid refund tx {self.log.id(refund_txid)} for contract tx {self.log.id(prev_txid)}",
            )

        return refund_txn

    def initiateTxnConfirmed(self, bid_id: bytes, bid, offer) -> None:
        self.log.debug(f"initiateTxnConfirmed for bid {self.log.id(bid_id)}")
        participate_script = self.deriveParticipateScript(bid_id, bid, offer)
        ci_to = self.ci(offer.coin_to)
        batched_ptx: bool = bool(bid.plan_id) and hasattr(ci_to, "fundHTLCTxs")
        if bid.was_sent and bid.participate_tx is None:
            # Before the state changes, so a retry finds the bid still accepted
            self.ensurePTxLockMargin(bid, offer, participate_script)

        bid.setState(BidStates.SWAP_INITIATED)
        bid.setITxState(TxStates.TX_CONFIRMED)

        if bid.debug_ind == DebugTypes.BUYER_STOP_AFTER_ITX:
            self.log.debug(
                f"{self.logIDB(bid_id)}: Abandoning for testing: {bid.debug_ind}, {DebugTypes(bid.debug_ind).name}."
            )
            bid.setState(BidStates.BID_ABANDONED)
            self.logBidEvent(
                bid.bid_id,
                EventLogTypes.DEBUG_TWEAK_APPLIED,
                f"ind {bid.debug_ind}",
                None,
            )
            return  # Bid saved in checkBidState

        # Seller first mode, buyer participates
        if bid.was_sent:
            if bid.participate_tx is not None:
                # A plan leg holds a script-only tx until its queued action sends it.
                if bid.participate_tx.txid is not None:
                    self.log.warning(
                        f"Participate tx {self.log.id(bid.participate_tx.txid)} already exists for bid {self.log.id(bid_id)}"
                    )
            elif batched_ptx:
                bid.participate_tx = SwapTx(
                    bid_id=bid_id,
                    tx_type=TxTypes.PTX,
                    script=participate_script,
                )
                delay = self.get_delay_event_seconds()
                self.createAction(delay, ActionTypes.SEND_PARTICIPATE_TX, bid_id)
            else:
                self.log.debug(
                    f"Preparing participate txn for bid {self.log.id(bid_id)}"
                )

                txn = self.createParticipateTxn(bid_id, bid, offer, participate_script)
                txid = ci_to.publishTx(bytes.fromhex(txn))
                self.log.debug(
                    f"Submitted participate tx {self.logIDT(txid)} to {ci_to.coin_name()} chain for bid {self.log.id(bid_id)}"
                )
                bid.setPTxState(TxStates.TX_SENT)
                self.logEvent(
                    Concepts.BID, bid.bid_id, EventLogTypes.PTX_PUBLISHED, "", None
                )
        else:
            bid.participate_tx = SwapTx(
                bid_id=bid_id,
                tx_type=TxTypes.PTX,
                script=participate_script,
            )
            ci = self.ci(offer.coin_to)
            if ci.watch_blocks_for_scripts() is True:
                self.setLastHeightCheckedStart(offer.coin_to, bid.chain_b_height_start)
                self.addWatchedScript(
                    offer.coin_to,
                    bid_id,
                    ci.getScriptDest(participate_script),
                    TxTypes.PTX,
                )

        # Bid saved in checkBidState

    def setLastHeightCheckedStart(self, coin_type, tx_height: int, cursor=None) -> int:
        ci = self.ci(coin_type)
        coin_name = ci.coin_name()
        if tx_height < 1:
            tx_height = self.lookupChainHeight(coin_type)

        cc = self.coin_clients[coin_type]
        if (
            len(cc["watched_outputs"]) == 0
            and len(cc["watched_transactions"]) == 0
            and len(cc["watched_scripts"]) == 0
        ):
            cc["last_height_checked"] = tx_height
            cc["block_check_min_height"] = tx_height
            self.setIntKV("block_check_min_height_" + coin_name, tx_height, cursor)
            self.log.debug(f"Start checking {coin_name} chain at height {tx_height}")
        elif cc["last_height_checked"] > tx_height:
            cc["last_height_checked"] = tx_height
            cc["block_check_min_height"] = tx_height
            self.setIntKV("block_check_min_height_" + coin_name, tx_height, cursor)
            self.log.debug(
                f"Rewind {coin_name} chain last height checked to {tx_height}"
            )
        else:
            self.log.debug(
                "Not setting %s chain last height checked to %d, leaving on %d",
                coin_name,
                tx_height,
                cc["last_height_checked"],
            )

        return tx_height

    def addParticipateTxn(
        self, bid_id: bytes, bid, coin_type, txid_hex: str, vout, tx_height
    ) -> None:

        # TODO: Check connection type
        participate_txn_height = self.setLastHeightCheckedStart(coin_type, tx_height)

        if bid.participate_tx is None:
            bid.participate_tx = SwapTx(
                bid_id=bid_id,
                tx_type=TxTypes.PTX,
            )
        bid.participate_tx.txid = bytes.fromhex(txid_hex)
        bid.participate_tx.vout = vout
        bid.participate_tx.chain_height = participate_txn_height

        # Start checking for spends of participate_txn before fully confirmed
        ci = self.ci(coin_type)
        self.log.debug(
            f"Watching {ci.coin_name()} chain for spend of output {self.logIDT(bid.participate_tx.txid)} {vout}"
        )
        self.addWatchedOutput(
            coin_type, bid_id, txid_hex, vout, BidStates.SWAP_PARTICIPATING
        )

    def setPTxConfirmed(self, bid) -> None:
        # A spend seen before this pass already moved the participate txn past confirmed
        if bid.getPTxState() not in (TxStates.TX_REDEEMED, TxStates.TX_REFUNDED):
            bid.setPTxState(TxStates.TX_CONFIRMED)

    def participateTxnConfirmed(self, bid_id: bytes, bid, offer) -> None:
        self.log.debug(f"participateTxnConfirmed for bid {self.log.id(bid_id)}")

        if bid.debug_ind == DebugTypes.DONT_CONFIRM_PTX:
            self.log.debug(f"Not confirming PTX for debugging {self.log.id(bid_id)}")
            return

        if bid.was_received:
            # Before the state changes, so an unknown lock time is retried
            ptx_refund_remaining = self.getPTxRefundRemaining(bid, offer)

        # Seller redeems from participate txn
        if bid.was_received:
            ci_to = self.ci(offer.coin_to)
            if (
                ptx_refund_remaining is not None
                and ptx_refund_remaining <= self.getConfirmAllowance(ci_to)
            ):
                # The secret would be revealed while the buyer can already refund
                msg: str = (
                    f"Not redeeming the participate txn, its refund unlocks in {ptx_refund_remaining}s"
                )
                self.log.warning(f"Bid {self.log.id(bid_id)}: {msg}")
                self.logBidEvent(bid.bid_id, EventLogTypes.SYSTEM_WARNING, msg, None)
                bid.setState(BidStates.SWAP_PARTICIPATING)
                self.setPTxConfirmed(bid)
                return
            txn = self.createRedeemTxn(ci_to.coin_type(), bid)
            redeem_tx = self.publishRedeemTxn(
                ci_to, bid, TxTypes.PTX_REDEEM, bytes.fromhex(txn)
            )
            self.log.debug(
                f"Submitted participate redeem tx {self.logIDT(redeem_tx.txid)} to {ci_to.coin_name()} chain for bid {self.log.id(bid_id)}."
            )
            self.logEvent(
                Concepts.BID, bid.bid_id, EventLogTypes.PTX_REDEEM_PUBLISHED, "", None
            )
            # TX_REDEEMED will be set when spend is detected

        # After the redeem, so a failure building it is retried from the current state
        bid.setState(BidStates.SWAP_PARTICIPATING)
        self.setPTxConfirmed(bid)
        # bid saved in checkBidState

    def publishRedeemTxn(self, ci, bid, tx_type, txn: bytes) -> SwapTx:
        """Store a redeem txn so checkRedeemTxns can rebroadcast it, then publish
        it."""
        redeem_tx = SwapTx(
            bid_id=bid.bid_id,
            tx_type=tx_type,
            txid=ci.getTxid(txn),
            tx_data=txn,
        )
        bid.txns = {**bid.txns, tx_type: redeem_tx}
        self.sendRedeemTxn(ci, bid, tx_type, txn)
        return redeem_tx

    def sendRedeemTxn(self, ci, bid, tx_type, txn: bytes) -> None:
        """First publish of a redeem txn; a failed publish is retried by
        rebroadcastRedeemTxn."""
        self._redeem_published_at[(bid.bid_id, tx_type)] = self.getTime()
        txid = ci.getTxid(txn)
        if bid.debug_ind == DebugTypes.SKIP_FIRST_REDEEM_BROADCAST:
            self.log.debug(
                f"Not publishing redeem tx {self.logIDT(txid)} for debugging {self.log.id(bid.bid_id)}"
            )
            self.logBidEvent(
                bid.bid_id,
                EventLogTypes.DEBUG_TWEAK_APPLIED,
                f"ind {bid.debug_ind}",
                None,
            )
            return
        try:
            ci.publishTx(txn)
        except Exception as e:
            self.log.warning(
                f"Publishing redeem tx {self.logIDT(txid)} for bid {self.log.id(bid.bid_id)} failed, will retry: {e}"
            )

    def rebroadcastRedeemTxn(
        self,
        ci,
        bid,
        tx_type,
        txn: bytes,
        lock_remaining: int | None = None,
        agreed_rate: int | None = None,
        cursor=None,
    ) -> dict | None:
        """The confirmed tx once txn has blocks_confirmed confirmations, else
        None, rebroadcasting it every redeem_rebroadcast_seconds. lock_remaining
        is the time left before the counterparty's spend unlocks, agreed_rate the
        fee rate txn was agreed at (sat/kvB)."""
        txid = ci.getTxid(txn)
        found = ci.findConfirmedTxnByHash(txid.hex())
        if found is not None:
            return found
        now: int = self.getTime()
        published_at = self._redeem_published_at.get((bid.bid_id, tx_type), 0)
        if now - published_at < self._redeem_rebroadcast_seconds:
            return None
        self._redeem_published_at[(bid.bid_id, tx_type)] = now
        try:
            ci.publishTx(txn)
            self.log.info(
                f"Rebroadcast redeem tx {self.logIDT(txid)} to {ci.coin_name()} chain for bid {self.log.id(bid.bid_id)}."
            )
        except Exception as e:
            self.log.debug(
                f"Rebroadcasting redeem tx {self.logIDT(txid)} for bid {self.log.id(bid.bid_id)}: {e}"
            )
        urgent: bool = (
            lock_remaining is not None
            and lock_remaining < self._sc_lock_spend_min_margin
        )
        if published_at == 0 and not urgent:
            return None
        try:
            bumped = ci.bumpTxCPFP(txn, urgent, agreed_rate)
        except Exception as e:
            self.log.warning(
                f"CPFP of redeem tx {self.logIDT(txid)} for bid {self.log.id(bid.bid_id)} failed: {e}"
            )
            return None
        if bumped is None:
            return None
        child_txid, fee_rate = bumped
        self.log.info(
            f"CPFP: bumped redeem tx {self.logIDT(txid)} for bid {self.log.id(bid.bid_id)} to {fee_rate} sat/vB, child {self.logIDT(bytes.fromhex(child_txid))}."
        )
        use_cursor = self.openDB(cursor)
        try:
            self.logBidEvent(
                bid.bid_id,
                EventLogTypes.TX_CPFP_BUMPED,
                f"{strTxType(tx_type)} to {fee_rate} sat/vB, child {child_txid}",
                use_cursor,
            )
        finally:
            if cursor is None:
                self.closeDB(use_cursor)
        return None

    def checkRedeemTxns(self, bid, offer) -> bool:
        """Rebroadcast this node's script swap redeem txns until each has
        blocks_confirmed confirmations, True once all have."""
        all_confirmed: bool = True
        for tx_type, coin_type in (
            (TxTypes.ITX_REDEEM, offer.coin_from),
            (TxTypes.PTX_REDEEM, offer.coin_to),
        ):
            redeem_tx = bid.txns.get(tx_type)
            if redeem_tx is None:
                continue
            if not self.rebroadcastRedeemTxn(
                self.ci(coin_type), bid, tx_type, redeem_tx.tx_data
            ):
                all_confirmed = False
        return all_confirmed

    def getAddressBalance(self, coin_type, address: str) -> int:
        if self.coin_clients[coin_type]["chain_lookups"] == "explorer":
            explorers = self.coin_clients[coin_type]["explorers"]

            # TODO: random offset into explorers, try blocks
            for exp in explorers:
                return exp.getBalance(address)
        return self.lookupUnspentByAddress(coin_type, address, sum_output=True)

    def lookupChainHeight(self, coin_type) -> int:
        ci = self.ci(coin_type)
        return ci.getChainHeight()

    def lookupUnspentByAddress(
        self,
        coin_type,
        address: str,
        sum_output: bool = False,
        assert_amount=None,
        assert_txid=None,
    ) -> int:

        ci = self.ci(coin_type)
        if self.coin_clients[coin_type]["chain_lookups"] == "explorer":
            explorers = self.coin_clients[coin_type]["explorers"]

            # TODO: random offset into explorers, try blocks
            for exp in explorers:
                # TODO: ExplorerBitAps use only gettransaction if assert_txid is set
                rv = exp.lookupUnspentByAddress(address)

                if assert_amount is not None:
                    ensure(
                        rv["value"] == int(assert_amount),
                        "Incorrect output amount in txn {}: {} != {}.".format(
                            assert_txid, rv["value"], int(assert_amount)
                        ),
                    )
                if assert_txid is not None:
                    ensure(rv["txid)"] == assert_txid, "Incorrect txid")

                return rv

            raise ValueError(
                "No explorer for lookupUnspentByAddress {}".format(
                    Coins(coin_type).name
                )
            )

        if self.coin_clients[coin_type]["connection_type"] not in ("rpc", "electrum"):
            raise ValueError(
                "No connection for lookupUnspentByAddress {}".format(
                    Coins(coin_type).name
                )
            )

        if assert_txid is not None:
            try:
                ro = self.callcoinrpc(coin_type, "getmempoolentry", [assert_txid])
                fee = ro["fee"]
                self.log.debug(
                    f"Tx {self.log.id(assert_txid)} found in mempool, fee {fee}"
                )
                # TODO: Save info
                return None
            except Exception:
                pass

        num_blocks = self.callcoinrpc(coin_type, "getblockcount")

        sum_unspent = 0
        self.log.debug("[rm] scantxoutset start")  # scantxoutset is slow
        ro = self.callcoinrpc(
            coin_type, "scantxoutset", ["start", ["addr({})".format(address)]]
        )  # TODO: Use combo(address) where possible
        self.log.debug("[rm] scantxoutset end")
        for o in ro["unspents"]:
            if assert_txid and o["txid"] != assert_txid:
                continue
            # Verify amount
            if assert_amount:
                ensure(
                    make_int(o["amount"]) == int(assert_amount),
                    "Incorrect output amount in txn {}: {} != {}.".format(
                        assert_txid, make_int(o["amount"]), int(assert_amount)
                    ),
                )

            if not sum_output:
                if o["height"] > 0:
                    n_conf = num_blocks - o["height"]
                else:
                    n_conf = -1
                return {
                    "txid": o["txid"],
                    "index": o["vout"],
                    "height": o["height"],
                    "n_conf": n_conf,
                    "value": ci.make_int(o["amount"]),
                }
            else:
                sum_unspent += ci.make_int(o["amount"])
        if sum_output:
            return sum_unspent
        return None

    def findTxB(
        self, ci_to, xmr_swap, bid, cursor, bid_sender: bool
    ) -> tuple[bool, bool]:
        """(bid changed, valid lock tx B found)"""
        found_tx = None
        check_amount: bool = (
            False if bid.debug_ind == DebugTypes.B_LOCK_TX_MISSED_SEND else True
        )
        if ci_to.watch_blocks_for_scripts():
            if bid.xmr_b_lock_tx is None or bid.xmr_b_lock_tx.txid is None:
                # Watching chain for dest_address with WatchedScript
                pass
            else:
                dest_address = ci_to.pkh_to_address(ci_to.pkh(xmr_swap.pkbs))
                found_tx = ci_to.getLockTxHeight(
                    bid.xmr_b_lock_tx.txid,
                    dest_address,
                    bid.amount_to,
                    bid.chain_b_height_start,
                    find_index=True,
                    vout=bid.xmr_b_lock_tx.vout,
                )
        else:
            # Have to use findTxB instead of relying on the first seen height to detect chain reorgs
            found_tx = ci_to.findTxB(
                xmr_swap.vkbv,
                xmr_swap.pkbs,
                bid.amount_to,
                ci_to.blocks_confirmed,
                bid.chain_b_height_start,
                bid_sender,
                check_amount=check_amount,
            )
        return self.recordTxB(
            ci_to, xmr_swap, bid, found_tx, bid.amount_to, check_amount, cursor
        )

    def recordTxB(
        self, ci_to, xmr_swap, bid, found_tx, amount: int, check_amount: bool, cursor
    ) -> tuple[bool, bool]:
        """(bid changed, valid lock tx B found)"""
        bid_changed = False
        invalid_tx_found: bool = False
        if isinstance(found_tx, int) and found_tx == -1:
            invalid_tx_found = True
        elif isinstance(found_tx, dict) and "invalid" in found_tx:
            # TODO: Must enable return_invalid_txids for BTC-like coins
            invalid_tx_found = True
        elif check_amount and found_tx is not None:
            # Double check amount
            value_key: str = "amount" if "amount" in found_tx else "value"
            if value_key not in found_tx or found_tx[value_key] != amount:
                invalid_tx_found = True
        if invalid_tx_found:
            # Keep looking for a valid tx
            if self.countBidEvents(bid, EventLogTypes.LOCK_TX_B_INVALID, cursor) < 1:
                self.logBidEvent(
                    bid.bid_id,
                    EventLogTypes.LOCK_TX_B_INVALID,
                    "Detected invalid lock tx B",
                    cursor,
                )
                bid_changed = True  # Commit bid event
        elif found_tx is not None:
            if found_tx["height"] != 0 and (
                bid.xmr_b_lock_tx is None or not bid.xmr_b_lock_tx.chain_height
            ):
                self.logBidEvent(bid.bid_id, EventLogTypes.LOCK_TX_B_SEEN, "", cursor)

            found_txid = bytes.fromhex(found_tx["txid"])
            found_vout = found_tx.get("index", None)
            if (
                bid.xmr_b_lock_tx is None
                or bid.xmr_b_lock_tx.chain_height is None
                or xmr_swap.b_lock_tx_id != found_txid
            ):
                self.log.debug(
                    f"Found lock tx B in {ci_to.coin_name()} chain, txid: {self.log.id(found_txid)}:{found_vout}"
                )
                xmr_swap.b_lock_tx_id = found_txid
            if bid.xmr_b_lock_tx is None:
                bid.xmr_b_lock_tx = SwapTx(
                    bid_id=bid.bid_id,
                    tx_type=TxTypes.XMR_SWAP_B_LOCK,
                    txid=xmr_swap.b_lock_tx_id,
                    vout=found_vout,
                )
            if bid.xmr_b_lock_tx.txid != found_txid:
                self.log.debug(
                    f"Updating {ci_to.coin_name()} lock txid: {self.log.id(found_txid)}"
                )
                bid.xmr_b_lock_tx.txid = found_txid
                bid.xmr_b_lock_tx.vout = found_vout

            bid.xmr_b_lock_tx.chain_height = found_tx["height"]
            bid_changed = True
        if (
            (invalid_tx_found or found_tx is None)
            and bid.xmr_b_lock_tx is not None
            and bid.xmr_b_lock_tx.chain_height
        ):
            # A lock tx that left the chain must not keep counting as confirmed
            self.log.warning(
                f"Lock tx B for bid {self.log.id(bid.bid_id)} is no longer found in the {ci_to.coin_name()} chain."
            )
            bid.xmr_b_lock_tx.chain_height = 0
            bid_changed = True
        return bid_changed, found_tx is not None and not invalid_tx_found

    def checkXmrBidState(self, bid_id: bytes, bid, offer):
        rv = False
        state = BidStates(bid.state)

        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        ci_from = self.ci(offer.coin_to if reverse_bid else offer.coin_from)
        ci_to = self.ci(offer.coin_from if reverse_bid else offer.coin_to)

        was_sent: bool = bid.was_received if reverse_bid else bid.was_sent
        was_received: bool = bid.was_sent if reverse_bid else bid.was_received

        cursor = None
        try:
            cursor = self.openDB()

            xmr_offer = self.queryOne(XmrOffer, cursor, {"offer_id": offer.offer_id})
            ensure(
                xmr_offer,
                f"Adaptor-sig offer not found: {self.log.id(offer.offer_id)}.",
            )
            xmr_swap = self.queryOne(XmrSwap, cursor, {"bid_id": bid.bid_id})
            ensure(xmr_swap, f"Adaptor-sig swap not found: {self.log.id(bid.bid_id)}.")

            if TxTypes.XMR_SWAP_A_LOCK_REFUND in bid.txns:
                refund_tx = bid.txns[TxTypes.XMR_SWAP_A_LOCK_REFUND]

                # Track the depth of the lock refund tx.
                was_confirmed: bool = refund_tx.state == TxStates.TX_CONFIRMED
                refund_tx_depth: int = ci_from.blocks_confirmed if was_confirmed else 0
                refund_tx_chain_info = ci_from.getLockTxHeight(
                    refund_tx.txid,
                    ci_from.getSCLockScriptAddress(xmr_swap.a_lock_refund_tx_script),
                    ci_from.getLockRefundTxSwapOutputValue(bid, xmr_swap),
                    bid.chain_a_height_start,
                    vout=refund_tx.vout,
                )
                if refund_tx_chain_info is not None:
                    bid_changed: bool = False
                    refund_tx_depth = refund_tx_chain_info.get("depth", 0)
                    found_height: int = refund_tx_chain_info["height"]
                    if (
                        refund_tx.state in (None, TxStates.TX_NONE, TxStates.TX_SENT)
                        and found_height == 0
                    ):
                        refund_tx.setState(TxStates.TX_IN_MEMPOOL)
                        bid_changed = True
                    # A reorg can move the tx to another block or back to the mempool
                    if found_height != 0 and refund_tx.block_height != found_height:
                        self.setTxBlockInfoFromHeight(ci_from, refund_tx, found_height)
                        if not was_confirmed:
                            refund_tx.setState(TxStates.TX_IN_CHAIN)
                        bid_changed = True
                    elif found_height == 0 and refund_tx.block_height:
                        refund_tx.block_hash = None
                        refund_tx.block_height = None
                        refund_tx.block_time = None
                        if not was_confirmed:
                            refund_tx.setState(TxStates.TX_IN_MEMPOOL)
                        bid_changed = True
                    if refund_tx_depth >= ci_from.blocks_confirmed:
                        if not was_confirmed:
                            self.logBidEvent(
                                bid.bid_id,
                                EventLogTypes.LOCK_TX_A_REFUND_TX_CONFIRMED,
                                "",
                                cursor,
                            )
                            refund_tx.setState(TxStates.TX_CONFIRMED)
                            bid_changed = True
                    elif was_confirmed:
                        self.log.warning(
                            f"Lock refund tx {self.logIDT(refund_tx.txid)} dropped below depth {ci_from.blocks_confirmed} (now {refund_tx_depth}) for bid {self.log.id(bid_id)}."
                        )
                        refund_tx.setState(
                            TxStates.TX_IN_CHAIN
                            if found_height != 0
                            else TxStates.TX_IN_MEMPOOL
                        )
                        bid_changed = True
                    if bid_changed:
                        self.add(refund_tx, cursor, upsert=True)
                        self.commitDB()

                if was_received:
                    if bid.debug_ind == DebugTypes.BID_DONT_SPEND_COIN_A_LOCK_REFUND:
                        self.log.debug(
                            f"Adaptor-sig bid {self.log.id(bid_id)}: Stalling bid for testing: {bid.debug_ind}."
                        )
                        bid.setState(BidStates.BID_STALLED_FOR_TEST)
                        rv = True
                        self.saveBidInSession(bid_id, bid, cursor, xmr_swap)
                        self.logBidEvent(
                            bid.bid_id,
                            EventLogTypes.DEBUG_TWEAK_APPLIED,
                            f"ind {bid.debug_ind}",
                            cursor,
                        )
                        self.commitDB()
                        return rv

                    if TxTypes.XMR_SWAP_A_LOCK_REFUND_SPEND not in bid.txns:
                        try:
                            # The refund spend tx has a one block csv, it can't be mined
                            # until the lock refund tx has confirmed
                            min_refund_tx_depth: int = max(ci_from.blocks_confirmed, 1)
                            if refund_tx_depth < min_refund_tx_depth:
                                raise TemporaryError(
                                    f"Waiting for lock refund tx to reach depth {min_refund_tx_depth}, currently {refund_tx_depth}"
                                )
                            if self.haveDebugInd(
                                bid.bid_id,
                                DebugTypes.BID_DONT_SPEND_COIN_A_LOCK_REFUND2,
                            ):
                                raise TemporaryError(
                                    "Debug: BID_DONT_SPEND_COIN_A_LOCK_REFUND2"
                                )
                            if bid.xmr_b_lock_tx is None and self.haveDebugInd(
                                bid.bid_id,
                                DebugTypes.WAIT_FOR_COIN_B_LOCK_BEFORE_REFUND,
                            ):
                                raise TemporaryError(
                                    "Debug: Waiting for Coin B Lock Tx"
                                )
                            try:
                                txid_str = ci_from.publishTx(
                                    xmr_swap.a_lock_refund_spend_tx
                                )
                            except Exception as e:
                                if not ci_from.isTxExistsError(str(e)):
                                    raise
                                txid_str = ci_from.getTxid(
                                    xmr_swap.a_lock_refund_spend_tx
                                ).hex()
                            self.logBidEvent(
                                bid.bid_id,
                                EventLogTypes.LOCK_TX_A_REFUND_SPEND_TX_PUBLISHED,
                                "",
                                cursor,
                            )

                            self.log.info(
                                f"Submitted coin a lock refund spend tx for bid {self.log.id(bid_id)}, txid {self.logIDT(txid_str)}"
                            )
                            bid.txns[TxTypes.XMR_SWAP_A_LOCK_REFUND_SPEND] = SwapTx(
                                bid_id=bid_id,
                                tx_type=TxTypes.XMR_SWAP_A_LOCK_REFUND_SPEND,
                                txid=bytes.fromhex(txid_str),
                            )
                            self.saveBidInSession(bid_id, bid, cursor, xmr_swap)
                            self.commitDB()
                        except Exception as ex:
                            self.log.debug(
                                f"Trying to publish coin a lock refund spend tx: {ex}"
                            )

                if was_sent:
                    if xmr_swap.a_lock_refund_swipe_tx is None:
                        self.createCoinALockRefundSwipeTx(
                            ci_from, bid, offer, xmr_swap, xmr_offer
                        )
                        self.saveBidInSession(bid_id, bid, cursor, xmr_swap)
                        self.commitDB()

                    if refund_tx.block_height is None:
                        self.log.debug(
                            f"A_LOCK_REFUND tx: {self.logIDT(refund_tx.txid)} block height not known, bid: {self.log.id(bid_id)}"
                        )
                        try:
                            refund_tx_info = ci_from.getTxOutInfo(
                                refund_tx.txid, refund_tx.vout
                            )
                        except Exception as e:
                            self.log.warning(
                                f"Reading A_LOCK_REFUND tx {self.logIDT(refund_tx.txid)} failed, bid: {self.log.id(bid_id)}: {e}"
                            )
                            refund_tx_info = None
                        if refund_tx_info:
                            refund_tx.block_hash = refund_tx_info["block_hash"]
                            refund_tx.block_height = refund_tx_info["block_height"]
                            refund_tx.block_time = refund_tx_info["block_time"]
                            self.log.debug(
                                f"Found A_LOCK_REFUND tx block height: {refund_tx.block_height}, time: {refund_tx.block_time}"
                            )
                            self.add(refund_tx, cursor, upsert=True)
                            self.commitDB()

                    if (
                        TxTypes.XMR_SWAP_A_LOCK_REFUND_SWIPE not in bid.txns
                        and refund_tx.block_height is not None
                        and ci_from.isCsvLockMature(
                            offer.lock_type,
                            xmr_offer.lock_time_2,
                            refund_tx.block_height,
                            refund_tx.block_time,
                        )
                    ):
                        try:
                            if self.haveDebugInd(
                                bid.bid_id,
                                DebugTypes.BID_DONT_SPEND_COIN_A_LOCK_REFUND2,
                            ):
                                raise TemporaryError(
                                    "Debug: BID_DONT_SPEND_COIN_A_LOCK_REFUND2"
                                )
                            needs_mercy: bool = self.swipeNeedsMercyAction(
                                ci_from, bid, offer, xmr_swap
                            )
                            try:
                                txid = ci_from.publishTx(
                                    xmr_swap.a_lock_refund_swipe_tx
                                )
                            except Exception as e:
                                if not ci_from.isTxExistsError(str(e)):
                                    raise
                                txid = ci_from.getTxid(
                                    xmr_swap.a_lock_refund_swipe_tx
                                ).hex()
                            self.logBidEvent(
                                bid.bid_id,
                                EventLogTypes.LOCK_TX_A_REFUND_SWIPE_TX_PUBLISHED,
                                "",
                                cursor,
                            )
                            self.log.info(
                                f"Submitted coin a lock refund swipe tx for bid {self.log.id(bid_id)}"
                            )
                            bid.txns[TxTypes.XMR_SWAP_A_LOCK_REFUND_SWIPE] = SwapTx(
                                bid_id=bid_id,
                                tx_type=TxTypes.XMR_SWAP_A_LOCK_REFUND_SWIPE,
                                txid=bytes.fromhex(txid),
                                chain_height=ci_from.getChainHeight(),
                            )
                            if needs_mercy:
                                # Not all coins pay the swipe to a key derived for
                                # the swap: the BCH covenant forces the output to a
                                # wallet address the wallet can select from.  Lock
                                # such outputs until the mercy tx has spent them.
                                if not ci_from.swipePaysKey():
                                    self._lockMercyPrevout(ci_from, bid, cursor)
                                delay = self.get_delay_event_seconds()
                                self.log.info(
                                    f"Queuing mercy tx for bid {self.log.id(bid_id)} in {delay} seconds."
                                )
                                self.createActionInSession(
                                    delay,
                                    ActionTypes.SEND_MERCY_TX,
                                    bid_id,
                                    cursor,
                                )

                            self.saveBidInSession(bid_id, bid, cursor, xmr_swap)
                            self.commitDB()
                        except Exception as ex:
                            self.log.debug(
                                f"Trying to publish coin a lock refund swipe tx: {ex}"
                            )

                if BidStates(bid.state) == BidStates.XMR_SWAP_NOSCRIPT_TX_RECOVERED:
                    if self.isBLockSpendConfirmed(
                        ci_to, bid, ActionTypes.RECOVER_XMR_SWAP_LOCK_TX_B, cursor
                    ):
                        self.log.info(
                            f"Found coin b lock recover tx bid {self.log.id(bid_id)}"
                        )
                        self.logBidEvent(
                            bid.bid_id,
                            EventLogTypes.LOCK_TX_B_REFUND_TX_SEEN,
                            "",
                            cursor,
                        )
                        rv = True  # Remove from swaps_in_progress
                        bid.setState(BidStates.XMR_SWAP_FAILED_REFUNDED)
                        self.saveBidInSession(bid_id, bid, cursor, xmr_swap)
                        self.commitDB()
                    return rv
            else:  # not XMR_SWAP_A_LOCK_REFUND in bid.txns
                if (
                    ci_from.haveSignedLockRefundTx(xmr_swap)
                    and bid.xmr_a_lock_tx is not None
                    and ci_from.isCsvLockMature(
                        offer.lock_type,
                        xmr_offer.lock_time_1,
                        bid.xmr_a_lock_tx.block_height,
                        bid.xmr_a_lock_tx.block_time,
                    )
                ):

                    try:
                        if bid.xmr_b_lock_tx is None and self.haveDebugInd(
                            bid.bid_id, DebugTypes.WAIT_FOR_COIN_B_LOCK_BEFORE_PREREFUND
                        ):
                            raise TemporaryError("Debug: Waiting for Coin B Lock Tx")
                        txid = ci_from.publishTx(xmr_swap.a_lock_refund_tx)

                        # BCH txids change
                        if self.isBchXmrSwap(offer):
                            self.log.debug(
                                "Recomputing refund spend transaction and txid after submitting lock tx spend."
                            )

                            tx = ci_from.loadTx(xmr_swap.a_lock_refund_spend_tx)
                            tx.vin[0].prevout.hash = b2i(xmr_swap.a_lock_refund_tx_id)
                            xmr_swap.a_lock_refund_spend_tx = (
                                tx.serialize_without_witness()
                            )
                            xmr_swap.a_lock_refund_spend_tx_id = ci_from.getTxid(
                                xmr_swap.a_lock_refund_spend_tx
                            )

                        self.log.info(
                            f"Submitted coin a lock refund tx for bid {self.log.id(bid_id)}"
                        )
                        self.logBidEvent(
                            bid.bid_id,
                            EventLogTypes.LOCK_TX_A_REFUND_TX_PUBLISHED,
                            "",
                            cursor,
                        )
                        refund_vout: int = ci_from.getLockRefundVout(
                            xmr_swap.a_lock_refund_tx, xmr_swap.vkbv
                        )
                        bid.txns[TxTypes.XMR_SWAP_A_LOCK_REFUND] = SwapTx(
                            bid_id=bid_id,
                            tx_type=TxTypes.XMR_SWAP_A_LOCK_REFUND,
                            txid=bytes.fromhex(txid),
                            vout=refund_vout,
                        )
                        self.saveBidInSession(bid_id, bid, cursor, xmr_swap)
                        self.commitDB()
                        return rv
                    except Exception as ex:
                        if ci_from.isTxExistsError(str(ex)):
                            self.log.info(
                                f"Found coin a lock refund tx for bid {self.log.id(bid_id)}"
                            )
                            txid = ci_from.getTxid(xmr_swap.a_lock_refund_tx)
                            if TxTypes.XMR_SWAP_A_LOCK_REFUND not in bid.txns:
                                refund_vout: int = ci_from.getLockRefundVout(
                                    xmr_swap.a_lock_refund_tx, xmr_swap.vkbv
                                )
                                bid.txns[TxTypes.XMR_SWAP_A_LOCK_REFUND] = SwapTx(
                                    bid_id=bid_id,
                                    tx_type=TxTypes.XMR_SWAP_A_LOCK_REFUND,
                                    txid=txid,
                                    vout=refund_vout,
                                )
                            self.saveBidInSession(bid_id, bid, cursor, xmr_swap)
                            self.commitDB()
                            return rv
                        else:
                            self.log.warning(
                                f"Trying to publish coin a lock refund tx: {ex}"
                            )

            state = BidStates(bid.state)
            if state == BidStates.SWAP_COMPLETED:
                rv = True  # Remove from swaps_in_progress
            elif state == BidStates.XMR_SWAP_FAILED_REFUNDED:
                refund_spend_tx = bid.txns.get(TxTypes.XMR_SWAP_A_LOCK_REFUND_SPEND)
                if (
                    was_received
                    and not was_sent
                    and refund_spend_tx is not None
                    and TxTypes.XMR_SWAP_A_LOCK_REFUND_SWIPE not in bid.txns
                ):
                    found = self.rebroadcastRedeemTxn(
                        ci_from,
                        bid,
                        TxTypes.XMR_SWAP_A_LOCK_REFUND_SPEND,
                        xmr_swap.a_lock_refund_spend_tx,
                        self.coinALockRemaining(
                            ci_from,
                            offer,
                            xmr_offer.lock_time_2,
                            bid.txns.get(TxTypes.XMR_SWAP_A_LOCK_REFUND),
                        ),
                        xmr_offer.b_fee_rate if reverse_bid else xmr_offer.a_fee_rate,
                        cursor=cursor,
                    )
                    if found:
                        refund_spend_tx.chain_height = found["height"]
                        self.add(refund_spend_tx, cursor, upsert=True)
                        self.logBidEvent(
                            bid.bid_id,
                            EventLogTypes.LOCK_TX_A_REFUND_SPEND_TX_CONFIRMED,
                            "",
                            cursor,
                        )
                        rv = True  # Remove from swaps_in_progress
                else:
                    rv = True  # Remove from swaps_in_progress
            elif state == BidStates.XMR_SWAP_FAILED_SWIPED:
                rv = True  # Remove from swaps_in_progress
            elif state == BidStates.XMR_SWAP_FAILED_SWIPED_USED_MERCY:
                rv = True  # Remove from swaps_in_progress
            elif state == BidStates.XMR_SWAP_FAILED_SWIPED_MERCY_UNUSED:
                rv = True  # Remove from swaps_in_progress
            elif state == BidStates.XMR_SWAP_FAILED_NOTHING_TO_RECOVER:
                rv = True  # Remove from swaps_in_progress
            elif state == BidStates.XMR_SWAP_FAILED:
                # Lock tx B may have reached the chain although its publish errored
                if (
                    was_sent
                    and bid.xmr_b_lock_tx is None
                    and ci_to.watch_blocks_for_scripts()
                ):
                    coin_b = ci_to.coin_type()
                    cc_b = self.coin_clients[coin_b]
                    if not any(
                        ws.bid_id == bid_id and ws.tx_type == TxTypes.XMR_SWAP_B_LOCK
                        for ws in cc_b["watched_scripts"]
                    ):
                        self.setLastHeightCheckedStart(
                            coin_b, bid.chain_b_height_start, cursor
                        )
                        self.addWatchedScript(
                            coin_b,
                            bid_id,
                            ci_to.getPkDest(xmr_swap.pkbs),
                            TxTypes.XMR_SWAP_B_LOCK,
                        )
                        return rv
                    if cc_b["last_height_checked"] < ci_to.getChainHeight():
                        return rv
                if (
                    was_sent
                    and (
                        bid.xmr_b_lock_tx is None or not bid.xmr_b_lock_tx.chain_height
                    )
                    and self.findTxB(ci_to, xmr_swap, bid, cursor, was_sent)[0]
                ):
                    self.saveBidInSession(bid_id, bid, cursor, xmr_swap)
                if bid.xmr_b_lock_tx is None:
                    # Nothing was locked on chain B, there is nothing to recover.
                    bid.setState(BidStates.XMR_SWAP_FAILED_NOTHING_TO_RECOVER)
                    self.saveBidInSession(bid_id, bid, cursor, xmr_swap)
                    self.commitDB()
                    rv = True  # Remove from swaps_in_progress
                elif was_sent:
                    if (
                        self.countQueuedActions(
                            cursor, bid_id, ActionTypes.RECOVER_XMR_SWAP_LOCK_TX_B
                        )
                        < 1
                    ):
                        delay = self.get_delay_event_seconds()
                        self.log.info(
                            f"Recovering adaptor-sig swap chain B lock tx for bid {self.log.id(bid_id)} in {delay} seconds"
                        )
                        self.createActionInSession(
                            delay,
                            ActionTypes.RECOVER_XMR_SWAP_LOCK_TX_B,
                            bid_id,
                            cursor,
                        )
                        self.commitDB()
            elif state == BidStates.XMR_SWAP_EARNEST_BURN_WAIT:
                burn_tx = bid.txns[TxTypes.EARNEST_BURN]
                last_search = (burn_tx.scan_height, burn_tx.block_height)
                try:
                    confirmed: bool = self.checkEarnestBurn(bid, xmr_swap, offer)
                except earnest_burn.BurnTooSmall as e:
                    self.setBidError(bid, str(e), xmr_swap=xmr_swap, cursor=cursor)
                    return True
                if confirmed:
                    self.queueXmrBidCoinALockTx(bid_id, cursor)
                    bid.setState(BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_TX_SIGS)
                    self.saveBidInSession(bid_id, bid, cursor, xmr_swap)
                    self.commitDB()
                elif last_search != (burn_tx.scan_height, burn_tx.block_height):
                    self.saveBidInSession(bid_id, bid, cursor, xmr_swap, notify=False)
                    self.commitDB()
            elif state == BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_SPEND_TX:
                if bid.xmr_a_lock_tx is None or bid.xmr_a_lock_tx.txid is None:
                    return rv

                # TODO: Timeout waiting for transactions
                bid_changed: bool = False
                # Lock TX A should have been verified already
                if (
                    bid.xmr_a_lock_tx is None
                    or bid.xmr_a_lock_tx.txid is None
                    or not isinstance(bid.xmr_a_lock_tx.vout, int)
                    or bid.xmr_a_lock_tx.vout < 0
                ):
                    raise ValueError("Lock TX A details missing.")

                lock_tx_chain_info, double_check_value = self.getCoinALockChainInfo(
                    bid, xmr_swap, ci_from
                )
                if lock_tx_chain_info is None:
                    return rv
                # Double check index and amount
                if double_check_value and (
                    "value" not in lock_tx_chain_info
                    or lock_tx_chain_info["value"] != bid.amount
                ):
                    raise ValueError("Invalid chain a lock tx value!")
                if double_check_value and (
                    "index" not in lock_tx_chain_info
                    or lock_tx_chain_info["index"] != bid.xmr_a_lock_tx.vout
                ):
                    raise ValueError("Chain a lock tx index mismatch!")

                if "txid" in lock_tx_chain_info and (
                    xmr_swap.a_lock_tx_id is None
                    or lock_tx_chain_info["txid"] != b2h(xmr_swap.a_lock_tx_id)
                ):
                    # BCH: If we find that txid was changed (by funding or otherwise), we need to update it to track correctly
                    xmr_swap.a_lock_tx_id = h2b(lock_tx_chain_info["txid"])

                    tx = ci_from.loadTx(xmr_swap.a_lock_refund_tx)
                    tx.vin[0].prevout.hash = b2i(xmr_swap.a_lock_tx_id)
                    xmr_swap.a_lock_refund_tx = tx.serialize_without_witness()
                    xmr_swap.a_lock_refund_tx_id = ci_from.getTxid(
                        xmr_swap.a_lock_refund_tx
                    )

                    tx = ci_from.loadTx(xmr_swap.a_lock_spend_tx)
                    tx.vin[0].prevout.hash = b2i(xmr_swap.a_lock_tx_id)
                    xmr_swap.a_lock_spend_tx = tx.serialize_without_witness()
                    xmr_swap.a_lock_spend_tx_id = ci_from.getTxid(
                        xmr_swap.a_lock_spend_tx
                    )

                    if bid.xmr_a_lock_tx:
                        bid.xmr_a_lock_tx.txid = xmr_swap.a_lock_tx_id
                        bid.xmr_a_lock_tx.tx_data = xmr_swap.a_lock_tx
                        bid.xmr_a_lock_tx.spend_txid = xmr_swap.a_lock_spend_tx_id

                    # Update watcher
                    self.removeWatchedOutput(ci_from.coin_type(), bid.bid_id, None)
                    self.removeWatchedOutput(ci_to.coin_type(), bid.bid_id, None)
                    self.watchXmrSwap(bid, offer, xmr_swap, cursor)
                    bid_changed = True

                if (
                    bid.xmr_a_lock_tx.state == TxStates.TX_NONE
                    and lock_tx_chain_info["height"] == 0
                ):
                    bid.xmr_a_lock_tx.setState(TxStates.TX_IN_MEMPOOL)
                    self.logBidEvent(
                        bid.bid_id, EventLogTypes.LOCK_TX_A_IN_MEMPOOL, "", cursor
                    )

                if "conflicts" in lock_tx_chain_info:
                    if (
                        self.countBidEvents(
                            bid, EventLogTypes.LOCK_TX_A_CONFLICTS, cursor
                        )
                        < 1
                    ):
                        self.logBidEvent(
                            bid.bid_id, EventLogTypes.LOCK_TX_A_CONFLICTS, "", cursor
                        )

                if (
                    not bid.xmr_a_lock_tx.chain_height
                    and lock_tx_chain_info["height"] != 0
                ):
                    self.logBidEvent(
                        bid.bid_id, EventLogTypes.LOCK_TX_A_SEEN, "", cursor
                    )
                    bid.xmr_a_lock_tx.setState(TxStates.TX_IN_CHAIN)

                    bid_changed = True
                if (
                    bid.xmr_a_lock_tx.chain_height != lock_tx_chain_info["height"]
                    and lock_tx_chain_info["height"] != 0
                ):
                    bid.xmr_a_lock_tx.chain_height = lock_tx_chain_info["height"]
                    bid_changed = True
                if (
                    bid.xmr_a_lock_tx.block_time is None
                    and lock_tx_chain_info["height"] != 0
                ):
                    self.setTxBlockInfoFromHeight(
                        ci_from, bid.xmr_a_lock_tx, lock_tx_chain_info["height"]
                    )
                    bid_changed = True

                # Later states read the refund timelock from block_time
                if (
                    lock_tx_chain_info["depth"] >= ci_from.blocks_confirmed
                    and bid.xmr_a_lock_tx.block_time is not None
                ):
                    self.logBidEvent(
                        bid.bid_id, EventLogTypes.LOCK_TX_A_CONFIRMED, "", cursor
                    )
                    bid.xmr_a_lock_tx.setState(TxStates.TX_CONFIRMED)

                    bid.setState(BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED)
                    bid_changed = True

                    if was_sent:
                        delay = self.get_delay_event_seconds()
                        self.log.info(
                            f"Sending adaptor-sig swap chain B lock tx for bid {self.log.id(bid_id)} in {delay} seconds",
                        )
                        self.createActionInSession(
                            delay, ActionTypes.SEND_XMR_SWAP_LOCK_TX_B, bid_id, cursor
                        )
                        # bid.setState(BidStates.SWAP_DELAYING)
                    elif ci_to.watch_blocks_for_scripts():
                        dest_script = ci_to.getPkDest(xmr_swap.pkbs)
                        self.setLastHeightCheckedStart(
                            ci_to.coin_type(), bid.chain_b_height_start, cursor
                        )
                        self.addWatchedScript(
                            ci_to.coin_type(),
                            bid.bid_id,
                            dest_script,
                            TxTypes.XMR_SWAP_B_LOCK,
                        )

                if bid_changed:
                    self.saveBidInSession(bid_id, bid, cursor, xmr_swap)
                    self.commitDB()

            elif state in (
                BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED,
                BidStates.XMR_SWAP_SCRIPT_TX_PREREFUND,
            ):
                bid_changed: bool = False
                b_found: bool | None = None
                try:
                    bid_changed, b_found = self.findTxB(
                        ci_to, xmr_swap, bid, cursor, was_sent
                    )
                except Exception as e:
                    if isinstance(e, ChainNotSyncedError):
                        self.log.warning(
                            f"Bid {self.log.id(bid_id)}: Waiting for {ci_to.coin_name()} to sync before checking lock tx B."
                        )
                    elif ci_to.is_transient_error(e):
                        self.log.warning(
                            f"Bid {self.log.id(bid_id)}: Temporary RPC error checking lock tx B: {e}"
                        )
                    else:
                        raise

                if (
                    was_sent
                    and state == BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED
                    and bid.xmr_b_lock_tx is None
                    and self.countQueuedActions(
                        cursor, bid_id, ActionTypes.SEND_XMR_SWAP_LOCK_TX_B
                    )
                    < 1
                    and self.countBidEvents(
                        bid, EventLogTypes.LOCK_TX_B_ABANDONED_LOCK_CLOSE, cursor
                    )
                    < 1
                ):
                    delay = self.get_delay_event_seconds()
                    self.log.info(
                        f"Re-queueing adaptor-sig swap chain B lock tx for bid {self.log.id(bid_id)} in {delay} seconds."
                    )
                    self.createActionInSession(
                        delay, ActionTypes.SEND_XMR_SWAP_LOCK_TX_B, bid_id, cursor
                    )
                    self.commitDB()

                if (
                    bid.xmr_b_lock_tx
                    and bid.xmr_b_lock_tx.chain_height is not None
                    and bid.xmr_b_lock_tx.chain_height > 0
                ):
                    chain_height = None
                    try:
                        chain_height = ci_to.getChainHeight()
                    except Exception as e:
                        if ci_to.is_transient_error(e):
                            self.log.warning(
                                f"Bid {self.log.id(bid_id)}: Temporary RPC error getting chain height: {e}"
                            )
                        else:
                            raise

                    if chain_height is not None:
                        if bid.debug_ind == DebugTypes.BID_STOP_AFTER_COIN_B_LOCK:
                            self.log.debug(
                                f"Adaptor-sig bid {self.log.id(bid_id)}: Stalling bid for testing: {bid.debug_ind}."
                            )
                            bid.setState(BidStates.BID_STALLED_FOR_TEST)
                            self.logBidEvent(
                                bid.bid_id,
                                EventLogTypes.DEBUG_TWEAK_APPLIED,
                                f"ind {bid.debug_ind}",
                                cursor,
                            )
                        elif (
                            bid.xmr_b_lock_tx.state != TxStates.TX_CONFIRMED
                            and chain_height - bid.xmr_b_lock_tx.chain_height
                            >= ci_to.blocks_confirmed
                        ):
                            self.logBidEvent(
                                bid.bid_id,
                                EventLogTypes.LOCK_TX_B_CONFIRMED,
                                "",
                                cursor,
                            )
                            bid.xmr_b_lock_tx.setState(TxStates.TX_CONFIRMED)
                            # Set only from the publish of the refund tx onwards,
                            # by then the swap has moved past this state and a
                            # late chain b confirmation must not take it back.
                            if TxTypes.XMR_SWAP_A_LOCK_REFUND not in bid.txns:
                                bid.setState(BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED)

                            if was_received:
                                if TxTypes.XMR_SWAP_A_LOCK_REFUND in bid.txns:
                                    self.log.warning(
                                        f"Not releasing ads script coin lock tx for bid {self.log.id(bid_id)}: Chain A lock refund tx already exists."
                                    )
                                elif self.haveDebugInd(
                                    bid.bid_id, DebugTypes.DONT_RELEASE_COIN_A_LOCK
                                ):
                                    self.logBidEvent(
                                        bid_id,
                                        EventLogTypes.DEBUG_TWEAK_APPLIED,
                                        f"ind {DebugTypes.DONT_RELEASE_COIN_A_LOCK}",
                                        None,
                                    )
                                else:
                                    delay = self.get_delay_event_seconds()
                                    self.log.info(
                                        f"Releasing ads script coin lock tx for bid {self.log.id(bid_id)} in {delay} seconds."
                                    )
                                    self.createActionInSession(
                                        delay,
                                        ActionTypes.SEND_XMR_LOCK_RELEASE,
                                        bid_id,
                                        cursor,
                                    )

                if bid_changed:
                    self.saveBidInSession(bid_id, bid, cursor, xmr_swap)
                    self.commitDB()

                if (
                    state == BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED
                    and not reverse_bid
                    and was_received
                    and b_found is not None
                ):
                    self.noteLateLock(
                        offer,
                        bid,
                        ci_from,
                        bid.xmr_a_lock_tx.chain_height if bid.xmr_a_lock_tx else None,
                        ci_to,
                        lambda: b_found
                        or self.seenLockB(
                            ci_to,
                            bid,
                            xmr_swap.vkbv,
                            xmr_swap.pkbs,
                            bid.amount_to,
                            cursor,
                        ),
                        cursor,
                    )

                if state == BidStates.XMR_SWAP_SCRIPT_TX_PREREFUND:
                    if TxTypes.XMR_SWAP_A_LOCK_REFUND in bid.txns:
                        refund_tx = bid.txns[TxTypes.XMR_SWAP_A_LOCK_REFUND]
                        if refund_tx.block_time is None:
                            refund_tx_addr = ci_from.getSCLockScriptAddress(
                                xmr_swap.a_lock_refund_tx_script
                            )
                            lock_refund_tx_chain_info = ci_from.getLockTxHeight(
                                refund_tx.txid,
                                refund_tx_addr,
                                0,
                                bid.chain_a_height_start,
                                vout=refund_tx.vout,
                            )
                            if (
                                lock_refund_tx_chain_info is not None
                                and lock_refund_tx_chain_info.get("height", 0) > 0
                            ):
                                self.setTxBlockInfoFromHeight(
                                    ci_from,
                                    refund_tx,
                                    lock_refund_tx_chain_info["height"],
                                )

                                self.saveBidInSession(bid_id, bid, cursor, xmr_swap)
                                self.commitDB()

                    if was_received and TxTypes.MERCY not in bid.txns:
                        if self._checkMercyWatch(ci_from, bid, cursor):
                            self.saveBidInSession(bid_id, bid, cursor, xmr_swap)
                            self.commitDB()
            elif state == BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED:
                if reverse_bid and was_sent:
                    self.noteLateRelease(offer, bid, ci_to, cursor)
            elif state == BidStates.XMR_SWAP_LOCK_RELEASED:
                # Wait for script spend tx to confirm
                # TODO: Use explorer to get tx / block hash for getrawtransaction

                if was_received:
                    try:
                        txn_hex = ci_from.getMempoolTx(xmr_swap.a_lock_spend_tx_id)
                        if txn_hex:
                            self.log.info(
                                f"Found lock spend txn in {ci_from.coin_name()} mempool, {self.logIDT(xmr_swap.a_lock_spend_tx_id)}"
                            )
                            self.process_XMR_SWAP_A_LOCK_tx_spend(
                                bid_id,
                                xmr_swap.a_lock_spend_tx_id.hex(),
                                txn_hex,
                                cursor,
                            )
                    except Exception as e:
                        self.log.debug(f"getrawtransaction lock spend tx failed: {e}")
                elif bid.xmr_a_lock_spend_tx is not None:
                    self.rebroadcastRedeemTxn(
                        ci_from,
                        bid,
                        TxTypes.XMR_SWAP_A_LOCK_SPEND,
                        xmr_swap.a_lock_spend_tx,
                        self.coinALockRemaining(
                            ci_from, offer, xmr_offer.lock_time_1, bid.xmr_a_lock_tx
                        ),
                        xmr_offer.b_fee_rate if reverse_bid else xmr_offer.a_fee_rate,
                        cursor=cursor,
                    )
            elif state == BidStates.XMR_SWAP_SCRIPT_TX_REDEEMED:
                if (
                    was_received
                    and self.countQueuedActions(
                        cursor, bid_id, ActionTypes.REDEEM_XMR_SWAP_LOCK_TX_B
                    )
                    < 1
                ):
                    if self.haveDebugInd(bid_id, DebugTypes.BID_DONT_SPEND_COIN_B_LOCK):
                        self.log.debug(
                            f"Adaptor-sig bid {self.log.id(bid_id)}: Stalling bid for testing: {bid.debug_ind}."
                        )
                        # If BID_STALLED_FOR_TEST is set process_XMR_SWAP_A_LOCK_tx_spend would fail
                        self.logBidEvent(
                            bid.bid_id,
                            EventLogTypes.DEBUG_TWEAK_APPLIED,
                            f"ind {bid.debug_ind}",
                            cursor,
                        )
                    else:
                        bid.setState(BidStates.SWAP_DELAYING)
                        delay = self.get_delay_event_seconds()
                        self.log.info(
                            f"Redeeming coin b lock tx for bid {self.log.id(bid_id)} in {delay} seconds."
                        )
                        self.createActionInSession(
                            delay,
                            ActionTypes.REDEEM_XMR_SWAP_LOCK_TX_B,
                            bid_id,
                            cursor,
                        )
                    self.saveBidInSession(bid_id, bid, cursor, xmr_swap)
                    self.commitDB()
                elif not was_received and self.rebroadcastRedeemTxn(
                    ci_from,
                    bid,
                    TxTypes.XMR_SWAP_A_LOCK_SPEND,
                    xmr_swap.a_lock_spend_tx,
                    self.coinALockRemaining(
                        ci_from, offer, xmr_offer.lock_time_1, bid.xmr_a_lock_tx
                    ),
                    xmr_offer.b_fee_rate if reverse_bid else xmr_offer.a_fee_rate,
                    cursor=cursor,
                ):
                    rv = True  # Remove from swaps_in_progress
                    bid.setState(BidStates.SWAP_COMPLETED)
                    self.saveBidInSession(bid_id, bid, cursor, xmr_swap)
                    self.commitDB()
                    self.notify(NT.SWAP_COMPLETED, {"bid_id": bid_id.hex()})
            elif state == BidStates.XMR_SWAP_NOSCRIPT_TX_REDEEMED:
                if self.isBLockSpendConfirmed(
                    ci_to, bid, ActionTypes.REDEEM_XMR_SWAP_LOCK_TX_B, cursor
                ):
                    self.log.info(
                        f"Found coin b lock spend tx bid {self.log.id(bid_id)}"
                    )
                    self.logBidEvent(
                        bid.bid_id,
                        EventLogTypes.LOCK_TX_B_SPEND_TX_CONFIRMED,
                        "",
                        cursor,
                    )
                    rv = True  # Remove from swaps_in_progress
                    bid.setState(BidStates.SWAP_COMPLETED)
                    self.saveBidInSession(bid_id, bid, cursor, xmr_swap)
                    self.commitDB()
                    self.notify(NT.SWAP_COMPLETED, {"bid_id": bid_id.hex()})
            elif state == BidStates.XMR_SWAP_FAILED_SWIPED_USING_MERCY:
                if (
                    bid.xmr_b_lock_tx is not None
                    and bid.xmr_b_lock_tx.spend_txid is not None
                ):
                    if self.isBLockSpendConfirmed(
                        ci_to, bid, ActionTypes.REDEEM_XMR_SWAP_LOCK_TX_B, cursor
                    ):
                        self.log.info(
                            f"Found coin b lock spend tx bid {self.log.id(bid_id)}"
                        )
                        self.logBidEvent(
                            bid.bid_id,
                            EventLogTypes.LOCK_TX_B_SPEND_TX_CONFIRMED,
                            "",
                            cursor,
                        )
                        rv = True  # Remove from swaps_in_progress
                        bid.setState(BidStates.XMR_SWAP_FAILED_SWIPED_USED_MERCY)
                        self.saveBidInSession(bid_id, bid, cursor, xmr_swap)
                        self.commitDB()
            elif state == BidStates.XMR_SWAP_FAILED_SWIPED_SENDING_MERCY:
                if self._checkMercySend(ci_from, bid, offer, xmr_swap, cursor):
                    self.saveBidInSession(bid_id, bid, cursor, xmr_swap)
                    self.commitDB()

        except Exception as e:  # noqa: F841
            raise
        finally:
            self.closeDB(cursor)

        return rv

    def _isScriptRefundMature(self, ci, offer, refund_tx_bytes, parent_tx) -> bool:
        if offer.lock_type in (TxLockTypes.ABS_LOCK_BLOCKS, TxLockTypes.ABS_LOCK_TIME):
            tx_locktime: int = ci.getTxLocktime(refund_tx_bytes)
            return ci.isAbsLockTimeMature(tx_locktime)
        if parent_tx is None or parent_tx.block_height is None:
            return False
        txi_sequence: int = ci.getTxInSequence(refund_tx_bytes, 0)
        return ci.isCsvLockMature(
            offer.lock_type,
            txi_sequence,
            parent_tx.block_height,
            parent_tx.block_time,
        )

    def _removeMercyWatch(self, ci_from, bid) -> None:
        swipe_tx = bid.txns.get(TxTypes.XMR_SWAP_A_LOCK_REFUND_SWIPE, None)
        if swipe_tx is None:
            return
        self.removeWatchedOutput(ci_from.coin_type(), bid.bid_id, swipe_tx.txid.hex())

    def _checkMercyWatch(self, ci_from, bid, cursor) -> bool:
        # Returns True if the bid state changed
        swipe_tx = bid.txns.get(TxTypes.XMR_SWAP_A_LOCK_REFUND_SWIPE, None)
        if swipe_tx is None or swipe_tx.chain_height is None:
            # This state is reached before the swipe, the bid is moved on from
            # here by the refund spend if one never arrives.
            return False

        blocks_watched: int = ci_from.getChainHeight() - swipe_tx.chain_height
        give_up_reason: str = ""
        if blocks_watched >= self._mercy_watch_timeout_blocks:
            give_up_reason = f"{blocks_watched} blocks passed"

        if not give_up_reason:
            self.log.debug(
                f"Waiting for a mercy tx for bid {self.log.id(bid.bid_id)}: "
                f"{blocks_watched} / {self._mercy_watch_timeout_blocks} blocks."
            )
            return False

        self.log.info(
            f"No mercy tx for bid {self.log.id(bid.bid_id)}: {give_up_reason}."
        )
        self.logBidEvent(
            bid.bid_id, EventLogTypes.MERCY_TX_NOT_FOUND, give_up_reason, cursor
        )
        self._removeMercyWatch(ci_from, bid)
        bid.setState(BidStates.XMR_SWAP_FAILED_SWIPED)
        return True

    # A swipe paying a wallet address has its payout kept out of coin selection
    # until the mercy tx has spent it.
    def _lockMercyPrevout(self, ci_from, bid, cursor) -> None:
        # Locks are held in memory by the daemon and expire on the electrum
        # backend, so this is re-asserted for as long as the mercy tx is owed
        swipe_tx = bid.txns.get(TxTypes.XMR_SWAP_A_LOCK_REFUND_SWIPE, None)
        if swipe_tx is None:
            return
        try:
            txid_hex: str = swipe_tx.txid.hex()
            ci_from.lockOutput(
                txid_hex,
                ci_from.getMercyPrevout(txid_hex),
                bid_id=bid.bid_id,
                cursor=cursor,
            )
        except Exception as e:
            self.log.debug(f"Locking mercy prevout failed: {e}")

    def _unlockMercyPrevout(self, ci_from, bid, cursor) -> None:
        swipe_tx = bid.txns.get(TxTypes.XMR_SWAP_A_LOCK_REFUND_SWIPE, None)
        if swipe_tx is None:
            return
        try:
            txid_hex: str = swipe_tx.txid.hex()
            ci_from.unlockOutput(
                txid_hex, ci_from.getMercyPrevout(txid_hex), cursor=cursor
            )
        except Exception as e:
            self.log.debug(f"Unlocking mercy prevout failed: {e}")

    def _getSwipePayout(self, ci_from, bid, offer, xmr_swap):
        # Returns (swipe tx, payout utxo info or None, KA_SWIPE or None for a pooled address).
        swipe_tx = bid.txns.get(TxTypes.XMR_SWAP_A_LOCK_REFUND_SWIPE, None)
        ensure(swipe_tx, f"Swipe tx not found for bid {self.log.id(bid.bid_id)}.")

        ka_swipe = None
        if ci_from.swipePaysKey():
            ka_swipe = self.getSwipeKey(bid, offer, xmr_swap)

        # Not getMercyPrevout, that only finds an output the wallet owns.
        swipe_n: int = ci_from.getMercyWatchVouts(swipe_tx.txid.hex())[0]
        try:
            swipe_out = ci_from.getTxOutInfo(swipe_tx.txid, swipe_n)
        except Exception as e:
            raise TemporaryError(
                f"Reading swipe tx {self.logIDT(swipe_tx.txid)} failed: {e}"
            )
        return swipe_tx, swipe_out, ka_swipe

    def getSwipeKey(self, bid, offer, xmr_swap) -> bytes:
        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        return self.getPathKey(
            Coins(offer.coin_to if reverse_bid else offer.coin_from),
            Coins(offer.coin_from if reverse_bid else offer.coin_to),
            bid.created_at,
            xmr_swap.contract_count,
            KeyTypes.KA_SWIPE,
        )

    def swipeNeedsMercyAction(self, ci_from, bid, offer, xmr_swap) -> bool:
        if not ci_from.swipePaysKey():
            return ci_from.altruistic() and ci_from.canSendMercyTx()
        return ci_from.swipePaysPubkey(
            xmr_swap.a_lock_refund_swipe_tx,
            ci_from.getPubkey(self.getSwipeKey(bid, offer, xmr_swap)),
        )

    def _spendSwipePayout(
        self,
        ci_from,
        bid,
        offer,
        xmr_offer,
        xmr_swap,
        swipe_out,
        ka_swipe: bytes | None,
        keyshare: bytes | None,
        cursor,
    ) -> str | None:
        # Returns None where the wallet was left to spend the payout itself.
        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        addr_to = None
        if ka_swipe is not None:
            # A no-op where the payout is signed for with ka_swipe directly.
            ci_from.prepareMercySpend(ka_swipe, swipe_out["block_height"])
            if keyshare is None and ci_from.mercySpendImportsKey():
                return None

            addr_to = self.getReceiveAddressFromPool(
                Coins(offer.coin_to if reverse_bid else offer.coin_from),
                bid.bid_id,
                TxTypes.XMR_SWAP_A_LOCK_REFUND_SWIPE,
                cursor,
            )

        a_fee_rate: int = xmr_offer.b_fee_rate if reverse_bid else xmr_offer.a_fee_rate
        spend_tx = ci_from.createMercyTx(
            xmr_swap.a_lock_refund_swipe_tx,
            bid.txns[TxTypes.XMR_SWAP_A_LOCK_REFUND_SWIPE].txid,
            xmr_swap.a_lock_refund_tx_script,
            keyshare,
            a_fee_rate,
            ka_swipe,
            addr_to,
        )
        return ci_from.publishTx(spend_tx)

    def _sweepSwipePayout(self, ci_from, bid, offer, xmr_swap, cursor) -> str | None:
        # Returns the sweep txid, None where the wallet already holds the payout.
        if not ci_from.canSendMercyTx():
            return None
        _, swipe_out, ka_swipe = self._getSwipePayout(ci_from, bid, offer, xmr_swap)
        if ka_swipe is None:
            return None
        ensure(swipe_out, "The swipe payout is unconfirmed or already spent")

        _, xmr_offer = self.getXmrOfferFromSession(cursor, offer.offer_id)
        ensure(
            xmr_offer, f"Adaptor-sig offer not found: {self.log.id(offer.offer_id)}."
        )
        txid_hex = self._spendSwipePayout(
            ci_from, bid, offer, xmr_offer, xmr_swap, swipe_out, ka_swipe, None, cursor
        )
        if txid_hex is None:
            self.logBidEvent(
                bid.bid_id,
                EventLogTypes.SWIPE_PAYOUT_SWEPT,
                "by importing its key",
                cursor,
            )
            return None

        bid.txns[TxTypes.SWIPE_SWEEP] = SwapTx(
            bid_id=bid.bid_id,
            tx_type=TxTypes.SWIPE_SWEEP,
            txid=bytes.fromhex(txid_hex),
        )
        self.log.info(
            f"Swept the swipe payout for bid {self.log.id(bid.bid_id)}, txid {self.logIDT(txid_hex)}."
        )
        self.logBidEvent(
            bid.bid_id, EventLogTypes.SWIPE_PAYOUT_SWEPT, f"in tx {txid_hex}", cursor
        )
        return txid_hex

    def _recoverSwipePayout(self, ci_from, bid, offer, xmr_swap, cursor) -> None:
        # Not retried, the warning event points to the manual sweep.
        if TxTypes.XMR_SWAP_A_LOCK_REFUND_SWIPE not in bid.txns:
            return
        try:
            self._sweepSwipePayout(ci_from, bid, offer, xmr_swap, cursor)
        except Exception as e:
            self.log.error(
                f"Could not sweep the swipe payout for bid {self.log.id(bid.bid_id)}: {e}"
            )
            self.logBidEvent(
                bid.bid_id,
                EventLogTypes.SYSTEM_WARNING,
                f"Swipe payout not swept, sweep it from the debug page: {e}",
                cursor,
            )

    def _checkMercySend(self, ci_from, bid, offer, xmr_swap, cursor) -> bool:
        # Returns True if the bid state changed
        swipe_tx = bid.txns.get(TxTypes.XMR_SWAP_A_LOCK_REFUND_SWIPE, None)
        give_up_reason: str = ""
        if swipe_tx is None or swipe_tx.chain_height is None:
            # Nothing drives this state but the send, don't wait on a timeout
            # that can never be measured.
            give_up_reason = "the swipe tx height is unknown"
        else:
            blocks_waited: int = ci_from.getChainHeight() - swipe_tx.chain_height
            if blocks_waited >= self._mercy_watch_timeout_blocks:
                give_up_reason = f"{blocks_waited} blocks passed"

        if give_up_reason:
            self.log.info(
                f"Giving up on the mercy tx for bid {self.log.id(bid.bid_id)}: {give_up_reason}."
            )
            self.logBidEvent(
                bid.bid_id, EventLogTypes.MERCY_TX_NOT_SENT, give_up_reason, cursor
            )
            self._unlockMercyPrevout(ci_from, bid, cursor)
            self.removeQueuedActions(cursor, bid.bid_id, ActionTypes.SEND_MERCY_TX)
            self._recoverSwipePayout(ci_from, bid, offer, xmr_swap, cursor)
            bid.setState(BidStates.XMR_SWAP_FAILED_SWIPED)
            return True

        # The action is dropped if a send fails in a way that isn't transient,
        # and this state would hold the bid open with nothing left to send it.
        if self.countQueuedActions(cursor, bid.bid_id, ActionTypes.SEND_MERCY_TX) < 1:
            delay = self.get_delay_event_seconds()
            self.log.info(
                f"Requeuing mercy tx for bid {self.log.id(bid.bid_id)} in {delay} seconds."
            )
            self.createActionInSession(
                delay, ActionTypes.SEND_MERCY_TX, bid.bid_id, cursor
            )
        return False

    def checkBidState(self, bid_id: bytes, bid, offer):
        # assert (self.mxDB.locked())
        # Return True to remove bid from in-progress list

        state = BidStates(bid.state)
        self.log.debug(f"checkBidState {self.log.id(bid_id)} {state}")

        if offer.swap_type == SwapTypes.XMR_SWAP:
            return self.checkXmrBidState(bid_id, bid, offer)
        if offer.swap_type == SwapTypes.EVM_XMR_SWAP:
            return evm_xmr_swap_1.checkEvmXmrBidState(self, bid_id, bid, offer)

        save_bid = False
        coin_from = Coins(offer.coin_from)
        coin_to = Coins(offer.coin_to)
        ci_from = self.ci(coin_from)
        ci_to = self.ci(coin_to)

        # TODO: Batch calls to scantxoutset
        # TODO: timeouts
        if state == BidStates.BID_ABANDONED:
            self.log.info(f"Deactivating abandoned bid: {self.log.id(bid_id)}")
            return True  # Mark bid for archiving
        if state == BidStates.BID_ACCEPTED:
            # Waiting for initiate txn to be confirmed in 'from' chain
            index = None
            tx_height = None
            initiate_txnid_hex = bid.initiate_tx.txid.hex()
            last_initiate_txn_conf = bid.initiate_tx.conf
            ci_from = self.ci(coin_from)
            if coin_from == Coins.PART:  # Has txindex
                try:
                    p2sh = ci_from.encode_p2sh(bid.initiate_tx.script)
                    initiate_txn = self.callcoinrpc(
                        coin_from, "getrawtransaction", [initiate_txnid_hex, True]
                    )
                    # Verify amount
                    vout = getVoutByAddress(initiate_txn, p2sh)

                    out_value: int = make_int(initiate_txn["vout"][vout]["value"])
                    ensure(
                        out_value == int(bid.amount),
                        f"Incorrect output amount in initiate txn {self.logIDT(initiate_txnid_hex)}: {out_value} != {bid.amount}",
                    )

                    bid.initiate_tx.conf = initiate_txn["confirmations"]
                    try:
                        tx_height = initiate_txn["height"]
                    except Exception:
                        tx_height = -1
                    index = vout
                except Exception:
                    pass
            else:
                if ci_from.using_segwit():
                    dest_script = ci_from.getScriptDest(bid.initiate_tx.script)
                    addr = ci_from.encodeScriptDest(dest_script)
                else:
                    addr = ci_from.encode_p2sh(bid.initiate_tx.script)

                found = ci_from.getLockTxHeight(
                    bid.initiate_tx.txid,
                    addr,
                    bid.amount,
                    bid.chain_a_height_start,
                    find_index=True,
                    vout=bid.initiate_tx.vout,
                )
                index = None
                if found:
                    if "index" not in found:
                        self.setBidError(
                            bid,
                            f"Swap output index not found for initiate txn {self.logIDT(initiate_txnid_hex)}",
                        )
                        return True
                    txo_value: int = found.get("value", None)
                    if txo_value != bid.amount:
                        self.setBidError(
                            bid,
                            f"Incorrect output amount in initiate txn {self.logIDT(initiate_txnid_hex)}: {txo_value} != {bid.amount}",
                        )
                        return True
                    bid.initiate_tx.conf = found["depth"]
                    index = found["index"]
                    tx_height = found["height"]

            if bid.initiate_tx.conf != last_initiate_txn_conf:
                save_bid = True

            if bid.initiate_tx.vout is None and index is not None:
                bid.initiate_tx.vout = index
                save_bid = True

            if bid.initiate_tx.conf is not None:
                self.log.debug(
                    f"initiate_txnid {self.log.id(initiate_txnid_hex)} confirms {bid.initiate_tx.conf}"
                )

                if (
                    last_initiate_txn_conf is None or last_initiate_txn_conf < 1
                ) and tx_height > 0:
                    # Start checking for spends of initiate_txn before fully confirmed
                    bid.initiate_tx.chain_height = self.setLastHeightCheckedStart(
                        coin_from, tx_height
                    )

                    self.addWatchedOutput(
                        coin_from,
                        bid_id,
                        initiate_txnid_hex,
                        bid.initiate_tx.vout,
                        BidStates.SWAP_INITIATED,
                    )
                    if (
                        bid.getITxState() is None
                        or bid.getITxState() < TxStates.TX_SENT
                    ):
                        bid.setITxState(TxStates.TX_SENT)
                    save_bid = True

                if (
                    bid.initiate_tx.block_time is None
                    and tx_height is not None
                    and tx_height > 0
                ):
                    self.setTxBlockInfoFromHeight(ci_from, bid.initiate_tx, tx_height)
                    save_bid = True

                if (
                    bid.initiate_tx.conf
                    >= self.coin_clients[coin_from]["blocks_confirmed"]
                ):
                    self.initiateTxnConfirmed(bid_id, bid, offer)
                    save_bid = True

            # Bid times out if buyer doesn't see tx in chain within INITIATE_TX_TIMEOUT seconds
            if (
                bid.initiate_tx is None
                and bid.state_time + atomic_swap_1.INITIATE_TX_TIMEOUT < self.getTime()
            ):
                self.log.info(
                    f"Swap timed out waiting for initiate tx for bid {self.log.id(bid_id)}"
                )
                bid.setState(BidStates.SWAP_TIMEDOUT)
                self.saveBid(bid_id, bid)
                return True  # Mark bid for archiving
        elif state == BidStates.SWAP_INITIATED:
            # Waiting for participate txn to be confirmed in 'to' chain
            if ci_to.using_segwit():
                p2wsh = ci_to.getScriptDest(bid.participate_tx.script)
                addr = ci_to.encodeScriptDest(p2wsh)
            else:
                addr = ci_to.encode_p2sh(bid.participate_tx.script)

            ci_to = self.ci(coin_to)
            participate_txid = (
                None
                if bid.participate_tx is None or bid.participate_tx.txid is None
                else bid.participate_tx.txid
            )
            participate_txvout = (
                None
                if bid.participate_tx is None or bid.participate_tx.vout is None
                else bid.participate_tx.vout
            )
            found = ci_to.getLockTxHeight(
                participate_txid,
                addr,
                bid.amount_to,
                bid.chain_b_height_start,
                find_index=True,
                vout=participate_txvout,
                return_invalid_txids=True,
            )
            if found and "invalid" in found:
                # Keep looking for a valid tx
                cursor = None
                try:
                    cursor = self.openDB()
                    if (
                        self.countBidEvents(
                            bid, EventLogTypes.LOCK_TX_B_INVALID, cursor
                        )
                        < 1
                    ):
                        self.logBidEvent(
                            bid.bid_id,
                            EventLogTypes.LOCK_TX_B_INVALID,
                            "Detected invalid lock tx B",
                            cursor,
                        )
                finally:
                    self.closeDB(cursor)
                    del cursor
            elif found:
                participate_txid_hex: str = found.get(
                    "txid",
                    None if participate_txid is None else participate_txid.hex(),
                )
                # Double check value
                txo_value: int = found.get("value", None)
                if (
                    txo_value != bid.amount_to
                    and bid.debug_ind != DebugTypes.MAKE_INVALID_PTX
                ):
                    self.setBidError(
                        bid,
                        f"Incorrect output amount in participate txn {self.logIDT(participate_txid_hex)}: {txo_value} != {bid.amount_to}",
                    )
                    return True  # Deactivate bid
                index = found.get("index", participate_txvout)
                if bid.participate_tx.conf != found["depth"]:
                    save_bid = True
                if (
                    bid.participate_tx.conf is None
                    and bid.participate_tx.state != TxStates.TX_SENT
                ):
                    self.log.debug(
                        f"Found bid {self.log.id(bid_id)} participate txn {self.logIDT(participate_txid_hex)} in chain {ci_to.coin_name()}."
                    )
                    self.addParticipateTxn(
                        bid_id,
                        bid,
                        coin_to,
                        participate_txid_hex,
                        index,
                        found["height"],
                    )

                    # Only update tx state if tx hasn't already been seen
                    if (
                        bid.participate_tx.state is None
                        or bid.participate_tx.state < TxStates.TX_SENT
                    ):
                        bid.setPTxState(TxStates.TX_SENT)

                bid.participate_tx.conf = found["depth"]
                if found["height"] > 0 and bid.participate_tx.block_time is None:
                    self.setTxBlockInfoFromHeight(
                        ci_to, bid.participate_tx, found["height"]
                    )

            if bid.participate_tx.conf is not None:
                self.log.debug(
                    f"Participate txid {self.logIDT(bid.participate_tx.txid)} confirms {bid.participate_tx.conf}."
                )
                if (
                    bid.participate_tx.conf
                    >= self.coin_clients[coin_to]["blocks_confirmed"]
                ):
                    self.participateTxnConfirmed(bid_id, bid, offer)
                    save_bid = True
        elif state == BidStates.SWAP_PARTICIPATING:
            # Waiting for initiate txn spend
            pass
        elif state == BidStates.BID_ERROR:
            # Wait for user input
            pass
        else:
            self.log.warning(f"checkBidState unknown state {state}")

        if (
            bid.was_sent
            and bid.getPTxState() == TxStates.TX_REDEEMED
            and bid.recovered_secret is not None
            and bid.initiate_tx is not None
            and bid.initiate_tx.spend_txid is None
            and bid.debug_ind != DebugTypes.DONT_SPEND_ITX
        ):
            # The participate txn's spend queued the only redeem of the initiate txn once
            cursor = self.openDB()
            try:
                if self.countQueuedActions(cursor, bid_id, ActionTypes.REDEEM_ITX) == 0:
                    self.log.info(
                        f"Queuing the initiate txn redeem again for bid {self.log.id(bid_id)}."
                    )
                    self.createActionInSession(
                        self.get_delay_event_seconds(),
                        ActionTypes.REDEEM_ITX,
                        bid_id,
                        cursor,
                    )
            finally:
                self.closeDB(cursor)

        if state > BidStates.BID_ACCEPTED:
            redeems_confirmed: bool = self.checkRedeemTxns(bid, offer)
            # Wait for spend of all known swap txns
            itx_state = bid.getITxState()
            ptx_state = bid.getPTxState()
            if (
                redeems_confirmed
                and (itx_state is None or itx_state >= TxStates.TX_REDEEMED)
                and (ptx_state is None or ptx_state >= TxStates.TX_REDEEMED)
            ):
                self.log.info(f"Swap completed for bid {self.log.id(bid_id)}")

                self.returnAddressToPool(
                    bid_id,
                    (
                        TxTypes.ITX_REFUND
                        if itx_state == TxStates.TX_REDEEMED
                        else TxTypes.PTX_REDEEM
                    ),
                )
                self.returnAddressToPool(
                    bid_id,
                    (
                        TxTypes.ITX_REFUND
                        if ptx_state == TxStates.TX_REDEEMED
                        else TxTypes.PTX_REDEEM
                    ),
                )

                bid.setState(BidStates.SWAP_COMPLETED)
                self.saveBid(bid_id, bid)
                try:
                    self.notify(
                        NT.SWAP_COMPLETED,
                        {
                            "bid_id": bid_id.hex(),
                        },
                    )
                except Exception as ex:
                    self.log.warning(
                        f"Failed to send swap completion notification: {ex}"
                    )

                return True  # Mark bid for archiving

        if save_bid:
            self.saveBid(bid_id, bid)

        if bid.debug_ind == DebugTypes.SKIP_LOCK_TX_REFUND:
            return False  # Bid is still active

        # Try refund, keep trying until sent tx is spent
        if (
            bid.getITxState() in (TxStates.TX_SENT, TxStates.TX_CONFIRMED)
            and bid.initiate_txn_refund is not None
            and self._isScriptRefundMature(
                ci_from, offer, bid.initiate_txn_refund, bid.initiate_tx
            )
        ):
            try:
                txid = ci_from.publishTx(bid.initiate_txn_refund)
                self.log.debug(
                    f"Submitted initiate refund txn {self.log.id(txid)} to {ci_from.coin_name()} chain for bid {self.log.id(bid_id)}."
                )
                self.logEvent(
                    Concepts.BID,
                    bid.bid_id,
                    EventLogTypes.ITX_REFUND_PUBLISHED,
                    "",
                    None,
                )
                # State will update when spend is detected
            except Exception as ex:
                if ci_from.isTxNonFinalError(str(ex)) is False:
                    self.log.warning(
                        f"Error trying to submit initiate refund txn: {ex}"
                    )

        should_try_refund_ptx: bool = (
            bid.getPTxState() in (TxStates.TX_SENT, TxStates.TX_CONFIRMED)
            and bid.participate_txn_refund is not None
        )
        if (
            should_try_refund_ptx
            and bid.participate_tx is not None
            and bid.participate_tx.block_time is None
        ):
            self.log.debug(
                f"PTX: {self.logIDT(bid.participate_tx.txid)} block time not known, bid: {self.log.id(bid_id)}"
            )
            # An invalid ptx, won't be confirmed, check block height here
            try:
                ptx_info = ci_to.getTxOutInfo(
                    bid.participate_tx.txid, bid.participate_tx.vout
                )
            except Exception as e:
                self.log.warning(
                    f"Reading PTX {self.logIDT(bid.participate_tx.txid)} failed, bid: {self.log.id(bid_id)}: {e}"
                )
                ptx_info = None
            if ptx_info:
                bid.participate_tx.block_hash = ptx_info["block_hash"]
                bid.participate_tx.block_height = ptx_info["block_height"]
                bid.participate_tx.block_time = ptx_info["block_time"]
                self.log.debug(
                    f"Found PTX block height: {bid.participate_tx.block_height}, time: {bid.participate_tx.block_time}"
                )
                self.saveBid(bid_id, bid)

        if should_try_refund_ptx and self._isScriptRefundMature(
            ci_to, offer, bid.participate_txn_refund, bid.participate_tx
        ):
            try:
                txid = ci_to.publishTx(bid.participate_txn_refund)
                self.log.debug(
                    f"Submitted participate refund txn {self.logIDT(txid)} to {ci_to.coin_name()} chain for bid {self.log.id(bid_id)}."
                )
                self.logEvent(
                    Concepts.BID,
                    bid.bid_id,
                    EventLogTypes.PTX_REFUND_PUBLISHED,
                    "",
                    None,
                )
                # State will update when spend is detected
            except Exception as ex:
                if ci_to.isTxNonFinalError(str(ex)) is False:
                    self.log.warning(
                        f"Error trying to submit participate refund txn: {ex}"
                    )
        return False  # Bid is still active

    def extractSecret(self, coin_type, bid, spend_in):
        secret_hash = atomic_swap_1.extractScriptSecretHash(bid.initiate_tx.script)
        try:
            if coin_type not in (Coins.DCR,) and (
                coin_type in (Coins.PART,) or self.coin_clients[coin_type]["use_segwit"]
            ):
                pushes = spend_in["txinwitness"]
            else:
                # asm prints a push shaped like a signature as "<hex>[ALL]", so read the bytes
                script = CScript(bytes.fromhex(spend_in["scriptSig"]["hex"]))
                pushes = [op.hex() for op in script if isinstance(op, bytes)]
        except Exception:
            return None
        # Block validity doesn't fix the item count, so find the secret by its hash
        for push in pushes:
            try:
                data = bytes.fromhex(push)
            except ValueError:
                continue
            if sha256(data) == secret_hash:
                return data
        return None

    def addWatchedTransaction(
        self, coin_type, bid_id, txid_hex, tx_type, swap_type=None
    ):
        self.log.debug(
            f"Adding watched transaction {Coins(coin_type).name} bid {self.log.id(bid_id)} tx {self.log.id(txid_hex)} type {tx_type}"
        )

        watched = self.coin_clients[coin_type]["watched_transactions"]
        for wt in watched:
            if wt.bid_id == bid_id and wt.txid_hex == txid_hex:
                self.log.debug("Transaction already being watched.")
                return

        watched.append(
            WatchedTransaction(bid_id, coin_type, txid_hex, tx_type, swap_type)
        )

    def removeWatchedTransaction(self, coin_type, bid_id: bytes, txid_hex: str) -> None:
        # Remove all for bid if txid is None
        self.log.debug(
            f"Removing watched transaction {Coins(coin_type).name} {self.log.id(bid_id)} {self.logIDT(txid_hex)}"
        )
        watched = self.coin_clients[coin_type]["watched_transactions"]
        old_len = len(watched)
        for i in range(old_len - 1, -1, -1):
            wo = watched[i]
            if wo.bid_id == bid_id and (txid_hex is None or wo.txid_hex == txid_hex):
                del watched[i]
                self.log.debug(
                    f"Removed watched transaction {Coins(coin_type).name} {self.log.id(bid_id)} {self.logIDT(wo.txid_hex)}"
                )

    def addWatchedOutput(
        self, coin_type, bid_id, txid_hex, vout, tx_type, swap_type=None
    ):
        self.log.debug(
            f"Adding watched output {Coins(coin_type).name} bid {self.log.id(bid_id)} tx {self.log.id(txid_hex)} type {tx_type}"
        )

        watched = self.coin_clients[coin_type]["watched_outputs"]
        for wo in watched:
            if wo.bid_id == bid_id and wo.txid_hex == txid_hex and wo.vout == vout:
                self.log.debug("Output already being watched.")
                return

        watched.append(WatchedOutput(bid_id, txid_hex, vout, tx_type, swap_type))

    def removeWatchedOutput(
        self, coin_type, bid_id: bytes, txid_hex: str, vout=None
    ) -> None:
        # Remove all for bid if txid is None, all vouts if vout is None
        self.log.debug(
            f"Removing watched output {Coins(coin_type).name} {self.log.id(bid_id)} {self.logIDT(txid_hex)}"
        )
        watched = self.coin_clients[coin_type]["watched_outputs"]
        old_len = len(watched)
        for i in range(old_len - 1, -1, -1):
            wo = watched[i]
            if (
                wo.bid_id == bid_id
                and (txid_hex is None or wo.txid_hex == txid_hex)
                and (vout is None or wo.vout == vout)
            ):
                del watched[i]
                self.log.debug(
                    f"Removed watched output {Coins(coin_type).name} {self.log.id(bid_id)} {self.logIDT(wo.txid_hex)}"
                )

    def addWatchedScript(
        self, coin_type, bid_id, script: bytes, tx_type, swap_type=None, scan_to=None
    ):
        self.log.debug(
            f"Adding watched script {Coins(coin_type).name} bid {self.log.id(bid_id)} type {tx_type}."
        )

        watched = self.coin_clients[coin_type]["watched_scripts"]
        for ws in watched:
            if ws.bid_id == bid_id and ws.tx_type == tx_type and ws.script == script:
                self.log.debug("Script already being watched.")
                return

        watched.append(WatchedScript(bid_id, script, tx_type, swap_type, scan_to))

    def removeWatchedScript(
        self, coin_type, bid_id: bytes, script: bytes, tx_type: TxTypes = None
    ) -> None:
        # Remove all for bid if script and type_ind is None
        self.log.debug(
            "Removing watched script {} {}{}".format(
                Coins(coin_type).name,
                {self.log.id(bid_id)},
                (" type " + str(tx_type)) if tx_type is not None else "",
            )
        )
        watched = self.coin_clients[coin_type]["watched_scripts"]
        old_len = len(watched)
        for i in range(old_len - 1, -1, -1):
            ws = watched[i]
            if (
                ws.bid_id == bid_id
                and (script is None or ws.script == script)
                and (tx_type is None or ws.tx_type == tx_type)
            ):
                del watched[i]
                self.log.debug(
                    f"Removed watched script {Coins(coin_type).name} {self.log.id(bid_id)}"
                )

    def initiateTxnSpent(
        self, bid_id: bytes, spend_txid: str, spend_n: int, spend_txn
    ) -> None:
        self.log.debug(
            f"Bid {self.log.id(bid_id)} initiate txn spent by {self.logIDT(spend_txid)} {spend_n}."
        )

        if bid_id in self.swaps_in_progress:
            bid = self.swaps_in_progress[bid_id][0]
            offer = self.swaps_in_progress[bid_id][1]

            bid.initiate_tx.spend_txid = bytes.fromhex(spend_txid)
            bid.initiate_tx.spend_n = spend_n
            spend_in = spend_txn["vin"][spend_n]

            coin_from = Coins(offer.coin_from)

            secret = self.extractSecret(coin_from, bid, spend_in)
            if secret is None:
                self.log.info(
                    f"Bid {self.log.id(bid_id)} initiate txn refunded by {self.logIDT(spend_txid)} {spend_n}."
                )
                # TODO: Wait for depth?
                bid.setITxState(TxStates.TX_REFUNDED)
                self.logEvent(
                    Concepts.BID,
                    bid.bid_id,
                    EventLogTypes.ITX_REFUND_PUBLISHED,
                    "",
                    None,
                )
            else:
                self.log.info(
                    f"Bid {self.log.id(bid_id)} initiate txn redeemed by {self.logIDT(spend_txid)} {spend_n}."
                )
                # TODO: Wait for depth?
                bid.setITxState(TxStates.TX_REDEEMED)
                self.logEvent(
                    Concepts.BID,
                    bid.bid_id,
                    EventLogTypes.ITX_REDEEM_PUBLISHED,
                    "",
                    None,
                )

            self.removeWatchedOutput(coin_from, bid_id, bid.initiate_tx.txid.hex())
            self.saveBid(bid_id, bid)

    def participateTxnSpent(
        self, bid_id: bytes, spend_txid: str, spend_n: int, spend_txn
    ) -> None:
        self.log.debug(
            f"Bid {self.log.id(bid_id)} participate txn spent by {self.logIDT(spend_txid)} {spend_n}."
        )

        # TODO: More SwapTypes
        if bid_id in self.swaps_in_progress:
            bid = self.swaps_in_progress[bid_id][0]
            offer = self.swaps_in_progress[bid_id][1]

            spend_in = spend_txn["vin"][spend_n]
            coin_to = Coins(offer.coin_to)
            secret = self.extractSecret(coin_to, bid, spend_in)

            if (
                secret is None
                and bid.was_sent
                and (
                    bid.participate_txn_refund is None
                    or self.ci(coin_to).getTxid(bid.participate_txn_refund).hex()
                    != spend_txid
                )
            ):
                # Only this node's own refund spends it without the secret. The output stays watched: Electrum and spent index nodes read the spend again each pass, a block scanning node after a restart
                msg: str = (
                    f"Participate txn spend {spend_txid} shows no secret and is not this node's refund, checking it again"
                )
                self.log.warning(f"Bid {self.log.id(bid_id)}: {msg}")
                if (bid_id, spend_txid) not in self._unread_ptx_spends:
                    self._unread_ptx_spends.append((bid_id, spend_txid))
                    self.logBidEvent(
                        bid.bid_id, EventLogTypes.SYSTEM_WARNING, msg, None
                    )
                return

            bid.participate_tx.spend_txid = bytes.fromhex(spend_txid)
            bid.participate_tx.spend_n = spend_n
            if secret is None:
                self.log.info(
                    f"Bid {self.log.id(bid_id)} participate txn refunded by {self.logIDT(spend_txid)} {spend_n}."
                )
                # TODO: Wait for depth?
                bid.setPTxState(TxStates.TX_REFUNDED)
                self.logEvent(
                    Concepts.BID,
                    bid.bid_id,
                    EventLogTypes.PTX_REFUND_PUBLISHED,
                    "",
                    None,
                )
            else:
                self.log.debug(
                    f"Secret {secret.hex()} extracted from participate spend {self.logIDT(spend_txid)} {spend_n}"
                )
                bid.recovered_secret = secret
                # TODO: Wait for depth?
                bid.setPTxState(TxStates.TX_REDEEMED)

                if bid.was_sent:
                    if bid.debug_ind == DebugTypes.DONT_SPEND_ITX:
                        self.log.debug(
                            f"{self.logIDB(bid_id)}: Abandoning for testing: {bid.debug_ind}, {DebugTypes(bid.debug_ind).name}."
                        )
                        bid.setState(BidStates.BID_ABANDONED)
                        self.logBidEvent(
                            bid.bid_id,
                            EventLogTypes.DEBUG_TWEAK_APPLIED,
                            f"ind {bid.debug_ind}",
                            None,
                        )
                    else:
                        delay = self.get_short_delay_event_seconds()
                        self.log.info(
                            f"Redeeming ITX for bid {self.log.id(bid_id)} in {delay} seconds."
                        )
                        self.createAction(delay, ActionTypes.REDEEM_ITX, bid_id)
                # TODO: Wait for depth? new state SWAP_TXI_REDEEM_SENT?

            self.removeWatchedOutput(coin_to, bid_id, bid.participate_tx.txid.hex())
            self.saveBid(bid_id, bid)

    def process_XMR_SWAP_A_LOCK_tx_spend(
        self, bid_id: bytes, spend_txid_hex, spend_txn_hex, cursor=None
    ) -> None:
        self.log.debug(
            f"Detected spend of Adaptor-sig swap coin a lock tx for bid {self.log.id(bid_id)}"
        )
        try:
            use_cursor = self.openDB(cursor)
            bid, xmr_swap = self.getXmrBidFromSession(use_cursor, bid_id)
            ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
            ensure(xmr_swap, f"Adaptor-sig swap not found: {self.log.id(bid_id)}.")

            if BidStates(bid.state) == BidStates.BID_STALLED_FOR_TEST:
                self.log.debug(f"Bid stalled{self.log.id(bid_id)}")
                return

            offer, xmr_offer = self.getXmrOfferFromSession(use_cursor, bid.offer_id)
            ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
            ensure(
                xmr_offer, f"Adaptor-sig offer not found: {self.log.id(bid.offer_id)}."
            )

            reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
            was_received: bool = bid.was_sent if reverse_bid else bid.was_received
            coin_from = Coins(offer.coin_to if reverse_bid else offer.coin_from)

            state = BidStates(bid.state)
            spending_txid = bytes.fromhex(spend_txid_hex)

            ci_from = self.ci(coin_from)
            spend_tx = ci_from.loadTx(h2b(spend_txn_hex))

            bid.xmr_a_lock_tx.spend_txid = spending_txid

            is_bch_swap: bool = self.isBchXmrSwap(offer)
            is_spending_lock_tx = False
            if is_bch_swap:
                is_spending_lock_tx = self.ci(coin_from).isSpendingLockTx(spend_tx)

            if spending_txid == xmr_swap.a_lock_spend_tx_id or (
                is_bch_swap
                and i2b(spend_tx.vin[0].prevout.hash) == xmr_swap.a_lock_tx_id
                and is_spending_lock_tx
            ):
                # bch txids change
                if self.isBchXmrSwap(offer):
                    xmr_swap.a_lock_spend_tx_id = spending_txid
                    xmr_swap.a_lock_spend_tx = bytes.fromhex(spend_txn_hex)

                if state == BidStates.XMR_SWAP_LOCK_RELEASED:
                    xmr_swap.a_lock_spend_tx = bytes.fromhex(spend_txn_hex)
                    bid.setState(
                        BidStates.XMR_SWAP_SCRIPT_TX_REDEEMED
                    )  # TODO: Wait for confirmation?

                    if bid.xmr_a_lock_tx:
                        bid.xmr_a_lock_tx.setState(TxStates.TX_REDEEMED)

                    self.logBidEvent(
                        bid.bid_id,
                        EventLogTypes.LOCK_TX_A_SPEND_TX_SEEN,
                        "",
                        use_cursor,
                    )
                    if self.glue_server:
                        self.glue_server.processBridgedLockASpend(
                            bid, xmr_swap, use_cursor
                        )

                    # The spend won't be seen in the wallet, there is nothing to wait for
                    if (
                        not was_received
                        and ci_from.getWalletTransaction(spending_txid) is None
                    ):
                        bid.setState(BidStates.SWAP_COMPLETED)
                        try:
                            self.notify(
                                NT.SWAP_COMPLETED,
                                {
                                    "bid_id": bid_id.hex(),
                                },
                            )
                        except Exception as ex:
                            self.log.warning(
                                f"Failed to send swap completion notification: {ex}"
                            )
                else:
                    # Could already be processed if spend was detected in the mempool
                    self.log.warning(
                        f"Coin a lock tx spend ignored due to bid state for bid {self.log.id(bid_id)}."
                    )

            elif spending_txid == xmr_swap.a_lock_refund_tx_id or (
                is_bch_swap
                and i2b(spend_tx.vin[0].prevout.hash) == xmr_swap.a_lock_tx_id
                and not is_spending_lock_tx
            ):
                self.log.debug("Coin a lock tx spent by lock refund tx.")
                # bch txids change
                if self.isBchXmrSwap(offer):
                    self.log.debug(
                        "Recomputing refund spend transaction and txid after lock tx spent."
                    )

                    xmr_swap.a_lock_refund_tx_id = spending_txid
                    xmr_swap.a_lock_refund_tx = bytes.fromhex(spend_txn_hex)

                    tx = ci_from.loadTx(xmr_swap.a_lock_refund_spend_tx)
                    tx.vin[0].prevout.hash = b2i(xmr_swap.a_lock_refund_tx_id)
                    xmr_swap.a_lock_refund_spend_tx = tx.serialize_without_witness()
                    xmr_swap.a_lock_refund_spend_tx_id = ci_from.getTxid(
                        xmr_swap.a_lock_refund_spend_tx
                    )

                bid.setState(BidStates.XMR_SWAP_SCRIPT_TX_PREREFUND)
                self.logBidEvent(
                    bid.bid_id, EventLogTypes.LOCK_TX_A_REFUND_TX_SEEN, "", use_cursor
                )

                if TxTypes.XMR_SWAP_A_LOCK_REFUND not in bid.txns:
                    refund_vout: int = ci_from.getLockRefundVout(
                        bytes.fromhex(spend_txn_hex), xmr_swap.vkbv
                    )
                    bid.txns[TxTypes.XMR_SWAP_A_LOCK_REFUND] = SwapTx(
                        bid_id=bid.bid_id,
                        tx_type=TxTypes.XMR_SWAP_A_LOCK_REFUND,
                        txid=xmr_swap.a_lock_refund_tx_id,
                        vout=refund_vout,
                    )
            else:
                self.setBidError(
                    bid,
                    "Unexpected txn spent coin a lock tx: {}".format(spend_txid_hex),
                    save_bid=False,
                    cursor=use_cursor,
                )

            self.saveBidInSession(
                bid_id, bid, use_cursor, xmr_swap, save_in_progress=offer
            )
        except Exception as ex:
            self.logException(f"process_XMR_SWAP_A_LOCK_tx_spend {ex}")
        finally:
            if cursor is None:
                self.closeDB(use_cursor)

    def process_XMR_SWAP_A_LOCK_REFUND_tx_spend(
        self, bid_id: bytes, spend_txid_hex: str, spend_txn
    ) -> None:
        self.log.debug(
            f"Detected spend of Adaptor-sig swap coin a lock refund tx for bid {self.log.id(bid_id)}."
        )
        try:
            cursor = self.openDB()
            bid, xmr_swap = self.getXmrBidFromSession(cursor, bid_id)
            ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
            ensure(xmr_swap, f"Adaptor-sig swap not found: {self.log.id(bid_id)}.")

            offer, xmr_offer = self.getXmrOfferFromSession(cursor, bid.offer_id)
            ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
            ensure(
                xmr_offer, f"Adaptor-sig offer not found: {self.log.id(bid.offer_id)}."
            )

            reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
            coin_from = Coins(offer.coin_to if reverse_bid else offer.coin_from)
            was_sent: bool = bid.was_received if reverse_bid else bid.was_sent
            was_received: bool = bid.was_sent if reverse_bid else bid.was_received

            ci_from = self.ci(coin_from)

            spending_txid = bytes.fromhex(spend_txid_hex)

            spend_txn_hex = spend_txn["hex"]
            spend_tx = ci_from.loadTx(h2b(spend_txn_hex))

            is_spending_lock_refund_tx = False
            if self.isBchXmrSwap(offer):
                is_spending_lock_refund_tx = ci_from.isSpendingLockRefundTx(spend_tx)

            if spending_txid == xmr_swap.a_lock_refund_spend_tx_id or (
                i2b(spend_tx.vin[0].prevout.hash) == xmr_swap.a_lock_refund_tx_id
                and is_spending_lock_refund_tx
            ):
                self.log.info(
                    f"Found coin a lock refund spend tx, bid {self.log.id(bid_id)}."
                )

                # bch txids change
                if self.isBchXmrSwap(offer):
                    xmr_swap.a_lock_refund_spend_tx_id = spending_txid
                    xmr_swap.a_lock_refund_spend_tx = bytes.fromhex(spend_txn_hex)

                    if (
                        was_received
                        and TxTypes.XMR_SWAP_A_LOCK_REFUND_SPEND not in bid.txns
                    ):
                        # Recorded so the mercy watch isn't re-armed, the
                        # leader recovered without needing one.
                        bid.txns[TxTypes.XMR_SWAP_A_LOCK_REFUND_SPEND] = SwapTx(
                            bid_id=bid_id,
                            tx_type=TxTypes.XMR_SWAP_A_LOCK_REFUND_SPEND,
                            txid=spending_txid,
                            chain_height=ci_from.getChainHeight(),
                        )

                self.logBidEvent(
                    bid.bid_id,
                    EventLogTypes.LOCK_TX_A_REFUND_SPEND_TX_SEEN,
                    "",
                    cursor,
                )

                if bid.xmr_a_lock_tx:
                    bid.xmr_a_lock_tx.setState(TxStates.TX_REFUNDED)

                if was_sent:
                    xmr_swap.a_lock_refund_spend_tx = bytes.fromhex(
                        spend_txn_hex
                    )  # Replace with fully signed tx
                    if TxTypes.XMR_SWAP_A_LOCK_REFUND_SPEND not in bid.txns:
                        bid.txns[TxTypes.XMR_SWAP_A_LOCK_REFUND_SPEND] = SwapTx(
                            bid_id=bid_id,
                            tx_type=TxTypes.XMR_SWAP_A_LOCK_REFUND_SPEND,
                            txid=xmr_swap.a_lock_refund_spend_tx_id,
                        )
                    if bid.xmr_b_lock_tx is not None:
                        delay = self.get_delay_event_seconds()
                        self.log.info(
                            f"Recovering adaptor-sig swap chain B lock tx for bid {self.log.id(bid_id)} in {delay} seconds."
                        )
                        self.createActionInSession(
                            delay,
                            ActionTypes.RECOVER_XMR_SWAP_LOCK_TX_B,
                            bid_id,
                            cursor,
                        )
                    else:
                        # Other side refunded before swap lock tx was sent
                        bid.setState(BidStates.XMR_SWAP_FAILED)

                if was_received:
                    if not was_sent:  # Self bids
                        bid.setState(BidStates.XMR_SWAP_FAILED_REFUNDED)

            else:
                self.log.info(
                    f"Coin a lock refund spent by unknown tx, bid {self.log.id(bid_id)}, txid {self.logIDT(spending_txid)}."
                )

                if was_received:
                    if ci_from.canSendMercyTx():
                        # The keyshare arrives in a tx of its own, held back
                        # until the swipe it spends has confirmed
                        for mercy_vout in ci_from.getMercyWatchVouts(
                            spend_txid_hex, spend_txn
                        ):
                            self.addWatchedOutput(
                                coin_from,
                                bid_id,
                                spend_txid_hex,
                                mercy_vout,
                                TxTypes.MERCY,
                                SwapTypes.XMR_SWAP,
                            )
                    else:
                        # Nothing can arrive to watch for, don't hold the bid
                        # open until the watch times out.
                        bid.setState(BidStates.XMR_SWAP_FAILED_SWIPED)
                else:
                    if (
                        TxTypes.MERCY not in bid.txns
                        and TxTypes.SWIPE_SWEEP not in bid.txns
                        and self.countQueuedActions(
                            cursor, bid_id, ActionTypes.SEND_MERCY_TX
                        )
                        < 1
                        and xmr_swap.a_lock_refund_swipe_tx is not None
                        and ci_from.getTxid(xmr_swap.a_lock_refund_swipe_tx)
                        == spending_txid
                    ):
                        try:
                            if self.swipeNeedsMercyAction(
                                ci_from, bid, offer, xmr_swap
                            ):
                                self.createActionInSession(
                                    self.get_delay_event_seconds(),
                                    ActionTypes.SEND_MERCY_TX,
                                    bid_id,
                                    cursor,
                                )
                        except Exception as e:
                            self.log.warning(
                                f"Could not check the swipe payout for bid {self.log.id(bid_id)}: {e}"
                            )
                    if (
                        self.countQueuedActions(
                            cursor, bid_id, ActionTypes.SEND_MERCY_TX
                        )
                        > 0
                    ):
                        bid.setState(BidStates.XMR_SWAP_FAILED_SWIPED_SENDING_MERCY)
                    else:
                        bid.setState(BidStates.XMR_SWAP_FAILED_SWIPED)

                if TxTypes.XMR_SWAP_A_LOCK_REFUND_SWIPE not in bid.txns:
                    bid.txns[TxTypes.XMR_SWAP_A_LOCK_REFUND_SWIPE] = SwapTx(
                        bid_id=bid_id,
                        tx_type=TxTypes.XMR_SWAP_A_LOCK_REFUND_SWIPE,
                        txid=spending_txid,
                        chain_height=ci_from.getChainHeight(),
                    )

            self.saveBidInSession(bid_id, bid, cursor, xmr_swap, save_in_progress=offer)
        except Exception as ex:
            self.logException(f"process_XMR_SWAP_A_LOCK_REFUND_tx_spend {ex}")
        finally:
            self.closeDB(cursor)

    def processFoundTransaction(
        self,
        watched_txn: WatchedTransaction,
        block_hash_hex: str,
        block_height: int,
        chain_blocks: int,
    ):
        if watched_txn.swap_type == SwapTypes.GLUE_SWAP:
            self.glue_server.processFoundTransaction(
                watched_txn, block_hash_hex, block_height, chain_blocks
            )
        else:
            self.log.warning(
                f"Unknown swap_type for found transaction: {self.logIDT(bytes.fromhex(watched_txn.txid_hex))}."
            )

    def processSpentOutput(
        self, coin_type, watched_output, spend_txid_hex, spend_n, spend_txn, height: int
    ) -> None:
        if watched_output.swap_type == SwapTypes.GLUE_SWAP:
            self.glue_server.processSpentOutput(
                coin_type, watched_output, spend_txid_hex, spend_n, spend_txn, height
            )
            return
        if watched_output.swap_type == SwapTypes.XMR_SWAP:
            if watched_output.tx_type == TxTypes.XMR_SWAP_A_LOCK:
                self.process_XMR_SWAP_A_LOCK_tx_spend(
                    watched_output.bid_id, spend_txid_hex, spend_txn["hex"]
                )
            elif watched_output.tx_type == TxTypes.XMR_SWAP_A_LOCK_REFUND:
                self.process_XMR_SWAP_A_LOCK_REFUND_tx_spend(
                    watched_output.bid_id, spend_txid_hex, spend_txn
                )
            elif watched_output.tx_type == TxTypes.MERCY:
                if (
                    self.process_MERCY_tx(
                        coin_type, watched_output.bid_id, spend_txid_hex, spend_txn
                    )
                    is False
                ):
                    # Another output of the swipe was spent, the mercy tx may
                    # still be to come on one of the others.
                    self.removeWatchedOutput(
                        coin_type,
                        watched_output.bid_id,
                        watched_output.txid_hex,
                        watched_output.vout,
                    )
                    return

            self.removeWatchedOutput(
                coin_type, watched_output.bid_id, watched_output.txid_hex
            )
            return

        if watched_output.tx_type == BidStates.SWAP_PARTICIPATING:
            self.participateTxnSpent(
                watched_output.bid_id, spend_txid_hex, spend_n, spend_txn
            )
        else:
            self.initiateTxnSpent(
                watched_output.bid_id, spend_txid_hex, spend_n, spend_txn
            )

    def processFoundScript(
        self, coin_type, watched_script, txid: bytes, vout: int, value: int
    ) -> bool:
        """False if the output was ignored and the script is still watched."""
        bid_in_progress = self.swaps_in_progress.get(watched_script.bid_id, None)
        if bid_in_progress is None:
            self.log.warning(
                f"Could not find active bid for found watched script: {self.logIDB(watched_script.bid_id)}."
            )
            self.removeWatchedScript(
                coin_type, watched_script.bid_id, watched_script.script
            )
            return True
        bid, offer = bid_in_progress
        b_lock_value: int = bid.amount_to
        if offer.swap_type == SwapTypes.EVM_XMR_SWAP:
            b_lock_value = evm_xmr_swap_1.evmAmountsForBid(self, offer, bid)[1]

        # Anyone can pay to the script, and later lookups only check the output adopted here
        expect_value = {
            TxTypes.PTX: bid.amount_to,
            TxTypes.XMR_SWAP_A_LOCK: bid.amount,
            TxTypes.XMR_SWAP_B_LOCK: b_lock_value,
        }.get(watched_script.tx_type)
        if expect_value is not None and value != expect_value:
            if (txid, vout) not in watched_script.ignored_outputs:
                watched_script.ignored_outputs.add((txid, vout))
                self.log.warning(
                    f"Ignoring {self.logIDT(txid)} {vout} paying the watched script for bid {self.log.id(watched_script.bid_id)}: value {value} != {expect_value}."
                )
            return False

        if watched_script.tx_type == TxTypes.PTX:
            bid.participate_tx.txid = txid
            bid.participate_tx.vout = vout
            bid.setPTxState(TxStates.TX_IN_CHAIN)

            self.saveBid(watched_script.bid_id, bid)
        elif watched_script.tx_type == TxTypes.XMR_SWAP_A_LOCK:
            self.log.info(
                f"Found chain A lock txid {self.log.id(txid)} for bid: {self.log.id(watched_script.bid_id)}."
            )
            if bid.xmr_a_lock_tx.txid != txid:
                self.log.debug(
                    f"Updating xmr_a_lock_tx from {self.log.id(bid.xmr_a_lock_tx.txid)} to {self.log.id(txid)}."
                )
                bid.xmr_a_lock_tx.txid = txid
                bid.xmr_a_lock_tx.vout = vout
            self.logBidEvent(
                watched_script.bid_id, EventLogTypes.LOCK_TX_A_SEEN, "", None
            )
            self.saveBid(watched_script.bid_id, bid)
        elif watched_script.tx_type == TxTypes.XMR_SWAP_B_LOCK:
            self.log.info(
                f"Found chain B lock txid {self.log.id(txid)} for bid: {self.log.id(watched_script.bid_id)}."
            )
            bid.xmr_b_lock_tx = SwapTx(
                bid_id=watched_script.bid_id,
                tx_type=TxTypes.XMR_SWAP_B_LOCK,
                txid=txid,
                vout=vout,
            )
            if bid.xmr_b_lock_tx.txid != txid:
                self.log.debug(
                    f"Updating xmr_b_lock_tx from {self.log.id(bid.xmr_b_lock_tx.txid)} to {self.log.id(txid)}."
                )
                bid.xmr_b_lock_tx.txid = txid
                bid.xmr_b_lock_tx.vout = vout
            bid.xmr_b_lock_tx.setState(TxStates.TX_IN_CHAIN)
            self.logBidEvent(
                watched_script.bid_id, EventLogTypes.LOCK_TX_B_SEEN, "", None
            )
            self.saveBid(watched_script.bid_id, bid)
        else:
            self.log.warning(
                f"Unknown found watched script tx type for bid {self.log.id(watched_script.bid_id)}."
            )

        self.removeWatchedScript(
            coin_type, watched_script.bid_id, watched_script.script
        )
        return True

    def process_MERCY_tx(
        self, coin_type, bid_id: bytes, spend_txid_hex: str, spend_txn
    ) -> bool:
        # The swiper spends its own swipe payout to hand over the keyshare,
        # once that swipe has confirmed.
        # Returns False if the spend was not a mercy tx.
        if bid_id not in self.swaps_in_progress:
            self.log.warning(
                f"Could not find active bid for found mercy tx: {self.logIDB(bid_id)}."
            )
            return True
        bid, offer = self.swaps_in_progress[bid_id]

        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        # Not coin_type, the watched outputs of the PART balance types are held
        # against the base coin
        coin_from = Coins(offer.coin_to if reverse_bid else offer.coin_from)
        coin_to = Coins(offer.coin_from if reverse_bid else offer.coin_to)
        ci_to = self.ci(coin_to)

        try:
            mercy_keyshare = self.ci(coin_from).extractMercyKeyshare(spend_txn)
        except Exception as e:
            self.log.debug(f"extractMercyKeyshare failed: {e}")
            return False
        if mercy_keyshare is None:
            self.log.info(
                f"Swipe payout spent by a tx with no keyshare for bid: {self.log.id(bid_id)}."
            )
            return False
        # A swiper can publish whatever it likes, it is Kbf or it is nothing
        keyshare_valid: bool = False
        try:
            if ci_to.verifyKey(mercy_keyshare):
                _, xmr_swap = self.getXmrBid(bid_id)
                keyshare_valid = (
                    xmr_swap is not None
                    and ci_to.getPubkey(mercy_keyshare) == xmr_swap.pkbsf
                )
        except Exception as e:
            self.log.debug(f"Mercy keyshare check failed: {e}")
        if not keyshare_valid:
            self.log.warning(
                f"Invalid keyshare in mercy tx for bid {self.log.id(bid_id)}."
            )
            self.logBidEvent(
                bid_id,
                EventLogTypes.MERCY_TX_UNUSABLE,
                "Keyshare is not kbsf",
                cursor=None,
            )
            bid.setState(BidStates.XMR_SWAP_FAILED_SWIPED_MERCY_UNUSED)
            self.saveBid(bid_id, bid)
            return True

        self.log.info(f"Found mercy tx for bid: {self.log.id(bid_id)}.")
        self.logBidEvent(
            bid_id, EventLogTypes.MERCY_TX_FOUND, spend_txid_hex, cursor=None
        )
        bid.txns[TxTypes.MERCY] = SwapTx(
            bid_id=bid_id,
            tx_type=TxTypes.MERCY,
            txid=bytes.fromhex(spend_txid_hex),
            tx_data=mercy_keyshare,
        )

        if bid.xmr_b_lock_tx is None:
            self.log.info(
                f"Mercy tx for bid {self.logIDB(bid_id)} has no lock tx b to spend."
            )
            self.logBidEvent(
                bid_id,
                EventLogTypes.MERCY_TX_UNUSABLE,
                "No lock tx b to spend",
                cursor=None,
            )
            bid.setState(BidStates.XMR_SWAP_FAILED_SWIPED_MERCY_UNUSED)
            self.saveBid(bid_id, bid)
            return True

        bid.setState(BidStates.XMR_SWAP_FAILED_SWIPED_USING_MERCY)
        self.saveBid(bid_id, bid)

        delay = self.get_delay_event_seconds()
        self.log.info(
            f"Redeeming coin b lock tx for bid {self.logIDB(bid_id)} in {delay} seconds."
        )
        self.createAction(delay, ActionTypes.REDEEM_XMR_SWAP_LOCK_TX_B, bid_id)
        return True

    def haveCheckedPrevBlock(self, ci, c, block, cursor=None) -> bool:
        previousblockhash = bytes.fromhex(block["previousblockhash"])
        try:
            use_cursor = self.openDB(cursor)

            q = use_cursor.execute(
                "SELECT COUNT(*) FROM checkedblocks WHERE block_hash = :block_hash",
                {"block_hash": previousblockhash},
            ).fetchone()
            if q[0] > 0:
                return True

        finally:
            if cursor is None:
                self.closeDB(use_cursor, commit=False)

        return False

    def updateCheckedBlock(self, ci, cc, block, cursor=None) -> None:
        now: int = self.getTime()
        try:
            use_cursor = self.openDB(cursor)

            block_height = int(block["height"])
            if cc["last_height_checked"] != block_height:
                cc["last_height_checked"] = block_height
                self.setIntKV(
                    "last_height_checked_" + ci.coin_name().lower(),
                    block_height,
                    cursor=use_cursor,
                )

            query = """INSERT INTO checkedblocks (created_at, coin_type, block_height, block_hash, block_time)
                       VALUES (:now, :coin_type, :block_height, :block_hash, :block_time)"""
            use_cursor.execute(
                query,
                {
                    "now": now,
                    "coin_type": int(ci.coin_type()),
                    "block_height": block_height,
                    "block_hash": bytes.fromhex(block["hash"]),
                    "block_time": int(block["time"]),
                },
            )

        finally:
            if cursor is None:
                self.closeDB(use_cursor)

    def checkWatched(self) -> None:
        for k, c in self.coin_clients.items():
            if k in (Coins.PART_ANON, Coins.PART_BLIND, Coins.LTC_MWEB):
                continue
            if len(c["watched_outputs"]) < 1 and len(c["watched_scripts"]) < 1:
                continue

            if c.get("connection_type") == "electrum":
                if k not in self._electrum_spend_check_futures:
                    self._electrum_spend_check_futures[k] = self.thread_pool.submit(
                        self._fetchSpendsElectrum,
                        k,
                        list(c["watched_outputs"]),
                        list(c["watched_scripts"]),
                    )
                continue

            try:
                self.checkForSpends(k, c)
            except Exception as ex:
                if self.debug_logs:
                    self.log.error("checkForSpends %s", traceback.format_exc())
                if self.is_transient_error(ex):
                    self.log.warning(f"checkForSpends {Coins(k).name} {ex}.")
                else:
                    self.log.error(f"checkForSpends {Coins(k).name} {ex}.")

    def checkForSpends(self, coin_type, c):
        # assert (self.mxDB.locked())
        self.log.debug(f"checkForSpends {Coins(coin_type).name}.")

        if self.coin_clients[coin_type].get("connection_type") == "electrum":
            return self.checkForSpendsElectrum(coin_type, c)

        # TODO: Check for spends on watchonly txns where possible
        ci = self.ci(coin_type)
        if self.coin_clients[coin_type].get("have_spent_index", False):
            # TODO: batch getspentinfo
            for o in c["watched_outputs"]:
                found_spend = None
                try:
                    found_spend = ci.rpc(
                        "getspentinfo",
                        [{"txid": o.txid_hex, "index": o.vout}],
                    )
                except Exception as ex:
                    if "Unable to get spent info" not in str(ex):
                        self.log.warning(f"getspentinfo {ex}")
                if found_spend is not None:
                    if found_spend.get("height", 0) <= 0:
                        self.log.debug(
                            f"Waiting for spend of {o.txid_hex}:{o.vout} to confirm: {self.logIDT(found_spend['txid'])}"
                        )
                        continue
                    spend_txid = found_spend["txid"]
                    spend_n = found_spend["index"]
                    self.log.debug(
                        f"Found spend in spentindex {self.logIDT(o.txid_hex)} {o.vout} in {self.logIDT(spend_txid)} {spend_n}"
                    )
                    spend_txn = ci.rpc("getrawtransaction", [spend_txid, True])
                    self.processSpentOutput(
                        coin_type,
                        o,
                        spend_txid,
                        spend_n,
                        spend_txn,
                        found_spend["height"],
                    )
            for t in c["watched_transactions"]:
                if t.block_hash is not None:
                    continue
                try:
                    tx = ci.rpc("getrawtransaction", [t.txid_hex, True])
                except Exception as ex:
                    if "No such mempool or blockchain transaction" not in str(ex):
                        self.log.warning(f"getrawtransaction {ex}")
                    continue
                block_hash = tx.get("blockhash", None)
                if block_hash is None:
                    continue
                block_height: int = ci.getBlockHeader(block_hash)["height"]
                self.processFoundTransaction(
                    t, block_hash, block_height, ci.getChainHeight()
                )
            # watched_scripts are not searched here, so they are missed on a coin with a spent index
            return

        chain_blocks = ci.getChainHeight()
        last_height_checked: int = c["last_height_checked"]
        block_check_min_height: int = c["block_check_min_height"]
        self.log.debug(
            f"{ci.ticker()} chain_blocks, last_height_checked {chain_blocks} {last_height_checked}."
        )

        blocks_checked: int = 0
        while last_height_checked < chain_blocks:
            if self.delay_event.is_set():
                break
            blocks_checked += 1
            if blocks_checked % 10000 == 0:
                self.log.debug(
                    f"{ci.ticker()} chain_blocks, last_height_checked, blocks_checked {chain_blocks} {last_height_checked} {blocks_checked}."
                )
            if blocks_checked > self._max_check_loop_blocks:
                self.log.debug(
                    f"Hit max_check_loop_blocks for {ci.ticker()} chain_blocks, last_height_checked {chain_blocks} {last_height_checked}"
                )
                break

            block_hash = ci.rpc("getblockhash", [last_height_checked + 1])
            try:
                block = ci.getBlockWithTxns(block_hash)
            except Exception as e:
                if "Block not available (pruned data)" in str(e):
                    # TODO: Better solution?
                    bci = ci.getBlockchainInfo()
                    pruneheight = bci["pruneheight"]
                    self.log.error(
                        f"Coin {ci.coin_name()} last_height_checked {last_height_checked} set to pruneheight {pruneheight}."
                    )
                    last_height_checked = pruneheight
                    continue
                else:
                    self.logException(f"getblock error {e}")
                    break

            if block["height"] <= block_check_min_height or last_height_checked < 1:
                pass
            elif not self.haveCheckedPrevBlock(ci, c, block):
                last_height_checked -= 1
                self.log.debug(
                    "Have not seen previousblockhash {} for block {}".format(
                        block["previousblockhash"], block["hash"]
                    )
                )
                continue

            for tx in block["tx"]:
                for t in c["watched_transactions"]:
                    if t.block_hash is not None:
                        continue
                    if tx["txid"] == t.txid_hex:
                        self.processFoundTransaction(
                            t, block_hash, block["height"], chain_blocks
                        )

                for s in list(c["watched_scripts"]):
                    for i, txo in enumerate(tx["vout"]):
                        if "scriptPubKey" in txo and "hex" in txo["scriptPubKey"]:
                            # TODO: Optimise by loading rawtx in CTransaction
                            if bytes.fromhex(txo["scriptPubKey"]["hex"]) == s.script:
                                txid_bytes = bytes.fromhex(tx["txid"])
                                self.log.debug(
                                    f"Found script from search for bid {self.log.id(s.bid_id)}: {self.logIDT(txid_bytes)} {i}."
                                )
                                if self.processFoundScript(
                                    coin_type,
                                    s,
                                    txid_bytes,
                                    i,
                                    ci.make_int(txo["value"]),
                                ):
                                    break

                for o in list(c["watched_outputs"]):
                    for i, inp in enumerate(tx["vin"]):
                        inp_txid = inp.get("txid", None)
                        if inp_txid is None:  # Coinbase
                            continue
                        if inp_txid == o.txid_hex and inp["vout"] == o.vout:
                            txid = tx["txid"]
                            self.log.debug(
                                f"Found spend from search {self.logIDT(o.txid_hex)} {o.vout} in {self.logIDT(txid)} {i}."
                            )
                            self.processSpentOutput(
                                coin_type, o, txid, i, tx, last_height_checked + 1
                            )

            last_height_checked += 1
            self.updateCheckedBlock(ci, c, block)

    def checkForSpendsElectrum(self, coin_type, c):
        ci = self.ci(coin_type)
        chain_blocks = ci.getChainHeight()

        num_outputs = len(c["watched_outputs"])
        num_scripts = len(c["watched_scripts"])
        if num_outputs > 0 or num_scripts > 0:
            self.log.debug(
                f"checkForSpendsElectrum {ci.coin_name()}: watching {num_outputs} outputs, {num_scripts} scripts at height {chain_blocks}"
            )

        for o in list(c["watched_outputs"]):
            try:
                self.log.debug(f"Checking output {o.txid_hex}:{o.vout} for spend")
                spend_info = ci.checkWatchedOutput(o.txid_hex, o.vout)
                if spend_info:
                    if spend_info.get("height", 0) <= 0:
                        self.log.debug(
                            f"Waiting for spend of {o.txid_hex}:{o.vout} to confirm: {self.logIDT(spend_info['txid'])}"
                        )
                        continue
                    self.log.debug(
                        f"Found spend via Electrum {self.logIDT(o.txid_hex)} {o.vout} in {self.logIDT(spend_info['txid'])} {spend_info['vin']}"
                    )
                    raw_tx = ci.getBackend().getTransactionRaw(spend_info["txid"])
                    if not raw_tx:
                        self.log.debug(
                            f"Failed to get spend tx {spend_info['txid']}, will retry"
                        )
                        continue
                    tx = ci.loadTx(bytes.fromhex(raw_tx))
                    vin_list = []
                    for idx, inp in enumerate(tx.vin):
                        vin_entry = {
                            "txid": f"{inp.prevout.hash:064x}",
                            "vout": inp.prevout.n,
                        }
                        if tx.wit and idx < len(tx.wit.vtxinwit):
                            wit = tx.wit.vtxinwit[idx]
                            if wit.scriptWitness and wit.scriptWitness.stack:
                                vin_entry["txinwitness"] = [
                                    item.hex() for item in wit.scriptWitness.stack
                                ]
                        vin_list.append(vin_entry)
                    tx_dict = {
                        "txid": spend_info["txid"],
                        "hex": raw_tx,
                        "vin": vin_list,
                        "vout": [
                            {
                                "value": ci.format_amount(out.nValue),
                                "n": i,
                                "scriptPubKey": {"hex": out.scriptPubKey.hex()},
                            }
                            for i, out in enumerate(tx.vout)
                        ],
                    }
                    self.processSpentOutput(
                        coin_type,
                        o,
                        spend_info["txid"],
                        spend_info["vin"],
                        tx_dict,
                        spend_info["height"],
                    )
                else:
                    self.log.debug(f"No spend found for {o.txid_hex}:{o.vout}")
            except Exception as e:
                self.log.debug(f"checkWatchedOutput error: {e}")

        for s in list(c["watched_scripts"]):
            try:
                for found in ci.checkWatchedScript(s.script):
                    if found.get("height", 0) <= 0:
                        self.log.debug(
                            f"Waiting for watched script tx to confirm for bid {self.log.id(s.bid_id)}: {self.logIDT(bytes.fromhex(found['txid']))}"
                        )
                        continue
                    txid_bytes = bytes.fromhex(found["txid"])
                    self.log.debug(
                        f"Found script via Electrum for bid {self.log.id(s.bid_id)}: {self.logIDT(txid_bytes)} {found['vout']}."
                    )
                    if self.processFoundScript(
                        coin_type, s, txid_bytes, found["vout"], found["value"]
                    ):
                        break
            except Exception as e:
                self.log.debug(f"checkWatchedScript error: {e}")

        c["last_height_checked"] = chain_blocks

    def _fetchSpendsElectrum(self, coin_type, watched_outputs, watched_scripts):
        ci = self.ci(coin_type)
        results = {"outputs": [], "scripts": [], "chain_blocks": 0}

        try:
            results["chain_blocks"] = ci.getChainHeight()
        except Exception as e:
            self.log.debug(f"_fetchSpendsElectrum getChainHeight error: {e}")
            return results

        for o in watched_outputs:
            if self.delay_event.is_set():
                return results
            try:
                spend_info = ci.checkWatchedOutput(o.txid_hex, o.vout)
                if spend_info:
                    if spend_info.get("height", 0) <= 0:
                        self.log.debug(
                            f"Waiting for spend of {o.txid_hex}:{o.vout} to confirm: {self.logIDT(spend_info['txid'])}"
                        )
                        continue
                    raw_tx = ci.getBackend().getTransactionRaw(spend_info["txid"])
                    if raw_tx:
                        tx = ci.loadTx(bytes.fromhex(raw_tx))
                        vin_list = []
                        for idx, inp in enumerate(tx.vin):
                            vin_entry = {
                                "txid": f"{inp.prevout.hash:064x}",
                                "vout": inp.prevout.n,
                            }
                            if tx.wit and idx < len(tx.wit.vtxinwit):
                                wit = tx.wit.vtxinwit[idx]
                                if wit.scriptWitness and wit.scriptWitness.stack:
                                    vin_entry["txinwitness"] = [
                                        item.hex() for item in wit.scriptWitness.stack
                                    ]
                            vin_list.append(vin_entry)
                        tx_dict = {
                            "txid": spend_info["txid"],
                            "hex": raw_tx,
                            "vin": vin_list,
                            "vout": [
                                {
                                    "value": ci.format_amount(out.nValue),
                                    "n": i,
                                    "scriptPubKey": {"hex": out.scriptPubKey.hex()},
                                }
                                for i, out in enumerate(tx.vout)
                            ],
                        }
                        results["outputs"].append((o, spend_info, tx_dict))
            except Exception as e:
                self.log.debug(f"_fetchSpendsElectrum checkWatchedOutput error: {e}")

        for s in watched_scripts:
            if self.delay_event.is_set():
                return results
            try:
                confirmed = []
                for found in ci.checkWatchedScript(s.script):
                    if found.get("height", 0) <= 0:
                        self.log.debug(
                            f"Waiting for watched script tx to confirm for bid {self.log.id(s.bid_id)}: {self.logIDT(bytes.fromhex(found['txid']))}"
                        )
                        continue
                    confirmed.append(found)
                if confirmed:
                    results["scripts"].append((s, confirmed))
            except Exception as e:
                self.log.debug(f"_fetchSpendsElectrum checkWatchedScript error: {e}")

        return results

    def _processFetchedSpends(self, coin_type, results):
        c = self.coin_clients[coin_type]

        for o, spend_info, tx_dict in results["outputs"]:
            try:
                self.log.debug(
                    f"Found spend via Electrum {self.logIDT(o.txid_hex)} {o.vout} in {self.logIDT(spend_info['txid'])} {spend_info['vin']}"
                )
                self.processSpentOutput(
                    coin_type,
                    o,
                    spend_info["txid"],
                    spend_info["vin"],
                    tx_dict,
                    spend_info["height"],
                )
            except Exception as e:
                self.log.debug(f"_processFetchedSpends output error: {e}")

        for s, confirmed in results["scripts"]:
            try:
                for found in confirmed:
                    txid_bytes = bytes.fromhex(found["txid"])
                    self.log.debug(
                        f"Found script via Electrum for bid {self.log.id(s.bid_id)}: {self.logIDT(txid_bytes)} {found['vout']}."
                    )
                    if self.processFoundScript(
                        coin_type, s, txid_bytes, found["vout"], found["value"]
                    ):
                        break
            except Exception as e:
                self.log.debug(f"_processFetchedSpends script error: {e}")

        chain_blocks = results.get("chain_blocks", 0)
        if chain_blocks > 0:
            c["last_height_checked"] = chain_blocks

    def expireMessages(self) -> None:
        if self._is_locked is True:
            self.log.debug("Not expiring messages while system is locked")
            return

        self.mxDB.acquire()
        rpc_conn = None
        try:
            ci_part = self.ci(Coins.PART)
            rpc_conn = ci_part.open_rpc(timeout=self._smsg_rpc_bulk_timeout)
            num_messages: int = 0
            num_removed: int = 0

            def remove_if_expired(msg) -> bool:
                nonlocal num_messages, num_removed
                try:
                    num_messages += 1
                    if "sent" not in msg:
                        # TODO: Always show time sent and ttl from core
                        options = {"encoding": "none", "export": True}
                        msg_data = ci_part.json_request(
                            rpc_conn, "smsg", [msg["msgid"], options]
                        )
                        msg_time: int = msg_data["sent"]
                        msg_ttl: int = msg_data["ttl"]
                    else:
                        msg_time: int = msg["sent"]
                        msg_ttl: int = msg["ttl"]
                    expire_at: int = msg_time + msg_ttl
                    if expire_at < now:
                        options = {"encoding": "none", "delete": True}
                        ci_part.json_request(rpc_conn, "smsg", [msg["msgid"], options])
                        num_removed += 1
                        return True
                    return False
                except Exception as e:  # noqa: F841
                    if self.debug_logs:
                        self.log.error(traceback.format_exc())
                        self.log.error(f"Failed to process message {msg}")

            now: int = self.getTime()
            options = {
                "encoding": "none",
                "updatestatus": False,
                "max_results": self._smsg_rpc_bulk_limit,
                "offset": 0,
            }
            while True:
                inbox_messages = ci_part.json_request(
                    rpc_conn, "smsginbox", ["all", "", options]
                )["messages"]
                loop_removed: int = 0
                for msg in inbox_messages:
                    if remove_if_expired(msg):
                        loop_removed += 1
                if len(inbox_messages) < self._smsg_rpc_bulk_limit:
                    break
                options["offset"] += len(inbox_messages) - loop_removed

            options["offset"] = 0
            while True:
                outbox_messages = ci_part.json_request(
                    rpc_conn, "smsgoutbox", ["all", "", options]
                )["messages"]
                loop_removed: int = 0
                for msg in outbox_messages:
                    if remove_if_expired(msg):
                        loop_removed += 1
                if len(outbox_messages) < self._smsg_rpc_bulk_limit:
                    break
                options["offset"] += len(outbox_messages) - loop_removed

            if num_messages + num_removed > 0:
                self.log.info(f"Expired {num_removed} / {num_messages} messages.")

        finally:
            if rpc_conn:
                ci_part.close_rpc(rpc_conn)
            self.mxDB.release()

    def expireDBRecords(self) -> None:
        if self._is_locked is True:
            self.log.debug("Not expiring database records while system locked.")
            return
        remove_message_events(self, self._expire_message_events_after)
        remove_unaccepted_bids(self, self._expire_unaccepted_bids_after)
        if self._expire_unused_offers:
            remove_expired_data(
                self, self._expire_unused_offers_after, unused_offers_only=True
            )
        if self._expire_db_records:
            remove_expired_data(self, self._expire_db_records_after)

    def checkAcceptedBids(self) -> None:
        # Check for bids stuck as accepted (not yet in-progress)
        if self._is_locked is True:
            self.log.debug("Not checking accepted bids while system locked.")
            return

        now: int = self.getTime()
        cursor = self.openDB()

        # Time for transaction to be mined into the chain, measured from the last
        # state change so the bidder's chosen expiry can't extend it.
        # Only timeout waiting for the tx to be mined if not the sending the tx.
        tx_grace_period: int = self._sc_lock_tx_timeout
        tx_mempool_grace_period: int = self._sc_lock_tx_mempool_timeout

        try:
            query_str = (
                "SELECT b.bid_id, b.state, b.was_received,"
                + " (SELECT x.earnest_burn FROM xmr_swaps AS x WHERE x.bid_id = b.bid_id)"
                + " FROM bids AS b, bidstates AS s "
                + "WHERE b.active_ind = 1 AND s.state_id = b.state "
                + " AND s.can_timeout AND b.state_time + (CASE WHEN EXISTS(SELECT event_id FROM eventlog WHERE linked_type = :event_linked_type AND linked_id = b.bid_id AND event_type = :tx_mempool_event_type) THEN :tx_mempool_grace_period ELSE :tx_grace_period END) <= :now "
                + " AND NOT EXISTS(SELECT event_id FROM eventlog WHERE linked_type = :event_linked_type AND linked_id = b.bid_id AND event_type IN (:tx_sent_event_type, :itx_sent_event_type, :evm_lock_sent_event_type))"
                # A signed EVM lock may be out though no send was answered
                + " AND NOT EXISTS(SELECT record_id FROM evm_signed_txs WHERE bid_id = b.bid_id AND kind = 'lock' AND state != :evm_tx_dropped)"
            )
            # A bridged bid never logs its lock tx a, and the glue ends it itself
            if cursor.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'glue_swap_bridges'"
            ).fetchone():
                query_str += " AND NOT EXISTS(SELECT 1 FROM glue_swap_bridges g WHERE g.bid_id = b.bid_id)"
            q = cursor.execute(
                query_str,
                {
                    "now": now,
                    "tx_grace_period": tx_grace_period,
                    "tx_mempool_grace_period": tx_mempool_grace_period,
                    "event_linked_type": int(Concepts.BID),
                    "tx_mempool_event_type": EventLogTypes.LOCK_TX_A_IN_MEMPOOL,
                    "tx_sent_event_type": EventLogTypes.LOCK_TX_A_PUBLISHED,
                    "itx_sent_event_type": EventLogTypes.ITX_PUBLISHED,
                    "evm_lock_sent_event_type": EventLogTypes.EVM_LOCK_TX_SENT,
                    "evm_tx_dropped": int(EvmTxStates.DROPPED),
                },
            )
            for row in q:
                bid_id, state, was_received, owes_earnest_burn = row
                if state == BidStates.XMR_SWAP_EARNEST_BURN_WAIT or (
                    state == BidStates.BID_ACCEPTED
                    and was_received
                    and owes_earnest_burn
                ):
                    self.log.info(
                        f"Bid {self.log.id(bid_id)} failed, earnest burn not paid."
                    )
                    self.deactivateBidForReason(
                        bid_id, BidStates.XMR_SWAP_FAILED_EARNEST_BURN_UNPAID, cursor
                    )
                    continue
                self.log.info(f"Timing out bid {self.log.id(bid_id)}.")
                self.timeoutBid(bid_id, cursor)

        finally:
            self.closeDB(cursor)

    def countQueuedActions(self, cursor, bid_id: bytes, action_type) -> int:
        query = "SELECT COUNT(*) FROM actions WHERE active_ind = 1 AND linked_id = :linked_id "
        if action_type is not None:
            query += "AND action_type = :action_type"

        q = cursor.execute(
            query, {"linked_id": bid_id, "action_type": action_type}
        ).fetchone()
        return q[0]

    def removeQueuedActions(self, cursor, bid_id: bytes, action_type) -> None:
        query: str = (
            "DELETE FROM actions WHERE linked_id = :linked_id AND action_type = :action_type"
        )
        if self.debug:
            query = "UPDATE actions SET active_ind = 2 WHERE linked_id = :linked_id AND action_type = :action_type"
        cursor.execute(query, {"linked_id": bid_id, "action_type": action_type})

    def isBidTransientError(self, bid_id: bytes, ex, cursor) -> bool:
        if self.is_transient_error(ex):
            return True
        try:
            bid, offer = self.getBidAndOffer(bid_id, cursor)
            if offer is None:
                return False
            ci_from = self.ci(Coins(offer.coin_from))
            ci_to = self.ci(Coins(offer.coin_to))
            return ci_from.is_transient_error(ex) or ci_to.is_transient_error(ex)
        except Exception:
            return False

    def checkQueuedActions(self) -> None:
        if self.isSystemUnlocked() is False:
            self.log.debug("Not checking queued actions.  System is locked.")
            return
        now: int = self.getTime()
        reload_in_progress: bool = False
        cursor = None
        try:
            cursor = self.openDB()

            query = "SELECT action_id, action_type, linked_id FROM actions WHERE active_ind = 1 AND trigger_at <= :now"
            rows = cursor.execute(query, {"now": now}).fetchall()
            self.closeDB(cursor, commit=False)
            cursor = None
            retry_action_ids = []

            for row in rows:
                action_id, action_type, linked_id = row
                if (
                    linked_id in self._activate_retry
                    or linked_id in self._activate_failed
                ):
                    # Nothing watches the swap until its bid activates
                    retry_action_ids.append(action_id)
                    continue
                # A session per action, so other threads and the glue's queues get the db between them
                cursor = self.openDB()
                # They can delete it after the read, as abandoning a swap deletes its actions
                if (
                    cursor.execute(
                        "SELECT 1 FROM actions WHERE action_id = :action_id AND active_ind = 1",
                        {"action_id": action_id},
                    ).fetchone()
                    is None
                ):
                    self.closeDB(cursor, commit=False)
                    cursor = None
                    continue
                accepting_bid: bool = False
                try:
                    if action_type == ActionTypes.ACCEPT_BID:
                        accepting_bid = True
                        self.acceptBid(linked_id, cursor)
                    elif action_type == ActionTypes.ACCEPT_XMR_BID:
                        accepting_bid = True
                        self.acceptXmrBid(linked_id, cursor)
                    elif action_type == ActionTypes.SIGN_XMR_SWAP_LOCK_TX_A:
                        self.sendXmrBidTxnSigsFtoL(linked_id, cursor)
                    elif action_type == ActionTypes.SEND_XMR_SWAP_LOCK_TX_A:
                        self.sendXmrBidCoinALockTx(linked_id, cursor)
                    elif action_type == ActionTypes.SEND_XMR_SWAP_LOCK_TX_B:
                        self.sendXmrBidCoinBLockTx(linked_id, cursor)
                    elif action_type == ActionTypes.SEND_PARTICIPATE_TX:
                        self.sendPlanParticipateTx(linked_id, cursor)
                    elif action_type == ActionTypes.SEND_XMR_LOCK_RELEASE:
                        self.sendXmrBidLockRelease(linked_id, cursor)
                    elif action_type == ActionTypes.REDEEM_XMR_SWAP_LOCK_TX_A:
                        self.redeemXmrBidCoinALockTx(linked_id, cursor)
                    elif action_type == ActionTypes.REDEEM_XMR_SWAP_LOCK_TX_B:
                        self.redeemXmrBidCoinBLockTx(linked_id, cursor)
                    elif action_type == ActionTypes.RECOVER_XMR_SWAP_LOCK_TX_B:
                        self.recoverXmrBidCoinBLockTx(linked_id, cursor)
                    elif action_type == ActionTypes.SEND_XMR_SWAP_LOCK_SPEND_MSG:
                        self.sendXmrBidCoinALockSpendTxMsg(linked_id, cursor)
                    elif action_type == ActionTypes.SEND_MERCY_TX:
                        self.sendMercyTx(linked_id, cursor)
                    elif action_type == ActionTypes.REDEEM_ITX:
                        atomic_swap_1.redeemITx(self, linked_id, cursor)
                    elif action_type == ActionTypes.ACCEPT_AS_REV_BID:
                        accepting_bid = True
                        self.acceptADSReverseBid(linked_id, cursor)
                    elif action_type == ActionTypes.ACCEPT_EVM_XMR_BID:
                        accepting_bid = True
                        evm_xmr_swap_1.acceptEvmXmrBid(self, linked_id, cursor)
                    elif action_type == ActionTypes.SEND_EVM_LOCK:
                        evm_xmr_swap_1.sendEvmLock(self, linked_id, cursor)
                    elif action_type == ActionTypes.SEND_XMR_LOCK_FOR_EVM:
                        evm_xmr_swap_1.sendXmrLockForEvm(self, linked_id, cursor)
                    elif action_type == ActionTypes.SEND_EVM_LOCK_READY:
                        evm_xmr_swap_1.markEvmReady(self, linked_id, cursor)
                    elif action_type == ActionTypes.CLAIM_EVM_LOCK:
                        evm_xmr_swap_1.claimEvmLock(self, linked_id, cursor)
                    elif action_type == ActionTypes.REDEEM_XMR_FOR_EVM:
                        evm_xmr_swap_1.redeemXmrForEvm(self, linked_id, cursor)
                    elif action_type == ActionTypes.REFUND_EVM_LOCK:
                        evm_xmr_swap_1.refundEvmLock(self, linked_id, cursor)
                    elif action_type == ActionTypes.RECOVER_XMR_FROM_EVM_REFUND:
                        evm_xmr_swap_1.recoverXmrFromEvmRefund(self, linked_id, cursor)
                    elif action_type == ActionTypes.SEND_EVM_GAS_DRIP:
                        evm_xmr_swap_1.sendGasDrip(self, linked_id, cursor)
                    elif (
                        self.glue_server is not None
                        and action_type in self.glue_server.action_handlers
                    ):
                        self.glue_server.action_handlers[action_type](linked_id, cursor)
                    else:
                        self.log.warning(f"Unknown event type: {action_type}")
                except TemporaryError as ex:
                    self.log.warning(
                        f"checkQueuedActions temporary error for {self.log.id(linked_id)}: {ex}"
                    )
                    retry_action_ids.append(action_id)
                except Exception as ex:
                    err_msg = f"checkQueuedActions failed: {ex}"
                    self.logException(err_msg)

                    bid_id = linked_id
                    self.logEvent(
                        Concepts.BID, bid_id, EventLogTypes.ERROR, err_msg, cursor
                    )
                    # Don't error the bid on a transient failure, keep the
                    # action alive and retry.
                    if self.isBidTransientError(bid_id, ex, cursor):
                        self.log.warning(
                            f"Retrying action type {action_type} for bid {self.log.id(bid_id)} after transient error: {ex}"
                        )
                        retry_action_ids.append(action_id)
                    # Failing to accept a bid should not set an error state as the bid has not begun yet
                    elif accepting_bid:
                        # If delaying with no (further) queued actions reset state
                        if self.countQueuedActions(cursor, bid_id, None) < 2:
                            bid, offer = self.getBidAndOffer(bid_id, cursor)
                            last_state = getLastBidState(bid.states)
                            if (
                                bid
                                and bid.state == BidStates.SWAP_DELAYING
                                and canAcceptBidState(last_state)
                            ):
                                new_state = (
                                    BidStates.BID_ERROR
                                    if offer.bid_reversed
                                    else last_state
                                )
                                bid.setState(new_state)
                                self.saveBidInSession(bid_id, bid, cursor)
                    elif action_type == ActionTypes.REDEEM_ITX:
                        # checkBidState queues the redeem again while the initiate txn is unspent
                        pass
                    else:
                        bid = self.getBid(bid_id, cursor)
                        if bid:
                            bid.setState(BidStates.BID_ERROR)
                            self.saveBidInSession(bid_id, bid, cursor)
                if action_id not in retry_action_ids:
                    cursor.execute(
                        (
                            "UPDATE actions SET active_ind = 2 WHERE action_id = :action_id"
                            if self.debug
                            else "DELETE FROM actions WHERE action_id = :action_id"
                        ),
                        {"action_id": action_id},
                    )
                self.closeDB(cursor)
                cursor = None
                if self.glue_server:
                    try:
                        self.glue_server.betweenSwapWork()
                    except Exception as e:
                        self.logException(f"glue_server betweenSwapWork {e}")

        except Exception as ex:
            if cursor is None:
                self.logException(f"checkQueuedActions {ex}")
            else:
                self.handleSessionErrors(ex, cursor, "checkQueuedActions")
            reload_in_progress = True
        finally:
            if cursor is not None:
                self.closeDB(cursor)

        if reload_in_progress:
            self.loadFromDB()

    def checkSplitMessages(self) -> None:
        # Combines split data messages
        now: int = self.getTime()
        ttl_xmr_split_messages = 60 * 60
        bid_cursor = None
        dleag_proof_len: int = 48893  # coincurve.dleag.dleag_proof_len()
        try:
            cursor = self.openDB()
            bid_cursor = self.getNewDBCursor()
            q_bids = self.query(
                Bid,
                bid_cursor,
                {
                    "state": (
                        int(BidStates.BID_RECEIVING),
                        int(BidStates.BID_RECEIVING_ACC),
                    )
                },
            )
            for bid in q_bids:
                q = cursor.execute(
                    "SELECT addr_from, swap_type FROM offers WHERE offer_id = :offer_id",
                    {
                        "offer_id": bid.offer_id,
                    },
                ).fetchone()
                offer_addr_from: str = q[0]
                is_evm_swap: bool = q[1] == SwapTypes.EVM_XMR_SWAP

                if is_evm_swap:
                    q = cursor.execute(
                        "SELECT LENGTH(peer_dleag), LENGTH(peer_dleag), split_parent_msg_id FROM evm_xmr_swaps WHERE bid_id = :bid_id",
                        {
                            "bid_id": bid.bid_id,
                        },
                    ).fetchone()
                else:
                    q = cursor.execute(
                        "SELECT LENGTH(kbsl_dleag), LENGTH(kbsf_dleag), split_parent_msg_id FROM xmr_swaps WHERE bid_id = :bid_id",
                        {
                            "bid_id": bid.bid_id,
                        },
                    ).fetchone()
                kbsl_dleag_len: int = q[0]
                kbsf_dleag_len: int = q[1]
                split_parent_msg_id = q[2]

                if bid.state == int(BidStates.BID_RECEIVING_ACC):
                    bid_type: str = "bid accept"
                    msg_type: int = int(XmrSplitMsgTypes.BID_ACCEPT)
                    total_dleag_size: int = kbsl_dleag_len
                else:
                    bid_type: str = "bid"
                    msg_type: int = int(XmrSplitMsgTypes.BID)
                    total_dleag_size: int = kbsf_dleag_len

                q = cursor.execute(
                    "SELECT COUNT(*), SUM(LENGTH(dleag)) AS total_dleag_size FROM xmr_split_data "
                    + " WHERE bid_id = :bid_id AND msg_type = :msg_type "
                    + " AND ((addr_from = :bid_addr AND addr_to = :offer_addr) OR (addr_from = :offer_addr AND addr_to = :bid_addr))"
                    + " AND (:parent_msg_id IS NULL OR parent_msg_id IS NULL OR parent_msg_id = :parent_msg_id)",
                    {
                        "bid_id": bid.bid_id,
                        "msg_type": msg_type,
                        "bid_addr": bid.bid_addr,
                        "offer_addr": offer_addr_from,
                        "parent_msg_id": split_parent_msg_id,
                    },
                ).fetchone()
                total_dleag_size += 0 if q[1] is None else q[1]

                if total_dleag_size >= dleag_proof_len:
                    try:
                        if bid.state == int(BidStates.BID_RECEIVING):
                            if is_evm_swap:
                                evm_xmr_swap_1.receiveEvmXmrBid(self, bid, cursor)
                            else:
                                self.receiveXmrBid(bid, cursor)
                        elif bid.state == int(BidStates.BID_RECEIVING_ACC):
                            if is_evm_swap:
                                evm_xmr_swap_1.receiveEvmXmrBidAccept(self, bid, cursor)
                            else:
                                self.receiveXmrBidAccept(bid, cursor)
                        else:
                            raise ValueError("Unexpected bid state")
                    except Exception as ex:
                        self.log.info(
                            f"Verify adaptor-sig {bid_type} {self.log.id(bid.bid_id)} failed: {ex}"
                        )
                        if self.debug_logs:
                            self.log.error(traceback.format_exc())
                        bid.setState(BidStates.BID_ERROR)
                        self.updateDB(
                            bid,
                            cursor,
                            [
                                "bid_id",
                            ],
                        )
                        self.updateBidInProgress(bid)
                    continue
                if bid.created_at + ttl_xmr_split_messages < now:
                    self.log.debug(
                        f"Expiring partially received {bid_type}: {self.log.id(bid.bid_id)}."
                    )
                    self.logEvent(
                        Concepts.BID,
                        bid.bid_id,
                        EventLogTypes.ERROR,
                        "Timed out (partially received bid)",
                        cursor,
                    )
                    bid.setState(BidStates.BID_ERROR)
                    self.updateDB(
                        bid,
                        cursor,
                        [
                            "bid_id",
                        ],
                    )
            # Expire old records
            cursor.execute(
                "DELETE FROM xmr_split_data WHERE created_at + :ttl < :now",
                {"ttl": ttl_xmr_split_messages, "now": now},
            )
        finally:
            self.closeDBCursor(bid_cursor)
            self.closeDB(cursor)

    def checkDelayedAutoAccept(self) -> None:
        bids_cursor = None
        try:
            cursor = self.openDB()
            bids_cursor = self.getNewDBCursor()
            for bid in self.query(
                Bid, bids_cursor, {"state": int(BidStates.BID_AACCEPT_DELAY)}
            ):
                offer = self.getOffer(bid.offer_id, cursor=cursor)
                if self.shouldAutoAcceptBid(offer, bid, cursor=cursor):
                    delay = self.get_delay_event_seconds()
                    self.log.info(
                        f"Auto accepting bid {self.log.id(bid.bid_id)} in {delay} seconds."
                    )
                    self.createActionInSession(
                        delay, ActionTypes.ACCEPT_BID, bid.bid_id, cursor
                    )
        finally:
            self.closeDBCursor(bids_cursor)
            self.closeDB(cursor)

    def processOffer(self, msg) -> None:
        offer_bytes = self.getSmsgMsgBytes(msg)

        offer_data = OfferMessage(init_all=False)
        try:
            offer_data.from_bytes(offer_bytes[:2], init_all=False)
            ensure(
                offer_data.protocol_version >= MINPROTO_VERSION
                and offer_data.protocol_version <= MAXPROTO_VERSION,
                "protocol_version out of range",
            )
        except Exception as e:  # noqa: F841
            self.log.warning(
                "Incoming offer invalid protocol version: {}.".format(
                    getattr(offer_data, "protocol_version", -1)
                )
            )
            return
        try:
            offer_data.from_bytes(offer_bytes)
        except Exception as e:
            self.log.warning(
                "Failed to decode offer, protocol version: {}, {}.".format(
                    getattr(offer_data, "protocol_version", -1), str(e)
                )
            )
            return

        # Validate offer data
        now: int = self.getTime()
        try:
            coin_from = Coins(offer_data.coin_from)
            coin_to = Coins(offer_data.coin_to)
        except ValueError:
            raise UnknownCoin(
                f"Offer has an unknown coin: {offer_data.coin_from} to {offer_data.coin_to}"
            ) from None
        ci_from = self.ci(coin_from)
        ci_to = self.ci(coin_to)
        ensure(offer_data.coin_from != offer_data.coin_to, "coin_from == coin_to")

        self.validateSwapType(coin_from, coin_to, offer_data.swap_type)
        self.validateOfferAmounts(
            coin_from,
            coin_to,
            offer_data.amount_from,
            offer_data.amount_to,
            offer_data.min_bid_amount,
        )
        self.validateOfferLockValue(
            offer_data.swap_type,
            coin_from,
            coin_to,
            offer_data.lock_type,
            offer_data.lock_value,
        )
        self.validateOfferValidTime(
            offer_data.swap_type, coin_from, coin_to, offer_data.time_valid
        )

        if msg["sent"] + offer_data.time_valid < now:
            self.log.debug("Ignoring expired offer.")
            return
        if msg.get("msg_net", "smsg") != "smsg":
            ensure(
                msg["ttl"] == max(self.SMSG_SECONDS_IN_HOUR, offer_data.time_valid),
                "Offer ttl doesn't match its time_valid",
            )

        self.validateMessageNets(offer_data.message_nets)

        offer_rate: int = ci_from.make_int(
            offer_data.amount_to / offer_data.amount_from, r=1
        )
        reverse_bid: bool = self.is_reverse_ads_bid(coin_from, coin_to)

        if offer_data.swap_type == SwapTypes.SELLER_FIRST:
            if offer_data.protocol_version < MINPROTO_VERSION_SECRET_HASH:
                raise IncompatibleProtocol(
                    "offer", offer_data.protocol_version, MINPROTO_VERSION_SECRET_HASH
                )
            ensure(len(offer_data.proof_address) == 0, "Unexpected data")
            ensure(len(offer_data.proof_signature) == 0, "Unexpected data")
            ensure(len(offer_data.pkhash_seller) == 0, "Unexpected data")
            ensure(len(offer_data.secret_hash) == 0, "Unexpected data")
        elif offer_data.swap_type == SwapTypes.BUYER_FIRST:
            raise ValueError("TODO")
        elif offer_data.swap_type == SwapTypes.XMR_SWAP:
            if offer_data.protocol_version < MINPROTO_VERSION_ADAPTOR_SIG:
                raise IncompatibleProtocol(
                    "offer", offer_data.protocol_version, MINPROTO_VERSION_ADAPTOR_SIG
                )
            if reverse_bid:
                ensure(
                    ci_to.has_segwit(),
                    "Coin-to must support segwit for reverse bid offers",
                )
            else:
                ensure(ci_from.has_segwit(), "Coin-from must support segwit")
            ensure(len(offer_data.proof_address) == 0, "Unexpected data")
            ensure(len(offer_data.proof_signature) == 0, "Unexpected data")
            ensure(len(offer_data.pkhash_seller) == 0, "Unexpected data")
            ensure(len(offer_data.secret_hash) == 0, "Unexpected data")
        elif offer_data.swap_type == SwapTypes.EVM_XMR_SWAP:
            if offer_data.protocol_version < evm_xmr_swap_1.MINPROTO_VERSION_EVM_XMR:
                raise IncompatibleProtocol(
                    "offer",
                    offer_data.protocol_version,
                    evm_xmr_swap_1.MINPROTO_VERSION_EVM_XMR,
                )
            ensure(len(offer_data.proof_address) == 0, "Unexpected data")
            ensure(len(offer_data.proof_signature) == 0, "Unexpected data")
            ensure(len(offer_data.pkhash_seller) == 0, "Unexpected data")
            ensure(len(offer_data.secret_hash) == 0, "Unexpected data")
            ci_evm = ci_from if coin_from in self.evm_contract_coins else ci_to
            if not ci_evm.usesContract(offer_data.contract_address):
                self.log.debug(
                    f"Ignoring offer {self.logIDO(bytes.fromhex(msg['msgid']))} "
                    f"on another {ci_evm.coin_name()} swap contract."
                )
                return
        else:
            raise ValueError(f"Unknown swap type {offer_data.swap_type}.")

        earnest_burn_amount: int = getattr(offer_data, "earnest_burn_amount", 0)
        if earnest_burn_amount:
            ensure(
                offer_data.swap_type == SwapTypes.XMR_SWAP and not reverse_bid,
                "Earnest burn on an offer that isn't forward adaptor-sig",
            )
            ensure(
                offer_data.protocol_version >= PROTOCOL_VERSION_EARNEST_BURN,
                "Earnest burn needs a newer offer protocol version",
            )
            ensure(
                earnest_burn_amount <= self.ci(Coins.PART).max_amount(),
                "Earnest burn amount out of range",
            )
        funds_proof_required: bool = bool(getattr(offer_data, "funds_proof", 0))
        if funds_proof_required:
            ensure(
                offer_data.swap_type == SwapTypes.XMR_SWAP,
                "Funds proof on an offer that isn't adaptor-sig",
            )
            ensure(
                offer_data.protocol_version >= PROTOCOL_VERSION_EARNEST_BURN,
                "Funds proof needs a newer offer protocol version",
            )
            ensure(
                ci_to.canProveFunds(),
                f"{ci_to.coin_name()} bids can't prove their funds",
            )

        offer_id = bytes.fromhex(msg["msgid"])

        if self.isOfferRevoked(offer_id, msg["from"]):
            raise RevokedOffer(f"Offer has been revoked {offer_id.hex()}.")

        # validateFeeRate can call the daemon or an Electrum server, keep it outside the DB session
        existing_offer = self.getOffer(offer_id)
        if offer_data.swap_type == SwapTypes.XMR_SWAP and (
            existing_offer is None or existing_offer.active_ind == 1
        ):
            ci_from.validateFeeRate(offer_data.fee_rate_from, Concepts.OFFER)
            ci_to.validateFeeRate(offer_data.fee_rate_to, Concepts.OFFER)

        pk_from: bytes = getMsgPubkey(self, msg)
        try:
            cursor = self.openDB()
            # Offers must be received on the public network_addr or manually created addresses
            if msg["to"] != self.network_addr:
                # Double check active_ind, shouldn't be possible to receive message if not active
                query_str = "SELECT COUNT(addr_id) FROM smsgaddresses WHERE addr = :addr AND use_type = :use_type AND active_ind = 1"
                rv = cursor.execute(
                    query_str,
                    {"addr": msg["to"], "use_type": int(AddressTypes.RECV_OFFER)},
                ).fetchone()
                if rv[0] < 1:
                    raise ValueError("Offer received on incorrect address")

            # Check for sent
            existing_offer = self.getOffer(offer_id, cursor=cursor)
            if existing_offer is not None and existing_offer.active_ind != 1:
                raise RevokedOffer(
                    f"Ignoring inactive offer {offer_id.hex()}, active_ind: {existing_offer.active_ind}."
                )

            if existing_offer is None:

                bid_reversed: bool = (
                    offer_data.swap_type == SwapTypes.XMR_SWAP
                    and self.is_reverse_ads_bid(
                        offer_data.coin_from, offer_data.coin_to
                    )
                )
                offer = Offer(
                    offer_id=offer_id,
                    active_ind=1,
                    protocol_version=offer_data.protocol_version,
                    coin_from=offer_data.coin_from,
                    coin_to=offer_data.coin_to,
                    amount_from=offer_data.amount_from,
                    amount_to=offer_data.amount_to,
                    rate=offer_rate,
                    min_bid_amount=offer_data.min_bid_amount,
                    time_valid=offer_data.time_valid,
                    lock_type=int(offer_data.lock_type),
                    lock_value=offer_data.lock_value,
                    swap_type=offer_data.swap_type,
                    amount_negotiable=offer_data.amount_negotiable,
                    rate_negotiable=offer_data.rate_negotiable,
                    addr_to=msg["to"],
                    addr_from=msg["from"],
                    pk_from=pk_from,
                    created_at=msg["sent"],
                    expire_at=msg["sent"] + offer_data.time_valid,
                    was_sent=False,
                    bid_reversed=bid_reversed,
                    auto_accept_type=(
                        offer_data.auto_accept_type
                        if b"\xa0\x01" in offer_bytes
                        else None
                    ),
                    message_nets=offer_data.message_nets,
                    smsg_payload_version=msg.get("payloadversion", 2),
                    earnest_burn_amount=earnest_burn_amount,
                    funds_proof=funds_proof_required,
                )
                offer.setState(OfferStates.OFFER_RECEIVED)
                self.add(offer, cursor)

                if offer.swap_type == SwapTypes.XMR_SWAP:
                    xmr_offer = XmrOffer()

                    xmr_offer.offer_id = offer_id

                    chain_a_ci = ci_to if reverse_bid else ci_from
                    lock_value_2 = offer_data.lock_value
                    if (None, DebugTypes.OFFER_LOCK_2_VALUE_INC) in self._debug_cases:
                        lock_value_2 += 1000
                    xmr_offer.lock_time_1 = chain_a_ci.getExpectedSequence(
                        offer_data.lock_type, offer_data.lock_value
                    )
                    xmr_offer.lock_time_2 = chain_a_ci.getExpectedSequence(
                        offer_data.lock_type, lock_value_2
                    )

                    xmr_offer.a_fee_rate = offer_data.fee_rate_from
                    xmr_offer.b_fee_rate = offer_data.fee_rate_to

                    self.add(xmr_offer, cursor)

                self.notify(
                    NT.OFFER_RECEIVED,
                    {
                        "offer_id": offer_id.hex(),
                        "coin_from": offer_data.coin_from,
                        "coin_to": offer_data.coin_to,
                        "amount_from": offer_data.amount_from,
                        "amount_to": offer_data.amount_to,
                    },
                    cursor,
                )
            else:
                if existing_offer.state != OfferStates.OFFER_RECEIVED:
                    existing_offer.setState(OfferStates.OFFER_RECEIVED)
                    existing_offer.pk_from = pk_from
                    self.add(existing_offer, cursor, upsert=True)
            received_on_net: str = networkTypeToID(msg.get("type", "smsg"))
            self.addMessageNetworkLink(
                Concepts.OFFER,
                offer_id,
                MessageNetworkLinkTypes.RECEIVED_ON,
                received_on_net,
                cursor,
            )
        finally:
            self.closeDB(cursor)

    def processOfferRevoke(self, msg) -> None:
        ensure(msg["to"] == self.network_addr, "Message received on wrong address")

        msg_bytes = self.getSmsgMsgBytes(msg)
        msg_data = OfferRevokeMessage(init_all=False)
        msg_data.from_bytes(msg_bytes)

        now: int = self.getTime()
        revoked: bool = False

        if len(msg_data.offer_msg_id) != 28:
            raise ValueError("Invalid msg_id length")
        if len(msg_data.signature) != 65:
            raise ValueError("Invalid signature length")

        # Offer ids are smsg ids, prefixed with the 8 byte BE timestamp the offer was sent at.
        # Offers are valid for at most 48 hours (validateOfferValidTime), so a revoke for an
        # older offer id is provably meaningless and can be dropped without further processing.
        offer_sent_at: int = int.from_bytes(msg_data.offer_msg_id[:8], byteorder="big")
        if offer_sent_at + 48 * 60 * 60 + 10 * 60 <= now:
            return

        if msg_data.offer_msg_id in self._expired_offer_revokes:
            return

        try:
            cursor = self.openDB()

            offer = self.getOffer(msg_data.offer_msg_id, cursor=cursor)
            if offer is None:
                # Offer may not have been received yet, or involved an inactive coin on this node.
                # Legitimate revokes are sent from the offer's addr_from, verify the signature
                # before storing so junk revokes can't evict pending entries.
                signature_enc = base64.b64encode(msg_data.signature).decode("UTF-8")
                try:
                    passed = self.ci(Coins.PART).verifyMessage(
                        msg["from"],
                        msg_data.offer_msg_id.hex() + "_revoke",
                        signature_enc,
                    )
                except Exception:
                    passed = False
                if passed is not True:
                    self.log.debug(
                        f"Ignoring revoke with invalid signature from {self.log.addr(msg['from'])} "
                        f"for offer: {self.log.id(msg_data.offer_msg_id)}."
                    )
                    return
                if self.storeOfferRevoke(msg_data.offer_msg_id, msg["from"]):
                    self.log.debug(
                        f"Offer not found to revoke: {self.log.id(msg_data.offer_msg_id)}."
                    )
                return

            if offer.expire_at <= now:
                self._expired_offer_revokes.append(msg_data.offer_msg_id)
                self.log.debug(
                    f"Offer is already expired, no need to revoke: {self.log.id(msg_data.offer_msg_id)}."
                )
                return

            signature_enc = base64.b64encode(msg_data.signature).decode("UTF-8")

            passed = self.ci(Coins.PART).verifyMessage(
                offer.addr_from, msg_data.offer_msg_id.hex() + "_revoke", signature_enc
            )
            ensure(passed is True, "Signature invalid")

            offer.active_ind = 2
            # TODO: Remove message, or wait for expire

            self.updateDB(
                offer,
                cursor,
                [
                    "offer_id",
                ],
            )
            revoked = True
        finally:
            self.closeDB(cursor)

        if revoked and self.glue_server:
            try:
                self.glue_server.revokeBridgedOffers(msg_data.offer_msg_id)
            except Exception as e:
                # The offer is already revoked; the clients are told best effort.
                self.log.error(f"revokeBridgedOffers failed: {e}")

        if revoked and self.ws_server:
            self.ws_server.send_message_to_all(
                json.dumps(
                    {
                        "event": "offer_revoked",
                        "offer_id": msg_data.offer_msg_id.hex(),
                    }
                )
            )

    def getCompletedAndActiveBidsValue(self, offer, cursor, reverse_bid: bool = False):
        bids = []
        total_value: int = 0

        amount_col: str = "bids.amount_to" if reverse_bid else "bids.amount"
        q = cursor.execute(
            f"""SELECT bids.bid_id, {amount_col}, bids.state FROM bids
               JOIN bidstates ON bidstates.state_id = bids.state AND (bidstates.state_id = :state_id OR bidstates.in_progress > 0)
               WHERE bids.active_ind = 1 AND bids.offer_id = :offer_id
               UNION
               SELECT bids.bid_id, {amount_col}, bids.state FROM bids
               JOIN actions ON actions.linked_id = bids.bid_id AND actions.active_ind = 1 AND actions.action_type IN (:action_type_acc_bid, :action_type_acc_adp_bid, :action_type_acc_rev_bid)
               WHERE bids.active_ind = 1 AND bids.offer_id = :offer_id
            """,
            {
                "state_id": int(BidStates.SWAP_COMPLETED),
                "offer_id": offer.offer_id,
                "action_type_acc_bid": int(ActionTypes.ACCEPT_BID),
                "action_type_acc_adp_bid": int(ActionTypes.ACCEPT_XMR_BID),
                "action_type_acc_rev_bid": int(ActionTypes.ACCEPT_AS_REV_BID),
            },
        )
        for row in q:
            bid_id, amount, state = row
            bids.append((bid_id, amount, state))
            total_value += amount
        return bids, total_value

    def getOfferInFlightAmount(self, offer, cursor, exclude_bid_id=None) -> int:
        """Total amount of accepted-but-not-completed bids for offer."""
        return offer_in_flight_amount(
            cursor,
            offer.offer_id,
            (
                ActionTypes.ACCEPT_BID,
                ActionTypes.ACCEPT_XMR_BID,
                ActionTypes.ACCEPT_AS_REV_BID,
            ),
            exclude_bid_id,
            reverse_bid=self.is_reverse_ads_bid(offer.coin_from, offer.coin_to),
        )

    def evaluateKnownIdentityForAutoAccept(self, strategy, identity_stats) -> bool:
        if identity_stats:
            if (
                identity_stats.automation_override
                == AutomationOverrideOptions.NEVER_ACCEPT
            ):
                raise AutomationConstraint("From address is marked never accept")
            if (
                identity_stats.automation_override
                == AutomationOverrideOptions.ALWAYS_ACCEPT
            ):
                return True

        if strategy.only_known_identities:
            if not identity_stats:
                raise AutomationConstraint("Unknown bidder")

            # TODO: More options
            refusal = knownIdentityRefusal(
                zeroIfNone(identity_stats.num_sent_bids_successful)
                + zeroIfNone(identity_stats.num_recv_bids_successful),
                zeroIfNone(identity_stats.num_sent_bids_failed)
                + zeroIfNone(identity_stats.num_recv_bids_failed),
            )
            if refusal:
                raise AutomationConstraint(refusal)
        return True

    def offerMarketDrift(
        self, offer, bid, max_age: int = PRICE_TRADING_MAX_AGE
    ) -> float | None:
        # A reverse bid's amounts are stored from the bidder's side.
        reverse_bid: bool = offer.bid_reversed
        return self.marketDriftPercent(
            offer.coin_from,
            bid.amount_to if reverse_bid else bid.amount,
            offer.coin_to,
            bid.amount if reverse_bid else bid.amount_to,
            max_age,
        )

    def logBidEventOnChange(
        self, bid_id: bytes, event_type: int, event_msg: str, outcome: str, cursor
    ) -> None:
        last_event = cursor.execute(
            "SELECT event_msg FROM eventlog WHERE linked_type = :linked_type AND linked_id = :linked_id "
            "AND event_type = :event_type ORDER BY event_id DESC LIMIT 1",
            {
                "linked_type": int(Concepts.BID),
                "linked_id": bid_id,
                "event_type": int(event_type),
            },
        ).fetchone()
        if last_event is None or not last_event[0].endswith(outcome):
            self.logEvent(Concepts.BID, bid_id, event_type, event_msg, cursor)

    def checkAutoAcceptRate(self, offer, bid, link_data: bytes, cursor) -> None:
        try:
            rate_check = json.loads(link_data.decode("UTF-8")).get("rate_check")
            if not rate_check:
                return
            try:
                drift = self.offerMarketDrift(offer, bid)
            except TemporaryError as e:
                outcome = "Retrying"
                result = f"{e}. {outcome}"
            else:
                outcome = "Accepting"
                if drift is None:
                    result = f"no price to judge by. {outcome}"
                else:
                    tweak = float(rate_check["tweak"])
                    limit = float(rate_check["drift"])
                    offer_vs_market = 100 / (1 + drift / 100) - 100
                    offer_vs_ask = 100 / (1 + drift / 100) / (1 + tweak / 100) - 100
                    prices = (
                        f"Offer is {abs(offer_vs_market):.2f}% "
                        f"{'above' if offer_vs_market >= 0 else 'below'} market, "
                        f"your ask is {abs(tweak)}% "
                        f"{'above' if tweak >= 0 else 'below'} market"
                    )
                    if offer_vs_ask < 0:
                        if -offer_vs_ask > limit:
                            outcome = "Holding"
                        result = (
                            f"market moved against you. {prices}, "
                            f"{-offer_vs_ask:.2f}% short of your ask "
                            f"(max drift {limit}%). {outcome}"
                        )
                    else:
                        result = (
                            f"market moved in your favour. {prices}, "
                            f"{offer_vs_ask:.2f}% over your ask. {outcome}"
                        )
        except Exception as e:
            self.log.warning(
                f"Rate check for bid {self.log.id(bid.bid_id)} failed: {e}"
            )
            raise AutomationConstraintTemporary(f"rate check failed: {e}")

        self.logBidEventOnChange(
            bid.bid_id, EventLogTypes.AUTOMATION_RATE_CHECK, result, outcome, cursor
        )
        if outcome != "Accepting":
            raise AutomationConstraintTemporary(f"rate check: {result}")
        self.log.info(f"Rate check for bid {self.log.id(bid.bid_id)}: {result}.")

    def rateCheckLink(self, offer, cursor):
        link = self.queryOne(
            AutomationLink,
            cursor,
            {
                "active_ind": 1,
                "linked_type": int(Concepts.OFFER),
                "linked_id": offer.offer_id,
            },
        )
        if link is None or not link.data:
            return None, None
        data = json.loads(link.data.decode("UTF-8"))
        if not data.get("rate_check"):
            return None, None
        return link, data

    def storeLateReference(self, offer, bid, link, data, cursor) -> bool:
        late_drift = data.setdefault("late_drift", {})
        if bid.bid_id.hex() in late_drift:
            return False
        try:
            drift = self.offerMarketDrift(offer, bid)
        except TemporaryError:
            return False
        late_drift[bid.bid_id.hex()] = drift
        link.data = json.dumps(data).encode("UTF-8")
        self.updateDB(link, cursor, ["record_id"])
        return True

    def lateGraceEnded(self, ci, due_height: int, due_time: int) -> bool:
        # Our confirmations again after the lock reached them, at least LATE_GRACE_MIN_SECONDS
        chain_height = self.coin_clients[ci.coin_type()]["chain_height"]
        return (
            chain_height is not None
            and chain_height >= due_height + ci.blocks_confirmed
            and self.getTime() >= due_time + LATE_GRACE_MIN_SECONDS
        )

    def lateBlockBPassed(self, ci_b, bid, link, data, cursor) -> bool:
        # A coin B lock found only once mined is late after a coin B block past the grace
        if not ci_b.watch_blocks_for_scripts():
            return True
        chain_height = self.coin_clients[ci_b.coin_type()]["chain_height"]
        if chain_height is None:
            return False
        grace_heights = data.setdefault("late_b_height", {})
        key: str = bid.bid_id.hex()
        if key not in grace_heights:
            grace_heights[key] = chain_height
            link.data = json.dumps(data).encode("UTF-8")
            self.updateDB(link, cursor, ["record_id"])
            return False
        return chain_height > grace_heights[key]

    def lateGraceText(self, ci) -> str:
        return f"{ci.blocks_confirmed} {ci.ticker()} blocks (at least {LATE_GRACE_MIN_SECONDS // 60} minutes)"

    def noteLateRelease(self, offer, bid, ci_b, cursor) -> None:
        lock_tx = bid.xmr_b_lock_tx
        # Confirmed once the chain height is blocks_confirmed past the lock's
        if (
            lock_tx is None
            or not lock_tx.chain_height
            or not self.lateGraceEnded(
                ci_b, lock_tx.chain_height + ci_b.blocks_confirmed, bid.state_time
            )
        ):
            return
        try:
            link, data = self.rateCheckLink(offer, cursor)
            if link is None or not self.storeLateReference(
                offer, bid, link, data, cursor
            ):
                return
        except Exception as e:
            self.log.warning(
                f"Late release check for bid {self.log.id(bid.bid_id)} failed: {e}"
            )
            return
        self.logBidEvent(
            bid.bid_id,
            EventLogTypes.LATE_COMPLETION,
            f"release not received within {self.lateGraceText(ci_b)} of our lock confirming",
            cursor,
        )

    def seenLockB(self, ci_b, bid, kbv, Kbs, amount: int, cursor) -> bool:
        if not ci_b.seenTxB(kbv, Kbs, amount, bid.chain_b_height_start):
            return False
        if self.countBidEvents(bid, EventLogTypes.LOCK_TX_B_IN_MEMPOOL, cursor) < 1:
            self.logBidEvent(bid.bid_id, EventLogTypes.LOCK_TX_B_IN_MEMPOOL, "", cursor)
        return True

    def noteLateLock(
        self, offer, bid, ci_a, lock_height: int, ci_b, seen_b, cursor
    ) -> None:
        # Confirmed at a depth of blocks_confirmed, the lock's block counting as one
        if not lock_height or not self.lateGraceEnded(
            ci_a, lock_height + ci_a.blocks_confirmed - 1, bid.state_time
        ):
            return
        key: str = bid.bid_id.hex()
        try:
            link, data = self.rateCheckLink(offer, cursor)
            if link is None:
                return
            late_drift = data.get("late_drift", {})
            if key in late_drift and (
                late_drift[key] is None or key in data.get("late_seen", [])
            ):
                return
            seen: bool = seen_b()
            if key not in late_drift:
                if seen or not self.lateBlockBPassed(ci_b, bid, link, data, cursor):
                    return
                if self.storeLateReference(offer, bid, link, data, cursor):
                    self.logBidEvent(
                        bid.bid_id,
                        EventLogTypes.LATE_COMPLETION,
                        f"{ci_b.ticker()} lock not seen within {self.lateGraceText(ci_a)} of our lock confirming",
                        cursor,
                    )
                return
            if not seen:
                return
            outcome, result = self.lateCompletionOutcome(offer, bid, data, False)
            if outcome != "Retrying":
                # Decided where the lock was first seen; a hold retries at the release
                if outcome == "Completing":
                    late_drift[key] = None
                data.setdefault("late_seen", []).append(key)
                link.data = json.dumps(data).encode("UTF-8")
                self.updateDB(link, cursor, ["record_id"])
        except Exception as e:
            self.log.warning(
                f"Late lock check for bid {self.log.id(bid.bid_id)} failed: {e}"
            )
            return
        self.logBidEventOnChange(
            bid.bid_id, EventLogTypes.LATE_COMPLETION, result, outcome, cursor
        )

    def lateCompletionOutcome(
        self, offer, bid, data, outage_completes: bool
    ) -> tuple[str, str] | None:
        late_drift = data.get("late_drift", {}).get(bid.bid_id.hex())
        if late_drift is None:
            return None
        limit = float(data["rate_check"]["drift"])

        def judged(drift: float) -> tuple[str, str]:
            moved = ((1 + drift / 100) / (1 + late_drift / 100) - 1) * 100
            outcome = "Holding" if moved > limit else "Completing"
            return outcome, (
                f"market moved {abs(moved):.2f}% "
                f"{'against you' if moved > 0 else 'in your favour'} "
                f"since the grace ended (max drift {limit}%). {outcome}"
            )

        try:
            drift = self.offerMarketDrift(offer, bid)
        except TemporaryError as e:
            try:
                older = self.offerMarketDrift(offer, bid, LATE_PRICE_WAIT_SECONDS)
            except TemporaryError:
                # A fetch that started inside the window and still left no price
                if (
                    outage_completes
                    and self._last_price_fetch_done
                    >= int(time.time()) - LATE_PRICE_WAIT_SECONDS
                ):
                    return "Completing", f"{e}. Completing"
            else:
                # An older price may hold, only a fresh one completes
                if older is not None:
                    outcome, result = judged(older)
                    if outcome == "Holding":
                        return outcome, result
            return "Retrying", f"{e}. Retrying"
        if drift is None:
            return "Completing", "no price to judge by. Completing"
        return judged(drift)

    def holdLateCompletion(self, offer, bid, retry_action, cursor) -> bool:
        """True when held, with retry_action, if given, queued to check again."""
        try:
            link, data = self.rateCheckLink(offer, cursor)
            if link is None:
                return False
            rv = self.lateCompletionOutcome(offer, bid, data, True)
        except Exception as e:
            self.log.warning(
                f"Late completion check for bid {self.log.id(bid.bid_id)} failed: {e}"
            )
            return False
        if rv is None:
            return False
        outcome, result = rv
        self.logBidEventOnChange(
            bid.bid_id, EventLogTypes.LATE_COMPLETION, result, outcome, cursor
        )
        if outcome == "Completing":
            self.log.info(
                f"Late completion for bid {self.log.id(bid.bid_id)}: {result}."
            )
            return False
        self.log.debug(f"Late completion for bid {self.log.id(bid.bid_id)}: {result}.")
        if retry_action is not None:
            self.createActionInSession(
                LATE_RETRY_SECONDS, retry_action, bid.bid_id, cursor
            )
        return True

    def shouldAutoAcceptBid(self, offer, bid, cursor=None) -> bool:
        try:
            use_cursor = self.openDB(cursor)

            if self.countQueuedActions(use_cursor, bid.bid_id, ActionTypes.ACCEPT_BID):
                # Bid is already queued to be accepted
                return False

            link = self.queryOne(
                AutomationLink,
                use_cursor,
                {
                    "active_ind": 1,
                    "linked_type": int(Concepts.OFFER),
                    "linked_id": offer.offer_id,
                },
            )
            if link is None:
                return False

            strategy = self.queryOne(
                AutomationStrategy,
                use_cursor,
                {"active_ind": 1, "record_id": link.strategy_id},
            )
            if strategy is None:
                self.log.debug(
                    f"Automation link: {link.record_id} found without strategy: {link.strategy_id}."
                )
                return False

            opts = json.loads(strategy.data.decode("UTF-8"))

            bid_amount: int = bid.amount
            bid_rate: int = bid.rate

            reverse_bid: bool = offer.bid_reversed
            # A reverse bid's amount/rate are stored from the bidder's side.
            if reverse_bid:
                bid_amount = bid.amount_to
                bid_rate = self.ci(offer.coin_from).make_int(
                    bid.amount / bid.amount_to, r=1
                )

            self.log.debug(f"Evaluating against strategy {strategy.record_id}.")

            now: int = self.getTime()
            if bid.expire_at < now:
                raise AutomationConstraint(
                    "Bid expired"
                )  # State will be set to expired in expireBidsAndOffers

            if not offer.amount_negotiable:
                if bid_amount != offer.amount_from:
                    raise AutomationConstraint("Need exact amount match")

            if bid_amount < offer.min_bid_amount:
                raise AutomationConstraint("Bid amount below offer minimum")

            offer_in_flight: int = self.getOfferInFlightAmount(
                offer, use_cursor, bid.bid_id
            )
            if not offer_budget_allows(
                self, offer.offer_id, bid_amount, use_cursor, in_flight=offer_in_flight
            ):
                raise AutomationConstraint(
                    "Offer budget exhausted or bid over remaining budget"
                )
            try:
                self.validateOfferWalletFloor(offer, bid_amount, use_cursor, bid.bid_id)
            except TemporaryError as e:
                raise AutomationConstraintTemporary(str(e))
            except ValueError:
                raise AutomationConstraint(
                    "Bid would take wallet below the offer's reserve floor"
                )

            if opts.get("exact_rate_only", False) is True:
                if not self.ratesMatch(bid_rate, offer.rate, offer.rate):
                    raise AutomationConstraint("Rate outside acceptable tolerance")

            active_bids, total_bids_value = self.getCompletedAndActiveBidsValue(
                offer, use_cursor, reverse_bid
            )

            # Tracked offers are bounded by offer_budget_allows above.
            if get_offer_tracking(self, offer.offer_id, use_cursor) is None:
                total_bids_value_multiplier = opts.get(
                    "total_bids_value_multiplier", 1.0
                )
                if total_bids_value_multiplier > 0.0:
                    if (
                        total_bids_value + bid_amount
                        > offer.amount_from * total_bids_value_multiplier
                    ):
                        raise AutomationConstraint(
                            "Over remaining offer value {}".format(
                                offer.amount_from * total_bids_value_multiplier
                                - total_bids_value
                            )
                        )

            num_not_completed = 0
            amount_not_completed: int = 0
            for active_bid in active_bids:
                if active_bid[2] != BidStates.SWAP_COMPLETED:
                    num_not_completed += 1
                    amount_not_completed += active_bid[1]
            max_concurrent_bids = opts.get("max_concurrent_bids", 1)
            self.log.debug(
                f"active_bids {num_not_completed}, max_concurrent_bids {max_concurrent_bids}."
            )
            if num_not_completed >= max_concurrent_bids:
                raise AutomationConstraintTemporary(
                    f"Already have {num_not_completed} bids to complete"
                )

            identity_stats = self.queryOne(
                KnownIdentity, use_cursor, {"address": bid.bid_addr}
            )
            self.evaluateKnownIdentityForAutoAccept(strategy, identity_stats)

            try:
                self.checkCoinsReady(offer.coin_from, offer.coin_to)
            except Exception as e:
                raise AutomationConstraintTemporary(str(e))

            # Ensure the coin from wallet has sufficient balance for multiple bids
            ci_from = self.ci(offer.coin_from)
            try:
                ci_from.ensureFunds(amount_not_completed + bid_amount)
            except Exception as e:  # noqa: F841
                raise AutomationConstraintTemporary("Balance too low")

            if link.data:
                self.checkAutoAcceptRate(offer, bid, link.data, use_cursor)

            self.logEvent(
                Concepts.BID,
                bid.bid_id,
                EventLogTypes.AUTOMATION_ACCEPTING_BID,
                "",
                use_cursor,
            )

            return True
        except (AutomationConstraint, AutomationConstraintTemporary) as e:
            self.log.info(f"Not auto accepting bid {self.log.id(bid.bid_id)}, {e}.")
            if self.debug_logs:
                self.logEvent(
                    Concepts.BID,
                    bid.bid_id,
                    EventLogTypes.AUTOMATION_CONSTRAINT,
                    str(e),
                    use_cursor,
                )

            if isinstance(e, AutomationConstraintTemporary):
                if self.delayedAutoAcceptFull(offer, bid, opts, use_cursor):
                    self.log.info(
                        f"Not delaying bid {self.log.id(bid.bid_id)}, too many delayed bids."
                    )
                    bid.setState(BidStates.BID_AACCEPT_FAIL)
                else:
                    bid.setState(BidStates.BID_AACCEPT_DELAY)
            else:
                bid.setState(BidStates.BID_AACCEPT_FAIL)
            self.updateDB(
                bid,
                use_cursor,
                [
                    "bid_id",
                ],
            )

            return False
        except Exception as e:
            self.logException(f"shouldAutoAcceptBid {e}")
            return False
        finally:
            if cursor is None:
                self.closeDB(use_cursor)

    def delayedAutoAcceptFull(self, offer, bid, opts, cursor) -> bool:
        query: str = (
            "SELECT COUNT(*) FROM bids WHERE offer_id = :offer_id AND state = :state"
            " AND bid_id != :bid_id"
        )
        query_data: dict = {
            "offer_id": offer.offer_id,
            "state": int(BidStates.BID_AACCEPT_DELAY),
            "bid_id": bid.bid_id,
        }
        num_delayed: int = cursor.execute(query, query_data).fetchone()[0]
        if num_delayed >= opts.get("max_delayed_bids", DEFAULT_MAX_DELAYED_BIDS):
            return True
        query += " AND bid_addr = :bid_addr"
        query_data["bid_addr"] = bid.bid_addr
        num_delayed = cursor.execute(query, query_data).fetchone()[0]
        return num_delayed >= opts.get(
            "max_delayed_bids_per_sender", DEFAULT_MAX_DELAYED_BIDS_PER_SENDER
        )

    def headerSignedVersions(self, swap_type: int) -> tuple[int, int]:
        if swap_type == SwapTypes.XMR_SWAP:
            return (
                PROTOCOL_VERSION_ADAPTOR_SIG_HEADER_SIGNED,
                MINPROTO_VERSION_ADAPTOR_SIG,
            )
        if swap_type == SwapTypes.EVM_XMR_SWAP:
            return (
                evm_xmr_swap_1.PROTOCOL_VERSION_EVM_XMR_HEADER_SIGNED,
                evm_xmr_swap_1.MINPROTO_VERSION_EVM_XMR,
            )
        return PROTOCOL_VERSION_SECRET_HASH_HEADER_SIGNED, MINPROTO_VERSION_SECRET_HASH

    def bidProtocolVersion(self, protocol_version: int) -> int:
        # TODO: remove once the pinned particld reads smsg 2.3, a lower bid version keeps the swap on 2.1
        part_version = self.coin_clients.get(Coins.PART, {}).get("core_version")
        if part_version is not None and part_version < 27020700:
            return protocol_version - 1
        return protocol_version

    def headerSignedForPeers(self, offer, bid) -> bool:
        signed_version, _ = self.headerSignedVersions(offer.swap_type)
        versions = (offer.protocol_version or 0, bid.protocol_version or 0)
        return min(versions) >= signed_version

    def headerSignedForAll(self, swap_type: int) -> bool:
        # Offers and revokes reach every node, older ones too
        signed_version, min_version = self.headerSignedVersions(swap_type)
        return min_version >= signed_version

    def ensureHeaderSigned(self, msg, offer, bid_protocol_version: int) -> None:
        signed_version, _ = self.headerSignedVersions(offer.swap_type)
        if min(offer.protocol_version or 0, bid_protocol_version or 0) < signed_version:
            return
        ensure(
            msg.get("smsg_version") == SMSG_VERSION_HEADER_SIGNED,
            "Swap message between peers at the new protocol versions is not smsg 2.3",
        )

    def knownGoodBidder(self, bid_addr: str, cursor) -> bool:
        identity = self.queryOne(KnownIdentity, cursor, {"address": bid_addr})
        if identity is None:
            return False
        if identity.automation_override == AutomationOverrideOptions.NEVER_ACCEPT:
            return False
        if identity.visibility_override in (
            VisibilityOverrideOptions.HIDE,
            VisibilityOverrideOptions.BLOCK,
        ):
            return False
        return (
            knownIdentityRefusal(
                zeroIfNone(identity.num_sent_bids_successful),
                zeroIfNone(identity.num_sent_bids_failed),
            )
            is None
        )

    def evictReceivingBid(self, offer_id: bytes, cursor) -> bool:
        rows = cursor.execute(
            "SELECT bid_id, bid_addr FROM bids WHERE offer_id = :offer_id AND state = :state ORDER BY created_at ASC",
            {"offer_id": offer_id, "state": int(BidStates.BID_RECEIVING)},
        ).fetchall()
        for bid_id, bid_addr in rows:
            if self.knownGoodBidder(bid_addr, cursor):
                continue
            bid = self.queryOne(Bid, cursor, {"bid_id": bid_id})
            self.log.info(
                f"Evicting partially received bid {self.log.id(bid_id)} for a bid from a known bidder, offer {self.log.id(offer_id)}."
            )
            self.logEvent(
                Concepts.BID,
                bid_id,
                EventLogTypes.ERROR,
                "Evicted for a known bidder (partially received bid)",
                cursor,
            )
            bid.setState(BidStates.BID_ERROR)
            self.updateDB(bid, cursor, ["bid_id"])
            return True
        return False

    def receivingBidsFull(self, offer_id: bytes, bid_addr: str) -> bool:
        cursor = self.openDB()
        evicted: bool = False
        try:
            query: str = (
                "SELECT COUNT(*) FROM bids WHERE offer_id = :offer_id AND state = :state"
            )
            query_data: dict = {
                "offer_id": offer_id,
                "state": int(BidStates.BID_RECEIVING),
                "bid_addr": bid_addr,
            }
            if (
                cursor.execute(
                    query + " AND bid_addr = :bid_addr", query_data
                ).fetchone()[0]
                >= self.max_receiving_bids_per_sender
            ):
                return True
            if (
                cursor.execute(query, query_data).fetchone()[0]
                < self.max_receiving_bids
            ):
                return False
            evicted = self.knownGoodBidder(bid_addr, cursor) and self.evictReceivingBid(
                offer_id, cursor
            )
            return not evicted
        finally:
            self.closeDB(cursor, commit=evicted)

    def addRecvBidNetworkLink(self, msg, bid_id, cursor=None):
        if "chat_type" not in msg or msg["chat_type"] != "direct":
            return
        conn_id = msg["conn_id"]
        query_str = (
            "SELECT record_id, network_id, route_data FROM direct_message_routes "
            + "WHERE network_id = :network_id"
        )
        try:
            use_cursor = self.openDB(cursor)
            rows = use_cursor.execute(
                query_str, {"network_id": int(MessageNetworks.SIMPLEX)}
            ).fetchall()

            for row in rows:
                record_id, network_id, route_data = row
                route_data = json.loads(route_data.decode("UTF-8"))

                if conn_id == route_data["pccConnId"]:
                    message_route_link = DirectMessageRouteLink(
                        active_ind=2,
                        direct_message_route_id=record_id,
                        linked_type=Concepts.BID,
                        linked_id=bid_id,
                        created_at=self.getTime(),
                    )
                    self.add(message_route_link, use_cursor)
                    break
        finally:
            if cursor is None:
                self.closeDB(use_cursor)

    def processBid(self, msg) -> None:
        self.log.debug("Processing bid msg {}.".format(self.log.id(msg["msgid"])))
        now: int = self.getTime()
        bid_bytes = self.getSmsgMsgBytes(msg)
        bid_data = BidMessage(init_all=False)
        bid_data.from_bytes(bid_bytes)

        # Validate bid data
        if bid_data.protocol_version < MINPROTO_VERSION_SECRET_HASH:
            raise IncompatibleProtocol(
                "bid", bid_data.protocol_version, MINPROTO_VERSION_SECRET_HASH
            )
        ensure(len(bid_data.offer_msg_id) == 28, "Bad offer_id length")

        offer_id = bid_data.offer_msg_id
        offer = self.getOffer(offer_id)
        ensure(offer and offer.was_sent, "Unknown offer")
        self.ensureHeaderSigned(msg, offer, bid_data.protocol_version)

        ensure(offer.state == OfferStates.OFFER_RECEIVED, "Bad offer state")
        ensure(msg["to"] == offer.addr_from, "Received on incorrect address")
        ensure(now <= offer.expire_at, "Offer expired")
        if offer.active_ind != 1:
            raise RevokedOffer(
                f"Bid {msg['msgid']} received for inactive offer {offer_id.hex()}."
            )
        self.validateBidValidTime(
            offer.swap_type, offer.coin_from, offer.coin_to, bid_data.time_valid
        )
        ensure(now <= msg["sent"] + bid_data.time_valid, "Bid expired")

        coin_to = Coins(offer.coin_to)
        ci_from = self.ci(offer.coin_from)
        ci_to = self.ci(coin_to)
        bid_rate: int = ci_from.make_int(bid_data.amount_to / bid_data.amount, r=1)
        self.validateBidAmount(offer, bid_data.amount, bid_rate)

        self.validateMessageNets(bid_data.message_nets)

        network_type: str = msg.get("msg_net", "smsg")
        network_type_received_on_id: int = networkTypeToID(network_type)
        bid_message_nets: str = self.selectMessageNetString(
            [
                network_type_received_on_id,
            ],
            bid_data.message_nets,
        )
        self.logD(
            LC.NET,
            f"processBid offer.message_nets {offer.message_nets}, bid.message_nets {bid_message_nets}, bid_data.message_nets {bid_data.message_nets}",
        )
        # TODO: Allow higher bids
        # assert (bid_data.rate != offer['data'].rate), 'Bid rate mismatch'

        ensure(
            len(bid_data.proof_address) <= MAX_PROOF_ADDRESS_LEN,
            "Bad proof_address length",
        )
        swap_type = offer.swap_type
        if swap_type == SwapTypes.SELLER_FIRST:
            ensure(len(bid_data.pkhash_buyer) == 20, "Bad pkhash_buyer length")

            proof_utxos = ci_to.decodeProofUtxos(bid_data.proof_utxos)
            sum_unspent = ci_to.verifyProofOfFunds(
                bid_data.proof_address, bid_data.proof_signature, proof_utxos, offer_id
            )
            self.log.debug(
                "Proof of funds {} {}.".format(
                    bid_data.proof_address, self.ci(coin_to).format_amount(sum_unspent)
                )
            )
            ensure(sum_unspent >= bid_data.amount_to, "Proof of funds failed")

        elif swap_type == SwapTypes.BUYER_FIRST:
            raise ValueError("TODO")
        else:
            raise ValueError("Unknown swap type {}.".format(swap_type))

        bid_id = bytes.fromhex(msg["msgid"])

        bid = self.getBid(bid_id)
        pk_from: bytes = getMsgPubkey(self, msg)
        if bid is None:
            bid = Bid(
                active_ind=1,
                bid_id=bid_id,
                offer_id=offer_id,
                protocol_version=bid_data.protocol_version,
                amount=bid_data.amount,
                amount_to=bid_data.amount_to,
                rate=bid_rate,
                pkhash_buyer=bid_data.pkhash_buyer,
                proof_address=bid_data.proof_address,
                proof_utxos=bid_data.proof_utxos,
                created_at=msg["sent"],
                expire_at=msg["sent"] + bid_data.time_valid,
                bid_addr=msg["from"],
                pk_bid_addr=pk_from,
                was_received=True,
                chain_a_height_start=ci_from.getChainHeight(),
                chain_b_height_start=ci_to.getChainHeight(),
                message_nets=bid_message_nets,
            )

            if len(bid_data.pkhash_buyer_to) > 0:
                bid.pkhash_buyer_to = bid_data.pkhash_buyer_to
        else:
            ensure(
                bid.state == BidStates.BID_SENT,
                "Wrong bid state: {}".format(BidStates(bid.state).name),
            )
            bid.created_at = msg["sent"]
            bid.expire_at = msg["sent"] + bid_data.time_valid
            bid.pk_bid_addr = pk_from
            bid.was_received = True
        if len(bid_data.proof_address) > 0:
            bid.proof_address = bid_data.proof_address

        bid.setState(BidStates.BID_RECEIVED)
        try:
            cursor = self.openDB()
            self.addRecvBidNetworkLink(msg, bid_id, cursor)
            self.saveBidInSession(bid_id, bid, cursor)
            received_on_net: str = networkTypeToID(msg.get("type", "smsg"))
            self.addMessageNetworkLink(
                Concepts.BID,
                bid_id,
                MessageNetworkLinkTypes.RECEIVED_ON,
                received_on_net,
                cursor,
            )
        finally:
            self.closeDB(cursor)

        self.notify(
            NT.BID_RECEIVED,
            {
                "type": "secrethash",
                "bid_id": bid_id.hex(),
                "offer_id": bid_data.offer_msg_id.hex(),
            },
        )

        if self.shouldAutoAcceptBid(offer, bid):
            delay = self.get_delay_event_seconds()
            self.log.info(
                f"Auto accepting bid {self.log.id(bid_id)} in {delay} seconds."
            )
            self.createAction(delay, ActionTypes.ACCEPT_BID, bid_id)

    def processBidAccept(self, msg) -> None:
        self.log.debug(
            "Processing bid accepted msg {}".format(self.log.id(msg["msgid"]))
        )
        now: int = self.getTime()
        bid_accept_bytes = self.getSmsgMsgBytes(msg)
        bid_accept_data = BidAcceptMessage(init_all=False)
        bid_accept_data.from_bytes(bid_accept_bytes)

        ensure(len(bid_accept_data.bid_msg_id) == 28, "Bad bid_msg_id length")
        ensure(len(bid_accept_data.initiate_txid) == 32, "Bad initiate_txid length")
        ensure(len(bid_accept_data.contract_script) < 100, "Bad contract_script length")

        self.log.debug(f"for bid {self.log.id(bid_accept_data.bid_msg_id)}.")

        bid_id: bytes = bid_accept_data.bid_msg_id
        bid, offer = self.getBidAndOffer(bid_id)
        ensure(bid is not None and bid.was_sent is True, "Unknown bid_id")
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
        self.ensureHeaderSigned(msg, offer, bid.protocol_version)

        ensure(bid.expire_at > now + self._bid_expired_leeway, "Bid expired")
        ensure(msg["to"] == bid.bid_addr, "Received on incorrect address")
        ensure(msg["from"] == offer.addr_from, "Sent from incorrect address")

        coin_from = Coins(offer.coin_from)
        ci_from = self.ci(coin_from)

        if bid.state >= BidStates.BID_ACCEPTED:
            if bid.was_received:  # Sent to self
                accept_msg_id: bytes = self.getLinkedMessageId(
                    Concepts.BID, bid_id, MessageTypes.BID_ACCEPT
                )

                self.log.info(
                    f"Received valid bid accept {self.logIDM(accept_msg_id)} for bid {self.log.id(bid_id)} sent to self."
                )
                return
            raise ValueError("Wrong bid state: {}".format(BidStates(bid.state).name))

        use_csv = True if offer.lock_type < TxLockTypes.ABS_LOCK_BLOCKS else False

        if coin_from in (Coins.DCR,):
            op_hash = OpCodes.OP_SHA256_DECRED
        else:
            op_hash = OpCodes.OP_SHA256
        op_lock = (
            OpCodes.OP_CHECKSEQUENCEVERIFY
            if use_csv
            else OpCodes.OP_CHECKLOCKTIMEVERIFY
        )
        script_valid, script_hash, script_pkhash1, script_lock_val, script_pkhash2 = (
            atomic_swap_1.verifyContractScript(
                bid_accept_data.contract_script, op_lock=op_lock, op_hash=op_hash
            )
        )
        if not script_valid:
            raise ValueError("Bad script")

        ensure(script_pkhash1 == bid.pkhash_buyer, "pkhash_buyer mismatch")

        if use_csv:
            expect_sequence = ci_from.getExpectedSequence(
                offer.lock_type, offer.lock_value
            )
            ensure(script_lock_val == expect_sequence, "sequence mismatch")
        else:
            if offer.lock_type == TxLockTypes.ABS_LOCK_BLOCKS:
                block_header_from = ci_from.getBlockHeaderAt(now)
                chain_height_at_bid_creation = block_header_from["height"]
                ensure(
                    script_lock_val
                    <= chain_height_at_bid_creation
                    + offer.lock_value
                    + atomic_swap_1.ABS_LOCK_BLOCKS_LEEWAY,
                    "script lock height too high",
                )
                ensure(
                    script_lock_val
                    >= chain_height_at_bid_creation
                    + offer.lock_value
                    - atomic_swap_1.ABS_LOCK_BLOCKS_LEEWAY,
                    "script lock height too low",
                )
            else:
                ensure(
                    script_lock_val
                    <= now + offer.lock_value + atomic_swap_1.INITIATE_TX_TIMEOUT,
                    "script lock time too high",
                )
                ensure(
                    script_lock_val
                    >= now + offer.lock_value - atomic_swap_1.ABS_LOCK_TIME_LEEWAY,
                    "script lock time too low",
                )

        ensure(
            self.countMessageLinks(Concepts.BID, bid_id, MessageTypes.BID_ACCEPT) == 0,
            "Bid already accepted",
        )

        bid_accept_msg_id = bytes.fromhex(msg["msgid"])
        self.addMessageLink(
            Concepts.BID, bid_id, MessageTypes.BID_ACCEPT, bid_accept_msg_id
        )

        bid.initiate_tx = SwapTx(
            bid_id=bid_id,
            tx_type=TxTypes.ITX,
            txid=bid_accept_data.initiate_txid,
            script=bid_accept_data.contract_script,
        )

        if len(bid_accept_data.pkhash_seller) == 20:
            bid.pkhash_seller = bid_accept_data.pkhash_seller
        else:
            bid.pkhash_seller = script_pkhash2

        bid.setState(BidStates.BID_ACCEPTED)
        bid.setITxState(TxStates.TX_NONE)

        bid.offer_id.hex()

        self.saveBid(bid_id, bid)
        self.swaps_in_progress[bid_id] = (bid, offer)
        self.notify(NT.BID_ACCEPTED, {"bid_id": bid_id.hex()})

    def receiveXmrBid(self, bid, cursor) -> None:
        self.log.debug(f"Receiving adaptor-sig bid {self.log.id(bid.bid_id)}.")

        offer, xmr_offer = self.getXmrOfferFromSession(cursor, bid.offer_id)
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")

        ensure(xmr_offer, f"Adaptor-sig offer not found: {self.log.id(bid.offer_id)}.")
        xmr_swap = self.queryOne(XmrSwap, cursor, {"bid_id": bid.bid_id})
        ensure(xmr_swap, f"Adaptor-sig swap not found: {self.log.id(bid.bid_id)}")

        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        addr_expect_from: str = ""
        if reverse_bid:
            ci_from = self.ci(Coins(offer.coin_to))
            ci_to = self.ci(Coins(offer.coin_from))
            addr_expect_from = offer.addr_from
            addr_expect_to = bid.bid_addr
        else:
            ensure(offer.was_sent, f"Offer not sent: {self.log.id(bid.offer_id)}")
            ci_from = self.ci(Coins(offer.coin_from))
            ci_to = self.ci(Coins(offer.coin_to))
            addr_expect_from = bid.bid_addr
            addr_expect_to = offer.addr_from

        if ci_to.curve_type() == Curves.ed25519:
            if len(xmr_swap.kbsf_dleag) < ci_to.lengthDLEAG():
                xmr_swap.kbsf_dleag += self.splitDleag(
                    cursor,
                    bid.bid_id,
                    XmrSplitMsgTypes.BID,
                    addr_expect_from,
                    addr_expect_to,
                    xmr_swap,
                    self.headerSignedForPeers(offer, bid),
                )

            if not ci_to.verifyDLEAG(xmr_swap.kbsf_dleag):
                raise ValueError("Invalid DLEAG proof.")

            # Extract pubkeys from MSG1L DLEAG
            xmr_swap.pkasf = xmr_swap.kbsf_dleag[0:33]
            if not ci_from.verifyPubkey(xmr_swap.pkasf):
                raise ValueError("Invalid coin a pubkey.")
            xmr_swap.pkbsf = xmr_swap.kbsf_dleag[33 : 33 + 32]
            if not ci_to.verifyPubkey(xmr_swap.pkbsf):
                raise ValueError("Invalid coin b pubkey.")
        elif ci_to.curve_type() == Curves.secp256k1:
            if bid.protocol_version >= PROTOCOL_VERSION_KEY_PROOFS:
                xmr_swap.pkasf = ci_to.verifyKeyProof(
                    xmr_swap.kbsf_dleag, "proof kbsf owned for swap", bid.offer_id
                )
            else:
                xmr_swap.pkasf = ci_to.verifySigAndRecover(
                    xmr_swap.kbsf_dleag, "proof kbsf owned for swap"
                )
            if not ci_from.verifyPubkey(xmr_swap.pkasf):
                raise ValueError("Invalid coin a pubkey.")
            xmr_swap.pkbsf = xmr_swap.pkasf
        else:
            raise ValueError("Unknown curve")

        ensure(ci_to.verifyKey(xmr_swap.vkbvf), "Invalid key, vkbvf")
        ensure(ci_from.verifyPubkey(xmr_swap.pkaf), "Invalid pubkey, pkaf")

        if not reverse_bid:  # notify already ran in processADSBidReversed
            self.notify(
                NT.BID_RECEIVED,
                {
                    "type": "ads",
                    "bid_id": bid.bid_id.hex(),
                    "offer_id": bid.offer_id.hex(),
                },
                cursor,
            )

        bid.setState(BidStates.BID_RECEIVED)

        if (
            reverse_bid
            and self.glue_server
            and self.glue_server.processBridgedReverseBid(bid, xmr_swap, cursor)
        ):
            self.saveBidInSession(bid.bid_id, bid, cursor, xmr_swap)
            return

        if reverse_bid or self.shouldAutoAcceptBid(offer, bid, cursor):
            delay = self.get_delay_event_seconds()
            self.log.info(
                "Auto accepting {}adaptor-sig bid {} in {} seconds.".format(
                    "reverse " if reverse_bid else "", self.log.id(bid.bid_id), delay
                )
            )
            self.createActionInSession(
                delay, ActionTypes.ACCEPT_XMR_BID, bid.bid_id, cursor
            )
            bid.setState(BidStates.SWAP_DELAYING)

        self.saveBidInSession(bid.bid_id, bid, cursor, xmr_swap)

    def receiveXmrBidAccept(self, bid, cursor) -> None:
        # Follower receiving MSG1F and MSG2F
        self.log.debug(f"Receiving adaptor-sig bid accept {self.log.id(bid.bid_id)}")

        offer, xmr_offer = self.getXmrOffer(bid.offer_id, cursor=cursor)
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
        ensure(xmr_offer, f"Adaptor-sig offer not found: {self.log.id(bid.offer_id)}")
        xmr_swap = self.queryOne(XmrSwap, cursor, {"bid_id": bid.bid_id})
        ensure(xmr_swap, f"Adaptor-sig swap not found: {self.log.id(bid.bid_id)}")

        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        ci_from = self.ci(offer.coin_to if reverse_bid else offer.coin_from)
        ci_to = self.ci(offer.coin_from if reverse_bid else offer.coin_to)
        addr_from: str = bid.bid_addr if reverse_bid else offer.addr_from
        addr_to: str = offer.addr_from if reverse_bid else bid.bid_addr

        if ci_to.curve_type() == Curves.ed25519:
            if len(xmr_swap.kbsl_dleag) < ci_to.lengthDLEAG():
                xmr_swap.kbsl_dleag += self.splitDleag(
                    cursor,
                    bid.bid_id,
                    XmrSplitMsgTypes.BID_ACCEPT,
                    addr_from,
                    addr_to,
                    xmr_swap,
                    self.headerSignedForPeers(offer, bid),
                )
            if not ci_to.verifyDLEAG(xmr_swap.kbsl_dleag):
                raise ValueError("Invalid DLEAG proof.")

            # Extract pubkeys from MSG1F DLEAG
            xmr_swap.pkasl = xmr_swap.kbsl_dleag[0:33]
            xmr_swap.pkbsl = xmr_swap.kbsl_dleag[33 : 33 + 32]
        elif ci_to.curve_type() == Curves.secp256k1:
            if bid.protocol_version >= PROTOCOL_VERSION_KEY_PROOFS:
                xmr_swap.pkasl = ci_to.verifyKeyProof(
                    xmr_swap.kbsl_dleag, "proof kbsl owned for swap", bid.bid_id
                )
            else:
                xmr_swap.pkasl = ci_to.verifySigAndRecover(
                    xmr_swap.kbsl_dleag, "proof kbsl owned for swap"
                )
            xmr_swap.pkbsl = xmr_swap.pkasl
        else:
            raise ValueError("Unknown curve")
        if not ci_from.verifyPubkey(xmr_swap.pkasl):
            raise ValueError("Invalid coin a pubkey.")
        if not ci_to.verifyPubkey(xmr_swap.pkbsl):
            raise ValueError("Invalid coin b pubkey.")

        # vkbv and vkbvl are verified in processXmrBidAccept
        xmr_swap.pkbv = ci_to.sumPubkeys(xmr_swap.pkbvl, xmr_swap.pkbvf)
        xmr_swap.pkbs = ci_to.sumPubkeys(xmr_swap.pkbsl, xmr_swap.pkbsf)

        if not ci_from.verifyPubkey(xmr_swap.pkal):
            raise ValueError("Invalid pubkey.")

        if xmr_swap.pkbvl == xmr_swap.pkbvf:
            raise ValueError("Duplicate scriptless view pubkey.")
        if xmr_swap.pkbsl == xmr_swap.pkbsf:
            raise ValueError("Duplicate scriptless spend pubkey.")
        if xmr_swap.pkal == xmr_swap.pkaf:
            raise ValueError("Duplicate script spend pubkey.")

        bid.setState(BidStates.BID_ACCEPTED)  # ADS
        self.saveBidInSession(bid.bid_id, bid, cursor, xmr_swap)

        if self.glue_server and self.glue_server.processBridgedAcceptedBid(
            bid.bid_id, cursor
        ):
            return

        if reverse_bid is False:
            self.notify(NT.BID_ACCEPTED, {"bid_id": bid.bid_id.hex()}, cursor)

        delay = self.get_delay_event_seconds()
        self.log.info(
            f"Responding to adaptor-sig bid accept {self.log.id(bid.bid_id)} in {delay} seconds."
        )
        self.createActionInSession(
            delay, ActionTypes.SIGN_XMR_SWAP_LOCK_TX_A, bid.bid_id, cursor
        )

    def validateIncomingBid(self, msg, offer, bid_data, now: int) -> int:
        """The bid's rate, once the bid checks out against its offer."""
        if not validOfferStateToReceiveBid(offer.state):
            raise ValueError("Bad offer state")
        ensure(msg["to"] == offer.addr_from, "Received on incorrect address")
        ensure(now <= offer.expire_at, "Offer expired")
        if offer.active_ind != 1:
            raise RevokedOffer(
                f"Bid {msg['msgid']} received for inactive offer {offer.offer_id.hex()}."
            )
        self.validateBidValidTime(
            offer.swap_type, offer.coin_from, offer.coin_to, bid_data.time_valid
        )
        ensure(now <= msg["sent"] + bid_data.time_valid, "Bid expired")
        bid_rate: int = self.ci(offer.coin_from).make_int(
            bid_data.amount_to / bid_data.amount, r=1
        )
        self.validateBidAmount(offer, bid_data.amount, bid_rate)
        return bid_rate

    def processXmrBid(self, msg) -> None:
        # MSG1L
        self.log.debug(
            "Processing adaptor-sig bid msg {}".format(self.log.id(msg["msgid"]))
        )
        now: int = self.getTime()
        bid_bytes = self.getSmsgMsgBytes(msg)
        bid_data = XmrBidMessage(init_all=False)
        bid_data.from_bytes(bid_bytes)

        # Validate data
        if bid_data.protocol_version < MINPROTO_VERSION_ADAPTOR_SIG:
            raise IncompatibleProtocol(
                "bid", bid_data.protocol_version, MINPROTO_VERSION_ADAPTOR_SIG
            )
        ensure(len(bid_data.offer_msg_id) == 28, "Bad offer_id length")

        offer_id = bid_data.offer_msg_id
        offer, xmr_offer = self.getXmrOffer(offer_id)
        ensure(offer and offer.was_sent, f"Offer not found: {self.log.id(offer_id)}")
        ensure(offer.swap_type == SwapTypes.XMR_SWAP, "Bid/offer swap type mismatch")
        self.ensureHeaderSigned(msg, offer, bid_data.protocol_version)
        ensure(xmr_offer, f"Adaptor-sig offer not found: {self.log.id(offer_id)}")
        if offer.protocol_version < MINPROTO_VERSION_ADAPTOR_SIG:
            raise IncompatibleProtocol(
                "offer", offer.protocol_version, MINPROTO_VERSION_ADAPTOR_SIG
            )
        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        ensure(reverse_bid is False, f"Offer: {self.log.id(offer_id)} is reversed")

        ci_from = self.ci(offer.coin_from)
        ci_to = self.ci(offer.coin_to)

        bid_rate: int = self.validateIncomingBid(msg, offer, bid_data, now)

        ensure(ci_to.verifyKey(bid_data.kbvf), "Invalid chain B follower view key")
        ensure(
            ci_from.verifyPubkey(bid_data.pkaf), "Invalid chain A follower public key"
        )
        ensure(
            self.isValidSwapDest(ci_from, bid_data.dest_af),
            "Invalid destination address",
        )

        if ci_to.curve_type() == Curves.ed25519:
            ensure(len(bid_data.kbsf_dleag) <= 16000, "Invalid kbsf_dleag size")

        self.validateMessageNets(bid_data.message_nets)

        bid_id = bytes.fromhex(msg["msgid"])
        if offer.funds_proof:
            error = funds_proof.fundsProofError(ci_to, bid_data)
            ensure(error is None, f"Funds proof: {error}")
            self.log.debug(f"Funds proof checked for bid {self.log.id(bid_id)}.")

        network_type: str = msg.get("msg_net", "smsg")
        network_type_received_on_id: int = networkTypeToID(network_type)
        bid_message_nets: str = self.selectMessageNetString(
            [
                network_type_received_on_id,
            ],
            bid_data.message_nets,
        )
        self.logD(
            LC.NET,
            f"processXmrBid offer.message_nets {offer.message_nets}, bid.message_nets {bid_message_nets}, bid_data.message_nets {bid_data.message_nets}",
        )

        bid, xmr_swap = self.getXmrBid(bid_id)
        pk_from: bytes = getMsgPubkey(self, msg)
        if bid is None:
            if self.receivingBidsFull(offer_id, msg["from"]):
                self.log.info(
                    f"Ignoring adaptor-sig bid {self.log.id(bid_id)}, offer {self.log.id(offer_id)} has too many bids still being received."
                )
                return
            bid = Bid(
                active_ind=1,
                bid_id=bid_id,
                offer_id=offer_id,
                protocol_version=bid_data.protocol_version,
                amount=bid_data.amount,
                amount_to=bid_data.amount_to,
                rate=bid_rate,
                created_at=msg["sent"],
                expire_at=msg["sent"] + bid_data.time_valid,
                bid_addr=msg["from"],
                pk_bid_addr=pk_from,
                was_received=True,
                chain_a_height_start=ci_from.getChainHeight(),
                chain_b_height_start=self.getChainBHeightStart(ci_to),
                message_nets=bid_message_nets,
            )

            xmr_swap = XmrSwap(
                bid_id=bid_id,
                dest_af=bid_data.dest_af,
                pkaf=bid_data.pkaf,
                vkbvf=bid_data.kbvf,
                pkbvf=ci_to.getPubkey(bid_data.kbvf),
                kbsf_dleag=bid_data.kbsf_dleag,
            )
            self.setMsgSplitInfo(xmr_swap)
        else:
            ensure(
                bid.state == BidStates.BID_SENT,
                "Wrong bid state: {}".format(BidStates(bid.state).name),
            )
            # Don't update bid.created_at, it's been used to derive kaf
            bid.expire_at = msg["sent"] + bid_data.time_valid
            bid.pk_bid_addr = pk_from
            bid.was_received = True

        xmr_swap.split_parent_msg_id = bid_id
        bid.setState(BidStates.BID_RECEIVING)

        self.log.info(
            f"Receiving adaptor-sig bid {self.log.id(bid_id)} for offer {self.log.id(bid_data.offer_msg_id)}."
        )
        try:
            cursor = self.openDB()
            self.addRecvBidNetworkLink(msg, bid_id, cursor)
            self.saveBidInSession(bid_id, bid, cursor, xmr_swap)
            received_on_net: str = networkTypeToID(msg.get("type", "smsg"))
            self.addMessageNetworkLink(
                Concepts.BID,
                bid_id,
                MessageNetworkLinkTypes.RECEIVED_ON,
                received_on_net,
                cursor,
            )
            if ci_to.curve_type() != Curves.ed25519:
                self.receiveXmrBid(bid, cursor)
        finally:
            self.closeDB(cursor)

    def processXmrBidAccept(self, msg) -> None:
        # F receiving MSG1F and MSG2F
        self.log.debug(
            "Processing adaptor-sig bid accept msg {}.".format(
                self.log.id(msg["msgid"])
            )
        )

        msg_bytes = self.getSmsgMsgBytes(msg)
        msg_data = XmrBidAcceptMessage(init_all=False)
        msg_data.from_bytes(msg_bytes)

        ensure(len(msg_data.bid_msg_id) == 28, "Bad bid_msg_id length")

        self.log.debug(f"for bid {self.log.id(msg_data.bid_msg_id)}.")
        bid, xmr_swap = self.getXmrBid(msg_data.bid_msg_id)
        ensure(bid, f"Bid not found: {self.log.id(msg_data.bid_msg_id)}.")
        ensure(
            xmr_swap,
            f"Adaptor-sig swap not found: {self.log.id(msg_data.bid_msg_id)}.",
        )

        offer, xmr_offer = self.getXmrOffer(bid.offer_id)
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
        self.ensureHeaderSigned(msg, offer, bid.protocol_version)
        ensure(xmr_offer, f"Adaptor-sig offer not found: {self.log.id(bid.offer_id)}.")

        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        ci_from = self.ci(offer.coin_to if reverse_bid else offer.coin_from)
        ci_to = self.ci(offer.coin_from if reverse_bid else offer.coin_to)
        addr_from: str = bid.bid_addr if reverse_bid else offer.addr_from
        addr_to: str = offer.addr_from if reverse_bid else bid.bid_addr
        a_fee_rate: int = xmr_offer.b_fee_rate if reverse_bid else xmr_offer.a_fee_rate

        ensure(msg["to"] == addr_to, "Received on incorrect address")
        ensure(msg["from"] == addr_from, "Sent from incorrect address")

        allowed_states = [
            BidStates.BID_SENT,
            BidStates.BID_RECEIVED,
            BidStates.BID_REQUEST_ACCEPTED,
            BidStates.BID_RECEIVING_ACC,
        ]
        if bid.was_sent and offer.was_sent:
            allowed_states.append(
                BidStates.BID_ACCEPTED
            )  # TODO: Split BID_ACCEPTED into received and sent
        ensure(
            bid.state in allowed_states,
            f"Invalid state for bid {bid.state}, {strBidState(bid.state)}",
        )

        replace_unlinked: bool = False
        if bid.state == BidStates.BID_RECEIVING_ACC:
            replace_unlinked = self.laterAcceptReplaces(bid, offer, xmr_swap, msg)
            if replace_unlinked is None:
                return

        ensure(bid.expire_at > self.getTime() + self._bid_expired_leeway, "Bid expired")

        try:
            pkal: bytes = msg_data.pkal
            vkbvl: bytes = msg_data.kbvl
            ensure(ci_to.verifyKey(vkbvl), "Invalid key, vkbvl")
            vkbv: bytes = ci_to.sumKeys(vkbvl, xmr_swap.vkbvf)
            ensure(ci_to.verifyKey(vkbv), "Invalid key, vkbv")

            pkbvl: bytes = ci_to.getPubkey(msg_data.kbvl)
            kbsl_dleag: bytes = msg_data.kbsl_dleag

            a_lock_tx: bytes = msg_data.a_lock_tx
            a_lock_tx_script: bytes = msg_data.a_lock_tx_script
            a_lock_refund_tx: bytes = msg_data.a_lock_refund_tx
            a_lock_refund_tx_script: bytes = msg_data.a_lock_refund_tx_script
            a_lock_refund_spend_tx: bytes = msg_data.a_lock_refund_spend_tx
            a_lock_refund_spend_tx_id: bytes = ci_from.getTxid(a_lock_refund_spend_tx)
            al_lock_refund_tx_sig: bytes = msg_data.al_lock_refund_tx_sig

            refundExtraArgs = dict()
            lockExtraArgs = dict()
            if self.isBchXmrSwap(offer):
                # Perform check that both lock and refund transactions have their outs pointing to correct follower address
                # and prepare extra args for validation

                bch_ci = self.ci(Coins.BCH)

                mining_fee, out_1, out_2, public_key, timelock = (
                    bch_ci.extractScriptLockScriptValues(a_lock_tx_script)
                )
                ensure(
                    out_1 == bch_ci.getScriptForPubkeyHash(xmr_swap.dest_af),
                    "Invalid BCH lock tx script out_1",
                )
                ensure(
                    out_2
                    == bch_ci.scriptToP2SH32LockingBytecode(a_lock_refund_tx_script),
                    "Invalid BCH lock tx script out_2",
                )
                ensure(
                    timelock == xmr_offer.lock_time_1,
                    "Invalid BCH lock tx script timelock",
                )
                ensure(
                    public_key == pkal,
                    "Invalid BCH lock tx script public_key",
                )

                lockExtraArgs["mining_fee"] = mining_fee
                lockExtraArgs["out_1"] = out_1
                lockExtraArgs["out_2"] = out_2
                lockExtraArgs["public_key"] = public_key
                lockExtraArgs["timelock"] = timelock

                mining_fee, out_1, out_2, public_key, timelock = (
                    bch_ci.extractScriptLockScriptValues(a_lock_refund_tx_script)
                )
                ensure(
                    out_2 == bch_ci.getScriptForPubkeyHash(xmr_swap.dest_af),
                    "Invalid BCH refund tx script out_2",
                )
                ensure(
                    timelock == xmr_offer.lock_time_2,
                    "Invalid BCH refund tx script timelock",
                )
                ensure(
                    public_key == xmr_swap.pkaf,
                    "Invalid BCH refund tx script public_key",
                )

                refundExtraArgs["mining_fee"] = mining_fee
                refundExtraArgs["out_1"] = out_1
                refundExtraArgs["out_2"] = out_2
                refundExtraArgs["public_key"] = public_key
                refundExtraArgs["timelock"] = timelock

            # TODO: check_lock_tx_inputs without txindex
            check_a_lock_tx_inputs = False
            try:
                a_lock_tx_id, a_lock_tx_vout = ci_from.verifySCLockTx(
                    a_lock_tx,
                    a_lock_tx_script,
                    bid.amount,
                    pkal,
                    xmr_swap.pkaf,
                    a_fee_rate,
                    check_a_lock_tx_inputs,
                    vkbv,
                    **lockExtraArgs,
                )
            except Exception as e:
                self.logBidEvent(
                    bid.bid_id,
                    EventLogTypes.LOCK_TX_A_INVALID,
                    f"Detected invalid lock tx A: {e}",
                    None,
                )
                raise

            (
                a_lock_refund_tx_id,
                a_swap_refund_value,
                lock_refund_vout,
            ) = ci_from.verifySCLockRefundTx(
                a_lock_refund_tx,
                a_lock_tx,
                a_lock_refund_tx_script,
                a_lock_tx_id,
                a_lock_tx_vout,
                xmr_offer.lock_time_1,
                a_lock_tx_script,
                pkal,
                xmr_swap.pkaf,
                xmr_offer.lock_time_2,
                bid.amount,
                a_fee_rate,
                vkbv,
                **refundExtraArgs,
            )

            ci_from.verifySCLockRefundSpendTx(
                a_lock_refund_spend_tx,
                a_lock_refund_tx,
                a_lock_refund_tx_id,
                a_lock_refund_tx_script,
                pkal,
                lock_refund_vout,
                a_swap_refund_value,
                a_fee_rate,
                vkbv,
                **refundExtraArgs,
            )

            xmr_swap.pkal = pkal
            xmr_swap.vkbvl = vkbvl
            xmr_swap.vkbv = vkbv
            xmr_swap.pkbvl = pkbvl
            xmr_swap.kbsl_dleag = kbsl_dleag
            xmr_swap.split_parent_msg_id = bytes.fromhex(msg["msgid"])
            xmr_swap.a_lock_tx = a_lock_tx
            xmr_swap.a_lock_tx_id = a_lock_tx_id
            xmr_swap.a_lock_tx_vout = a_lock_tx_vout
            xmr_swap.a_lock_tx_script = a_lock_tx_script
            xmr_swap.a_lock_refund_tx_id = a_lock_refund_tx_id
            xmr_swap.a_lock_refund_tx_script = a_lock_refund_tx_script
            xmr_swap.a_swap_refund_value = a_swap_refund_value
            xmr_swap.a_lock_refund_spend_tx = a_lock_refund_spend_tx
            xmr_swap.a_lock_refund_spend_tx_id = a_lock_refund_spend_tx_id

            self.log.info("Checking leader's lock refund tx signature.")
            prevout_amount = ci_from.getLockTxSwapOutputValue(bid, xmr_swap)
            v = ci_from.verifyTxSig(
                a_lock_refund_tx,
                al_lock_refund_tx_sig,
                pkal,
                0,
                a_lock_tx_script,
                prevout_amount,
            )
            ensure(v, "Invalid coin A lock refund tx leader sig")

            xmr_swap.a_lock_refund_tx = a_lock_refund_tx
            xmr_swap.al_lock_refund_tx_sig = al_lock_refund_tx_sig
            if getattr(msg_data, "earnest_burn", False):
                ensure(
                    offer.earnest_burn_amount,
                    "Accept requires an earnest burn the offer has none of",
                )
                xmr_swap.earnest_burn = True

            bid.setState(BidStates.BID_RECEIVING_ACC)
            cursor = self.openDB()
            try:
                if replace_unlinked:
                    cursor.execute(
                        "DELETE FROM xmr_split_data WHERE bid_id = :bid_id AND msg_type = :msg_type AND addr_from = :addr_from AND parent_msg_id IS NULL AND created_at < :sent",
                        {
                            "bid_id": bid.bid_id,
                            "msg_type": int(XmrSplitMsgTypes.BID_ACCEPT),
                            "addr_from": addr_from,
                            "sent": msg["sent"],
                        },
                    )
                self.saveBid(bid.bid_id, bid, xmr_swap=xmr_swap, cursor=cursor)
            finally:
                self.closeDB(cursor)

            if ci_to.curve_type() != Curves.ed25519:
                try:
                    cursor = self.openDB()
                    self.receiveXmrBidAccept(bid, cursor)
                finally:
                    self.closeDB(cursor)
        except Exception as ex:
            if self.debug_logs:
                self.log.error(traceback.format_exc())
            self.setBidError(bid, str(ex))

    def watchXmrSwap(self, bid, offer, xmr_swap, cursor=None) -> None:
        self.log.debug(f"Adaptor-sig swap in progress, bid {self.log.id(bid.bid_id)}.")
        self.swaps_in_progress[bid.bid_id] = (bid, offer)
        bid.in_progress = 1
        if bid.state == BidStates.XMR_SWAP_FAILED:
            return

        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        coin_from = Coins(offer.coin_to if reverse_bid else offer.coin_from)
        self.setLastHeightCheckedStart(coin_from, bid.chain_a_height_start, cursor)

        if bid.xmr_a_lock_tx and bid.xmr_a_lock_tx.txid:
            self.addWatchedOutput(
                coin_from,
                bid.bid_id,
                bid.xmr_a_lock_tx.txid.hex(),
                bid.xmr_a_lock_tx.vout,
                TxTypes.XMR_SWAP_A_LOCK,
                SwapTypes.XMR_SWAP,
            )

        if xmr_swap.a_lock_refund_tx_id:
            lock_refund_vout = self.ci(coin_from).getLockRefundTxSwapOutput(xmr_swap)
            self.addWatchedOutput(
                coin_from,
                bid.bid_id,
                xmr_swap.a_lock_refund_tx_id.hex(),
                lock_refund_vout,
                TxTypes.XMR_SWAP_A_LOCK_REFUND,
                SwapTypes.XMR_SWAP,
            )

        # Watch outputs for chain A lock tx if txid is unknown (BCH)
        if bid.xmr_a_lock_tx and bid.xmr_a_lock_tx.txid is None:
            find_script: bytes = self.ci(coin_from).getScriptDest(
                xmr_swap.a_lock_tx_script
            )
            self.addWatchedScript(
                coin_from, bid.bid_id, find_script, TxTypes.XMR_SWAP_A_LOCK
            )

        was_received: bool = bid.was_sent if reverse_bid else bid.was_received
        swipe_tx = bid.txns.get(TxTypes.XMR_SWAP_A_LOCK_REFUND_SWIPE, None)
        if (
            was_received
            and swipe_tx is not None
            and TxTypes.MERCY not in bid.txns
            and TxTypes.XMR_SWAP_A_LOCK_REFUND_SPEND not in bid.txns
            and self.ci(coin_from).canSendMercyTx()
        ):
            # Watched outputs only exist in memory
            try:
                mercy_vouts = self.ci(coin_from).getMercyWatchVouts(swipe_tx.txid.hex())
            except Exception as e:
                self.log.warning(f"Could not find mercy prevouts to watch: {e}")
                mercy_vouts = []
            for mercy_vout in mercy_vouts:
                self.addWatchedOutput(
                    coin_from,
                    bid.bid_id,
                    swipe_tx.txid.hex(),
                    mercy_vout,
                    TxTypes.MERCY,
                    SwapTypes.XMR_SWAP,
                )

    def sendXmrBidTxnSigsFtoL(self, bid_id, cursor) -> None:
        # F -> L: Sending MSG3L
        self.log.debug(f"Signing adaptor-sig bid lock txns {self.logIDB(bid_id)}.")

        bid, xmr_swap = self.getXmrBidFromSession(cursor, bid_id)
        ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
        ensure(xmr_swap, f"Adaptor-sig swap not found: {self.log.id(bid_id)}.")

        offer, xmr_offer = self.getXmrOfferFromSession(cursor, bid.offer_id)
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
        ensure(xmr_offer, f"Adaptor-sig offer not found: {self.log.id(bid.offer_id)}.")

        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        coin_from = Coins(offer.coin_to if reverse_bid else offer.coin_from)
        coin_to = Coins(offer.coin_from if reverse_bid else offer.coin_to)
        ci_from = self.ci(coin_from)

        try:
            kaf = self.getPathKey(
                coin_from,
                coin_to,
                bid.created_at,
                xmr_swap.contract_count,
                KeyTypes.KAF,
            )

            prevout_amount = ci_from.getLockRefundTxSwapOutputValue(bid, xmr_swap)
            xmr_swap.af_lock_refund_spend_tx_esig = ci_from.signTxOtVES(
                kaf,
                xmr_swap.pkasl,
                xmr_swap.a_lock_refund_spend_tx,
                0,
                xmr_swap.a_lock_refund_tx_script,
                prevout_amount,
            )
            prevout_amount = ci_from.getLockTxSwapOutputValue(bid, xmr_swap)
            xmr_swap.af_lock_refund_tx_sig = ci_from.signTx(
                kaf,
                xmr_swap.a_lock_refund_tx,
                0,
                xmr_swap.a_lock_tx_script,
                prevout_amount,
            )

            xmr_swap_1.addLockRefundSigs(self, xmr_swap, ci_from)

            earnest_burn_txid: bytes = b""
            if bid.debug_ind == DebugTypes.DONT_SEND_EARNEST_BURN:
                self.log.debug(
                    f"Adaptor-sig bid {self.log.id(bid_id)}: Debug {bid.debug_ind} - Not sending the earnest burn."
                )
                self.logBidEvent(
                    bid_id,
                    EventLogTypes.DEBUG_TWEAK_APPLIED,
                    f"ind {bid.debug_ind}",
                    cursor,
                )
            elif xmr_swap.earnest_burn:
                try:
                    earnest_burn_txid = self.sendEarnestBurn(
                        bid, xmr_swap, offer, cursor
                    )
                except TemporaryError:
                    raise
                except Exception as e:
                    self.setBidError(bid, str(e), xmr_swap=xmr_swap, cursor=cursor)
                    self.deactivateBid(cursor, offer, bid)
                    return

            msg_buf = XmrBidLockTxSigsMessage(
                bid_msg_id=bid_id,
                af_lock_refund_spend_tx_esig=xmr_swap.af_lock_refund_spend_tx_esig,
                af_lock_refund_tx_sig=xmr_swap.af_lock_refund_tx_sig,
                earnest_burn_txid=earnest_burn_txid,
            )

            msg_bytes = msg_buf.to_bytes()
            payload_hex = (
                str.format("{:02x}", MessageTypes.XMR_BID_TXN_SIGS_FL) + msg_bytes.hex()
            )

            msg_valid: int = self.getActiveBidMsgValidTime()
            addr_send_from: str = offer.addr_from if reverse_bid else bid.bid_addr
            addr_send_to: str = bid.bid_addr if reverse_bid else offer.addr_from
            coin_a_lock_tx_sigs_l_msg_id = self.sendMessage(
                addr_send_from,
                addr_send_to,
                payload_hex,
                msg_valid,
                cursor,
                linked_type=Concepts.BID,
                linked_id=bid_id,
                message_nets=bid.message_nets,
                header_signed=self.headerSignedForPeers(offer, bid),
            )
            self.addMessageLink(
                Concepts.BID,
                bid_id,
                MessageTypes.XMR_BID_TXN_SIGS_FL,
                coin_a_lock_tx_sigs_l_msg_id,
                cursor=cursor,
            )
            self.log.info(
                f"Sent XMR_BID_TXN_SIGS_FL {self.logIDM(coin_a_lock_tx_sigs_l_msg_id)} for bid {self.log.id(bid_id)}."
            )

            if ci_from.watch_blocks_for_scripts() and self.isBchXmrSwap(offer):
                # BCH doesn't have segwit
                # Lock txid will change when signed.
                # TODO: BCH Watchonly: Remove when BCH watchonly works.
                a_lock_tx_id = None
            else:
                a_lock_tx_id = ci_from.getTxid(xmr_swap.a_lock_tx)
            a_lock_tx_vout = ci_from.getTxOutputPos(
                xmr_swap.a_lock_tx, xmr_swap.a_lock_tx_script
            )

            if a_lock_tx_id:
                self.log.debug(
                    f"Waiting for lock tx A {self.log.id(a_lock_tx_id)} to {ci_from.coin_name()} chain for bid {self.log.id(bid_id)}."
                )
            else:
                find_script: bytes = ci_from.getScriptDest(xmr_swap.a_lock_tx_script)
                self.log.debug(
                    "Waiting for lock tx A with script {} to {} chain for bid {}".format(
                        find_script.hex(), ci_from.coin_name(), self.log.id(bid_id)
                    )
                )

            if bid.xmr_a_lock_tx is None:
                bid.xmr_a_lock_tx = SwapTx(
                    bid_id=bid_id,
                    tx_type=TxTypes.XMR_SWAP_A_LOCK,
                    txid=a_lock_tx_id,
                    vout=a_lock_tx_vout,
                )
            bid.xmr_a_lock_tx.setState(TxStates.TX_NONE)

            bid.setState(BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_TX_SIGS)
            self.watchXmrSwap(bid, offer, xmr_swap, cursor)
            self.saveBidInSession(bid_id, bid, cursor, xmr_swap)
        except TemporaryError:
            # Only the earnest burn tx, reused on retry, is persisted before the send
            raise
        except Exception as e:  # noqa: F841
            if self.debug_logs:
                self.log.error(traceback.format_exc())
            self.setBidError(bid, str(e), cursor=cursor)

    def sendEarnestBurn(self, bid, xmr_swap, offer, cursor) -> bytes:
        ci_part = self.ci(Coins.PART)
        burn_tx = bid.txns.get(TxTypes.EARNEST_BURN)
        if burn_tx is None or burn_tx.state == TxStates.TX_NONE:
            ensure(
                bid.state == BidStates.BID_ACCEPTED,
                f"Not sending an earnest burn for a bid in state {strBidState(bid.state)}",
            )
            ensure(
                bid.expire_at > self.getTime(),
                "Bid expired before its earnest burn was sent",
            )
        if burn_tx is None:
            tx: bytes = ci_part.createEarnestBurnTx(
                offer.earnest_burn_amount,
                ci_part.getEarnestBurnScript(
                    earnest_burn.burnHash(bid.bid_id, xmr_swap.vkbvf)
                ),
                self.earnestBurnFeeRate(),
            )
            burn_tx = SwapTx(
                bid_id=bid.bid_id,
                tx_type=TxTypes.EARNEST_BURN,
                txid=ci_part.getTxid(tx),
                tx_data=tx,
            )
            burn_tx.setState(TxStates.TX_NONE)
            bid.txns[TxTypes.EARNEST_BURN] = burn_tx
            self.saveBidInSession(bid.bid_id, bid, cursor, xmr_swap)
            self.commitDB()
        ci_part.publishEarnestBurnTx(burn_tx.tx_data, offer.earnest_burn_amount)
        if burn_tx.state != TxStates.TX_SENT:
            burn_tx.setState(TxStates.TX_SENT)
            self.log.info(
                f"Sent earnest burn {self.logIDT(burn_tx.txid)} of {ci_part.format_amount(offer.earnest_burn_amount)} PART for bid {self.log.id(bid.bid_id)}."
            )
        return burn_tx.txid

    def sendXmrBidCoinALockTx(self, bid_id: bytes, cursor) -> None:
        # Offerer/Leader. Send coin A lock tx
        self.log.debug(
            f"Sending coin A lock tx for adaptor-sig bid {self.log.id(bid_id)}."
        )

        bid, xmr_swap = self.getXmrBidFromSession(cursor, bid_id)
        ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
        ensure(xmr_swap, f"Adaptor-sig swap not found: {self.log.id(bid_id)}.")

        if bid.state != BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_TX_SIGS:
            self.log.warning(
                f"Not sending coin A lock tx for adaptor-sig bid {self.log.id(bid_id)}, unexpected bid state: {strBidState(bid.state)}."
            )
            return
        if xmr_swap.earnest_burn:
            burn_tx = bid.txns.get(TxTypes.EARNEST_BURN)
            if burn_tx is None or burn_tx.state != TxStates.TX_CONFIRMED:
                self.log.warning(
                    f"Not sending coin A lock tx for adaptor-sig bid {self.log.id(bid_id)}, its earnest burn is not confirmed."
                )
                return

        offer, xmr_offer = self.getXmrOfferFromSession(cursor, bid.offer_id)
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
        ensure(xmr_offer, f"Adaptor-sig offer not found: {self.log.id(bid.offer_id)}.")

        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        coin_from = Coins(offer.coin_to if reverse_bid else offer.coin_from)
        coin_to = Coins(offer.coin_from if reverse_bid else offer.coin_to)
        ci_from = self.ci(coin_from)
        a_fee_rate: int = xmr_offer.b_fee_rate if reverse_bid else xmr_offer.a_fee_rate

        kal = self.getPathKey(
            coin_from, coin_to, bid.created_at, xmr_swap.contract_count, KeyTypes.KAL
        )

        # Prove leader can sign for kal, sent in MSG4F
        if bid.protocol_version >= PROTOCOL_VERSION_KEY_PROOFS:
            xmr_swap.kal_sig = ci_from.signKeyProof(
                kal, "proof key owned for swap", bid_id
            )
        else:
            xmr_swap.kal_sig = ci_from.signCompact(kal, "proof key owned for swap")

        # Create Script lock spend tx
        xmr_swap.a_lock_spend_tx = ci_from.createSCLockSpendTx(
            xmr_swap.a_lock_tx,
            xmr_swap.a_lock_tx_script,
            xmr_swap.dest_af,
            a_fee_rate,
            xmr_swap.vkbv,
            tx_lock_refund_bytes=xmr_swap.a_lock_refund_tx,
        )

        xmr_swap.a_lock_spend_tx_id = ci_from.getTxid(xmr_swap.a_lock_spend_tx)
        if bid.xmr_a_lock_tx:
            bid.xmr_a_lock_tx.spend_txid = xmr_swap.a_lock_spend_tx_id
        prevout_amount = ci_from.getLockTxSwapOutputValue(bid, xmr_swap)
        xmr_swap.al_lock_spend_tx_esig = ci_from.signTxOtVES(
            kal,
            xmr_swap.pkasf,
            xmr_swap.a_lock_spend_tx,
            0,
            xmr_swap.a_lock_tx_script,
            prevout_amount,
        )
        """
        # Double check a_lock_spend_tx is valid
        # Fails for part_blind
        ci_from.verifySCLockSpendTx(
            xmr_swap.a_lock_spend_tx,
            xmr_swap.a_lock_tx, xmr_swap.a_lock_tx_script,
            xmr_swap.dest_af, a_fee_rate, xmr_swap.vkbv)
        """

        lock_tx_sent: bool = False
        # publishalocktx
        if bid.xmr_a_lock_tx and bid.xmr_a_lock_tx.state:
            if bid.xmr_a_lock_tx.state >= TxStates.TX_SENT:
                self.log.warning(
                    f"Lock tx has already been sent {self.logIDT(bid.xmr_a_lock_tx.txid)}."
                )
                lock_tx_sent = True

        if lock_tx_sent is False:
            lock_tx_signed = ci_from.signTxWithWallet(xmr_swap.a_lock_tx)
            if not self.isBchXmrSwap(offer):
                # Double check txid hasn't changed, can happen if the prevouts are not segwit
                if ci_from.getTxid(lock_tx_signed) != xmr_swap.a_lock_tx_id:
                    self.log.debug(f"Before tx {xmr_swap.a_lock_tx.hex()}")
                    self.log.debug(f"After tx {lock_tx_signed.hex()}")
                    raise ValueError("Coin A lock tx txid changed after signing!")

            try:
                txid_hex = ci_from.publishTx(lock_tx_signed)
            except Exception as e:
                if not ci_from.isTxExistsError(str(e)):
                    raise
                txid_hex = ci_from.getTxid(lock_tx_signed).hex()

            if txid_hex != b2h(xmr_swap.a_lock_tx_id):
                if not self.isBchXmrSwap(offer):
                    raise ValueError("Coin A lock tx txid changed after sending!")

                self.log.info(
                    f"Recomputing {ci_from.coin_name()} refund transactions and txids after lock tx publish."
                )
                xmr_swap.a_lock_tx = lock_tx_signed
                xmr_swap.a_lock_tx_id = bytes.fromhex(txid_hex)

                tx = ci_from.loadTx(xmr_swap.a_lock_refund_tx)
                tx.vin[0].prevout.hash = b2i(xmr_swap.a_lock_tx_id)
                xmr_swap.a_lock_refund_tx = tx.serialize_without_witness()
                xmr_swap.a_lock_refund_tx_id = ci_from.getTxid(
                    xmr_swap.a_lock_refund_tx
                )

                tx = ci_from.loadTx(xmr_swap.a_lock_spend_tx)
                tx.vin[0].prevout.hash = b2i(xmr_swap.a_lock_tx_id)
                xmr_swap.a_lock_spend_tx = tx.serialize_without_witness()
                xmr_swap.a_lock_spend_tx_id = ci_from.getTxid(xmr_swap.a_lock_spend_tx)

                vout_pos = ci_from.getTxOutputPos(
                    xmr_swap.a_lock_tx, xmr_swap.a_lock_tx_script
                )
                if not bid.xmr_a_lock_tx:
                    bid.xmr_a_lock_tx = SwapTx(
                        bid_id=bid_id,
                        tx_type=TxTypes.XMR_SWAP_A_LOCK,
                        txid=xmr_swap.a_lock_tx_id,
                        vout=vout_pos,
                    )

                bid.xmr_a_lock_tx.txid = xmr_swap.a_lock_tx_id
                bid.xmr_a_lock_tx.tx_data = lock_tx_signed
                bid.xmr_a_lock_tx.spend_txid = xmr_swap.a_lock_spend_tx_id

            vout_pos = ci_from.getTxOutputPos(
                xmr_swap.a_lock_tx, xmr_swap.a_lock_tx_script
            )
            self.log.debug(
                f"Submitted lock tx {self.logIDT(txid_hex)} to {ci_from.coin_name()} chain for bid {self.log.id(bid_id)}.",
            )

            if bid.xmr_a_lock_tx is None:
                bid.xmr_a_lock_tx = SwapTx(
                    bid_id=bid_id,
                    tx_type=TxTypes.XMR_SWAP_A_LOCK,
                    txid=bytes.fromhex(txid_hex),
                    vout=vout_pos,
                )
            bid.xmr_a_lock_tx.setState(TxStates.TX_SENT)
            self.logBidEvent(bid.bid_id, EventLogTypes.LOCK_TX_A_PUBLISHED, "", cursor)

        bid.setState(BidStates.XMR_SWAP_HAVE_SCRIPT_COIN_SPEND_TX)
        self.watchXmrSwap(bid, offer, xmr_swap, cursor)

        delay = self.get_short_delay_event_seconds()
        self.log.info(
            f"Sending lock spend tx message for bid {self.log.id(bid_id)} in {delay} seconds."
        )
        self.createActionInSession(
            delay, ActionTypes.SEND_XMR_SWAP_LOCK_SPEND_MSG, bid_id, cursor
        )

        self.saveBidInSession(bid_id, bid, cursor, xmr_swap)

    def setBidBLockTx(self, bid, xmr_swap, b_lock_tx_id: bytes, cursor, vout=None):
        bid.xmr_b_lock_tx = SwapTx(
            bid_id=bid.bid_id,
            tx_type=TxTypes.XMR_SWAP_B_LOCK,
            txid=b_lock_tx_id,
            vout=vout,
        )
        bid.xmr_b_lock_tx.setState(TxStates.TX_SENT)
        xmr_swap.b_lock_tx_id = b_lock_tx_id
        self.logBidEvent(bid.bid_id, EventLogTypes.LOCK_TX_B_PUBLISHED, "", cursor)
        self.clearStringKV(f"b_lock_tx:{bid.bid_id.hex()}", cursor)

    def recordSignedBLockTx(self, b_lock_tx: bytes, vout, bid_ids, cursor) -> None:
        # A retry must publish these bytes again, new inputs would pay the locks twice
        record = json.dumps(
            {"tx": b_lock_tx.hex(), "vout": vout, "bids": [b.hex() for b in bid_ids]}
        )
        for bid_id in bid_ids:
            self.setStringKV(f"b_lock_tx:{bid_id.hex()}", record, cursor)
        self.commitDB()

    def coinALockConfirmed(self, bid, xmr_swap, ci_from) -> bool:
        lock_tx_chain_info, _ = self.getCoinALockChainInfo(bid, xmr_swap, ci_from)
        return (
            lock_tx_chain_info is not None
            and lock_tx_chain_info["depth"] >= ci_from.blocks_confirmed
        )

    def recordedBLockTxTooLate(
        self, recorded, reverse_bid: bool, lock_margin: int, cursor
    ) -> bool:
        # The tx pays every bid it lists, so it is too late once one of them is
        for recorded_id in recorded["bids"]:
            leg, _ = self.getXmrBidFromSession(cursor, bytes.fromhex(recorded_id))
            # A bid that left the state can no more use the lock than one past its margin
            if leg is None or leg.state != BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED:
                return True
            leg_offer, _ = self.getXmrOfferFromSession(cursor, leg.offer_id)
            leg_remaining = self.getLegLockRemaining(
                leg, leg_offer, reverse_bid, cursor
            )
            if leg_remaining is not None and leg_remaining < lock_margin:
                return True
        return False

    def relockRecordedBLockTx(self, ci_to, bid_id: bytes, cursor) -> None:
        recorded = self.getStringKV(f"b_lock_tx:{bid_id.hex()}", cursor)
        if recorded is None:
            return
        # The wallet's locks on its inputs don't outlast a daemon restart
        try:
            ci_to.lockPrefundedTxInputs(
                bytes.fromhex(json.loads(recorded)["tx"]), bid_id, cursor
            )
        except Exception as e:
            self.log.warning(
                f"Locking the inputs of the recorded coin B lock tx for bid {self.log.id(bid_id)} failed: {e}"
            )

    def dropRecordedBLockTx(self, ci_to, bid_id: bytes, cursor) -> None:
        recorded = self.getStringKV(f"b_lock_tx:{bid_id.hex()}", cursor)
        if recorded is None:
            return
        recorded = json.loads(recorded)
        # Every bid the tx pays holds the record, none may publish it once its inputs are unlocked
        for recorded_id in recorded["bids"]:
            self.clearStringKV(f"b_lock_tx:{recorded_id}", cursor)
        try:
            ci_to.unlockInputs(bytes.fromhex(recorded["tx"]), cursor)
        except Exception as e:
            self.log.warning(
                f"Unlocking the inputs of the dropped coin B lock tx for bid {self.log.id(bid_id)} failed: {e}"
            )

    def sendXmrBidCoinBLockTx(self, bid_id: bytes, cursor) -> None:
        # Follower sending coin B lock tx
        self.log.debug(
            f"Sending coin B lock tx for adaptor-sig bid {self.log.id(bid_id)}."
        )

        bid, xmr_swap = self.getXmrBidFromSession(cursor, bid_id)
        ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
        ensure(xmr_swap, f"Adaptor-sig swap not found: {self.log.id(bid_id)}.")

        offer, xmr_offer = self.getXmrOfferFromSession(cursor, bid.offer_id)
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
        ensure(xmr_offer, f"Adaptor-sig offer not found: {self.log.id(bid.offer_id)}.")

        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        ci_to = self.ci(offer.coin_from if reverse_bid else offer.coin_to)
        b_fee_rate: int = xmr_offer.a_fee_rate if reverse_bid else xmr_offer.b_fee_rate
        was_sent: bool = bid.was_received if reverse_bid else bid.was_sent

        if bid.state != BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED:
            self.log.warning(
                f"Not sending coin B lock tx for adaptor-sig bid {self.log.id(bid_id)} in state {BidStates(bid.state).name}."
            )
            return

        # Recorded before its first publish, which may have reached the daemon
        recorded = self.getStringKV(f"b_lock_tx:{bid_id.hex()}", cursor)
        if recorded is not None:
            recorded = json.loads(recorded)
        lock_margin: int = self.getBLockMinMargin(ci_to)
        lock_remaining = self.getLegLockRemaining(bid, offer, reverse_bid, cursor)
        too_late: bool = lock_remaining is not None and lock_remaining < lock_margin
        track_only: bool = False
        if recorded is not None and self.recordedBLockTxTooLate(
            recorded, reverse_bid, lock_margin, cursor
        ):
            # Too late to publish it, it only counts if it reached the node in time
            if ci_to.isWalletTransaction(bytes.fromhex(recorded["tx"])):
                track_only = True
            else:
                self.dropRecordedBLockTx(ci_to, bid_id, cursor)
                recorded = None
        if too_late and recorded is None:
            # The leader won't release, so the lock could only be recovered
            if (
                self.countBidEvents(
                    bid, EventLogTypes.LOCK_TX_B_ABANDONED_LOCK_CLOSE, cursor
                )
                < 1
            ):
                self.log.error(
                    f"Not sending coin B lock tx for adaptor-sig bid {self.log.id(bid_id)}, "
                    f"refund timelock too close: {lock_remaining} < {lock_margin}."
                )
                self.logBidEvent(
                    bid.bid_id,
                    EventLogTypes.LOCK_TX_B_ABANDONED_LOCK_CLOSE,
                    "",
                    cursor,
                )
            return

        if self.findTxB(ci_to, xmr_swap, bid, cursor, was_sent)[0] is True:
            self.clearStringKV(f"b_lock_tx:{bid_id.hex()}", cursor)
            self.saveBidInSession(bid_id, bid, cursor, xmr_swap, save_in_progress=offer)
            return

        if bid.xmr_b_lock_tx:
            self.log.warning(
                f"Coin B lock tx {self.log.id(bid.xmr_b_lock_tx.txid)} exists for adaptor-sig bid {self.log.id(bid_id)}."
            )
            return

        # Sending lock tx B can't be undone, and lock tx A may have left the chain since it was last checked
        ci_from = self.ci(offer.coin_to if reverse_bid else offer.coin_from)
        if not track_only and not self.coinALockConfirmed(bid, xmr_swap, ci_from):
            raise TemporaryError(
                f"Lock tx A for bid {self.log.id(bid_id)} is not confirmed deeply enough to send lock tx B."
            )

        if recorded is None and bid.debug_ind == DebugTypes.BID_STOP_AFTER_COIN_A_LOCK:
            self.log.debug(
                f"Adaptor-sig bid {self.log.id(bid_id)}: Stalling bid for testing: {bid.debug_ind}."
            )
            bid.setState(BidStates.BID_STALLED_FOR_TEST)
            self.logBidEvent(
                bid.bid_id,
                EventLogTypes.DEBUG_TWEAK_APPLIED,
                f"ind {bid.debug_ind}",
                cursor,
            )
            self.saveBidInSession(bid_id, bid, cursor, xmr_swap, save_in_progress=offer)
            return

        if recorded is None and self.haveDebugInd(
            bid_id, DebugTypes.DONT_SEND_COIN_B_LOCK
        ):
            raise TemporaryError(
                f"Debug mode: Not sending lock b tx for bid {self.log.id(bid_id)}."
            )

        unlock_time: int = 0
        if recorded is None and bid.debug_ind in (
            DebugTypes.CREATE_INVALID_COIN_B_LOCK,
            DebugTypes.B_LOCK_TX_MISSED_SEND,
        ):
            bid.amount_to -= int(bid.amount_to * 0.1)
            self.log.debug(
                f"Adaptor-sig bid {self.log.id(bid_id)}: Debug {bid.debug_ind} - Reducing lock b txn amount by 10% to {ci_to.format_amount(bid.amount_to)}.",
            )
            self.logBidEvent(
                bid.bid_id,
                EventLogTypes.DEBUG_TWEAK_APPLIED,
                f"ind {bid.debug_ind}",
                cursor,
            )
        if bid.debug_ind == DebugTypes.SEND_LOCKED_XMR:
            unlock_time = 10000
            self.log.debug(
                f"Adaptor-sig bid {self.log.id(bid_id)}: Debug {bid.debug_ind} - Sending locked XMR."
            )
            self.logBidEvent(
                bid.bid_id,
                EventLogTypes.DEBUG_TWEAK_APPLIED,
                f"ind {bid.debug_ind}",
                cursor,
            )

        prefunded_tx = (
            None
            if recorded is not None
            else self.getPreFundedTx(
                Concepts.BID,
                bid.bid_id,
                TxTypes.PTX_PRE_FUNDED,
                cursor=cursor,
            )
        )

        batch = []
        if (
            recorded is None
            and bid.plan_id
            and prefunded_tx is None
            and hasattr(ci_to, "publishBLockTxs")
        ):
            ready_timeout = self.getPlanReadyTimeout(bid.plan_id, cursor)

            plan = plan_batch_decision(
                self.getPlanLegs(bid.plan_id, cursor),
                bid_id,
                cap=ci_to.max_batched_lock_outputs(),
                now=self.getTime(),
                ready_timeout=ready_timeout,
                confirm_timeout=self.getPlanConfirmTimeout(ci_from, ready_timeout),
                lock_margin=max(
                    self._sc_lock_release_min_margin, self._sc_lock_spend_min_margin
                ),
            )
            for leg in plan.drop:
                leg_bid, _ = self.getXmrBidFromSession(cursor, leg.bid_id)
                # The persisted seen flag can lag the lock landing.
                if leg_bid is None or self.coinALockSeen(leg_bid, cursor):
                    continue
                self.log.info(
                    f"Abandoning plan leg {self.log.id(leg.bid_id)}, coin A lock unseen while a ready leg waited {ready_timeout} seconds."
                )
                self.deactivateBidForReason(
                    leg.bid_id, BidStates.BID_ABANDONED, cursor=cursor
                )
            if plan.wait:
                delay = self.get_delay_event_seconds()
                self.log.info(
                    f"Holding the coin B lock for bid {self.log.id(bid_id)}, the rest of its cohort is not locked yet."
                )
                self.createActionInSession(
                    delay, ActionTypes.SEND_XMR_SWAP_LOCK_TX_B, bid_id, cursor
                )
                return
            batch = plan.batch

        leg_swaps = []
        for leg in batch:
            if (
                leg.lock_remaining_seconds is not None
                and leg.lock_remaining_seconds < lock_margin
            ):
                continue
            if (
                self.queryOne(
                    PrefundedTx,
                    cursor,
                    {
                        "linked_type": Concepts.BID,
                        "linked_id": leg.bid_id,
                        "tx_type": TxTypes.PTX_PRE_FUNDED,
                        "used_by": None,
                    },
                )
                is not None
            ):
                continue
            if not self.coinALockConfirmed(leg, leg.xmr_swap, ci_from):
                continue
            leg_offer, _ = self.getXmrOfferFromSession(cursor, leg.offer_id)
            leg_sent: bool = leg.was_received if reverse_bid else leg.was_sent
            # A leg whose lock is already on chain must not be paid a second time.
            if self.findTxB(ci_to, leg.xmr_swap, leg, cursor, leg_sent)[0] is True:
                self.saveBidInSession(
                    leg.bid_id, leg, cursor, leg.xmr_swap, save_in_progress=leg_offer
                )
                continue
            leg_swaps.append((leg, leg.xmr_swap, leg_offer))
        if recorded is not None:
            for recorded_id in recorded["bids"]:
                if recorded_id == bid_id.hex():
                    continue
                leg, leg_swap = self.getXmrBidFromSession(
                    cursor, bytes.fromhex(recorded_id)
                )
                if leg is None or leg.xmr_b_lock_tx:
                    continue
                if not track_only and not self.coinALockConfirmed(
                    leg, leg_swap, ci_from
                ):
                    raise TemporaryError(
                        f"Lock tx A for bid {self.log.id(leg.bid_id)} is not confirmed deeply enough to send lock tx B."
                    )
                leg_offer, _ = self.getXmrOfferFromSession(cursor, leg.offer_id)
                leg_swaps.append((leg, leg_swap, leg_offer))

        try:
            b_lock_vout = None
            covered = None
            b_lock_tx = None
            held = self.heldLockPrevouts(
                [(bid, offer)] + [(leg, leg_offer) for leg, _, leg_offer in leg_swaps],
                cursor,
            )
            held_kwargs: dict = {"prevouts": held} if held else {}
            if recorded is not None:
                b_lock_tx = bytes.fromhex(recorded["tx"])
                b_lock_vout = recorded["vout"]
            elif prefunded_tx:
                self.log.info("Using pre-funded tx")
                pi = self.pi(offer.swap_type)
                b_lock_tx = pi.promoteMockPTx(
                    ci_to,
                    prefunded_tx,
                    xmr_swap.vkbv,
                    xmr_swap.pkbs,
                )
                b_lock_tx = ci_to.signTxWithWallet(b_lock_tx)
            elif leg_swaps:
                locks = [(xmr_swap.vkbv, xmr_swap.pkbs, bid.amount_to)] + [
                    (leg_swap.vkbv, leg_swap.pkbs, leg.amount_to)
                    for leg, leg_swap, _ in leg_swaps
                ]
                b_lock_tx = ci_to.fundBLockTxs(
                    locks, b_fee_rate, bid_id=bid_id, cursor=cursor, **held_kwargs
                )
                if b_lock_tx is None:
                    b_lock_tx_id, covered = ci_to.publishBLockTxs(
                        locks, b_fee_rate, unlock_time=unlock_time, **held_kwargs
                    )
            elif (
                funded := ci_to.fundBLockTx(
                    xmr_swap.pkbs,
                    bid.amount_to,
                    b_fee_rate,
                    bid_id=bid_id,
                    cursor=cursor,
                    **held_kwargs,
                )
            ) is not None:
                b_lock_tx, b_lock_vout = funded
            else:
                b_lock_tx_id, b_lock_vout = ci_to.publishBLockTx(
                    xmr_swap.vkbv,
                    xmr_swap.pkbs,
                    bid.amount_to,
                    b_fee_rate,
                    unlock_time=unlock_time,
                    **held_kwargs,
                )
            if b_lock_tx is not None:
                if recorded is None:
                    self.recordSignedBLockTx(
                        b_lock_tx,
                        b_lock_vout,
                        [bid_id] + [leg.bid_id for leg, _, _ in leg_swaps],
                        cursor,
                    )
                if track_only:
                    b_lock_tx_id = ci_to.getTxid(b_lock_tx)
                else:
                    try:
                        published = ci_to.publishTx(b_lock_tx)
                    except Exception as e:
                        if not ci_to.isTxExistsError(str(e)):
                            raise
                        published = ci_to.getTxid(b_lock_tx).hex()
                    if published is None:
                        # No answer isn't a refusal, the tx may be out
                        raise TemporaryError(
                            f"No answer publishing the coin B lock tx for bid {self.log.id(bid_id)}."
                        )
                    b_lock_tx_id = bytes.fromhex(published)
            if recorded is None and bid.debug_ind == DebugTypes.B_LOCK_TX_MISSED_SEND:
                self.log.debug(
                    f"Adaptor-sig bid {self.log.id(bid_id)}: Debug {bid.debug_ind} - Losing XMR lock tx {self.log.id(b_lock_tx_id)}."
                )
                self.logBidEvent(
                    bid.bid_id,
                    EventLogTypes.DEBUG_TWEAK_APPLIED,
                    f"ind {bid.debug_ind}",
                    cursor,
                )
                raise TemporaryError("Fail for debug event")
        except Exception as ex:
            if self.debug_logs:
                self.log.error(traceback.format_exc())
            error_msg = (
                f"publishBLockTx failed for bid {self.log.id(bid_id)} with error {ex}"
            )
            self.log.error(error_msg)

            if ci_to.is_transient_error(ex) or self.is_transient_error(ex):
                delay = self.get_delay_retry_seconds()
                self.log.info(
                    f"Retrying sending adaptor-sig swap chain B lock tx for bid {self.log.id(bid_id)} in {delay} seconds."
                )
                self.createActionInSession(
                    delay, ActionTypes.SEND_XMR_SWAP_LOCK_TX_B, bid_id, cursor
                )
            else:
                self.dropRecordedBLockTx(ci_to, bid_id, cursor)
                self.setBidError(
                    bid,
                    "publishBLockTx failed: " + str(ex),
                    save_bid=False,
                    cursor=cursor,
                )
                self.saveBidInSession(
                    bid_id, bid, cursor, xmr_swap, save_in_progress=offer
                )

            self.logBidEvent(
                bid.bid_id, EventLogTypes.FAILED_TX_B_LOCK_PUBLISH, str(ex), cursor
            )
            return

        self.log.debug(
            f"Submitted lock txn {self.logIDT(b_lock_tx_id)} to {ci_to.coin_name()} chain for bid {self.log.id(bid_id)}."
        )
        # An unrecorded lock is re-queued by checkXmrBidState.
        if covered is None:
            stamp_bid: bool = True
            stamp_legs = leg_swaps
        else:
            stamp_bid = 0 in covered
            stamp_legs = [
                leg_swap
                for n, leg_swap in enumerate(leg_swaps, start=1)
                if n in covered
            ]
            if not stamp_bid or len(stamp_legs) < len(leg_swaps):
                self.log.warning(
                    f"Lock tx {self.log.id(b_lock_tx_id)} pays {len(covered)} of {len(leg_swaps) + 1} planned locks for bid {self.log.id(bid_id)}, the rest will lock separately."
                )

        for leg, leg_swap, leg_offer in stamp_legs:
            # The in-progress copy must be replaced or the leg re-queues its lock.
            self.setBidBLockTx(leg, leg_swap, b_lock_tx_id, cursor)
            self.saveBidInSession(
                leg.bid_id, leg, cursor, leg_swap, save_in_progress=leg_offer
            )

        if not stamp_bid:
            delay = self.get_delay_retry_seconds()
            self.log.info(
                f"Retrying the coin B lock for bid {self.log.id(bid_id)} in {delay} seconds, the in-flight tx does not pay it."
            )
            self.createActionInSession(
                delay, ActionTypes.SEND_XMR_SWAP_LOCK_TX_B, bid_id, cursor
            )
            return

        self.setBidBLockTx(bid, xmr_swap, b_lock_tx_id, cursor, vout=b_lock_vout)
        if bid.debug_ind == DebugTypes.BID_STOP_AFTER_COIN_B_LOCK:
            self.log.debug(
                f"Adaptor-sig bid {self.log.id(bid_id)}: Stalling bid for testing: {bid.debug_ind}."
            )
            bid.setState(BidStates.BID_STALLED_FOR_TEST)
            self.logBidEvent(
                bid.bid_id,
                EventLogTypes.DEBUG_TWEAK_APPLIED,
                f"ind {bid.debug_ind}",
                cursor,
            )
        self.saveBidInSession(bid_id, bid, cursor, xmr_swap, save_in_progress=offer)

    def sendXmrBidLockRelease(self, bid_id: bytes, cursor) -> None:
        # Leader sending lock tx a release secret (MSG5F)
        self.log.debug(f"Sending bid secret for adaptor-sig bid {self.log.id(bid_id)}.")

        bid, xmr_swap = self.getXmrBidFromSession(cursor, bid_id)
        ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
        ensure(xmr_swap, f"Adaptor-sig swap not found: {self.log.id(bid_id)}.")

        offer, xmr_offer = self.getXmrOfferFromSession(cursor, bid.offer_id)
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
        ensure(xmr_offer, f"Adaptor-sig offer not found: {self.log.id(bid.offer_id)}.")

        if TxTypes.XMR_SWAP_A_LOCK_REFUND in bid.txns:
            self.log.warning(
                f"Not releasing the lock tx secret for bid {self.log.id(bid_id)}: Chain A lock refund tx already exists."
            )
            self.logBidEvent(
                bid.bid_id,
                EventLogTypes.LOCK_RELEASE_ABANDONED_LOCK_CLOSE,
                "Chain A lock refund tx already exists",
                cursor,
            )
            return

        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)

        # Block count locks are regtest only and have no comparable margin
        if offer.lock_type == TxLockTypes.SEQUENCE_LOCK_TIME:
            ci_from = self.ci(Coins(offer.coin_to if reverse_bid else offer.coin_from))
            lock_remaining = self.coinALockRemaining(
                ci_from, offer, xmr_offer.lock_time_1, bid.xmr_a_lock_tx
            )
            if lock_remaining is None:
                raise TemporaryError(
                    f"Can't determine the coin a lock refund timelock for bid {self.log.id(bid_id)}."
                )
            if lock_remaining < self._sc_lock_release_min_margin:
                # Releasing now would let the lock spend and refund txs be broadcast together
                self.log.error(
                    f"Not releasing the lock tx secret for bid {self.log.id(bid_id)}, "
                    f"refund timelock too close: {lock_remaining} < {self._sc_lock_release_min_margin}."
                )
                self.logBidEvent(
                    bid.bid_id,
                    EventLogTypes.LOCK_RELEASE_ABANDONED_LOCK_CLOSE,
                    "",
                    cursor,
                )
                return

        if not reverse_bid and self.holdLateCompletion(
            offer, bid, ActionTypes.SEND_XMR_LOCK_RELEASE, cursor
        ):
            return

        # The release can't be undone, and lock tx B may have left the chain since it was last checked
        ci_to = self.ci(Coins(offer.coin_from if reverse_bid else offer.coin_to))
        was_sent: bool = bid.was_received if reverse_bid else bid.was_sent
        self.findTxB(ci_to, xmr_swap, bid, cursor, was_sent)
        if (
            bid.xmr_b_lock_tx is None
            or not bid.xmr_b_lock_tx.chain_height
            or ci_to.getChainHeight() - bid.xmr_b_lock_tx.chain_height
            < ci_to.blocks_confirmed
        ):
            raise TemporaryError(
                f"Lock tx B for bid {self.log.id(bid_id)} is not confirmed deeply enough to release the lock tx secret."
            )

        msg_buf = XmrBidLockReleaseMessage(
            bid_msg_id=bid_id, al_lock_spend_tx_esig=xmr_swap.al_lock_spend_tx_esig
        )

        msg_bytes = msg_buf.to_bytes()
        payload_hex = (
            str.format("{:02x}", MessageTypes.XMR_BID_LOCK_RELEASE_LF) + msg_bytes.hex()
        )

        addr_send_from: str = bid.bid_addr if reverse_bid else offer.addr_from
        addr_send_to: str = offer.addr_from if reverse_bid else bid.bid_addr
        msg_valid: int = self.getActiveBidMsgValidTime()
        coin_a_lock_release_msg_id = self.sendMessage(
            addr_send_from,
            addr_send_to,
            payload_hex,
            msg_valid,
            cursor,
            linked_type=Concepts.BID,
            linked_id=bid_id,
            message_nets=bid.message_nets,
            header_signed=self.headerSignedForPeers(offer, bid),
        )
        self.addMessageLink(
            Concepts.BID,
            bid_id,
            MessageTypes.XMR_BID_LOCK_RELEASE_LF,
            coin_a_lock_release_msg_id,
            cursor=cursor,
        )

        bid.setState(BidStates.XMR_SWAP_LOCK_RELEASED)
        self.saveBidInSession(bid_id, bid, cursor, xmr_swap, save_in_progress=offer)

    def redeemXmrBidCoinALockTx(self, bid_id: bytes, cursor) -> None:
        # Follower redeeming A lock tx
        self.log.debug(
            f"Redeeming coin A lock tx for adaptor-sig bid {self.log.id(bid_id)}."
        )

        bid, xmr_swap = self.getXmrBidFromSession(cursor, bid_id)
        ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
        ensure(xmr_swap, f"Adaptor-sig swap not found: {self.log.id(bid_id)}.")

        offer, xmr_offer = self.getXmrOfferFromSession(cursor, bid.offer_id)
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
        ensure(xmr_offer, f"Adaptor-sig offer not found: {self.log.id(bid.offer_id)}.")

        if TxTypes.XMR_SWAP_A_LOCK_REFUND in bid.txns:
            self.log.warning(
                f"Not redeeming coin A lock tx for bid {self.log.id(bid_id)}: Chain A lock refund tx already exists."
            )
            return

        # Check if already redeemed
        if bid.xmr_a_lock_spend_tx and bid.xmr_a_lock_spend_tx.txid:
            self.log.debug(
                f"Coin A lock tx already redeemed for bid {self.log.id(bid_id)}, "
                f"txid: {bid.xmr_a_lock_spend_tx.txid.hex()}"
            )
            return

        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        coin_from = Coins(offer.coin_to if reverse_bid else offer.coin_from)
        coin_to = Coins(offer.coin_from if reverse_bid else offer.coin_to)
        ci_from = self.ci(coin_from)
        ci_to = self.ci(coin_to)

        # Block count locks are regtest only and have no comparable margin
        if offer.lock_type == TxLockTypes.SEQUENCE_LOCK_TIME:
            lock_remaining = self.coinALockRemaining(
                ci_from, offer, xmr_offer.lock_time_1, bid.xmr_a_lock_tx
            )
            if lock_remaining is None:
                raise TemporaryError(
                    f"Can't determine the coin a lock refund timelock for bid {self.log.id(bid_id)}."
                )
            if lock_remaining < self._sc_lock_spend_min_margin:
                # Publishing now would reveal the coin b keyshare with too little time to confirm
                self.log.error(
                    f"Not publishing the lock spend tx for bid {self.log.id(bid_id)}, "
                    f"refund timelock too close: {lock_remaining} < {self._sc_lock_spend_min_margin}."
                )
                self.logBidEvent(
                    bid.bid_id,
                    EventLogTypes.LOCK_SPEND_ABANDONED_LOCK_CLOSE,
                    "",
                    cursor,
                )
                return

        if reverse_bid and self.holdLateCompletion(
            offer, bid, ActionTypes.REDEEM_XMR_SWAP_LOCK_TX_A, cursor
        ):
            return

        for_ed25519: bool = True if ci_to.curve_type() == Curves.ed25519 else False
        kbsf = self.getPathKey(
            coin_from,
            coin_to,
            bid.created_at,
            xmr_swap.contract_count,
            KeyTypes.KBSF,
            for_ed25519,
        )
        kaf = self.getPathKey(
            coin_from, coin_to, bid.created_at, xmr_swap.contract_count, KeyTypes.KAF
        )

        if not self.isBchXmrSwap(offer):
            # segwit coins sign the transaction
            al_lock_spend_sig = ci_from.decryptOtVES(
                kbsf, xmr_swap.al_lock_spend_tx_esig
            )
            prevout_amount = ci_from.getLockTxSwapOutputValue(bid, xmr_swap)
            v = ci_from.verifyTxSig(
                xmr_swap.a_lock_spend_tx,
                al_lock_spend_sig,
                xmr_swap.pkal,
                0,
                xmr_swap.a_lock_tx_script,
                prevout_amount,
            )
            ensure(v, "Invalid coin A lock tx spend tx leader sig")

            af_lock_spend_sig = ci_from.signTx(
                kaf,
                xmr_swap.a_lock_spend_tx,
                0,
                xmr_swap.a_lock_tx_script,
                prevout_amount,
            )
            v = ci_from.verifyTxSig(
                xmr_swap.a_lock_spend_tx,
                af_lock_spend_sig,
                xmr_swap.pkaf,
                0,
                xmr_swap.a_lock_tx_script,
                prevout_amount,
            )
            ensure(v, "Invalid coin A lock tx spend tx follower sig")

            witness_stack = []
            if coin_from not in (Coins.DCR,):
                witness_stack += [
                    b"",
                ]
            witness_stack += [
                al_lock_spend_sig,
                af_lock_spend_sig,
                xmr_swap.a_lock_tx_script,
            ]

            xmr_swap.a_lock_spend_tx = ci_from.setTxSignature(
                xmr_swap.a_lock_spend_tx, witness_stack
            )
        else:
            # bch signs the output pkh
            tx = ci_from.loadTx(xmr_swap.a_lock_spend_tx)
            out1 = tx.vout[0].scriptPubKey
            out1_sig = ci_from.decryptOtVES(kbsf, xmr_swap.al_lock_spend_tx_esig)
            v = ci_from.verifyDataSig(out1, out1_sig, xmr_swap.pkal)
            ensure(v, "Invalid signature for lock spend txn")

            # update prevout after tx was signed
            tx.vin[0].prevout.hash = b2i(xmr_swap.a_lock_tx_id)
            tx.vin[0].scriptSig = ci_from.getScriptScriptSig(
                xmr_swap.a_lock_tx_script, out1_sig
            )
            xmr_swap.a_lock_spend_tx = tx.serialize_without_witness()
            xmr_swap.a_lock_spend_tx_id = ci_from.getTxid(xmr_swap.a_lock_spend_tx)

        txid = ci_from.getTxid(xmr_swap.a_lock_spend_tx)
        if bid.xmr_a_lock_spend_tx is None:
            bid.xmr_a_lock_spend_tx = SwapTx(
                bid_id=bid_id,
                tx_type=TxTypes.XMR_SWAP_A_LOCK_SPEND,
                txid=txid,
            )
            bid.xmr_a_lock_spend_tx.setState(TxStates.TX_NONE)
        else:
            self.log.warning(
                f"Chain A lock TX {self.log.id(bid.xmr_a_lock_spend_tx.txid)} already exists for bid {self.log.id(bid_id)}."
            )

        self.saveBidInSession(bid_id, bid, cursor, xmr_swap, save_in_progress=offer)
        self.sendRedeemTxn(
            ci_from, bid, TxTypes.XMR_SWAP_A_LOCK_SPEND, xmr_swap.a_lock_spend_tx
        )
        self.log.debug(
            f"Submitted lock spend txn {self.logIDT(txid)} to {ci_from.coin_name()} chain for bid {self.log.id(bid_id)}."
        )
        self.logBidEvent(
            bid.bid_id, EventLogTypes.LOCK_TX_A_SPEND_TX_PUBLISHED, "", cursor
        )

    def setBLockSpendHeight(
        self, bid, spend_tx, spend_action, height: int | None, cursor
    ) -> None:
        if height is None:
            return
        first_seen: bool = spend_tx.chain_height is None
        spend_tx.chain_height = height
        self.add(spend_tx, cursor, upsert=True)
        if first_seen and spend_action == ActionTypes.REDEEM_XMR_SWAP_LOCK_TX_B:
            self.logBidEvent(
                bid.bid_id, EventLogTypes.LOCK_TX_B_SPEND_TX_SEEN, "", cursor
            )

    def isBLockSpendConfirmed(self, ci_to, bid, spend_action, cursor) -> bool:
        spend_txid: bytes = bid.xmr_b_lock_tx.spend_txid
        spend_tx = bid.getTxnByTxid(spend_txid)
        if ci_to.coin_type() not in self.xmr_based_coins:
            found = ci_to.findConfirmedTxnByHash(spend_txid.hex())
            if found is None:
                return False
            height = found.get("height")
            if height and spend_tx is None:
                tx_type = (
                    TxTypes.XMR_SWAP_B_LOCK_REFUND
                    if spend_action == ActionTypes.RECOVER_XMR_SWAP_LOCK_TX_B
                    else TxTypes.XMR_SWAP_B_LOCK_SPEND
                )
                if tx_type not in bid.txns:
                    spend_tx = SwapTx(
                        bid_id=bid.bid_id, tx_type=tx_type, txid=spend_txid
                    )
                    bid.txns[tx_type] = spend_tx
            if height and spend_tx is not None:
                self.setBLockSpendHeight(bid, spend_tx, spend_action, height, cursor)
            return True
        depth, height = ci_to.getTxDepthAndHeight(spend_txid)
        if depth and spend_tx is not None and spend_tx.chain_height is None:
            self.setBLockSpendHeight(bid, spend_tx, spend_action, height, cursor)
        # Restricted nodes hide txs still in the Dandelion++ stem phase
        if (
            depth is None
            and int(time.time()) - bid.xmr_b_lock_tx.state_time > 60
            and self.countQueuedActions(cursor, bid.bid_id, spend_action) < 1
        ):
            self.log.warning(
                f"Coin B lock spend tx {self.logIDT(spend_txid)} for bid {self.log.id(bid.bid_id)} not found by the {ci_to.coin_name()} daemon, resending."
            )
            self.logBidEvent(
                bid.bid_id, EventLogTypes.LOCK_TX_B_SPEND_TX_MISSING, "", cursor
            )
            self.createActionInSession(
                self.get_delay_retry_seconds(), spend_action, bid.bid_id, cursor
            )
            self.commitDB()
        return depth is not None and depth >= ci_to.blocks_confirmed

    def sendBLockSpendTx(
        self, ci_to, bid, tx_type, cursor, *args, **kwargs
    ) -> tuple[bytes, bool]:
        if ci_to.coin_type() not in self.xmr_based_coins:
            return ci_to.spendBLockTx(*args, **kwargs), True
        spend_tx = bid.txns.get(tx_type)
        if spend_tx is None:
            txid, tx = ci_to.createBLockSpendTx(*args, **kwargs)
            if tx is None:
                return txid, False
            spend_tx = SwapTx(bid_id=bid.bid_id, tx_type=tx_type, txid=txid, tx_data=tx)
            bid.txns[tx_type] = spend_tx
            self.add(spend_tx, cursor, upsert=True)
            self.commitDB()
        if ci_to.getTxDepth(spend_tx.txid) is not None:
            return spend_tx.txid, False
        try:
            ci_to.publishTx(spend_tx.tx_data)
        except Exception as e:
            if (
                ci_to.is_transient_error(e)
                or self.is_transient_error(e)
                or ci_to.isTxDoubleSpendError(str(e))
            ):
                raise
            # Built with do_not_relay, so its outputs are still unspent in the wallet
            del bid.txns[tx_type]
            cursor.execute(
                "DELETE FROM transactions WHERE bid_id = :bid_id AND tx_type = :tx_type",
                {"bid_id": bid.bid_id, "tx_type": int(tx_type)},
            )
            self.commitDB()
            raise TemporaryError(
                f"{ci_to.coin_name()} daemon rejected the coin B lock spend tx, rebuilding it: {e}"
            )
        return spend_tx.txid, True

    def redeemXmrBidCoinBLockTx(self, bid_id: bytes, cursor) -> None:
        # Leader redeeming B lock tx
        self.log.debug(
            f"Redeeming coin B lock tx for adaptor-sig bid {self.log.id(bid_id)}."
        )

        bid, xmr_swap = self.getXmrBidFromSession(cursor, bid_id)
        ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
        ensure(xmr_swap, f"Adaptor-sig swap not found: {self.log.id(bid_id)}.")

        offer, xmr_offer = self.getXmrOfferFromSession(cursor, bid.offer_id)
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
        ensure(xmr_offer, f"Adaptor-sig offer not found: {self.log.id(bid.offer_id)}.")

        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        coin_from = Coins(offer.coin_to if reverse_bid else offer.coin_from)
        coin_to = Coins(offer.coin_from if reverse_bid else offer.coin_to)

        if (
            bid.xmr_b_lock_tx
            and bid.xmr_b_lock_tx.spend_txid
            and (
                coin_to not in self.xmr_based_coins
                or bid.state
                in (
                    BidStates.SWAP_COMPLETED,
                    BidStates.XMR_SWAP_FAILED_SWIPED_USED_MERCY,
                )
            )
        ):
            self.log.debug(
                f"Coin B lock tx already redeemed for bid {self.log.id(bid_id)}, "
                f"txid: {bid.xmr_b_lock_tx.spend_txid.hex()}"
            )
            return

        ci_from = self.ci(coin_from)
        ci_to = self.ci(coin_to)
        b_fee_rate: int = xmr_offer.a_fee_rate if reverse_bid else xmr_offer.b_fee_rate

        is_redeem_address_owned: bool = True
        try:
            if bid.xmr_b_lock_tx is None:
                raise TemporaryError("Chain B lock tx not found.")
            if not bid.xmr_b_lock_tx.chain_height:
                raise TemporaryError("Chain B lock tx height not known.")
            chain_height: int = ci_to.getChainHeight()
            lock_tx_depth: int = chain_height - bid.xmr_b_lock_tx.chain_height
            if lock_tx_depth < ci_to.depth_spendable():
                raise TemporaryError(
                    f"Chain B lock tx still confirming {lock_tx_depth} / {ci_to.depth_spendable()}."
                )

            if TxTypes.MERCY in bid.txns:
                self.log.info("Using keyshare from mercy tx.")
                kbsf = bid.txns[TxTypes.MERCY].tx_data
                pkbsf = ci_to.getPubkey(kbsf)
                ensure(
                    pkbsf == xmr_swap.pkbsf,
                    "Keyshare from mercy tx does not match expected pubkey",
                )
            else:
                # Extract the leader's decrypted signature and use it to recover the follower's privatekey
                xmr_swap.al_lock_spend_tx_sig = ci_from.extractLeaderSig(
                    xmr_swap.a_lock_spend_tx
                )
                kbsf = ci_from.recoverEncKey(
                    xmr_swap.al_lock_spend_tx_esig,
                    xmr_swap.al_lock_spend_tx_sig,
                    xmr_swap.pkasf,
                )
                ensure(
                    ci_to.getPubkey(kbsf) == xmr_swap.pkbsf,
                    "Keyshare recovered from lock spend tx does not match expected pubkey",
                )
            ensure(kbsf is not None, "kbsf is not set")

            for_ed25519: bool = True if ci_to.curve_type() == Curves.ed25519 else False
            kbsl = self.getPathKey(
                coin_from,
                coin_to,
                bid.created_at,
                xmr_swap.contract_count,
                KeyTypes.KBSL,
                for_ed25519,
            )
            vkbs = ci_to.sumKeys(kbsl, kbsf)

            if xmr_swap.dest_bl is not None and len(xmr_swap.dest_bl):
                address_to = xmr_swap.dest_bl
                is_redeem_address_owned = ci_to.isAddressMine(address_to)
                self.log.info(
                    "To provided address"
                    + ("" if is_redeem_address_owned else " (external)")
                )
                self.log.debug(f"Address: {address_to}")
            elif coin_to in self.xmr_based_coins:
                address_to = self.getCachedMainWalletAddress(ci_to, cursor)
            elif coin_to in (Coins.PART_BLIND, Coins.PART_ANON):
                address_to = self.getCachedStealthAddressForCoin(coin_to, cursor)
            else:
                address_to = self.getReceiveAddressFromPool(
                    coin_to, bid_id, TxTypes.XMR_SWAP_B_LOCK_SPEND, cursor
                )

            lock_tx_vout = bid.getLockTXBVout()
            txid, published = self.sendBLockSpendTx(
                ci_to,
                bid,
                TxTypes.XMR_SWAP_B_LOCK_SPEND,
                cursor,
                xmr_swap.b_lock_tx_id,
                address_to,
                xmr_swap.vkbv,
                vkbs,
                bid.amount_to,
                b_fee_rate,
                bid.chain_b_height_start,
                lock_tx_vout=lock_tx_vout,
            )
            if published:
                self.log.debug(
                    f"Submitted lock B spend txn {self.logIDT(txid)} to {ci_to.coin_name()} chain for bid {self.log.id(bid_id)}."
                )
                self.logBidEvent(
                    bid.bid_id, EventLogTypes.LOCK_TX_B_SPEND_TX_PUBLISHED, "", cursor
                )
        except Exception as ex:
            error_msg = (
                f"spendBLockTx failed for bid {self.log.id(bid_id)} with error {ex}"
            )
            self.log.error(error_msg)

            if ci_to.is_transient_error(ex) or self.is_transient_error(ex):
                delay = self.get_delay_retry_seconds()
                self.log.info(
                    f"Retrying sending adaptor-sig swap chain B spend tx for bid {self.log.id(bid_id)} in {delay} seconds."
                )
                self.createActionInSession(
                    delay, ActionTypes.REDEEM_XMR_SWAP_LOCK_TX_B, bid_id, cursor
                )
            else:
                self.setBidError(
                    bid,
                    "spendBLockTx failed: " + str(ex),
                    save_bid=False,
                    cursor=cursor,
                )
                self.saveBidInSession(
                    bid_id, bid, cursor, xmr_swap, save_in_progress=offer
                )

            self.logBidEvent(
                bid.bid_id, EventLogTypes.FAILED_TX_B_SPEND, str(ex), cursor
            )
            return

        bid.xmr_b_lock_tx.spend_txid = txid
        # A swipe took chain a, so only chain b comes back.  Hold in
        # XMR_SWAP_FAILED_SWIPED_USING_MERCY until the spend confirms.
        using_mercy: bool = bid.state == BidStates.XMR_SWAP_FAILED_SWIPED_USING_MERCY
        if not using_mercy:
            bid.setState(BidStates.XMR_SWAP_NOSCRIPT_TX_REDEEMED)
        if bid.xmr_b_lock_tx:
            bid.xmr_b_lock_tx.setState(TxStates.TX_REDEEMED)

        if not is_redeem_address_owned and coin_to not in self.xmr_based_coins:
            # The spend won't be seen in the wallet, there is nothing to wait for
            if using_mercy:
                bid.setState(BidStates.XMR_SWAP_FAILED_SWIPED_USED_MERCY)
            else:
                bid.setState(BidStates.SWAP_COMPLETED)
                self.notify(NT.SWAP_COMPLETED, {"bid_id": bid_id.hex()})

        # TODO: Why does using bid.txns error here?
        self.saveBidInSession(bid_id, bid, cursor, xmr_swap, save_in_progress=offer)

    def recoverXmrBidCoinBLockTx(self, bid_id: bytes, cursor) -> None:
        # Follower recovering B lock tx
        self.log.debug(
            f"Recovering coin B lock tx for adaptor-sig bid {self.log.id(bid_id)}"
        )

        bid, xmr_swap = self.getXmrBidFromSession(cursor, bid_id)
        ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
        ensure(xmr_swap, f"Adaptor-sig swap not found: {self.log.id(bid_id)}.")

        offer, xmr_offer = self.getXmrOfferFromSession(cursor, bid.offer_id)
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
        ensure(xmr_offer, f"Adaptor-sig offer not found: {self.log.id(bid.offer_id)}.")

        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        coin_from = Coins(offer.coin_to if reverse_bid else offer.coin_from)
        coin_to = Coins(offer.coin_from if reverse_bid else offer.coin_to)
        ci_from = self.ci(coin_from)
        ci_to = self.ci(coin_to)
        b_fee_rate: int = xmr_offer.a_fee_rate if reverse_bid else xmr_offer.b_fee_rate

        # Extract the follower's decrypted signature and use it to recover the leader's privatekey
        af_lock_refund_spend_tx_sig = ci_from.extractFollowerSig(
            xmr_swap.a_lock_refund_spend_tx
        )
        kbsl = ci_from.recoverEncKey(
            xmr_swap.af_lock_refund_spend_tx_esig,
            af_lock_refund_spend_tx_sig,
            xmr_swap.pkasl,
        )
        ensure(
            ci_to.getPubkey(kbsl) == xmr_swap.pkbsl,
            "Keyshare recovered from lock refund spend tx does not match expected pubkey",
        )
        ensure(kbsl is not None, "kbsl is not set")

        for_ed25519: bool = True if ci_to.curve_type() == Curves.ed25519 else False
        kbsf = self.getPathKey(
            coin_from,
            coin_to,
            bid.created_at,
            xmr_swap.contract_count,
            KeyTypes.KBSF,
            for_ed25519,
        )
        vkbs = ci_to.sumKeys(kbsl, kbsf)

        try:
            if bid.xmr_b_lock_tx is None:
                raise TemporaryError("Chain B lock tx not found.")
            if not bid.xmr_b_lock_tx.chain_height:
                raise TemporaryError("Chain B lock tx height not known.")
            chain_height: int = ci_to.getChainHeight()
            lock_tx_depth: int = chain_height - bid.xmr_b_lock_tx.chain_height
            if lock_tx_depth < ci_to.depth_spendable():
                raise TemporaryError(
                    f"Chain B lock tx still confirming {lock_tx_depth} / {ci_to.depth_spendable()}."
                )

            if coin_to in self.xmr_based_coins:
                address_to = self.getCachedMainWalletAddress(ci_to, cursor)
            elif coin_to in (Coins.PART_BLIND, Coins.PART_ANON):
                address_to = self.getCachedStealthAddressForCoin(coin_to, cursor)
            else:
                address_to = self.getReceiveAddressFromPool(
                    coin_to, bid_id, TxTypes.XMR_SWAP_B_LOCK_REFUND, cursor
                )

            lock_tx_vout = bid.getLockTXBVout()
            txid, published = self.sendBLockSpendTx(
                ci_to,
                bid,
                TxTypes.XMR_SWAP_B_LOCK_REFUND,
                cursor,
                xmr_swap.b_lock_tx_id,
                address_to,
                xmr_swap.vkbv,
                vkbs,
                bid.amount_to,
                b_fee_rate,
                bid.chain_b_height_start,
                lock_tx_vout=lock_tx_vout,
                spend_actual_balance=(
                    True if bid.debug_ind == DebugTypes.B_LOCK_TX_MISSED_SEND else False
                ),
            )
            if published:
                self.log.debug(
                    f"Submitted lock B refund txn {self.logIDT(txid)} to {ci_to.coin_name()} chain for bid {self.log.id(bid_id)}."
                )
                self.logBidEvent(
                    bid.bid_id, EventLogTypes.LOCK_TX_B_REFUND_TX_PUBLISHED, "", cursor
                )
        except Exception as ex:
            error_msg = f"spendBLockTx refund failed for bid {self.log.id(bid_id)} with error {ex}"
            self.log.error(error_msg)

            str_error = str(ex)
            if ci_to.is_transient_error(ex) or self.is_transient_error(ex):
                delay = self.get_delay_retry_seconds()
                self.log.info(
                    f"Retrying sending adaptor-sig swap chain B refund tx for bid {self.log.id(bid_id)} in {delay} seconds."
                )
                self.createActionInSession(
                    delay, ActionTypes.RECOVER_XMR_SWAP_LOCK_TX_B, bid_id, cursor
                )
            else:
                self.setBidError(
                    bid,
                    "spendBLockTx for refund failed: " + str(ex),
                    save_bid=False,
                    cursor=cursor,
                )
                self.saveBidInSession(
                    bid_id, bid, cursor, xmr_swap, save_in_progress=offer
                )

            self.logBidEvent(
                bid.bid_id, EventLogTypes.FAILED_TX_B_REFUND, str_error, cursor
            )
            return

        bid.xmr_b_lock_tx.spend_txid = txid

        bid.setState(BidStates.XMR_SWAP_NOSCRIPT_TX_RECOVERED)
        if bid.xmr_b_lock_tx:
            bid.xmr_b_lock_tx.setState(TxStates.TX_REFUNDED)
        self.saveBidInSession(bid_id, bid, cursor, xmr_swap, save_in_progress=offer)

    def sendMercyTx(self, bid_id: bytes, cursor) -> None:
        self.log.debug(f"Sending mercy tx for bid {self.log.id(bid_id)}.")

        bid, xmr_swap = self.getXmrBidFromSession(cursor, bid_id)
        ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
        ensure(xmr_swap, f"Adaptor-sig swap not found: {self.log.id(bid_id)}.")

        offer, xmr_offer = self.getXmrOfferFromSession(cursor, bid.offer_id)
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")

        if TxTypes.MERCY in bid.txns:
            self.log.debug(f"Mercy tx already exists for bid {self.log.id(bid_id)}.")
            return
        if TxTypes.SWIPE_SWEEP in bid.txns:
            self.log.debug(f"Swipe payout already swept for bid {self.log.id(bid_id)}.")
            return

        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        coin_from = Coins(offer.coin_to if reverse_bid else offer.coin_from)
        coin_to = Coins(offer.coin_from if reverse_bid else offer.coin_to)
        ci_from = self.ci(coin_from)

        skip_reason: str = ""
        if not ci_from.altruistic():
            # The setting can be changed while the swipe confirms
            skip_reason = "altruistic is disabled"
        elif not ci_from.canSendMercyTx():
            skip_reason = f"{ci_from.coin_name()} can't build a mercy tx"
        if skip_reason:
            if ci_from.swipePaysKey() and ci_from.canSendMercyTx():
                swipe_tx, swipe_out, _ = self._getSwipePayout(
                    ci_from, bid, offer, xmr_swap
                )
                if (
                    swipe_out is None
                    and swipe_tx.chain_height is not None
                    and ci_from.getChainHeight() - swipe_tx.chain_height
                    < self._mercy_watch_timeout_blocks
                ):
                    delay = self.get_delay_event_seconds()
                    self.log.info(
                        f"Waiting for the swipe to confirm before sweeping it, bid {self.log.id(bid_id)}, retrying in {delay} seconds."
                    )
                    self.createActionInSession(
                        delay, ActionTypes.SEND_MERCY_TX, bid_id, cursor
                    )
                    return
            self.log.info(
                f"Not sending mercy tx for bid {self.log.id(bid_id)}: {skip_reason}."
            )
            self.logBidEvent(
                bid_id, EventLogTypes.MERCY_TX_NOT_SENT, skip_reason, cursor
            )
            self._unlockMercyPrevout(ci_from, bid, cursor)
            self._recoverSwipePayout(ci_from, bid, offer, xmr_swap, cursor)
            bid.setState(BidStates.XMR_SWAP_FAILED_SWIPED)
            self.saveBidInSession(bid_id, bid, cursor, xmr_swap, save_in_progress=offer)
            return

        _, swipe_out, ka_swipe = self._getSwipePayout(ci_from, bid, offer, xmr_swap)

        # The keyshare must not go out while the swipe can still be replaced: a
        # leader whose refund spend wins that race would take both legs.  Read
        # from the utxo set rather than the wallet, which does not hold the
        # derived swipe payout.
        swipe_depth: int = (
            0
            if swipe_out is None
            else ci_from.getChainHeight() - swipe_out["block_height"] + 1
        )
        if swipe_depth < ci_from.blocks_confirmed:
            raise TemporaryError(
                f"Swipe tx not yet confirmed for bid {self.log.id(bid_id)}, "
                f"depth {swipe_depth}."
            )

        ci_to = self.ci(coin_to)
        for_ed25519: bool = True if ci_to.curve_type() == Curves.ed25519 else False
        kbsf = self.getPathKey(
            coin_from,
            coin_to,
            bid.created_at,
            xmr_swap.contract_count,
            KeyTypes.KBSF,
            for_ed25519,
        )

        if self.haveDebugInd(bid_id, DebugTypes.MAKE_INVALID_MERCY_TX):
            self.log.debug(f"Bid {self.log.id(bid_id)}: Sending an invalid keyshare.")
            kbsf = ci_to.getNewRandomKey()

        if ka_swipe is None:
            self.log.debug(
                f"Bid {self.log.id(bid_id)}: swipe pays the wallet, signing the mercy tx with it."
            )
            self._lockMercyPrevout(ci_from, bid, cursor)

        txid_hex: str = self._spendSwipePayout(
            ci_from, bid, offer, xmr_offer, xmr_swap, swipe_out, ka_swipe, kbsf, cursor
        )
        bid.txns[TxTypes.MERCY] = SwapTx(
            bid_id=bid_id,
            tx_type=TxTypes.MERCY,
            txid=bytes.fromhex(txid_hex),
        )
        self.log.info(
            f"Submitted mercy tx for bid {self.log.id(bid_id)}, txid {self.logIDT(txid_hex)}"
        )
        self.logBidEvent(
            bid_id,
            EventLogTypes.MERCY_TX_PUBLISHED,
            "",
            cursor,
        )
        if bid.state == BidStates.XMR_SWAP_FAILED_SWIPED_SENDING_MERCY:
            bid.setState(BidStates.XMR_SWAP_FAILED_SWIPED)
        self.saveBidInSession(bid_id, bid, cursor, xmr_swap, save_in_progress=offer)

    def sendXmrBidCoinALockSpendTxMsg(self, bid_id: bytes, cursor) -> None:
        # Send MSG4F L -> F
        self.log.debug(
            f"Sending coin A lock spend tx msg for adaptor-sig bid {self.log.id(bid_id)}."
        )

        bid, xmr_swap = self.getXmrBidFromSession(cursor, bid_id)
        ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
        ensure(xmr_swap, f"Adaptor-sig swap not found: {self.log.id(bid_id)}.")

        offer, xmr_offer = self.getXmrOfferFromSession(cursor, bid.offer_id)
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
        ensure(xmr_offer, f"Adaptor-sig offer not found: {self.log.id(bid.offer_id)}.")

        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        addr_send_from: str = bid.bid_addr if reverse_bid else offer.addr_from
        addr_send_to: str = offer.addr_from if reverse_bid else bid.bid_addr

        msg_buf = XmrBidLockSpendTxMessage(
            bid_msg_id=bid_id,
            a_lock_spend_tx=xmr_swap.a_lock_spend_tx,
            kal_sig=xmr_swap.kal_sig,
        )

        msg_bytes = msg_buf.to_bytes()
        payload_hex = (
            str.format("{:02x}", MessageTypes.XMR_BID_LOCK_SPEND_TX_LF)
            + msg_bytes.hex()
        )

        msg_valid: int = self.getActiveBidMsgValidTime()
        xmr_swap.coin_a_lock_refund_spend_tx_msg_id = self.sendMessage(
            addr_send_from,
            addr_send_to,
            payload_hex,
            msg_valid,
            cursor,
            linked_type=Concepts.BID,
            linked_id=bid_id,
            message_nets=bid.message_nets,
            header_signed=self.headerSignedForPeers(offer, bid),
        )

        bid.setState(BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_SPEND_TX)
        self.saveBidInSession(bid_id, bid, cursor, xmr_swap, save_in_progress=offer)

    def processXmrBidCoinALockSigs(self, msg) -> None:
        # Leader processing MSG3L
        self.log.debug(
            "Processing xmr coin a follower lock sigs msg {}.".format(
                self.log.id(msg["msgid"])
            )
        )

        msg_bytes = self.getSmsgMsgBytes(msg)
        msg_data = XmrBidLockTxSigsMessage(init_all=False)
        msg_data.from_bytes(msg_bytes)

        ensure(len(msg_data.bid_msg_id) == 28, "Bad bid_msg_id length")
        bid_id = msg_data.bid_msg_id

        bid, xmr_swap = self.getXmrBid(bid_id)
        ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
        ensure(xmr_swap, f"Adaptor-sig swap not found: {self.log.id(bid_id)}.")

        ensure(
            isActiveBidState(BidStates(bid.state)),
            f"Bid {self.log.id(bid_id)} not in progress {bid.state}, {strBidState(bid.state)}",
        )

        offer, xmr_offer = self.getXmrOffer(bid.offer_id)
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
        self.ensureHeaderSigned(msg, offer, bid.protocol_version)
        ensure(xmr_offer, f"Adaptor-sig offer not found: {self.log.id(bid.offer_id)}.")

        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        coin_from = Coins(offer.coin_to if reverse_bid else offer.coin_from)
        coin_to = Coins(offer.coin_from if reverse_bid else offer.coin_to)
        addr_sent_from: str = offer.addr_from if reverse_bid else bid.bid_addr
        addr_sent_to: str = bid.bid_addr if reverse_bid else offer.addr_from
        ci_from = self.ci(coin_from)
        ci_to = self.ci(coin_to)

        ensure(msg["to"] == addr_sent_to, "Received on incorrect address")
        ensure(msg["from"] == addr_sent_from, "Sent from incorrect address")

        allowed_states = [
            BidStates.BID_ACCEPTED,
        ]
        if bid.was_sent and offer.was_sent:
            allowed_states.append(BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_TX_SIGS)
        ensure(
            bid.state in allowed_states,
            f"Invalid state for bid {bid.state}, {strBidState(bid.state)}",
        )

        try:
            if self.glue_server and self.glue_server.processBridgedLockSigs(
                bid, xmr_swap, offer, msg_data
            ):
                return
            xmr_swap.af_lock_refund_spend_tx_esig = (
                msg_data.af_lock_refund_spend_tx_esig
            )
            xmr_swap.af_lock_refund_tx_sig = msg_data.af_lock_refund_tx_sig

            for_ed25519: bool = True if ci_to.curve_type() == Curves.ed25519 else False
            kbsl = self.getPathKey(
                coin_from,
                coin_to,
                bid.created_at,
                xmr_swap.contract_count,
                KeyTypes.KBSL,
                for_ed25519,
            )
            kal = self.getPathKey(
                coin_from,
                coin_to,
                bid.created_at,
                xmr_swap.contract_count,
                KeyTypes.KAL,
            )

            if not self.isBchXmrSwap(offer):
                self.log.info("Checking follower's lock refund tx signature.")
                prevout_amount = ci_from.getLockTxSwapOutputValue(bid, xmr_swap)
                v = ci_from.verifyTxSig(
                    xmr_swap.a_lock_refund_tx,
                    xmr_swap.af_lock_refund_tx_sig,
                    xmr_swap.pkaf,
                    0,
                    xmr_swap.a_lock_tx_script,
                    prevout_amount,
                )
                ensure(v, "Invalid coin A lock refund tx leader sig")
                xmr_swap_1.addLockRefundSigs(self, xmr_swap, ci_from)

                # segwit coins sign the transaction
                xmr_swap.af_lock_refund_spend_tx_sig = ci_from.decryptOtVES(
                    kbsl, xmr_swap.af_lock_refund_spend_tx_esig
                )
                prevout_amount: int = ci_from.getLockRefundTxSwapOutputValue(
                    bid, xmr_swap
                )
                al_lock_refund_spend_tx_sig = ci_from.signTx(
                    kal,
                    xmr_swap.a_lock_refund_spend_tx,
                    0,
                    xmr_swap.a_lock_refund_tx_script,
                    prevout_amount,
                )
                self.log.info("Checking follower's lock refund spend tx signature.")
                v = ci_from.verifyTxSig(
                    xmr_swap.a_lock_refund_spend_tx,
                    xmr_swap.af_lock_refund_spend_tx_sig,
                    xmr_swap.pkaf,
                    0,
                    xmr_swap.a_lock_refund_tx_script,
                    prevout_amount,
                )
                ensure(v, "Invalid follower signature for lock refund spend txn")
                self.log.debug("Setting lock refund spend tx sigs.")
                witness_stack = []
                if coin_from not in (Coins.DCR,):
                    witness_stack += [
                        b"",
                    ]
                witness_stack += [
                    al_lock_refund_spend_tx_sig,
                    xmr_swap.af_lock_refund_spend_tx_sig,
                    bytes((1,)),
                    xmr_swap.a_lock_refund_tx_script,
                ]
                signed_tx = ci_from.setTxSignature(
                    xmr_swap.a_lock_refund_spend_tx, witness_stack
                )
                ensure(signed_tx, "setTxSignature failed")
                xmr_swap.a_lock_refund_spend_tx = signed_tx
            else:
                # BCH signs the output pkh

                tx = ci_from.loadTx(xmr_swap.a_lock_refund_spend_tx)
                out1 = tx.vout[0].scriptPubKey
                out1_sig = ci_from.decryptOtVES(
                    kbsl, xmr_swap.af_lock_refund_spend_tx_esig
                )
                v = ci_from.verifyDataSig(out1, out1_sig, xmr_swap.pkaf)
                ensure(v, "Invalid signature for lock refund spend txn")

                tx.vin[0].scriptSig = ci_from.getScriptScriptSig(
                    xmr_swap.a_lock_refund_tx_script, out1_sig
                )
                tx.vin[0].prevout.hash = b2i(xmr_swap.a_lock_tx_id)
                xmr_swap.a_lock_refund_spend_tx = tx.serialize_without_witness()
                xmr_swap.a_lock_refund_spend_tx_id = ci_from.getTxid(
                    xmr_swap.a_lock_refund_spend_tx
                )

            if xmr_swap.earnest_burn:
                earnest_burn_txid: bytes = getattr(msg_data, "earnest_burn_txid", b"")
                if len(earnest_burn_txid) != 32:
                    self.setBidError(bid, "No earnest burn txid", xmr_swap=xmr_swap)
                    self.deactivateBid(None, offer, bid)
                    return
                burn_tx = bid.txns.get(TxTypes.EARNEST_BURN)
                ensure(burn_tx is not None, "No earnest burn record")
                burn_tx.txid = earnest_burn_txid
                self.log.info(
                    f"Waiting for earnest burn {self.logIDT(earnest_burn_txid)} for adaptor-sig bid {self.log.id(bid_id)}."
                )
                bid.setState(BidStates.XMR_SWAP_EARNEST_BURN_WAIT)
                # checkXmrBidState looks for the burn; the offerer's bid isn't in progress before lock A otherwise
                self.swaps_in_progress[bid_id] = (bid, offer)
                bid.in_progress = 1
            else:
                self.queueXmrBidCoinALockTx(bid_id)
                bid.setState(BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_TX_SIGS)
            self.saveBid(bid_id, bid, xmr_swap=xmr_swap)
        except Exception as ex:
            if self.debug_logs:
                self.log.error(traceback.format_exc())
            self.setBidError(bid, str(ex))

    def checkEarnestBurn(self, bid, xmr_swap, offer) -> bool:
        """True once the bid's earnest burn is deep enough to send lock A."""
        ci_part = self.ci(Coins.PART)
        burn_tx = bid.txns[TxTypes.EARNEST_BURN]
        found = None
        if burn_tx.block_height is not None:
            found = ci_part.findTxInBlocks(
                burn_tx.txid, burn_tx.block_height, burn_tx.block_height
            )
        if found is None:
            found = ci_part.findTxInBlocks(burn_tx.txid, burn_tx.scan_height)
        tip: int = ci_part.getChainHeight()
        if found is None:
            if burn_tx.block_height is not None:
                burn_tx.block_hash = None
                burn_tx.block_height = None
                burn_tx.block_time = None
                burn_tx.setState(TxStates.TX_NONE)
            burn_tx.scan_height = max(
                burn_tx.scan_height, tip - earnest_burn.RESCAN_DEPTH
            )
            return False
        height, block_hash, tx = found
        burned: int = ci_part.earnestBurnValue(
            tx, earnest_burn.burnHash(bid.bid_id, xmr_swap.vkbvf)
        )
        if burned < offer.earnest_burn_amount:
            raise earnest_burn.BurnTooSmall(
                f"Earnest burn {self.logIDT(burn_tx.txid)} burns {ci_part.format_amount(burned)} PART"
                f" for the bid, not {ci_part.format_amount(offer.earnest_burn_amount)}"
            )
        if burn_tx.block_hash != block_hash:
            self.log.info(
                f"Earnest burn {self.logIDT(burn_tx.txid)} for bid {self.log.id(bid.bid_id)} is in block {height}."
            )
            self.setTxBlockInfoFromHeight(ci_part, burn_tx, height)
            burn_tx.tx_data = tx
            burn_tx.setState(TxStates.TX_IN_CHAIN)
        if tip - height + 1 < ci_part.blocks_confirmed:
            return False
        burn_tx.setState(TxStates.TX_CONFIRMED)
        return True

    def queueXmrBidCoinALockTx(self, bid_id: bytes, cursor=None) -> None:
        delay = self.get_delay_event_seconds()
        self.log.info(
            f"Sending coin A lock tx for adaptor-sig bid {self.log.id(bid_id)} in {delay} seconds."
        )
        if cursor is None:
            self.createAction(delay, ActionTypes.SEND_XMR_SWAP_LOCK_TX_A, bid_id)
        else:
            self.createActionInSession(
                delay, ActionTypes.SEND_XMR_SWAP_LOCK_TX_A, bid_id, cursor
            )

    def processXmrBidLockSpendTx(self, msg) -> None:
        # Follower receiving MSG4F
        self.log.debug(
            "Processing adaptor-sig bid lock spend tx msg {}.".format(
                self.log.id(msg["msgid"])
            )
        )

        msg_bytes = self.getSmsgMsgBytes(msg)
        msg_data = XmrBidLockSpendTxMessage(init_all=False)
        msg_data.from_bytes(msg_bytes)

        ensure(len(msg_data.bid_msg_id) == 28, "Bad bid_msg_id length")
        bid_id = msg_data.bid_msg_id

        bid, xmr_swap = self.getXmrBid(bid_id)
        ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
        ensure(xmr_swap, f"Adaptor-sig swap not found: {self.log.id(bid_id)}.")

        offer, xmr_offer = self.getXmrOffer(bid.offer_id)
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
        self.ensureHeaderSigned(msg, offer, bid.protocol_version)
        ensure(xmr_offer, f"Adaptor-sig offer not found: {self.log.id(bid.offer_id)}.")

        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        ci_from = self.ci(offer.coin_to if reverse_bid else offer.coin_from)
        addr_sent_from: str = bid.bid_addr if reverse_bid else offer.addr_from
        addr_sent_to: str = offer.addr_from if reverse_bid else bid.bid_addr
        a_fee_rate: int = xmr_offer.b_fee_rate if reverse_bid else xmr_offer.a_fee_rate

        ensure(msg["to"] == addr_sent_to, "Received on incorrect address")
        ensure(msg["from"] == addr_sent_from, "Sent from incorrect address")

        allowed_states = [
            BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_TX_SIGS,
            BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_SPEND_TX,
        ]
        if self.glue_server and self.glue_server.isBridgedSwap(bid_id, cursor=None):
            # The sigs went out through the glue's client path, which does not
            # advance the bid row, so a bridged bid still shows the accept
            # state here.
            allowed_states = [
                BidStates.BID_ACCEPTED,
                BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_SPEND_TX,
            ]
        ensure(
            bid.state in allowed_states,
            f"Invalid state for bid {bid.state}, {strBidState(bid.state)}",
        )
        if bid.state == BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_SPEND_TX:
            # Duplicate message or swap-to-self, processed when sent
            self.log.debug(
                f"processXmrBidLockSpendTx bid {self.log.id(bid_id)} already in state {strBidState(bid.state)}."
            )
            return

        try:
            xmr_swap.a_lock_spend_tx = msg_data.a_lock_spend_tx
            xmr_swap.a_lock_spend_tx_id = ci_from.getTxid(xmr_swap.a_lock_spend_tx)
            if bid.xmr_a_lock_tx:
                bid.xmr_a_lock_tx.spend_txid = xmr_swap.a_lock_spend_tx_id
            xmr_swap.kal_sig = msg_data.kal_sig

            ci_from.verifySCLockSpendTx(
                xmr_swap.a_lock_spend_tx,
                xmr_swap.a_lock_tx,
                xmr_swap.a_lock_tx_script,
                xmr_swap.dest_af,
                a_fee_rate,
                xmr_swap.vkbv,
                tx_lock_refund_bytes=xmr_swap.a_lock_refund_tx,
            )

            if bid.protocol_version >= PROTOCOL_VERSION_KEY_PROOFS:
                pk_proven = ci_from.verifyKeyProof(
                    xmr_swap.kal_sig, "proof key owned for swap", bid_id
                )
                ensure(pk_proven == xmr_swap.pkal, "kal proof pubkey mismatch")
            else:
                ci_from.verifyCompactSig(
                    xmr_swap.pkal, "proof key owned for swap", xmr_swap.kal_sig
                )

            bid.setState(BidStates.XMR_SWAP_HAVE_SCRIPT_COIN_SPEND_TX)
            bid.setState(BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_SPEND_TX)
            self.saveBid(bid_id, bid, xmr_swap=xmr_swap)
        except Exception as ex:
            if self.debug_logs:
                self.log.error(traceback.format_exc())
            self.setBidError(bid, str(ex))

        if self.glue_server and self.glue_server.processBridgedBidLockSpendTx(bid_id):
            # return before saving bid in swaps_in_progress
            return
        # Update copy of bid in swaps_in_progress
        self.swaps_in_progress[bid_id] = (bid, offer)

    def splitDleag(
        self,
        cursor,
        bid_id: bytes,
        msg_type,
        addr_from: str,
        addr_to: str,
        xmr_swap,
        header_signed: bool,
    ) -> bytes:
        q = self.query(
            XmrSplitData,
            cursor,
            {
                "bid_id": bid_id,
                "msg_type": int(msg_type),
                "addr_from": addr_from,
                "addr_to": addr_to,
            },
            order_by={"msg_sequence": "asc"},
        )
        return b"".join(
            row.dleag
            for row in q
            if self.splitDataBelongs(row, xmr_swap)
            and (not header_signed or row.smsg_version == SMSG_VERSION_HEADER_SIGNED)
        )

    def splitDataBelongs(self, row, xmr_swap) -> bool:
        # Chunks from a peer before PROTOCOL_VERSION_SPLIT_PARENT carry no parent
        return (
            xmr_swap.split_parent_msg_id is None
            or row.parent_msg_id is None
            or row.parent_msg_id == xmr_swap.split_parent_msg_id
        )

    def laterAcceptReplaces(self, bid, offer, xmr_swap, msg) -> bool | None:
        """None to ignore the accept, else whether the replaced parts carry no parent."""
        current_id: bytes = xmr_swap.split_parent_msg_id
        if current_id is None:
            self.log.info(
                f"Ignoring an adaptor-sig bid accept for bid {self.log.id(bid.bid_id)}, the one being received was stored without its message id."
            )
            return None
        current_sent: int = int.from_bytes(current_id[:8], byteorder="big")
        if current_id == bytes.fromhex(msg["msgid"]):
            self.log.info(
                f"Ignoring a repeat adaptor-sig bid accept for bid {self.log.id(bid.bid_id)}."
            )
            return None
        if msg["sent"] < current_sent:
            self.log.info(
                f"Ignoring an adaptor-sig bid accept for bid {self.log.id(bid.bid_id)} sent before the one being received."
            )
            return None
        linked: bool = (
            min(offer.protocol_version, bid.protocol_version)
            >= PROTOCOL_VERSION_SPLIT_PARENT
        )
        # Unlinked parts are told apart by send time alone
        if not linked and msg["sent"] == current_sent:
            self.log.info(
                f"Ignoring an adaptor-sig bid accept for bid {self.log.id(bid.bid_id)} sent in the same second as the one being received."
            )
            return None
        self.log.info(
            f"Replacing the adaptor-sig bid accept for bid {self.log.id(bid.bid_id)} with a later one."
        )
        return not linked

    def getSplitChunkRefusal(
        self, cursor, msg, msg_type: int, bid_id: bytes, now: int
    ) -> str | None:
        q = cursor.execute(
            "SELECT b.bid_addr, o.addr_from FROM bids b JOIN offers o ON o.offer_id = b.offer_id WHERE b.bid_id = :bid_id",
            {"bid_id": bid_id},
        ).fetchone()
        if q is not None:
            if (msg["from"], msg["to"]) not in ((q[0], q[1]), (q[1], q[0])):
                return "not sent between the bid's addresses"
            q = cursor.execute(
                "SELECT COUNT(*) FROM xmr_split_data WHERE bid_id = :bid_id",
                {"bid_id": bid_id},
            ).fetchone()
            if q[0] >= self._max_split_chunks_per_bid:
                return f"{q[0]} chunks already stored for the bid"
            return None

        # Messages can arrive out of order, a bid's chunks before the bid
        if msg_type != XmrSplitMsgTypes.BID:
            return "unknown bid"
        q = cursor.execute(
            "SELECT COUNT(*) FROM offers WHERE addr_from = :addr_to AND was_sent = 1 AND active_ind = 1 AND expire_at > :now",
            {"addr_to": msg["to"], "now": now},
        ).fetchone()
        if q[0] < 1:
            return "unknown bid, not sent to an active offer"
        q = cursor.execute(
            "SELECT COUNT(*), SUM(addr_from = :addr_from) FROM xmr_split_data WHERE bid_id NOT IN (SELECT bid_id FROM bids)",
            {"addr_from": msg["from"]},
        ).fetchone()
        if q[0] >= self._max_early_split_chunks:
            return f"{q[0]} chunks already wait for their bids"
        if (q[1] or 0) >= self._max_early_split_chunks_per_sender:
            return f"{q[1]} chunks from the sender already wait for their bids"
        return None

    def processXmrSplitMessage(self, msg) -> None:
        self.log.debug("Processing xmr split msg {}".format(self.log.id(msg["msgid"])))
        now: int = self.getTime()
        msg_bytes = self.getSmsgMsgBytes(msg)
        msg_data = XmrSplitMessage(init_all=False)
        msg_data.from_bytes(msg_bytes)

        # Validate data
        ensure(len(msg_data.msg_id) == 28, "Bad msg_id length")
        parent_msg_id = msg_data.parent_msg_id or None
        ensure(
            parent_msg_id is None or len(parent_msg_id) == 28,
            "Bad parent_msg_id length",
        )
        self.log.debug(f"for bid {self.log.id(msg_data.msg_id)}")

        max_dleag_proof_len: int = 48893  # coincurve.dleag.dleag_proof_len()
        network_type: str = msg.get("msg_net", "smsg")
        if network_type in ("simplex", "nostr"):
            max_data_size: int = 11000
            min_data_size: int = 9000
        else:
            max_data_size: int = 17000
            min_data_size: int = 16000
        max_chunks: int = (max_dleag_proof_len + min_data_size - 1) // min_data_size
        ensure(
            len(msg_data.dleag) <= max_data_size,
            f"Split message data too large: {len(msg_data.dleag)}",
        )
        ensure(
            msg_data.sequence <= max_chunks,
            f"Split message sequence too high: {msg_data.sequence}",
        )

        if (
            msg_data.msg_type == XmrSplitMsgTypes.BID
            or msg_data.msg_type == XmrSplitMsgTypes.BID_ACCEPT
        ):
            cursor = self.openDB()
            try:
                refusal = self.getSplitChunkRefusal(
                    cursor, msg, msg_data.msg_type, msg_data.msg_id, now
                )
                if refusal is not None:
                    self.log.debug(
                        f"Ignoring xmr split msg {self.log.id(msg['msgid'])}: {refusal}."
                    )
                    return
                chunk_key = {
                    "bid_id": msg_data.msg_id,
                    "msg_type": msg_data.msg_type,
                    "msg_sequence": msg_data.sequence,
                    "addr_from": msg["from"],
                    "parent_msg_id": parent_msg_id,
                }
                q = cursor.execute(
                    "SELECT COUNT(*), MAX(created_at) FROM xmr_split_data WHERE bid_id = :bid_id AND msg_type = :msg_type AND msg_sequence = :msg_sequence AND addr_from = :addr_from AND parent_msg_id IS :parent_msg_id",
                    chunk_key,
                ).fetchone()
                num_exists = q[0]
                if num_exists > 0:
                    # Unlinked parts are stored at their send time, and a later one replaces
                    if parent_msg_id is not None or q[1] >= msg["sent"]:
                        self.log.warning(
                            f"Ignoring duplicate xmr_split_data entry: ({self.logIDM(msg_data.msg_id)}, {msg_data.msg_type}, {msg_data.sequence})."
                        )
                        return
                    cursor.execute(
                        "DELETE FROM xmr_split_data WHERE bid_id = :bid_id AND msg_type = :msg_type AND msg_sequence = :msg_sequence AND addr_from = :addr_from AND parent_msg_id IS NULL",
                        chunk_key,
                    )

                dbr = XmrSplitData()
                dbr.addr_from = msg["from"]
                dbr.addr_to = msg["to"]
                dbr.bid_id = msg_data.msg_id
                dbr.smsg_version = msg.get("smsg_version")
                dbr.msg_type = msg_data.msg_type
                dbr.msg_sequence = msg_data.sequence
                dbr.dleag = msg_data.dleag
                dbr.parent_msg_id = parent_msg_id
                dbr.created_at = now if parent_msg_id else msg["sent"]
                self.add(dbr, cursor, upsert=True)
            finally:
                self.closeDB(cursor)

    def processXmrLockReleaseMessage(self, msg) -> None:
        self.log.debug(
            "Processing adaptor-sig swap lock release msg {}.".format(
                self.log.id(msg["msgid"])
            )
        )

        msg_bytes = self.getSmsgMsgBytes(msg)
        msg_data = XmrBidLockReleaseMessage(init_all=False)
        msg_data.from_bytes(msg_bytes)

        # Validate data
        ensure(len(msg_data.bid_msg_id) == 28, "Bad msg_id length")

        bid_id = msg_data.bid_msg_id
        bid, xmr_swap = self.getXmrBid(bid_id)
        ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
        ensure(xmr_swap, f"Adaptor-sig swap not found: {self.log.id(bid_id)}.")

        if BidStates(bid.state) in (BidStates.BID_STALLED_FOR_TEST,):
            self.log.debug(f"Bid stalled {self.log.id(bid_id)}.")
            return

        offer, xmr_offer = self.getXmrOffer(bid.offer_id)
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
        self.ensureHeaderSigned(msg, offer, bid.protocol_version)
        ensure(xmr_offer, f"Adaptor-sig offer not found: {self.log.id(bid.offer_id)}.")

        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        ci_from = self.ci(offer.coin_to if reverse_bid else offer.coin_from)
        addr_sent_from: str = bid.bid_addr if reverse_bid else offer.addr_from
        addr_sent_to: str = offer.addr_from if reverse_bid else bid.bid_addr

        ensure(msg["to"] == addr_sent_to, "Received on incorrect address")
        ensure(msg["from"] == addr_sent_from, "Sent from incorrect address")

        bid_in_unexpected_state: bool = False
        allowed_states = [
            BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED,
            BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED,
        ]
        if bid.was_sent and offer.was_sent:
            # Self-bid exception
            allowed_states.append(BidStates.XMR_SWAP_LOCK_RELEASED)

        if bid.state in (BidStates.BID_ERROR, BidStates.BID_STALLED_FOR_TEST) and (
            xmr_swap.al_lock_spend_tx_esig is None
            or len(xmr_swap.al_lock_spend_tx_esig) == 0
        ):
            allowed_states.append(bid.state)
            bid_in_unexpected_state = True
            self.log.warning(
                f"Receiving ADS lock release msg for bid {self.log.id(bid_id)}, in unexpected state {bid.state}."
            )

        if self.glue_server and self.glue_server.isBridgedSwap(bid_id, cursor=None):
            allowed_states = [BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_SPEND_TX]
        ensure(
            BidStates(bid.state) in allowed_states,
            f"Invalid state for bid {bid.state}, {strBidState(bid.state)}",
        )

        try:
            prevout_amount = ci_from.getLockTxSwapOutputValue(bid, xmr_swap)
            v = ci_from.verifyTxOtVES(
                xmr_swap.a_lock_spend_tx,
                msg_data.al_lock_spend_tx_esig,
                xmr_swap.pkal,
                xmr_swap.pkasf,
                0,
                xmr_swap.a_lock_tx_script,
                prevout_amount,
            )
            ensure(v, "verifyTxOtVES failed for chain a lock tx leader esig")
            xmr_swap.al_lock_spend_tx_esig = msg_data.al_lock_spend_tx_esig
        except Exception as ex:
            if self.debug_logs:
                self.log.error(traceback.format_exc())
            if bid_in_unexpected_state:
                self.log.error(f"verifyTxOtVES error {ex}, bid in unexpected state")
                return
            self.setBidError(bid, str(ex))
            self.swaps_in_progress[bid_id] = (bid, offer)
            return
        if bid_in_unexpected_state:
            self.saveBid(bid_id, bid, xmr_swap=xmr_swap)
            if bid_id in self.swaps_in_progress:
                self.swaps_in_progress[bid_id] = (bid, offer)
            return

        if self.glue_server:
            self.saveBid(bid_id, bid, xmr_swap=xmr_swap)
            if self.glue_server.processBridgedLockRelease(bid_id):
                return

        if self.haveDebugInd(bid_id, DebugTypes.BID_DONT_SPEND_COIN_A_LOCK):
            self.logBidEvent(
                bid_id,
                EventLogTypes.DEBUG_TWEAK_APPLIED,
                "ind {}".format(DebugTypes.BID_DONT_SPEND_COIN_A_LOCK),
                None,
            )
        else:
            delay = self.get_delay_event_seconds()
            self.log.info(
                f"Redeeming coin A lock tx for adaptor-sig bid {self.log.id(bid_id)} in {delay} seconds."
            )
            self.createAction(delay, ActionTypes.REDEEM_XMR_SWAP_LOCK_TX_A, bid_id)

        bid.setState(BidStates.XMR_SWAP_LOCK_RELEASED)
        self.saveBid(bid_id, bid, xmr_swap=xmr_swap)
        self.swaps_in_progress[bid_id] = (bid, offer)

    def processADSBidReversed(self, msg) -> None:
        self.log.debug(
            "Processing adaptor-sig reverse bid msg {}.".format(
                self.log.id(msg["msgid"])
            )
        )

        now: int = self.getTime()
        bid_bytes = self.getSmsgMsgBytes(msg)
        bid_data = ADSBidIntentMessage(init_all=False)
        bid_data.from_bytes(bid_bytes)

        # Validate data
        if bid_data.protocol_version < MINPROTO_VERSION_ADAPTOR_SIG:
            raise IncompatibleProtocol(
                "bid", bid_data.protocol_version, MINPROTO_VERSION_ADAPTOR_SIG
            )
        ensure(len(bid_data.offer_msg_id) == 28, "Bad offer_id length")

        offer_id = bid_data.offer_msg_id
        offer, xmr_offer = self.getXmrOffer(offer_id)
        ensure(offer and offer.was_sent, f"Offer not found: {self.log.id(offer_id)}")
        ensure(offer.swap_type == SwapTypes.XMR_SWAP, "Bid/offer swap type mismatch")
        self.ensureHeaderSigned(msg, offer, bid_data.protocol_version)
        ensure(xmr_offer, f"Adaptor-sig offer not found: {self.log.id(offer_id)}")
        if offer.protocol_version < MINPROTO_VERSION_ADAPTOR_SIG:
            raise IncompatibleProtocol(
                "offer", offer.protocol_version, MINPROTO_VERSION_ADAPTOR_SIG
            )
        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        ensure(reverse_bid is True, f"Offer: {self.log.id(offer_id)} not reversed")

        self.validateMessageNets(bid_data.message_nets)

        ci_from = self.ci(offer.coin_to)
        ci_to = self.ci(offer.coin_from)

        if not validOfferStateToReceiveBid(offer.state):
            raise ValueError("Bad offer state")
        ensure(msg["to"] == offer.addr_from, "Received on incorrect address")
        ensure(now <= offer.expire_at, "Offer expired")
        if offer.active_ind != 1:
            raise RevokedOffer(
                f"Bid {msg['msgid']} received for inactive offer {offer_id.hex()}."
            )
        self.validateBidValidTime(
            offer.swap_type, offer.coin_from, offer.coin_to, bid_data.time_valid
        )
        ensure(now <= msg["sent"] + bid_data.time_valid, "Bid expired")

        # ci_from/to are reversed
        bid_rate: int = ci_to.make_int(bid_data.amount_to / bid_data.amount_from, r=1)
        reversed_rate: int = ci_from.make_int(
            bid_data.amount_from / bid_data.amount_to, r=1
        )
        self.validateBidAmount(offer, bid_data.amount_from, bid_rate)

        _, _ = self.expandMessageNets(bid_data.message_nets)

        bid_id = bytes.fromhex(msg["msgid"])
        if offer.funds_proof:
            error = funds_proof.fundsProofError(self.ci(offer.coin_to), bid_data)
            ensure(error is None, f"Funds proof: {error}")
            self.log.debug(f"Funds proof checked for bid {self.log.id(bid_id)}.")

        bid, xmr_swap = self.getXmrBid(bid_id)
        pk_from: bytes = getMsgPubkey(self, msg)
        if bid is None:
            bid = Bid(
                active_ind=1,
                bid_id=bid_id,
                offer_id=offer_id,
                protocol_version=bid_data.protocol_version,
                amount=bid_data.amount_to,
                amount_to=bid_data.amount_from,
                rate=reversed_rate,
                created_at=msg["sent"],
                expire_at=msg["sent"] + bid_data.time_valid,
                bid_addr=msg["from"],
                pk_bid_addr=pk_from,
                was_sent=False,
                was_received=True,
                chain_a_height_start=ci_from.getChainHeight(),
                chain_b_height_start=self.getChainBHeightStart(ci_to),
                message_nets=bid_data.message_nets,
            )

            xmr_swap = XmrSwap(
                bid_id=bid_id,
            )
            self.setMsgSplitInfo(xmr_swap)
        else:
            ensure(
                bid.state == BidStates.BID_REQUEST_SENT,
                "Wrong bid state: {}".format(BidStates(bid.state).name),
            )
            # Don't update bid.created_at, it's been used to derive kaf
            bid.expire_at = msg["sent"] + bid_data.time_valid
            bid.pk_bid_addr = pk_from
            bid.was_received = True

        bid.setState(BidStates.BID_RECEIVED)  # BID_REQUEST_RECEIVED
        self.addRecvBidNetworkLink(msg, bid_id)

        self.log.info(
            f"Received reverse adaptor-sig bid {self.log.id(bid_id)} for offer {self.log.id(bid_data.offer_msg_id)}."
        )
        self.saveBid(bid_id, bid, xmr_swap=xmr_swap)

        try:
            cursor = self.openDB()
            self.notify(
                NT.BID_RECEIVED,
                {
                    "type": "ads_reversed",
                    "bid_id": bid.bid_id.hex(),
                    "offer_id": bid.offer_id.hex(),
                },
                cursor,
            )

            if self.shouldAutoAcceptBid(offer, bid, cursor):
                delay = self.get_delay_event_seconds()
                self.log.info(
                    f"Auto accepting reverse adaptor-sig bid {self.log.id(bid.bid_id)} in {delay} seconds."
                )
                self.createActionInSession(
                    delay, ActionTypes.ACCEPT_AS_REV_BID, bid.bid_id, cursor
                )
                bid.setState(BidStates.SWAP_DELAYING)
                self.saveBidInSession(bid.bid_id, bid, cursor)
        finally:
            self.closeDB(cursor)

    def processADSBidReversedAccept(self, msg) -> None:
        self.log.debug(
            "Processing adaptor-sig reverse bid accept msg {}.".format(
                self.log.id(msg["msgid"])
            )
        )

        msg_bytes = self.getSmsgMsgBytes(msg)
        msg_data = ADSBidIntentAcceptMessage(init_all=False)
        msg_data.from_bytes(msg_bytes)

        bid_id = msg_data.bid_msg_id
        bid, xmr_swap = self.getXmrBid(bid_id)
        ensure(bid, f"Bid not found: {self.log.id(bid_id)}")
        ensure(xmr_swap, f"Adaptor-sig swap not found: {self.log.id(bid_id)}")

        offer, xmr_offer = self.getXmrOffer(bid.offer_id)
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}")
        self.ensureHeaderSigned(msg, offer, bid.protocol_version)
        ensure(xmr_offer, f"Adaptor-sig offer not found: {self.log.id(bid.offer_id)}")
        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        ensure(reverse_bid is True, f"Offer: {self.log.id(bid.offer_id)} not reversed")

        ensure(msg["to"] == bid.bid_addr, "Received on incorrect address")
        ensure(msg["from"] == offer.addr_from, "Sent from incorrect address")

        allowed_states = [
            BidStates.BID_REQUEST_SENT,
            BidStates.BID_RECEIVING,
        ]
        if bid.was_sent and offer.was_sent:
            allowed_states.append(BidStates.BID_REQUEST_ACCEPTED)
        ensure(
            bid.state in allowed_states,
            f"Invalid state for bid {bid.state}, {strBidState(bid.state)}",
        )

        replacing: bool = bid.state == BidStates.BID_RECEIVING
        replace_unlinked: bool = False
        if replacing:
            replace_unlinked = self.laterAcceptReplaces(bid, offer, xmr_swap, msg)
            if replace_unlinked is None:
                return

        ensure(bid.expire_at > self.getTime() + self._bid_expired_leeway, "Bid expired")

        ci_from = self.ci(offer.coin_to)
        ci_to = self.ci(offer.coin_from)

        ensure(ci_to.verifyKey(msg_data.kbvf), "Invalid chain B follower view key")
        ensure(
            ci_from.verifyPubkey(msg_data.pkaf), "Invalid chain A follower public key"
        )
        ensure(
            self.isValidSwapDest(ci_from, msg_data.dest_af),
            "Invalid destination address",
        )
        if ci_to.curve_type() == Curves.ed25519:
            ensure(len(msg_data.kbsf_dleag) <= 16000, "Invalid kbsf_dleag size")

        xmr_swap.dest_af = msg_data.dest_af
        xmr_swap.pkaf = msg_data.pkaf
        xmr_swap.vkbvf = msg_data.kbvf
        xmr_swap.pkbvf = ci_to.getPubkey(msg_data.kbvf)
        xmr_swap.kbsf_dleag = msg_data.kbsf_dleag
        xmr_swap.split_parent_msg_id = bytes.fromhex(msg["msgid"])

        bid.chain_a_height_start: int = ci_from.getChainHeight()
        bid.chain_b_height_start: int = self.getChainBHeightStart(ci_to)

        bid.setState(BidStates.BID_RECEIVING)

        self.log.info(
            f"Receiving reverse adaptor-sig bid {self.log.id(bid_id)} for offer {self.log.id(bid.offer_id)}."
        )

        try:
            cursor = self.openDB()
            if replace_unlinked:
                cursor.execute(
                    "DELETE FROM xmr_split_data WHERE bid_id = :bid_id AND msg_type = :msg_type AND addr_from = :addr_from AND parent_msg_id IS NULL AND created_at < :sent",
                    {
                        "bid_id": bid_id,
                        "msg_type": int(XmrSplitMsgTypes.BID),
                        "addr_from": offer.addr_from,
                        "sent": msg["sent"],
                    },
                )
            self.saveBid(bid_id, bid, xmr_swap=xmr_swap, cursor=cursor)
            if not replacing:
                self.notify(NT.BID_ACCEPTED, {"bid_id": bid_id.hex()}, cursor)
            if ci_to.curve_type() != Curves.ed25519:
                self.receiveXmrBid(bid, cursor)
        finally:
            self.closeDB(cursor)

    def processConnectRequest(self, msg) -> None:
        self.log.debug(
            "Processing connection request msg {}.".format(self.log.id(msg["msgid"]))
        )
        msg_bytes = self.getSmsgMsgBytes(msg)
        msg_data = ConnectReqMessage(init_all=False)
        msg_data.from_bytes(msg_bytes)

        req_data = json.loads(msg_data.request_data)

        if msg_data.request_type == ConnectionRequestTypes.ACK:
            processConnectRequestAck(self, msg, msg_data, req_data)
            return

        offer_id = bytes.fromhex(req_data["offer_id"])
        bidder_addr = req_data["bsx_address"]

        network_id: int = int(msg_data.network_type)
        ensure(
            network_id in (MessageNetworks.SIMPLEX, MessageNetworks.NOSTR),
            f"Unsupported connect request network: {network_id}",
        )
        net_i = self.getActiveNetworkInterface(network_id)
        try:
            cursor = self.openDB()
            offer = self.getOffer(offer_id, cursor)
            ensure(offer, f"Offer not found: {self.log.id(offer_id)}.")
            ensure(offer.was_sent, "Offer is not ours")
            ensure(offer.expire_at > self.getTime(), "Offer has expired")
            ensure(msg["from"] == bidder_addr, "Mismatched from address")
            ensure(msg["to"] == offer.addr_from, "Mismatched to address")

            if network_id == MessageNetworks.NOSTR:
                processNostrConnectRequest(self, net_i, msg, req_data, offer, cursor)
            else:
                processSimplexConnectRequest(self, net_i, req_data, offer, cursor)
        finally:
            self.closeDB(cursor)

    def routeEstablishedForBid(self, bid_id: bytes, cursor):
        self.log.info(f"Route established for bid {self.log.id(bid_id)}")

        bid, offer = self.getBidAndOffer(bid_id, cursor)
        ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")

        if bid.state != BidStates.CONNECT_REQ_SENT:
            self.log.debug(
                f"Bid {self.log.id(bid_id)} is not waiting for a route, state {BidStates(bid.state).name}."
            )
            return
        if bid.expire_at <= self.getTime():
            self.log.info(f"Not sending expired bid {self.log.id(bid_id)}.")
            return

        coin_from = Coins(offer.coin_from)
        coin_to = Coins(offer.coin_to)

        if offer.swap_type == SwapTypes.XMR_SWAP:
            # Built before an upgrade, it would be a new bid on a refused protocol
            if (
                bid.protocol_version < MINPROTO_VERSION_ADAPTOR_SIG
                or offer.protocol_version < MINPROTO_VERSION_ADAPTOR_SIG
            ):
                self.setBidError(
                    bid, "Incompatible bid protocol version", cursor=cursor
                )
                return
            xmr_swap = self.queryOne(XmrSwap, cursor, {"bid_id": bid.bid_id})

            reverse_bid: bool = self.is_reverse_ads_bid(coin_from, coin_to)
            if reverse_bid:
                bid_id = self.sendADSBidIntentMessage(bid, offer, cursor)
                bid.setState(BidStates.BID_REQUEST_SENT)
                self.log.info(f"Sent ADS_BID_LF {self.logIDB(xmr_swap.bid_id)}")
            else:
                bid_id = self.sendXmrBidMessage(bid, xmr_swap, offer, cursor)
                bid.setState(BidStates.BID_SENT)
                self.log.info(f"Sent XMR_BID_FL {self.logIDB(xmr_swap.bid_id)}")
            self.saveBidInSession(bid.bid_id, bid, cursor, xmr_swap)
        else:
            bid_id = self.sendBidMessage(bid, offer, cursor)
            bid.setState(BidStates.BID_SENT)
            self.log.info(f"Sent BID {self.log.id(bid_id)}")
            self.saveBidInSession(bid_id, bid, cursor)

    def processMsg(self, msg) -> None:
        try:
            if "hex" not in msg:
                if self.debug:
                    if "error" in msg:
                        self.log.debug(
                            "Message error {}: {}.".format(msg["msgid"], msg["error"])
                        )
                    raise ValueError("Invalid msg received {}.".format(msg["msgid"]))
                return
            if msg.get("payloadversion", 2) < 2:
                self.log.debug(
                    "Ignoring message {} with payload version 1.".format(msg["msgid"])
                )
                return

            network_type: str = msg.get("msg_net", "smsg")
            if network_type == "smsg":
                self.num_smsg_messages_received += 1
                msg["smsg_version"] = (
                    bytes.fromhex(msg["version"]) if "version" in msg else None
                )
            elif network_type in ("simplex", "nostr"):
                pass  # Counted when parsed
            else:
                self.log.warning(f"processMsg unknown network: {network_type}")
            if (
                network_type != "smsg"
                and msg["sent"] > self.getTime() + MSG_TIME_LEEWAY
            ):
                self.log.warning(
                    f"Ignoring message {self.log.id(msg['msgid'])} sent in the future."
                )
                return
            msg_type: int = int(msg["hex"][:2], 16)

            if msg_type == MessageTypes.OFFER:
                self.processOffer(msg)
            elif msg_type == MessageTypes.OFFER_REVOKE:
                self.processOfferRevoke(msg)
            # TODO: When changing from wallet keys (encrypted/locked) handle swap messages while locked
            elif msg_type == MessageTypes.BID:
                self.processBid(msg)
            elif msg_type == MessageTypes.BID_ACCEPT:
                self.processBidAccept(msg)
            elif msg_type == MessageTypes.XMR_BID_FL:
                self.processXmrBid(msg)
            elif msg_type == MessageTypes.XMR_BID_ACCEPT_LF:
                self.processXmrBidAccept(msg)
            elif msg_type == MessageTypes.XMR_BID_TXN_SIGS_FL:
                self.processXmrBidCoinALockSigs(msg)
            elif msg_type == MessageTypes.XMR_BID_LOCK_SPEND_TX_LF:
                self.processXmrBidLockSpendTx(msg)
            elif msg_type == MessageTypes.XMR_BID_SPLIT:
                self.processXmrSplitMessage(msg)
            elif msg_type == MessageTypes.XMR_BID_LOCK_RELEASE_LF:
                self.processXmrLockReleaseMessage(msg)
            elif msg_type == MessageTypes.EVM_XMR_BID_FL:
                evm_xmr_swap_1.processEvmXmrBid(self, msg)
            elif msg_type == MessageTypes.EVM_XMR_BID_ACCEPT_LF:
                evm_xmr_swap_1.processEvmXmrBidAccept(self, msg)
            elif msg_type == MessageTypes.EVM_XMR_LOCK:
                evm_xmr_swap_1.processEvmXmrLock(self, msg)
            elif msg_type == MessageTypes.ADS_BID_LF:
                self.processADSBidReversed(msg)
            elif msg_type == MessageTypes.ADS_BID_ACCEPT_FL:
                self.processADSBidReversedAccept(msg)
            elif msg_type == MessageTypes.CONNECT_REQ:
                self.processConnectRequest(msg)
            elif msg_type == MessageTypes.PORTAL_OFFER:
                self.processPortalOffer(msg)
            elif msg_type == MessageTypes.PORTAL_SEND:
                self.processPortalMessage(msg)

        except InactiveCoin as ex:
            self.log.debug(
                f"Ignoring message involving inactive coin {Coins(ex.coinid).name}, type {MessageTypes(msg_type).name}."
            )
        except RevokedOffer as ex:
            self.log.debug(str(ex))
        except IncompatibleProtocol as ex:
            self.log.warning(f"processMsg {self.log.short_id(msg['msgid'])}: {ex}")
        except UnknownCoin as ex:
            self.log.info(f"processMsg {self.log.short_id(msg['msgid'])}: {ex}")
        except Exception as ex:
            self.log.error(f"processMsg {self.log.short_id(msg['msgid'])}: {ex}")
            if self.debug_logs:
                self.log.error(traceback.format_exc())
                self.logEvent(
                    Concepts.NETWORK_MESSAGE,
                    bytes.fromhex(msg["msgid"]),
                    EventLogTypes.ERROR,
                    str(ex),
                    None,
                )

    def processZmqHashwtx(self, message) -> None:
        try:
            if Coins.PART not in self.coin_clients:
                return

            self.thread_pool.submit(self._processZmqHashwtxAsync)

        except Exception as e:
            self.log.warning(f"Error processing PART wallet transaction: {e}")
            if self.debug_logs:
                self.log.error(traceback.format_exc())

    def _processZmqHashwtxAsync(self) -> None:
        try:
            ci = self.ci(Coins.PART)
            cc = self.coin_clients[Coins.PART]
            current_height = cc.get("chain_height", 0)

            checkAndNotifyBalanceChange(self, Coins.PART, ci, cc, current_height, "zmq")

        except Exception as e:
            self.log.warning(f"Error processing PART wallet transaction: {e}")
            if self.debug_logs:
                self.log.error(traceback.format_exc())

    def expireBidsAndOffers(self, now) -> None:
        bids_to_expire = set()
        offers_to_expire = set()
        check_records: bool = False

        for i, (bid_id, expired_at) in enumerate(self._expiring_bids):
            if expired_at <= now:
                bids_to_expire.add(bid_id)
                self._expiring_bids.pop(i)
        for i, (offer_id, expired_at) in enumerate(self._expiring_offers):
            if expired_at <= now:
                offers_to_expire.add(offer_id)
                self._expiring_offers.pop(i)

        if self.checkDue(
            now,
            self._last_checked_expiring_bids_offers,
            self.check_expiring_bids_offers_seconds,
        ):
            check_records = True
            self._last_checked_expiring_bids_offers = now

        if (
            len(bids_to_expire) == 0
            and len(offers_to_expire) == 0
            and check_records is False
        ):
            return

        bids_expired: int = 0
        offers_expired: int = 0
        expired_offer_ids = []
        try:
            cursor = self.openDB()

            if check_records:
                query = """SELECT 1, b.bid_id, b.expire_at FROM bids AS b, bidstates AS s WHERE b.active_ind = 1 AND b.expire_at <= :check_time AND s.state_id = b.state AND s.can_expire
                           UNION ALL
                           SELECT 2, offer_id, expire_at FROM offers WHERE active_ind = 1 AND state IN (:offer_received, :offer_sent) AND expire_at <= :check_time
                """
                q = cursor.execute(
                    query,
                    {
                        "offer_received": int(OfferStates.OFFER_RECEIVED),
                        "offer_sent": int(OfferStates.OFFER_SENT),
                        "check_time": now + self.check_expiring_bids_offers_seconds,
                    },
                )
                for entry in q:
                    record_id = entry[1]
                    expire_at = entry[2]
                    if entry[0] == 1:
                        if expire_at > now:
                            self._expiring_bids.append((record_id, expire_at))
                        else:
                            bids_to_expire.add(record_id)
                    elif entry[0] == 2:
                        if expire_at > now:
                            self._expiring_offers.append((record_id, expire_at))
                        else:
                            offers_to_expire.add(record_id)

            for bid_id in bids_to_expire:
                query = "SELECT b.states FROM bids AS b, bidstates AS s WHERE b.bid_id = :bid_id AND b.active_ind = 1 AND s.state_id = b.state AND s.can_expire"
                rows = cursor.execute(
                    query,
                    {
                        "bid_id": bid_id,
                    },
                ).fetchall()
                if len(rows) > 0:
                    new_state: int = int(BidStates.BID_EXPIRED)
                    states = (
                        bytes() if rows[0][0] is None else rows[0][0]
                    ) + pack_state(new_state, now)
                    query = "UPDATE bids SET state = :new_state, states = :states WHERE bid_id = :bid_id"
                    cursor.execute(
                        query,
                        {"bid_id": bid_id, "new_state": new_state, "states": states},
                    )
                    bids_expired += 1

                    # unlock inputs from inactive/expired
                    query = "SELECT o.coin_to FROM bids AS b, offers AS o WHERE b.bid_id = :bid_id AND o.offer_id = b.offer_id"
                    coin_rows = cursor.execute(query, {"bid_id": bid_id}).fetchall()
                    if len(coin_rows) > 0:
                        self.unlockPrefundedTxInputs(
                            bid_id, Coins(coin_rows[0][0]), cursor
                        )
                        self.unlockPlanReservedOutputs(
                            bid_id, Coins(coin_rows[0][0]), cursor
                        )
                        self.returnUnpaidXmrSwapAddresses(bid_id, False, cursor)
            for offer_id in offers_to_expire:
                query = "SELECT states FROM offers WHERE offer_id = :offer_id AND active_ind = 1 AND state IN (:offer_received, :offer_sent)"
                rows = cursor.execute(
                    query,
                    {
                        "offer_id": offer_id,
                        "offer_received": int(OfferStates.OFFER_RECEIVED),
                        "offer_sent": int(OfferStates.OFFER_SENT),
                    },
                ).fetchall()
                if len(rows) > 0:
                    new_state: int = int(OfferStates.OFFER_EXPIRED)
                    states = (
                        bytes() if rows[0][0] is None else rows[0][0]
                    ) + pack_state(new_state, now)
                    query = "UPDATE offers SET state = :new_state, states = :states WHERE offer_id = :offer_id"
                    cursor.execute(
                        query,
                        {
                            "offer_id": offer_id,
                            "new_state": new_state,
                            "states": states,
                        },
                    )
                    offers_expired += 1
                    expired_offer_ids.append(offer_id)
        finally:
            self.closeDB(cursor)

        if bids_expired + offers_expired > 0:
            mb = "" if bids_expired == 1 else "s"
            mo = "" if offers_expired == 1 else "s"
            self.log.debug(
                f"Expired {bids_expired} bid{mb} and {offers_expired} offer{mo}"
            )

        if self.ws_server and len(expired_offer_ids) > 0:
            for offer_id in expired_offer_ids:
                offer_id_hex = (
                    offer_id.hex() if hasattr(offer_id, "hex") else str(offer_id)
                )
                self.ws_server.send_message_to_all(
                    json.dumps({"event": "offer_expired", "offer_id": offer_id_hex})
                )

    def update(self) -> None:
        if self.halted:
            return
        if self._zmq_queue_enabled and self.zmqSubscriber:
            try:
                if self._read_zmq_queue:
                    for _i in range(100):
                        topic, message, seq = self.zmqSubscriber.recv_multipart(
                            flags=zmq.NOBLOCK
                        )
                        if topic == b"smsg":
                            self.processZmqSmsg(message)
                        elif topic == b"hashwtx":
                            self.processZmqHashwtx(message)
            except zmq.Again as e:  # noqa: F841
                pass
            except Exception as e:
                self.logException(f"smsg zmq {e}")

        for k, future in list(self._electrum_spend_check_futures.items()):
            if future.done():
                try:
                    results = future.result()
                    self._processFetchedSpends(k, results)
                except Exception as e:
                    self.log.debug(
                        f"Background electrum spend check error for {Coins(k).name}: {e}"
                    )
                del self._electrum_spend_check_futures[k]

        self.updateNetwork()

        try:
            # TODO: Wait for blocks / txns, would need to check multiple coins
            now: int = self.getTime()
            self.expireBidsAndOffers(now)

            if self.glue_server:
                try:
                    self.glue_server.update(self, now)
                except Exception as e:
                    self.logException(f"glue_server update {e}")

            to_remove = []
            if self.checkDue(
                now, self._last_checked_progress, self.check_progress_seconds
            ):
                if self._activate_retry:
                    self.retryBidActivation()
                for bid_id in list(self.swaps_in_progress):
                    # The glue handles messages between swaps, which can replace or end an entry
                    v = self.swaps_in_progress.get(bid_id)
                    if v is None:
                        continue
                    bid, offer = v
                    try:
                        if self.checkBidState(bid_id, bid, offer) is True:
                            to_remove.append((bid_id, bid, offer))
                    except Exception as ex:
                        if self.debug_logs:
                            self.log.error("checkBidState %s", traceback.format_exc())
                        if self.isBidTransientError(bid_id, ex, None):
                            self.log.warning(
                                f"checkBidState {self.log.id(bid_id)} {ex}."
                            )
                            if not isinstance(ex, ChainNotSyncedError):
                                self.logBidEvent(
                                    bid_id,
                                    EventLogTypes.SYSTEM_WARNING,
                                    "No connection to daemon",
                                    cursor=None,
                                )
                        else:
                            self.log.error(f"checkBidState {self.log.id(bid_id)} {ex}.")
                            self.setBidError(bid, str(ex))
                    if self.glue_server:
                        try:
                            self.glue_server.betweenSwapWork()
                        except Exception as e:
                            self.logException(f"glue_server betweenSwapWork {e}")

                for bid_id, bid, offer in to_remove:
                    self.deactivateBid(None, offer, bid)

                if not self.getLockedState()[1]:
                    for coin_type in self.evm_contract_coins:
                        if coin_type in self.coin_clients and self.isCoinActive(
                            coin_type
                        ):
                            try:
                                self.ci(coin_type).bumpTxs()
                            except Exception as e:
                                self.log.warning(
                                    f"Bumping {Coins(coin_type).name} txs failed: {e}"
                                )

                if self._wallet_manager:
                    for bid_id, v in list(self.swaps_in_progress.items()):
                        bid, offer = v
                        try:
                            for coin_type in (
                                Coins(offer.coin_from),
                                Coins(offer.coin_to),
                            ):
                                cc = self.coin_clients.get(coin_type)
                                if cc and cc.get("connection_type") == "electrum":
                                    self._wallet_manager.extendLocksForBid(
                                        coin_type, bid.bid_id, extend_seconds=3600
                                    )
                        except Exception as e:
                            self.log.debug(f"Failed to extend UTXO locks for bid: {e}")

                self._last_checked_progress = now

            if self.checkDue(
                now, self._last_checked_watched, self.check_watched_seconds
            ):
                try:
                    self.checkWatched()
                except Exception as ex:
                    self.logException(f"checkWatched {ex}")
                finally:
                    self._last_checked_watched = now

            if self.checkDue(
                now, self._last_checked_expired, self.check_expired_seconds
            ):
                # One failing step must not stop the rest, or the update loop after it
                for expiry_step in (
                    self.expireMessages,
                    self.expireMessageRoutes,
                    self.retireUnusedSMSGAddresses,
                    self.expireDBRecords,
                    self.checkAcceptedBids,
                    self.checkStandingOfferWalletFloors,
                ):
                    try:
                        expiry_step()
                    except Exception as ex:
                        self.logException(f"{expiry_step.__name__} {ex}")
                self._last_checked_expired = now

                if self._wallet_manager:
                    try:
                        self._wallet_manager.cleanupExpiredLocks()
                        self._wallet_manager.cleanupExpiredTxCache()
                        self._wallet_manager.cleanupConfirmedTxs()
                    except Exception as e:
                        self.log.debug(f"Wallet manager cleanup error: {e}")

                if self._max_logfile_bytes > 0:
                    logfile_size: int = self.fp.tell()
                    self.log.debug(f"Log file bytes: {logfile_size}.")
                    if logfile_size > self._max_logfile_bytes:
                        for i, log_handler in enumerate(self.log.handlers):
                            stream_name = getattr(log_handler.stream, "name", "")
                            if stream_name.endswith(".log"):
                                del self.log.handlers[i]
                                break

                        self.fp.close()
                        log_path = os.path.join(self.data_dir, "basicswap.log")
                        if self._max_logfiles == 1:
                            os.remove(log_path)
                        else:
                            last_log = os.path.join(
                                self.data_dir,
                                f"basicswap_{self._max_logfiles - 1:0>2}.log",
                            )
                            if os.path.exists(last_log):
                                os.remove(last_log)

                            for i in range(self._max_logfiles - 2, 0, -1):
                                path_from = os.path.join(
                                    self.data_dir, f"basicswap_{i:0>2}.log"
                                )
                                path_to = os.path.join(
                                    self.data_dir, f"basicswap_{i + 1:0>2}.log"
                                )
                                if os.path.exists(path_from):
                                    os.rename(path_from, path_to)

                            log_path = os.path.join(self.data_dir, "basicswap.log")
                            os.rename(
                                log_path,
                                os.path.join(self.data_dir, "basicswap_01.log"),
                            )

                        self.openLogFile()

                        stream_fp = logging.StreamHandler(self.fp)
                        stream_fp.setFormatter(self.log_formatter)
                        self.log.addHandler(stream_fp)
                        self.log.info("Log file rotated.")

            if self.checkDue(
                now, self._last_checked_actions, self.check_actions_seconds
            ):
                self.checkQueuedActions()
                self._last_checked_actions = now

            if self.checkDue(
                now,
                self._last_checked_pending_routes,
                self.check_pending_routes_seconds,
            ):
                self.checkPendingMessageRoutes()
                self._last_checked_pending_routes = now

            if self.checkDue(
                now,
                self._last_checked_split_messages,
                self.check_split_messages_seconds,
            ):
                self.checkSplitMessages()
                self._last_checked_split_messages = now

            if len(to_remove) > 0 or self.checkDue(
                now,
                self._last_checked_delayed_auto_accept,
                self.check_delayed_auto_accept_seconds,
            ):
                self.checkDelayedAutoAccept()
                self._last_checked_delayed_auto_accept = now

            if now - self._last_checked_updates >= self.check_updates_seconds:
                self.checkForUpdates()

            if self.checkDue(now, self._last_checked_pending_sweeps, 60):
                self._retryPendingSweeps()
                self._last_checked_pending_sweeps = now

            if self.checkDue(now, self._last_checked_onion, 300):
                self._ensureOnion()

        except Exception as ex:
            self.logException(f"update {ex}")

    def manualBidUpdate(self, bid_id: bytes, data) -> None:
        self.log.info(f"Manually updating bid {self.log.id(bid_id)}.")

        add_bid_action = -1
        try:
            cursor = self.openDB()
            bid, offer = self.getBidAndOffer(bid_id, cursor)
            ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
            ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")

            has_changed = False
            if bid.state != data["bid_state"]:
                bid.setState(data["bid_state"])
                self.log.warning(f"Set state to {strBidState(bid.state)}.")
                has_changed = True

            if data.get("bid_action", -1) != -1:
                self.log.warning(
                    "Adding action {}.".format(ActionTypes(data["bid_action"]).name)
                )
                add_bid_action = ActionTypes(data["bid_action"])
                has_changed = True

            if "debug_ind" in data:
                if bid.debug_ind != data["debug_ind"]:
                    if bid.debug_ind is None and data["debug_ind"] == -1:
                        pass  # Already unset
                    else:
                        bid.debug_ind = data["debug_ind"]
                        self.log.debug(
                            f"Bid {self.log.id(bid_id)} Setting debug flag: {bid.debug_ind}"
                        )
                        has_changed = True

            if data.get("kbs_other", None) is not None:
                return xmr_swap_1.recoverNoScriptTxnWithKey(
                    self, bid_id, data["kbs_other"], cursor
                )

            if has_changed:
                activate_bid = False
                if bid.state and isActiveBidState(bid.state):
                    activate_bid = True

                if add_bid_action > -1:
                    delay = self.get_delay_event_seconds()
                    self.createActionInSession(delay, add_bid_action, bid_id, cursor)

                if activate_bid:
                    self.activateBid(cursor, bid)
                else:
                    self.deactivateBid(cursor, offer, bid)

                self.saveBidInSession(bid_id, bid, cursor)
                self.commitDB()
            else:
                raise ValueError("No changes")
        finally:
            self.closeDB(cursor, commit=False)

    def sweepSwipePayout(self, bid_id: bytes) -> str | None:
        self.log.info(
            f"Manually sweeping the swipe payout for bid {self.log.id(bid_id)}."
        )
        try:
            cursor = self.openDB()
            bid, xmr_swap = self.getXmrBidFromSession(cursor, bid_id)
            ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
            ensure(xmr_swap, f"Adaptor-sig swap not found: {self.log.id(bid_id)}.")
            offer, _ = self.getXmrOfferFromSession(cursor, bid.offer_id)
            ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
            ensure(
                TxTypes.MERCY not in bid.txns, "A mercy tx has spent the swipe payout"
            )
            ensure(
                bid.state != BidStates.XMR_SWAP_FAILED_SWIPED_SENDING_MERCY
                and self.countQueuedActions(cursor, bid_id, ActionTypes.SEND_MERCY_TX)
                < 1,
                "A mercy tx is still to be sent",
            )

            reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
            ci_from = self.ci(Coins(offer.coin_to if reverse_bid else offer.coin_from))
            txid_hex = self._sweepSwipePayout(ci_from, bid, offer, xmr_swap, cursor)
            self.saveBidInSession(bid_id, bid, cursor, xmr_swap)
            self.commitDB()
            return txid_hex
        finally:
            self.closeDB(cursor, commit=False)

    def editGeneralSettings(self, data):
        self.log.info("Updating general settings.")
        settings_changed = False
        rate_sources_changed = False
        suggest_reboot = False
        settings_copy = copy.deepcopy(self.settings)
        with self.mxDB:
            if "debug" in data:
                new_value = data["debug"]
                ensure(isinstance(new_value, bool), "New debug value not boolean")
                if settings_copy.get("debug", False) != new_value:
                    self.debug = new_value
                    settings_copy["debug"] = new_value
                    settings_changed = True

            if "debug_ui" in data:
                new_value = data["debug_ui"]
                ensure(isinstance(new_value, bool), "New debug_ui value not boolean")
                if settings_copy.get("debug_ui", False) != new_value:
                    self.debug_ui = new_value
                    settings_copy["debug_ui"] = new_value
                    settings_changed = True

            if "log_level" in data:
                new_value = data["log_level"]
                ensure(new_value in ("debug", "info"), "Unknown log_level value")
                ensure(
                    not (new_value == "debug" and self.log.safe_logs),
                    "Safe logs mode is incompatible with debug logs",
                )
                if settings_copy.get("log_level") != new_value:
                    self.debug_logs = new_value == "debug"
                    self.log.setLevel(
                        logging.DEBUG if self.debug_logs else logging.INFO
                    )
                    settings_copy["log_level"] = new_value
                    settings_changed = True

            if "expire_unused_offers" in data:
                new_value = data["expire_unused_offers"]
                ensure(
                    isinstance(new_value, bool),
                    "New expire_unused_offers value not boolean",
                )
                if settings_copy.get("expire_unused_offers", True) != new_value:
                    self._expire_unused_offers = new_value
                    settings_copy["expire_unused_offers"] = new_value
                    settings_changed = True

            if "expire_db_records" in data:
                new_value = data["expire_db_records"]
                ensure(
                    isinstance(new_value, bool),
                    "New expire_db_records value not boolean",
                )
                if settings_copy.get("expire_db_records", False) != new_value:
                    self._expire_db_records = new_value
                    settings_copy["expire_db_records"] = new_value
                    settings_changed = True

            if "show_chart" in data:
                new_value = data["show_chart"]
                ensure(isinstance(new_value, bool), "New show_chart value not boolean")
                if settings_copy.get("show_chart", True) != new_value:
                    settings_copy["show_chart"] = new_value
                    settings_changed = True

            if "coingecko_api_key" in data:
                new_value = data["coingecko_api_key"]
                ensure(
                    isinstance(new_value, str),
                    "New coingecko_api_key value not a string",
                )
                ensure(len(new_value) <= 128, "New coingecko_api_keyvalue too long")
                if new_value == "":
                    if (
                        "coingecko_api_key" in settings_copy
                        or "coingecko_api_key_enc" in settings_copy
                    ):
                        settings_copy.pop("coingecko_api_key", None)
                        settings_copy.pop("coingecko_api_key_enc", None)
                        settings_changed = True
                elif all(c in string.hexdigits for c in new_value):
                    if settings_copy.get("coingecko_api_key", "") != new_value:
                        settings_copy["coingecko_api_key"] = new_value
                        if "coingecko_api_key_enc" in settings_copy:
                            settings_copy.pop("coingecko_api_key_enc")
                        settings_changed = True
                else:
                    # Encode value as hex to avoid escaping
                    new_value = new_value.encode("UTF-8").hex()
                    if settings_copy.get("coingecko_api_key_enc", "") != new_value:
                        settings_copy["coingecko_api_key_enc"] = new_value
                        if "coingecko_api_key" in settings_copy:
                            settings_copy.pop("coingecko_api_key")
                        settings_changed = True

            if "coingecko_api_plan" in data:
                new_value = data["coingecko_api_plan"]
                ensure(
                    new_value in ("demo", "pro"),
                    "New coingecko_api_plan value not demo or pro",
                )
                if settings_copy.get("coingecko_api_plan", "demo") != new_value:
                    settings_copy["coingecko_api_plan"] = new_value
                    settings_changed = True

            if "enabled_chart_coins" in data:
                new_value = data["enabled_chart_coins"].strip()
                ensure(
                    isinstance(new_value, str),
                    "New enabled_chart_coins value not a string",
                )
                if new_value.lower() == "all" or new_value == "":
                    pass
                else:
                    tickers = new_value.split(",")
                    seen_tickers = []
                    for ticker in tickers:
                        upcased_ticker = ticker.strip().upper()
                        if upcased_ticker.lower() not in ticker_map:
                            raise ValueError(f"Unknown coin: {ticker}")
                        if upcased_ticker in seen_tickers:
                            raise ValueError(f"Duplicate coin: {ticker}")
                        seen_tickers.append(upcased_ticker)
                if settings_copy.get("enabled_chart_coins", "") != new_value:
                    settings_copy["enabled_chart_coins"] = new_value
                    settings_changed = True

            if "rate_sources" in data:
                new_value = data["rate_sources"]
                ensure(isinstance(new_value, dict), "New rate_sources value not a dict")
                for k, v in new_value.items():
                    ensure(k in rate_sources_ordered, f"Unknown rate source {k}")
                    ensure(isinstance(v, bool), f"Rate source {k} value not boolean")
                if settings_copy.get("rate_sources", {}) != new_value:
                    settings_copy["rate_sources"] = new_value
                    settings_changed = True
                    rate_sources_changed = True

            if "notifications_new_offers" in data:
                new_value = data["notifications_new_offers"]
                ensure(
                    isinstance(new_value, bool),
                    "New notifications_new_offers value not boolean",
                )
                if settings_copy.get("notifications_new_offers", False) != new_value:
                    settings_copy["notifications_new_offers"] = new_value
                    settings_changed = True

            if "notifications_new_bids" in data:
                new_value = data["notifications_new_bids"]
                ensure(
                    isinstance(new_value, bool),
                    "New notifications_new_bids value not boolean",
                )
                if settings_copy.get("notifications_new_bids", True) != new_value:
                    settings_copy["notifications_new_bids"] = new_value
                    settings_changed = True

            if "notifications_bid_accepted" in data:
                new_value = data["notifications_bid_accepted"]
                ensure(
                    isinstance(new_value, bool),
                    "New notifications_bid_accepted value not boolean",
                )
                if settings_copy.get("notifications_bid_accepted", True) != new_value:
                    settings_copy["notifications_bid_accepted"] = new_value
                    settings_changed = True

            if "notifications_balance_changes" in data:
                new_value = data["notifications_balance_changes"]
                ensure(
                    isinstance(new_value, bool),
                    "New notifications_balance_changes value not boolean",
                )
                if (
                    settings_copy.get("notifications_balance_changes", True)
                    != new_value
                ):
                    settings_copy["notifications_balance_changes"] = new_value
                    settings_changed = True

            if "notifications_outgoing_transactions" in data:
                new_value = data["notifications_outgoing_transactions"]
                ensure(
                    isinstance(new_value, bool),
                    "New notifications_outgoing_transactions value not boolean",
                )
                if (
                    settings_copy.get("notifications_outgoing_transactions", True)
                    != new_value
                ):
                    settings_copy["notifications_outgoing_transactions"] = new_value
                    settings_changed = True

            if "notifications_swap_completed" in data:
                new_value = data["notifications_swap_completed"]
                ensure(
                    isinstance(new_value, bool),
                    "New notifications_swap_completed value not boolean",
                )
                if settings_copy.get("notifications_swap_completed", True) != new_value:
                    settings_copy["notifications_swap_completed"] = new_value
                    settings_changed = True

            if "client_auth_hash" in data:
                new_value = data["client_auth_hash"]
                if new_value:
                    ensure(
                        isinstance(new_value, str),
                        "New client_auth_hash value not a string",
                    )
                    if settings_copy.get("client_auth_hash") != new_value:
                        settings_copy["client_auth_hash"] = new_value
                        settings_changed = True
                elif "client_auth_hash" in settings_copy:
                    settings_copy.pop("client_auth_hash")
                    settings_changed = True

            if "session_timeout_minutes" in data:
                new_value = data["session_timeout_minutes"]
                ensure(
                    isinstance(new_value, int),
                    "New session_timeout_minutes value not integer",
                )
                ensure(
                    1 <= new_value <= 10080,
                    "session_timeout_minutes must be between 1 and 10080 minutes",
                )
                if settings_copy.get("session_timeout_minutes", 60) != new_value:
                    settings_copy["session_timeout_minutes"] = new_value
                    settings_changed = True

            if "notifications_duration" in data:
                new_value = data["notifications_duration"]
                ensure(
                    isinstance(new_value, int),
                    "New notifications_duration value not integer",
                )
                ensure(
                    5 <= new_value <= 60,
                    "notifications_duration must be between 5 and 60 seconds",
                )
                if settings_copy.get("notifications_duration", 20) != new_value:
                    settings_copy["notifications_duration"] = new_value
                    settings_changed = True

            if "check_updates" in data:
                new_value = data["check_updates"]
                ensure(
                    isinstance(new_value, bool), "New check_updates value not boolean"
                )
                if settings_copy.get("check_updates", True) != new_value:
                    settings_copy["check_updates"] = new_value
                    settings_changed = True

            if "check_updates_seconds" in data:
                new_value = data["check_updates_seconds"]
                ensure(
                    isinstance(new_value, int),
                    "New check_updates_seconds value not integer",
                )
                ensure(
                    60 * 60 <= new_value <= 7 * 24 * 60 * 60,
                    "check_updates_seconds must be between 3600 and 604800 seconds",
                )
                if settings_copy.get("check_updates_seconds", 4 * 60 * 60) != new_value:
                    self.check_updates_seconds = new_value
                    settings_copy["check_updates_seconds"] = new_value
                    settings_changed = True

            if settings_changed:
                settings_path = os.path.join(self.data_dir, cfg.CONFIG_FILENAME)
                settings_path_new = settings_path + ".new"
                shutil.copyfile(settings_path, settings_path + ".last")
                with open(settings_path_new, "w") as fp:
                    json.dump(settings_copy, fp, indent=4)
                shutil.move(settings_path_new, settings_path)
                self.settings = settings_copy
                if rate_sources_changed:
                    self._last_price_fetch = 0
        return settings_changed, suggest_reboot

    def editNetworkSettings(self, network_type: str, data):
        self.log.info(f"Updating network settings {network_type}.")
        ensure(
            network_type in ("smsg", "simplex", "nostr"),
            f"Unknown network type {network_type}",
        )
        settings_changed = False
        suggest_reboot = False
        with self.mxDB:
            settings_copy = copy.deepcopy(self.settings)
            network_config_list = settings_copy.get("networks", [])
            if len(network_config_list) < 1:
                network_config_list = [{"type": "smsg", "enabled": True}]
                settings_copy["networks"] = network_config_list

            network = None
            for n in network_config_list:
                if n.get("type", "unknown") == network_type:
                    network = n
                    break
            if network is None:
                if data.get("add") is True:
                    if network_type == "nostr":
                        network = nostr_prepare.getNewConfig()
                    elif network_type == "smsg":
                        network = {"type": "smsg", "enabled": True}
                    else:
                        raise ValueError(
                            f"Network {network_type} cannot be added from the UI. "
                            f"Use basicswap-prepare --addnetwork={network_type} first."
                        )
                    network_config_list.append(network)
                    settings_changed = True
                    suggest_reboot = True
                elif network_type == "smsg":
                    network = {"type": "smsg", "enabled": False}
                    network_config_list.append(network)
                else:
                    raise ValueError(
                        f"Network {network_type} is not configured. Use basicswap-prepare --addnetwork={network_type} first."
                    )

            if "enabled" in data:
                new_value = data["enabled"]
                ensure(isinstance(new_value, bool), "New enabled value not boolean")
                if new_value is False:
                    num_enabled: int = sum(
                        1 for n in network_config_list if n.get("enabled", True)
                    )
                    if num_enabled <= 1 and network.get("enabled", True):
                        raise ValueError("Cannot disable the last enabled network.")
                if network.get("enabled", True) != new_value:
                    network["enabled"] = new_value
                    settings_changed = True
                    suggest_reboot = True

            if network_type == "nostr":
                if "relays" in data:
                    new_value = data["relays"]
                    ensure(isinstance(new_value, list), "New relays value not a list")
                    ensure(len(new_value) > 0, "At least one relay is required")
                    for relay in new_value:
                        ensure(
                            isinstance(relay, str)
                            and relay.startswith(("ws://", "wss://")),
                            f"Invalid relay url: {relay}",
                        )
                    if network.get("relays", []) != new_value:
                        network["relays"] = new_value
                        settings_changed = True
                        suggest_reboot = True

                if "pow_target" in data:
                    new_value = data["pow_target"]
                    ensure(
                        isinstance(new_value, int), "New pow_target value not integer"
                    )
                    ensure(
                        0 <= new_value <= MAX_POW_TARGET_BITS,
                        f"pow_target must be between 0 and {MAX_POW_TARGET_BITS}",
                    )
                    if network.get("pow_target", 0) != new_value:
                        network["pow_target"] = new_value
                        settings_changed = True
                        suggest_reboot = True

                if "min_incoming_pow" in data:
                    new_value = data["min_incoming_pow"]
                    ensure(
                        isinstance(new_value, int),
                        "New min_incoming_pow value not integer",
                    )
                    ensure(
                        0 <= new_value <= MAX_POW_TARGET_BITS,
                        f"min_incoming_pow must be between 0 and {MAX_POW_TARGET_BITS}",
                    )
                    if network.get("min_incoming_pow", 0) != new_value:
                        network["min_incoming_pow"] = new_value
                        settings_changed = True
                        suggest_reboot = True

                if data.get("regenerate_key", False) is True:
                    network["private_key"] = newNostrRouteKey()[0]
                    settings_changed = True
                    suggest_reboot = True

            if network_type == "simplex":
                if "server_address" in data:
                    new_value = data["server_address"]
                    ensure(
                        isinstance(new_value, str)
                        and isValidSmpServerAddress(new_value),
                        "Invalid server address",
                    )
                    if network.get("server_address", "") != new_value:
                        network["server_address"] = new_value
                        settings_changed = True
                        suggest_reboot = True

                if "ws_port" in data:
                    new_value = data["ws_port"]
                    ensure(isinstance(new_value, int), "New ws_port value not integer")
                    ensure(1 <= new_value <= 65535, "Invalid ws_port")
                    if network.get("ws_port", 0) != new_value:
                        network["ws_port"] = new_value
                        settings_changed = True
                        suggest_reboot = True

                if "group_link" in data:
                    new_value = data["group_link"]
                    ensure(isinstance(new_value, str), "Invalid group link")
                    ensure(new_value.strip() != "", "Group link must not be empty")
                    if network.get("group_link", "") != new_value:
                        network["group_link"] = new_value
                        settings_changed = True
                        suggest_reboot = True

            if settings_changed:
                settings_path = os.path.join(self.data_dir, cfg.CONFIG_FILENAME)
                settings_path_new = settings_path + ".new"
                shutil.copyfile(settings_path, settings_path + ".last")
                with open(settings_path_new, "w") as fp:
                    json.dump(settings_copy, fp, indent=4)
                shutil.move(settings_path_new, settings_path)
                self.settings = settings_copy
        return settings_changed, suggest_reboot

    def editBridgeNetworksSetting(self, enabled: bool):
        ensure(isinstance(enabled, bool), "New bridge_networks value not boolean")
        self.log.info(f"Setting bridge_networks: {enabled}.")
        settings_changed = False
        suggest_reboot = False
        with self.mxDB:
            settings_copy = copy.deepcopy(self.settings)
            if settings_copy.get("bridge_networks", False) != enabled:
                if enabled:
                    num_enabled: int = sum(
                        1
                        for n in settings_copy.get(
                            "networks", [{"type": "smsg", "enabled": True}]
                        )
                        if n.get("enabled", True)
                    )
                    if num_enabled < 2:
                        raise ValueError(
                            "Bridging requires at least two enabled networks."
                        )
                settings_copy["bridge_networks"] = enabled
                settings_changed = True
                suggest_reboot = True

                settings_path = os.path.join(self.data_dir, cfg.CONFIG_FILENAME)
                settings_path_new = settings_path + ".new"
                shutil.copyfile(settings_path, settings_path + ".last")
                with open(settings_path_new, "w") as fp:
                    json.dump(settings_copy, fp, indent=4)
                shutil.move(settings_path_new, settings_path)
                self.settings = settings_copy
        return settings_changed, suggest_reboot

    def editSettings(self, coin_name: str, data):
        self.log.info(f"Updating settings {coin_name}.")
        settings_changed = False
        suggest_reboot = False
        migration_message = None

        if "connection_type" in data:
            new_connection_type = data["connection_type"]
            old_connection_type = self.settings["chainclients"][coin_name].get(
                "connection_type"
            )
            if old_connection_type != new_connection_type:
                coin_id = self.getCoinIdFromName(coin_name)
                display_name = getCoinName(coin_id)
                if self.walletHasActiveSwap(coin_id):
                    raise ValueError(
                        f"Cannot switch {display_name} modes while a swap is in progress"
                    )

                if old_connection_type == "rpc" and new_connection_type == "electrum":
                    migration_result = self._migrateWalletToLiteMode(coin_id)
                    if migration_result.get("success"):
                        count = migration_result.get("count", 0)
                        self.log.info(
                            f"Lite wallet ready for {coin_name} with {count} addresses"
                        )
                        migration_message = (
                            f"Lite wallet ready for {display_name} ({count} addresses)."
                        )

                        auto_transfer_now = data.get("auto_transfer_now", False)
                        if auto_transfer_now:
                            transfer_result = self._consolidateLegacyFundsToSegwit(
                                coin_id
                            )
                            if transfer_result.get("success"):
                                self.log.info(
                                    f"Consolidated {transfer_result.get('amount', 0):.8f} {display_name} "
                                    f"from legacy addresses. TXID: {transfer_result.get('txid')}"
                                )
                                migration_message += f" Transferred {transfer_result.get('amount', 0):.8f} {display_name} to native segwit."
                            elif transfer_result.get("skipped"):
                                self.log.info(
                                    f"Legacy fund transfer skipped for {coin_name}: {transfer_result.get('reason')}"
                                )
                            elif transfer_result.get("error"):
                                self.log.warning(
                                    f"Legacy fund transfer warning for {coin_name}: {transfer_result.get('error')}"
                                )
                    else:
                        error = migration_result.get("error", "unknown")
                        self.log.warning(
                            f"Wallet migration warning for {coin_name}: {error}"
                        )
                        migration_message = f"Migration warning: {error}"

                elif old_connection_type == "electrum" and new_connection_type == "rpc":

                    empty_check = self._checkElectrumWalletEmpty(coin_id)
                    if not empty_check.get("empty", False):
                        reason = empty_check.get("reason", "")

                        auto_transfer_now = data.get("auto_transfer_now", False)

                        if reason == "has_balance" and auto_transfer_now:
                            self.log.info(
                                f"Auto-transfer requested for {coin_name} during mode switch"
                            )
                            sweep_result = self.sweepLiteWalletFunds(coin_id)
                            if sweep_result.get("success"):
                                self.log.info(
                                    f"Swept {sweep_result.get('amount', 0):.8f} {display_name} "
                                    f"to RPC wallet. TXID: {sweep_result.get('txid')}"
                                )
                                migration_message = (
                                    f"Transferred {sweep_result.get('amount', 0):.8f} {display_name} "
                                    f"to full node wallet."
                                )
                            elif sweep_result.get("skipped"):
                                self.log.info(
                                    f"Sweep skipped for {coin_name}: {sweep_result.get('reason')}"
                                )
                            else:
                                error = sweep_result.get("error", "Transfer failed")
                                self.log.warning(
                                    f"Transfer failed for {coin_name}, will retry after restart: {error}"
                                )
                                migration_message = (
                                    f"Could not transfer {display_name} now ({error}). "
                                    f"It will be retried after restart."
                                )
                        elif reason == "has_balance":
                            balance_msg = empty_check.get("message", "")
                            self.log.warning(
                                f"Switching {coin_name} to RPC without transfer: {balance_msg}"
                            )
                            migration_message = (
                                f"{display_name} has funds on lite wallet addresses. "
                                f"Keypool will be synced and rescan triggered."
                            )

                    sync_result = self._syncWalletIndicesToRPC(coin_id)
                    if sync_result.get("success"):
                        last_index = sync_result.get("last_index", 0)
                        self.log.info(
                            f"Synced wallet indices for {coin_name} to RPC (index: {last_index})"
                        )
                        if migration_message is None:
                            migration_message = (
                                f"Synced {display_name} wallet indices to full node."
                            )

        # Switched before taking mxDB, whose block has no DB connection
        coin_id = self.getCoinIdFromName(coin_name)
        switched_account_coin = None
        if "account" in data:
            new_account = int(data["account"])
            ensure(new_account >= 0, "Account must be 0 or more")
            if self.settings["chainclients"][coin_name].get(
                "account", 0
            ) != new_account and self.isCoinActive(coin_id):
                ci = self.ci(coin_id)
                # Held through the switch, so no bid takes the old address meanwhile
                cursor = self.openDB()
                try:
                    busy = evm_xmr_swap_1.evmAddressInOpenSwaps(
                        self, coin_id, ci.account.address, cursor
                    )
                    # Only this account's key can claim or refund its escrows
                    ensure(
                        not busy,
                        f"{ci.coin_name()} account {ci.getAccountIndex()} has "
                        "swaps in progress, switch once they finish",
                    )
                    ci.setAccountIndex(new_account)
                finally:
                    self.closeDB(cursor, commit=False)
                switched_account_coin = coin_id

        settings_copy = copy.deepcopy(self.settings)
        with self.mxDB:
            settings_cc = settings_copy["chainclients"][coin_name]
            if "lookups" in data:
                if settings_cc.get("chain_lookups", "local") != data["lookups"]:
                    settings_changed = True
                    settings_cc["chain_lookups"] = data["lookups"]
                    for coin, cc in self.coin_clients.items():
                        if cc["name"] == coin_name:
                            cc["chain_lookups"] = data["lookups"]
                            break

            for setting in (
                "manage_daemon",
                "rpchost",
                "rpcport",
                "automatically_select_daemon",
            ):
                if setting not in data:
                    continue
                if settings_cc.get(setting) != data[setting]:
                    settings_changed = True
                    # EVM coins apply node selection live, below
                    if settings_cc.get("connection_type") != "web3":
                        suggest_reboot = True
                    settings_cc[setting] = data[setting]

            if "remotedaemonurls" in data:
                remotedaemonurls_in = data["remotedaemonurls"].split("\n")
                remotedaemonurls = set()
                for url in remotedaemonurls_in:
                    if url.count(":") > 0:
                        remotedaemonurls.add(url.strip())

                if set(settings_cc.get("remote_daemon_urls", [])) != remotedaemonurls:
                    settings_cc["remote_daemon_urls"] = list(remotedaemonurls)
                    settings_changed = True
                    suggest_reboot = True

            # Ensure remote_daemon_urls appears in settings if automatically_select_daemon is present
            if (
                "automatically_select_daemon" in settings_cc
                and "remote_daemon_urls" not in settings_cc
            ):
                settings_cc["remote_daemon_urls"] = []
                settings_changed = True

            if "fee_priority" in data:
                new_fee_priority = data["fee_priority"]
                ensure(
                    new_fee_priority >= 0 and new_fee_priority < 4, "Invalid priority"
                )

                if settings_cc.get("fee_priority", 0) != new_fee_priority:
                    settings_changed = True
                    settings_cc["fee_priority"] = new_fee_priority
                    for coin, cc in self.coin_clients.items():
                        if cc["name"] == coin_name:
                            cc["fee_priority"] = new_fee_priority
                            if self.isCoinActive(coin):
                                self.ci(coin).setFeePriority(new_fee_priority)
                            break

            if "conf_target" in data:
                new_conf_target = data["conf_target"]
                ensure(
                    new_conf_target >= 1 and new_conf_target < 33, "Invalid conf_target"
                )

                if settings_cc.get("conf_target", 2) != new_conf_target:
                    settings_changed = True
                    settings_cc["conf_target"] = new_conf_target
                    for coin, cc in self.coin_clients.items():
                        if cc["name"] == coin_name:
                            cc["conf_target"] = new_conf_target
                            if self.isCoinActive(coin):
                                self.ci(coin).setConfTarget(new_conf_target)
                            break

            if "fee_extra_percent" in data:
                new_fee_extra_percent = data["fee_extra_percent"]
                ensure(
                    new_fee_extra_percent >= 0 and new_fee_extra_percent <= 100,
                    "Invalid fee_extra_percent",
                )
                if settings_cc.get("fee_extra_percent", 0) != new_fee_extra_percent:
                    settings_changed = True
                    settings_cc["fee_extra_percent"] = new_fee_extra_percent

            if "anon_tx_ring_size" in data:
                new_anon_tx_ring_size = data["anon_tx_ring_size"]
                ensure(
                    new_anon_tx_ring_size >= 3 and new_anon_tx_ring_size < 33,
                    "Invalid anon_tx_ring_size",
                )

                if settings_cc.get("anon_tx_ring_size", 12) != new_anon_tx_ring_size:
                    settings_changed = True
                    settings_cc["anon_tx_ring_size"] = new_anon_tx_ring_size
                    for coin, cc in self.coin_clients.items():
                        if cc["name"] == coin_name:
                            cc["anon_tx_ring_size"] = new_anon_tx_ring_size
                            if self.isCoinActive(coin):
                                self.ci(coin).setAnonTxRingSize(new_anon_tx_ring_size)
                            break

            if "wallet_pwd" in data:
                new_wallet_pwd = data["wallet_pwd"]
                if settings_cc.get("wallet_pwd", "") != new_wallet_pwd:
                    settings_changed = True
                    settings_cc["wallet_pwd"] = new_wallet_pwd

            if "account" in data and settings_cc.get("account", 0) != new_account:
                self.coin_clients[coin_id]["account"] = new_account
                settings_cc["account"] = new_account
                settings_changed = True

            if "rpc_url" in data:
                new_rpc_url = validateRpcUrl(data["rpc_url"])
                if settings_cc.get("rpc_url", "") != new_rpc_url:
                    settings_changed = True
                    settings_cc["rpc_url"] = new_rpc_url
                    self.coin_clients[coin_id]["rpc_url"] = new_rpc_url
                    if self.isCoinActive(coin_id):
                        self.ci(coin_id).setRpcUrl(new_rpc_url)

            if "rpc_nodes" in data:
                new_nodes = normaliseNodes(data["rpc_nodes"])
                for node in new_nodes:
                    validateRpcUrl(node["url"])
                if settings_cc.get("remote_daemon_urls") != new_nodes:
                    settings_changed = True
                    settings_cc["remote_daemon_urls"] = new_nodes
            if settings_cc.get("connection_type") == "web3" and any(
                k in data
                for k in ("rpc_url", "rpc_nodes", "automatically_select_daemon")
            ):
                nodes = nodesWithSelected(
                    settings_cc.get("remote_daemon_urls", []),
                    settings_cc.get("rpc_url", ""),
                )
                if settings_cc.get("remote_daemon_urls") != nodes:
                    settings_changed = True
                    settings_cc["remote_daemon_urls"] = nodes
                cc = self.coin_clients[coin_id]
                cc["remote_daemon_urls"] = settings_cc.get("remote_daemon_urls", [])
                cc["automatically_select_daemon"] = settings_cc.get(
                    "automatically_select_daemon", True
                )
                if self.isCoinActive(coin_id):
                    self.ci(coin_id).setNodes(
                        cc["remote_daemon_urls"], cc["automatically_select_daemon"]
                    )

            if "max_fee_per_gas" in data:
                new_max_fee = data["max_fee_per_gas"]
                if settings_cc.get("max_fee_per_gas") != new_max_fee:
                    settings_changed = True
                    # Absent, not None: None would read as no cap, not the default
                    for d in (settings_cc, self.coin_clients[coin_id]):
                        if new_max_fee is None:
                            d.pop("max_fee_per_gas", None)
                        else:
                            d["max_fee_per_gas"] = new_max_fee
                    if self.isCoinActive(coin_id):
                        self.ci(coin_id).setMaxFeePerGas(new_max_fee)

            if "connection_type" in data:
                new_connection_type = data["connection_type"]
                old_connection_type = settings_cc.get("connection_type")
                if old_connection_type != new_connection_type:
                    settings_changed = True
                    suggest_reboot = True
                    settings_cc["connection_type"] = new_connection_type

            def parse_servers_text(text):
                servers = []
                for line in text.split("\n"):
                    line = line.strip()
                    if not line:
                        continue
                    servers.append(line)
                return servers

            if "electrum_clearnet_servers" in data:
                new_clearnet = parse_servers_text(data["electrum_clearnet_servers"])
                current_clearnet = settings_cc.get("electrum_clearnet_servers", None)
                if new_clearnet != current_clearnet:
                    settings_changed = True
                    suggest_reboot = True
                    settings_cc["electrum_clearnet_servers"] = new_clearnet
                    for coin, cc in self.coin_clients.items():
                        if cc["name"] == coin_name:
                            cc["electrum_clearnet_servers"] = new_clearnet
                            break

            if "electrum_onion_servers" in data:
                new_onion = parse_servers_text(data["electrum_onion_servers"])
                current_onion = settings_cc.get("electrum_onion_servers", None)
                if new_onion != current_onion:
                    settings_changed = True
                    suggest_reboot = True
                    settings_cc["electrum_onion_servers"] = new_onion
                    for coin, cc in self.coin_clients.items():
                        if cc["name"] == coin_name:
                            cc["electrum_onion_servers"] = new_onion
                            break

            if "max_electrum_servers" in data:
                new_max_servers = data["max_electrum_servers"]
                if new_max_servers != settings_cc.get("max_electrum_servers", None):
                    settings_changed = True
                    suggest_reboot = True
                    if new_max_servers is None:
                        settings_cc.pop("max_electrum_servers")
                    else:
                        settings_cc["max_electrum_servers"] = new_max_servers
                    for coin, cc in self.coin_clients.items():
                        if cc["name"] == coin_name:
                            if new_max_servers is None:
                                cc.pop("max_electrum_servers", None)
                            else:
                                cc["max_electrum_servers"] = new_max_servers
                            break

            if settings_changed:
                self._normalizeSettingsPaths(settings_copy)
                settings_path = os.path.join(self.data_dir, cfg.CONFIG_FILENAME)
                settings_path_new = settings_path + ".new"
                shutil.copyfile(settings_path, settings_path + ".last")
                with open(settings_path_new, "w") as fp:
                    json.dump(settings_copy, fp, indent=4)
                shutil.move(settings_path_new, settings_path)
                self.settings = settings_copy

        if switched_account_coin is not None:
            # The cached deposit address is the old account's
            self.cacheNewAddressForCoin(switched_account_coin)
        return settings_changed, suggest_reboot, migration_message

    def enableCoin(self, coin_name: str) -> None:
        self.log.info(f"Enabling coin {coin_name}.")

        coin_id = self.getCoinIdFromName(coin_name)
        if coin_id in (Coins.PART, Coins.PART_BLIND, Coins.PART_ANON):
            raise ValueError("Invalid coin")

        settings_cc = self.settings["chainclients"][coin_name]
        if "connection_type_prev" not in settings_cc:
            raise ValueError("Can't find previous value.")
        enableCoinSettings(settings_cc)

        settings_path = os.path.join(self.data_dir, cfg.CONFIG_FILENAME)
        shutil.copyfile(settings_path, settings_path + ".last")
        with open(settings_path, "w") as fp:
            json.dump(self.settings, fp, indent=4)
        # Client must be restarted

    def disableCoin(self, coin_name: str) -> None:
        self.log.info(f"Disabling coin {coin_name}.")

        coin_id = self.getCoinIdFromName(coin_name)
        if coin_id in (Coins.PART, Coins.PART_BLIND, Coins.PART_ANON):
            raise ValueError("Invalid coin")

        settings_cc = self.settings["chainclients"][coin_name]

        if settings_cc["connection_type"] not in ("rpc", "electrum"):
            raise ValueError("Already disabled.")

        disableCoinSettings(settings_cc)

        settings_path = os.path.join(self.data_dir, cfg.CONFIG_FILENAME)
        shutil.copyfile(settings_path, settings_path + ".last")
        with open(settings_path, "w") as fp:
            json.dump(self.settings, fp, indent=4)
        # Client must be restarted

    def getSummary(self, opts=None):
        num_watched_outputs = 0
        for c, v in self.coin_clients.items():
            if c in (Coins.PART_ANON, Coins.PART_BLIND):
                continue
            num_watched_outputs += len(v["watched_outputs"])

        now: int = self.getTime()
        q_bids_str: str = """SELECT
               COUNT(CASE WHEN b.was_sent THEN 1 ELSE NULL END) AS count_sent,
               COUNT(CASE WHEN b.was_sent AND (s.in_progress OR (s.swap_ended = 0 AND b.expire_at > :now AND o.expire_at > :now)) THEN 1 ELSE NULL END) AS count_sent_active,
               COUNT(CASE WHEN b.was_received THEN 1 ELSE NULL END) AS count_received,
               COUNT(CASE WHEN b.was_received AND s.can_accept AND b.expire_at > :now AND o.expire_at > :now THEN 1 ELSE NULL END) AS count_available,
               COUNT(CASE WHEN b.was_received AND (s.in_progress OR (s.swap_ended = 0 AND b.expire_at > :now AND o.expire_at > :now)) THEN 1 ELSE NULL END) AS count_recv_active
               FROM bids b
               JOIN offers o ON b.offer_id = o.offer_id
               JOIN bidstates s ON b.state = s.state_id
               WHERE b.active_ind = 1"""

        q_offers_str: str = """SELECT
               COUNT(CASE WHEN expire_at > :now THEN 1 ELSE NULL END) AS count_active,
               COUNT(CASE WHEN was_sent THEN 1 ELSE NULL END) AS count_sent,
               COUNT(CASE WHEN was_sent AND expire_at > :now THEN 1 ELSE NULL END) AS count_sent_active
               FROM offers WHERE active_ind = 1"""

        try:
            cursor = self.openDB()
            q = cursor.execute(q_bids_str, {"now": now}).fetchone()
            bids_sent = q[0]
            bids_sent_active = q[1]
            bids_received = q[2]
            bids_available = q[3]
            bids_recv_active = q[4]

            q = cursor.execute(q_offers_str, {"now": now}).fetchone()
            num_offers = q[0]
            num_sent_offers = q[1]
            num_sent_active_offers = q[2]
        finally:
            self.closeDB(cursor, commit=False)

        rv = {
            "network": self.chain,
            "num_swapping": len(self.swaps_in_progress),
            "num_network_offers": num_offers,
            "num_sent_offers": num_sent_offers,
            "num_sent_active_offers": num_sent_active_offers,
            "num_recv_bids": bids_received,
            "num_sent_bids": bids_sent,
            "num_sent_active_bids": bids_sent_active,
            "num_recv_active_bids": bids_recv_active,
            "num_available_bids": bids_available,
            "num_watched_outputs": num_watched_outputs,
        }
        return rv

    def getBlockchainInfo(self, coin):
        ci = self.ci(coin)

        try:
            blockchaininfo = ci.getBlockchainInfo()

            if (
                self.coin_clients[coin].get("connection_type") == "electrum"
                or self.coin_clients[coin]["core_version"] is None
            ):
                version = ci.getDaemonVersion()
                self.coin_clients[coin]["core_version"] = version
            else:
                version = self.coin_clients[coin]["core_version"]

            rv = {
                "version": version,
                "name": ci.coin_name(),
                "blocks": blockchaininfo["blocks"],
                "synced": "{:.2f}".format(
                    round(100 * blockchaininfo["verificationprogress"], 2)
                ),
            }

            if hasattr(ci, "getElectrumServer"):
                server = ci.getElectrumServer()
                if server:
                    rv["electrum_server"] = server

            if "known_block_count" in blockchaininfo:
                rv["known_block_count"] = blockchaininfo["known_block_count"]
            if "bootstrapping" in blockchaininfo:
                rv["bootstrapping"] = blockchaininfo["bootstrapping"]

            return rv
        except Exception as e:
            self.log.warning(f"getWalletInfo failed with: {e}.")

    def getWalletInfo(self, coin):
        ci = self.ci(coin)

        try:
            walletinfo = ci.getWalletInfo()
            if walletinfo.get("no_data"):
                return walletinfo
            rv = {
                "deposit_address": self.getCachedAddressForCoin(coin),
                "balance": ci.format_amount(walletinfo["balance"], conv_int=True, r=-1),
                "unconfirmed": ci.format_amount(
                    walletinfo["unconfirmed_balance"], conv_int=True, r=-1
                ),
                "expected_seed": ci.knownWalletSeed(),
                "encrypted": walletinfo["encrypted"],
                "locked": walletinfo["locked"],
                "connection_type": self.coin_clients[coin].get(
                    "connection_type", "rpc"
                ),
            }

            if "wallet_blocks" in walletinfo:
                rv["wallet_blocks"] = walletinfo["wallet_blocks"]

            if "immature_balance" in walletinfo:
                rv["immature"] = ci.format_amount(
                    walletinfo["immature_balance"], conv_int=True, r=-1
                )

            if "locked_utxos" in walletinfo:
                rv["locked_utxos"] = walletinfo["locked_utxos"]

            if coin in (Coins.PART, Coins.PART_ANON, Coins.PART_BLIND):
                rv["stealth_address"] = self.getCachedStealthAddressForCoin(Coins.PART)
                rv["anon_balance"] = walletinfo["anon_balance"]
                rv["anon_pending"] = (
                    walletinfo["unconfirmed_anon"] + walletinfo["immature_anon_balance"]
                )
                rv["blind_balance"] = walletinfo["blind_balance"]
                rv["blind_unconfirmed"] = walletinfo["unconfirmed_blind"]
                # Coinstake outputs still maturing.  Held apart from immature,
                # which only counts coinbase credit.
                rv["staked"] = walletinfo.get("staked_balance", 0)
            elif coin in self.xmr_based_coins:
                rv["main_address"] = self.getCachedMainWalletAddress(ci)
                if "max_lock_amount" in walletinfo:
                    rv["max_lock_amount"] = walletinfo["max_lock_amount"]
            elif coin in self.evm_contract_coins:
                rv["account"] = ci.getAccountIndex()
            elif coin == Coins.LTC:
                if self.coin_clients[coin].get("connection_type") != "electrum":
                    try:
                        rv["mweb_address"] = self.getCachedStealthAddressForCoin(
                            Coins.LTC_MWEB
                        )
                    except Exception as e:
                        self.log.warning(
                            f"getCachedStealthAddressForCoin for {ci.coin_name()} failed with: {e}."
                        )
                    if "mweb_balance" in walletinfo:
                        rv["mweb_balance"] = walletinfo["mweb_balance"]
                        rv["mweb_pending"] = walletinfo.get(
                            "mweb_unconfirmed", 0
                        ) + walletinfo.get("mweb_immature", 0)
                    for field in ("mweb_in_plain", "mweb_in_plain_pending"):
                        if field in walletinfo:
                            rv[field] = walletinfo[field]
            elif coin == Coins.FIRO:
                try:
                    rv["spark_address"] = self.getCachedStealthAddressForCoin(
                        Coins.FIRO
                    )
                except Exception as e:
                    self.log.warning(
                        f"getCachedStealthAddressForCoin for {ci.coin_name()} failed with: {e}."
                    )
                rv["spark_balance"] = (
                    0
                    if walletinfo["spark_balance"] == 0
                    else ci.format_amount(walletinfo["spark_balance"])
                )
                spark_pending_int = (
                    walletinfo["spark_unconfirmed"] + walletinfo["spark_immature"]
                )
                rv["spark_pending"] = (
                    0 if spark_pending_int == 0 else ci.format_amount(spark_pending_int)
                )
            elif coin == Coins.FIRO:
                try:
                    rv["spark_address"] = self.getCachedStealthAddressForCoin(
                        Coins.FIRO
                    )
                except Exception as e:
                    self.log.warning(
                        f"getCachedStealthAddressForCoin for {ci.coin_name()} failed with: {e}."
                    )
                # Spark balances are in atomic units, format them
                rv["spark_balance"] = (
                    0
                    if walletinfo["spark_balance"] == 0
                    else ci.format_amount(walletinfo["spark_balance"])
                )
                spark_pending_int = (
                    walletinfo["spark_unconfirmed"] + walletinfo["spark_immature"]
                )
                rv["spark_pending"] = (
                    0 if spark_pending_int == 0 else ci.format_amount(spark_pending_int)
                )

            return rv
        except Exception as e:
            self.log.warning(f"getWalletInfo for {ci.coin_name()} failed with: {e}.")

    def addWalletInfoRecord(self, coin, info_type, wi) -> None:
        coin_id = int(coin)
        now: int = self.getTime()
        cursor = self.openDB()
        try:
            self.add(
                Wallets(
                    coin_id=coin,
                    balance_type=info_type,
                    wallet_data=json.dumps(wi),
                    created_at=now,
                ),
                cursor,
            )
            query_str = "DELETE FROM wallets WHERE (coin_id = :coin_id AND balance_type = :info_type) AND record_id NOT IN (SELECT record_id FROM wallets WHERE coin_id = :coin_id AND balance_type = :info_type ORDER BY created_at DESC LIMIT 3 )"
            cursor.execute(query_str, {"coin_id": coin_id, "info_type": info_type})
            self.commitDB()
        except Exception as e:
            self.log.error(f"addWalletInfoRecord {e}.")
        finally:
            self.closeDB(cursor, commit=False)

    def updateWalletInfo(self, coin) -> None:
        # Store wallet info to db so it's available after startup
        updated: bool = False
        try:
            ci = self.ci(coin)
            is_electrum = hasattr(ci, "useBackend") and ci.useBackend()

            bi = self.getBlockchainInfo(coin)
            if bi:
                self.addWalletInfoRecord(coin, 0, bi)

            wi = self.getWalletInfo(coin)
            if wi:
                self.addWalletInfoRecord(coin, 1, wi)
                updated = True

            if not is_electrum and coin in electrum_coins:
                self._syncAddressesFromFullNode(coin)
        except Exception as e:
            self.log.error(f"updateWalletInfo {e}.")
        finally:
            self.coin_clients[coin]["last_updated_wallet_info"] = self.getTime()
            self._updating_wallets_info[int(coin)] = False

        if updated and self.ws_server:
            self.ws_server.send_message_to_all(
                json.dumps(
                    {
                        "event": "wallet_info_updated",
                        "coin": chainparams[coin]["ticker"],
                    }
                )
            )

    def _syncAddressesFromFullNode(self, coin_type: Coins) -> int:
        if coin_type in self._synced_addresses_from_full_node:
            return 0

        cc = self.coin_clients.get(coin_type)
        if not cc or cc.get("connection_type") != "rpc":
            return 0

        addresses = self._tryGetFullNodeAddresses(coin_type)
        if not addresses:
            return 0

        imported = 0
        for addr in addresses:
            try:
                self._wallet_manager.importWatchOnlyAddress(
                    coin_type, addr, source="full_node_sync"
                )
                imported += 1
            except Exception:
                pass

        if imported > 0:
            self.log.debug(
                f"Synced {imported} addresses from {Coins(coin_type).name} full node"
            )

        self._synced_addresses_from_full_node.add(coin_type)
        return imported

    def rescanWalletAddresses(self, coin_type: Coins) -> dict:
        if coin_type not in electrum_coins:
            return {"success": False, "error": "Coin not supported for rescan"}

        try:
            self._wallet_manager.resetMigration(coin_type)

            cursor = self.openDB()
            try:
                self.execute(
                    cursor,
                    "DELETE FROM wallet_watch_only WHERE coin_type = ?",
                    (int(coin_type),),
                )
                self.commitDB()
            finally:
                self.closeDB(cursor, commit=False)

            self._wallet_manager._initialized.discard(coin_type)

            full_node_addresses = self._tryGetFullNodeAddresses(coin_type)

            ci = self.ci(coin_type)
            key_str = "receive_addr_" + ci.coin_name().lower()
            cached_address = self.getStringKV(key_str)

            root_key = self.getWalletKey(coin_type, 1)
            self._wallet_manager.initialize(coin_type, root_key)

            added = self._wallet_manager.runMigration(
                coin_type,
                full_node_addresses=full_node_addresses,
                cached_address=cached_address,
            )

            return {
                "success": True,
                "addresses_imported": added,
                "full_node_available": len(full_node_addresses) > 0,
            }
        except Exception as e:
            self.log.error(f"rescanWalletAddresses error: {e}")
            return {"success": False, "error": str(e)}

    def updateWalletsInfo(
        self,
        force_update: bool = False,
        only_coin: int = None,
        wait_for_complete: bool = False,
    ) -> None:
        now: int = self.getTime()
        futures = []
        for c in Coins:
            if only_coin is not None and c != only_coin:
                continue
            if c not in chainparams:
                continue
            cc = self.coin_clients[c]
            if cc["connection_type"] in ("rpc", "electrum", "web3"):
                if (
                    not force_update
                    and now - cc.get("last_updated_wallet_info", 0)
                    < self._wallet_info_refresh_seconds
                ):
                    continue
                cc["last_updated_wallet_info"] = self.getTime()
                self._updating_wallets_info[int(c)] = True
                handle = self.thread_pool.submit(self.updateWalletInfo, c)
                futures.append((c, handle))

        if wait_for_complete and futures:
            from concurrent.futures import as_completed, TimeoutError

            future_map = {f: c for c, f in futures}
            try:
                for future in as_completed(
                    future_map.keys(), timeout=self._wallet_update_timeout
                ):
                    try:
                        future.result()
                    except Exception as e:
                        coin = future_map[future]
                        self.log.error(f"updateWalletInfo {coin}: {e}.")
            except TimeoutError:
                pending = [
                    chainparams[c]["ticker"]
                    for f, c in future_map.items()
                    if not f.done()
                ]
                self.log.warning(
                    f"Wallet update timeout ({self._wallet_update_timeout}s), "
                    f"pending: {', '.join(pending)}"
                )

    def getWalletsInfo(self, opts=None):
        rv = {}
        active_coins = list(self.activeCoins())

        def fetch_wallet_info(coin):
            key = (
                chainparams[coin]["ticker"]
                if opts and opts.get("ticker_key", False)
                else coin
            )
            try:
                info = self.getWalletInfo(coin)
                info.update(self.getBlockchainInfo(coin))
                return (key, info)
            except Exception as ex:
                return (key, {"name": getCoinName(coin), "error": str(ex)})

        from concurrent.futures import as_completed, TimeoutError

        futures = {
            self.thread_pool.submit(fetch_wallet_info, c): c for c in active_coins
        }

        try:
            for future in as_completed(futures, timeout=self._wallet_update_timeout):
                try:
                    key, info = future.result()
                    rv[key] = info
                except Exception as ex:
                    coin = futures[future]
                    key = (
                        chainparams[coin]["ticker"]
                        if opts and opts.get("ticker_key", False)
                        else coin
                    )
                    rv[key] = {"name": getCoinName(coin), "error": str(ex)}
        except TimeoutError:
            for future, coin in futures.items():
                if not future.done():
                    key = (
                        chainparams[coin]["ticker"]
                        if opts and opts.get("ticker_key", False)
                        else coin
                    )
                    rv[key] = {"name": getCoinName(coin), "error": "Timeout"}
                    self.log.warning(
                        f"getWalletsInfo: {chainparams[coin]['ticker']} timed out"
                    )

        return rv

    def getCachedWalletsInfo(self, opts=None):
        rv = {}
        try:
            cursor = self.openDB()
            query_data: dict = {}
            where_str = ""
            if opts is not None and "coin_id" in opts:
                where_str = "WHERE coin_id = :coin_id"
                query_data["coin_id"] = opts["coin_id"]
            inner_str = f"SELECT coin_id, balance_type, MAX(created_at) as max_created_at FROM wallets {where_str} GROUP BY coin_id, balance_type"
            query_str = f"SELECT a.coin_id, a.balance_type, wallet_data, created_at FROM wallets a, ({inner_str}) b WHERE a.coin_id = b.coin_id AND a.balance_type = b.balance_type AND a.created_at = b.max_created_at"

            q = cursor.execute(query_str, query_data)
            for row in q:
                coin_id = row[0]

                if (
                    coin_id not in self.coin_clients
                    or self.isCoinActive(coin_id) is False
                ):
                    # Skip cached info if coin was disabled
                    continue

                wallet_data = json.loads(row[2])
                if row[1] == 1:
                    wallet_data["lastupdated"] = row[3]
                    wallet_data["updating"] = self._updating_wallets_info.get(
                        coin_id, False
                    )

                    # Ensure the latest addresses are displayed
                    coin_name: str = chainparams[coin_id]["name"]
                    c2 = self.getNewDBCursor()
                    q2 = c2.execute(
                        "SELECT key, value FROM kv_string WHERE key = ? OR key = ?",
                        (f"receive_addr_{coin_name}", f"stealth_addr_{coin_name}"),
                    )
                    for row2 in q2:
                        if row2[0].startswith("stealth"):
                            if coin_id == Coins.LTC:
                                wallet_data["mweb_address"] = row2[1]
                            elif coin_id == Coins.FIRO:
                                wallet_data["spark_address"] = row2[1]
                            else:
                                wallet_data["stealth_address"] = row2[1]
                        else:
                            wallet_data["deposit_address"] = row2[1]
                    c2.close()

                if coin_id in rv:
                    rv[coin_id].update(wallet_data)
                else:
                    rv[coin_id] = wallet_data
        finally:
            self.closeDB(cursor)

        if opts is not None and "coin_id" in opts:
            return rv

        for c in self.activeCoins():
            coin_id = int(c)
            if coin_id not in rv:
                rv[coin_id] = {
                    "name": getCoinName(c),
                    "no_data": True,
                    "updating": self._updating_wallets_info.get(coin_id, False),
                }

        return rv

    def countAcceptedBids(self, offer_id: bytes = None) -> int:
        cursor = self.openDB()
        try:
            query: str = "SELECT COUNT(*) FROM bids WHERE state >= :state_ind"
            query_data: dict = {"state_ind": int(BidStates.BID_ACCEPTED)}
            if offer_id:
                query += " AND offer_id = :offer_id"
                query_data["offer_id"] = offer_id

            q = cursor.execute(query, query_data).fetchone()
            return q[0]
        finally:
            self.closeDB(cursor, commit=False)

    def listOffers(self, sent: bool = False, filters={}):
        cursor = self.openDB()
        try:
            rv = []
            now: int = self.getTime()

            query_suffix: str = ""
            query_data: dict = {"now": now}

            if sent:
                query_suffix += " AND was_sent = 1"

                active_state = filters.get("active", "any")
                if active_state == "active":
                    query_suffix += " AND (expire_at > :now AND active_ind = 1)"
                elif active_state == "expired":
                    query_suffix += " AND expire_at <= :now"
                elif active_state == "revoked":
                    query_suffix += " AND active_ind != 1"
            elif filters.get("offer_id", None) is None:
                query_suffix += " AND (expire_at > :now AND active_ind = 1)"

            filter_offer_id = filters.get("offer_id", None)
            if filter_offer_id is not None:
                query_suffix += " AND offer_id = :filter_offer_id"
                query_data["filter_offer_id"] = filter_offer_id
            filter_coin_from = filters.get("coin_from", None)
            if filter_coin_from and filter_coin_from > -1:
                query_suffix += " AND coin_from = :filter_coin_from"
                query_data["filter_coin_from"] = int(filter_coin_from)
            filter_coin_to = filters.get("coin_to", None)
            if filter_coin_to and filter_coin_to > -1:
                query_suffix += " AND coin_to = :filter_coin_to"
                query_data["filter_coin_to"] = int(filter_coin_to)

            filter_addr_from = filters.get("addr_from", None)
            if filter_addr_from is not None:
                query_suffix += " AND addr_from = :filter_addr_from"
                query_data["filter_addr_from"] = filter_addr_from

            filter_include_sent = filters.get("include_sent", None)
            if filter_include_sent is not None and filter_include_sent is not True:
                query_suffix += " AND was_sent = 0"

            filter_auto_accept_type = filters.get("auto_accept_type", None)
            if filter_auto_accept_type and filter_auto_accept_type != "any":
                query_suffix += " AND auto_accept_type = :filter_auto_accept_type"
                query_data["filter_auto_accept_type"] = int(filter_auto_accept_type)

            query_suffix += getOrderByStr(filters)

            limit = filters.get("limit", None)
            if limit is not None:
                query_suffix += " LIMIT :limit"
                query_data["limit"] = limit
            offset = filters.get("offset", None)
            if offset is not None:
                query_suffix += " OFFSET :offset"
                query_data["offset"] = offset

            q = self.query(
                Offer, cursor, query_suffix=query_suffix, extra_query_data=query_data
            )
            for row in q:
                offer = row
                # Show offers for enabled coins only
                try:
                    _ = self.ci(offer.coin_from)
                    _ = self.ci(offer.coin_to)
                except Exception as e:  # noqa: F841
                    continue
                rv.append(offer)
            return rv
        finally:
            self.closeDB(cursor, commit=False)

    def activeBidsQueryStr(
        self, offer_table: str = "offers", bids_table: str = "bids"
    ) -> str:
        offers_inset: str = ""
        if offer_table != "":
            offers_inset = f" AND {offer_table}.expire_at > :now"

        inactive_states_str = ", ".join([str(int(s)) for s in inactive_states])
        return f" ({bids_table}.state NOT IN ({inactive_states_str}) AND ({bids_table}.state > {BidStates.BID_RECEIVED} OR ({bids_table}.expire_at > :now{offers_inset}))) "

    def listBids(
        self,
        sent: bool = False,
        offer_id: bytes = None,
        for_html: bool = False,
        filters={},
    ):
        cursor = self.openDB()
        try:
            rv = []
            now: int = self.getTime()

            query_data: dict = {
                "now": now,
                "ads_swap": SwapTypes.XMR_SWAP,
                "itx_type": TxTypes.ITX,
                "ptx_type": TxTypes.PTX,
                "al_type": TxTypes.XMR_SWAP_A_LOCK,
                "bl_type": TxTypes.XMR_SWAP_B_LOCK,
            }
            query_str: str = (
                "SELECT "
                + "bids.created_at, bids.expire_at, bids.bid_id, bids.offer_id, bids.amount, bids.state, bids.was_received, "
                + "tx1.state, tx2.state, offers.coin_from, bids.rate, bids.bid_addr, offers.bid_reversed, bids.amount_to, offers.coin_to, "
                + "bids.plan_id "
                + "FROM bids "
                + "LEFT JOIN offers ON offers.offer_id = bids.offer_id "
                + "LEFT JOIN transactions AS tx1 ON tx1.bid_id = bids.bid_id AND tx1.tx_type = CASE WHEN offers.swap_type = :ads_swap THEN :al_type ELSE :itx_type END "
                + "LEFT JOIN transactions AS tx2 ON tx2.bid_id = bids.bid_id AND tx2.tx_type = CASE WHEN offers.swap_type = :ads_swap THEN :bl_type ELSE :ptx_type END "
            )

            query_str += "WHERE bids.active_ind = 1 "
            filter_bid_id = filters.get("bid_id", None)
            if filter_bid_id is not None:
                query_str += "AND bids.bid_id = :filter_bid_id "
                query_data["filter_bid_id"] = filter_bid_id

            if offer_id is not None:
                query_str += "AND bids.offer_id = :filter_offer_id "
                query_data["filter_offer_id"] = offer_id
            elif sent is None:
                pass  # Return both sent and received
            elif sent:
                query_str += "AND bids.was_sent = 1 "
            else:
                query_str += "AND bids.was_received = 1 "

            counterparty = filters.get("counterparty", None)
            if counterparty is not None:
                query_str += (
                    "AND ((bids.was_received = 1 AND bids.bid_addr = :counterparty) "
                    + "OR (bids.was_sent = 1 AND offers.addr_from = :counterparty)) "
                )
                query_data["counterparty"] = counterparty

            bid_state_ind = filters.get("bid_state_ind", -1)
            if bid_state_ind != -1:
                query_str += "AND bids.state = :bid_state_ind "
                query_data["bid_state_ind"] = bid_state_ind

            with_available_or_active = filters.get("with_available_or_active", False)
            with_expired = filters.get("with_expired", True)
            if with_available_or_active:
                query_str += " AND " + self.activeBidsQueryStr()
            else:
                if with_expired is not True:
                    query_str += (
                        "AND bids.expire_at > :now AND offers.expire_at > :now "
                    )

            query_str += getOrderByStr(filters, table_name="bids")

            limit = filters.get("limit", None)
            if limit is not None:
                query_str += " LIMIT :limit"
                query_data["limit"] = limit
            offset = filters.get("offset", None)
            if offset is not None:
                query_str += " OFFSET :offset"
                query_data["offset"] = offset

            q = cursor.execute(query_str, query_data)
            for row in q:
                result = [x for x in row]
                coin_from = result[9]
                coin_to = result[14]
                # Show bids for enabled coins only
                try:
                    ci_from = self.ci(coin_from)
                    _ = self.ci(coin_to)
                except Exception as e:  # noqa: F841
                    continue
                if result[12]:  # Reversed
                    amount_from = result[13]
                    amount_to = result[4]
                    result[4] = amount_from
                    result[13] = amount_to
                    result[10] = ci_from.make_int(amount_to / amount_from, r=1)

                rv.append(result)
            return rv
        finally:
            self.closeDB(cursor, commit=False)

    def listSwapsInProgress(self, for_html=False):
        self.mxDB.acquire()
        try:
            rv = []
            for k, v in self.swaps_in_progress.items():
                bid, offer = v
                itx_state = None
                ptx_state = None

                if offer.swap_type == SwapTypes.XMR_SWAP:
                    itx_state = bid.xmr_a_lock_tx.state if bid.xmr_a_lock_tx else None
                    ptx_state = bid.xmr_b_lock_tx.state if bid.xmr_b_lock_tx else None
                else:
                    itx_state = bid.getITxState()
                    ptx_state = bid.getPTxState()

                rv.append((k, bid.offer_id.hex(), bid.state, itx_state, ptx_state))
            return rv
        finally:
            self.mxDB.release()

    def listWatchedOutputs(self):
        self.mxDB.acquire()
        try:
            rv = []
            rv_heights = []
            for c, v in self.coin_clients.items():
                if c in (Coins.PART_ANON, Coins.PART_BLIND):  # exclude duplicates
                    continue
                if self.coin_clients[c]["connection_type"] in ("rpc", "electrum"):
                    rv_heights.append((c, v["last_height_checked"]))
                for o in v["watched_outputs"]:
                    rv.append((c, o.bid_id, o.txid_hex, o.vout, o.tx_type))
            return (rv, rv_heights)
        finally:
            self.mxDB.release()

    def listAllSMSGAddresses(self, filters={}, cursor=None):
        query_str: str = (
            "SELECT addr_id, addr, use_type, active_ind, created_at, note, pubkey FROM smsgaddresses WHERE 1=1 "
        )
        query_data: dict = {}

        if filters.get("exclude_inactive", True) is True:
            query_str += " AND active_ind = :active_ind "
            query_data["active_ind"] = 1
        if "addr_id" in filters:
            query_str += " AND addr_id = :addr_id "
            query_data["addr_id"] = filters["addr_id"]
        if "addressnote" in filters:
            query_str += " AND note LIKE :note "
            query_data["note"] = "%" + filters["addressnote"] + "%"
        if "search" in filters:
            query_str += " AND (addr LIKE :search OR note LIKE :search) "
            query_data["search"] = "%" + filters["search"] + "%"
        if "addr_type" in filters and filters["addr_type"] > -1:
            query_str += " AND use_type = :addr_type "
            query_data["addr_type"] = filters["addr_type"]

        query_str += getOrderByStr(filters)
        limit = filters.get("limit", None)
        if limit is not None:
            query_str += " LIMIT :limit"
            query_data["limit"] = limit
        offset = filters.get("offset", None)
        if offset is not None:
            query_str += " OFFSET :offset"
            query_data["offset"] = offset

        try:
            use_cursor = self.openDB(cursor)
            rv = []
            q = use_cursor.execute(query_str, query_data)
            for row in q:
                rv.append(
                    {
                        "id": row[0],
                        "addr": row[1],
                        "type": row[2],
                        "active_ind": row[3],
                        "created_at": row[4],
                        "note": row[5],
                        "pubkey": row[6],
                    }
                )
            return rv
        finally:
            if cursor is None:
                self.closeDB(use_cursor, commit=False)

    def listIdentityInteractions(self, address: str) -> list:
        cursor = self.openDB()
        try:
            rows = cursor.execute(
                """SELECT i.other, ki.label, GROUP_CONCAT(DISTINCT i.role), COUNT(*),
                          SUM(i.state = :completed), MAX(i.created_at)
                   FROM (
                       SELECT b.bid_addr AS other, 'Bidder' AS role, b.state, b.created_at
                       FROM bids AS b JOIN offers AS o ON o.offer_id = b.offer_id
                       WHERE o.addr_from = :address
                       UNION ALL
                       SELECT o.addr_from AS other, 'Maker' AS role, b.state, b.created_at
                       FROM bids AS b JOIN offers AS o ON o.offer_id = b.offer_id
                       WHERE b.bid_addr = :address
                   ) AS i
                   LEFT JOIN knownidentities AS ki ON ki.address = i.other
                   GROUP BY i.other
                   ORDER BY 5 DESC, 6 DESC""",
                {"address": address, "completed": int(BidStates.SWAP_COMPLETED)},
            ).fetchall()
            return [
                {
                    "address": row[0],
                    "label": row[1] or "",
                    "roles": row[2],
                    "num_bids": row[3],
                    "num_successful": row[4],
                    "last_bid_at": row[5],
                }
                for row in rows
            ]
        finally:
            self.closeDB(cursor, commit=False)

    def getBidAddressForMaker(self, offer_addr: str) -> str | None:
        cursor = self.openDB()
        try:
            row = cursor.execute(
                """SELECT b.bid_addr FROM bids AS b
                   JOIN offers AS o ON o.offer_id = b.offer_id
                   WHERE b.was_sent = 1 AND o.addr_from = :offer_addr
                   ORDER BY b.created_at DESC LIMIT 1""",
                {"offer_addr": offer_addr},
            ).fetchone()
            return None if row is None else row[0]
        finally:
            self.closeDB(cursor, commit=False)

    def bidAmountCoin(self, swap_type: int, coin_from: int, coin_to: int) -> int:
        """The coin a bid's amount is in: reverse adaptor-sig bids store their amounts swapped."""
        if swap_type == SwapTypes.XMR_SWAP and self.is_reverse_ads_bid(
            Coins(coin_from), Coins(coin_to)
        ):
            return coin_to
        return coin_from

    def getBidderSwapHistory(
        self, bid_addr: str, cursor
    ) -> list[tuple[int, int, bool]]:
        """(coin, amount, state) of each finished swap on a bid received from bid_addr."""
        failed = {f"failed_{i}": int(s) for i, s in enumerate(failed_swap_states)}
        failed_params: str = ", ".join(":" + k for k in failed)
        rows = cursor.execute(
            f"""SELECT o.swap_type, o.coin_from, o.coin_to, b.amount, b.state FROM bids AS b
               JOIN offers AS o ON o.offer_id = b.offer_id
               WHERE b.was_received = 1 AND b.bid_addr = :bid_addr
               AND (b.state = :completed OR b.state IN ({failed_params}))""",
            {
                "bid_addr": bid_addr,
                "completed": int(BidStates.SWAP_COMPLETED),
                **failed,
            },
        ).fetchall()
        return [
            (self.bidAmountCoin(swap_type, coin_from, coin_to), amount, state)
            for swap_type, coin_from, coin_to, amount, state in rows
        ]

    def getSentSwapHistory(self, offer_addr: str) -> dict[str, list]:
        """(coin, amount, state) of each finished swap of each of our bid addresses
        on offers from offer_addr."""
        failed = {f"failed_{i}": int(s) for i, s in enumerate(failed_swap_states)}
        failed_params: str = ", ".join(":" + k for k in failed)
        cursor = self.openDB()
        try:
            rows = cursor.execute(
                f"""SELECT b.bid_addr, o.swap_type, o.coin_from, o.coin_to, b.amount, b.state FROM bids AS b
                   JOIN offers AS o ON o.offer_id = b.offer_id
                   WHERE b.was_sent = 1 AND o.addr_from = :offer_addr
                   AND (b.state = :completed OR b.state IN ({failed_params}))""",
                {
                    "offer_addr": offer_addr,
                    "completed": int(BidStates.SWAP_COMPLETED),
                    **failed,
                },
            ).fetchall()
            history: dict[str, list] = {}
            for bid_addr, swap_type, coin_from, coin_to, amount, state in rows:
                history.setdefault(bid_addr, []).append(
                    (self.bidAmountCoin(swap_type, coin_from, coin_to), amount, state)
                )
            return history
        finally:
            self.closeDB(cursor, commit=False)

    def listSMSGAddresses(self, use_type_str: str):
        if use_type_str == "offer_send_from":
            use_type = AddressTypes.OFFER
        elif use_type_str == "offer_send_to":
            use_type = AddressTypes.SEND_OFFER
        elif use_type_str == "bid":
            use_type = AddressTypes.BID
        else:
            raise ValueError("Unknown address type")

        try:
            cursor = self.openDB()
            rv = []
            q = cursor.execute(
                "SELECT sa.addr, ki.label FROM smsgaddresses AS sa LEFT JOIN knownidentities AS ki ON sa.addr = ki.address WHERE sa.use_type = ? AND sa.active_ind = 1 ORDER BY sa.addr_id DESC",
                (use_type,),
            )
            for row in q:
                rv.append((row[0], row[1]))
            return rv
        finally:
            self.closeDB(cursor, commit=False)

    def listAutomationStrategies(self, filters={}):
        try:
            cursor = self.openDB()
            rv = []

            query_str: str = (
                "SELECT strats.record_id, strats.label, strats.type_ind FROM automationstrategies AS strats"
            )
            query_str += " WHERE strats.active_ind = 1 "
            query_data: dict = {}

            type_ind = filters.get("type_ind", None)
            if type_ind is not None:
                query_str += " AND strats.type_ind = :type_ind "
                query_data["type_ind"] = type_ind

            query_str += getOrderByStr(filters, table_name="strats")

            limit = filters.get("limit", None)
            if limit is not None:
                query_str += " LIMIT :limit"
                query_data["limit"] = limit
            offset = filters.get("offset", None)
            if offset is not None:
                query_str += " OFFSET :offset"
                query_data["offset"] = offset

            q = cursor.execute(query_str, query_data)
            for row in q:
                rv.append(row)
            return rv
        finally:
            self.closeDB(cursor, commit=False)

    def getAutomationStrategy(self, strategy_id: int):
        try:
            cursor = self.openDB()
            return self.queryOne(AutomationStrategy, cursor, {"record_id": strategy_id})
        finally:
            self.closeDB(cursor, commit=False)

    def updateAutomationStrategy(self, strategy_id: int, data: dict) -> None:
        self.log.debug(f"updateAutomationStrategy {strategy_id}.")
        try:
            cursor = self.openDB()
            strategy = self.queryOne(
                AutomationStrategy, cursor, {"record_id": strategy_id}
            )
            if strategy is None:
                raise ValueError("AutomationStrategy not found.")
            if "data" in data:
                strategy.data = json.dumps(data["data"]).encode("UTF-8")
            if "note" in data:
                strategy.note = data["note"]
            if "label" in data:
                strategy.label = data["label"]
            if "only_known_identities" in data:
                strategy.only_known_identities = int(data["only_known_identities"])

            if "set_max_concurrent_bids" in data:
                new_max_concurrent_bids = data["set_max_concurrent_bids"]
                ensure(
                    isinstance(new_max_concurrent_bids, int),
                    "set_max_concurrent_bids must be an integer",
                )
                strategy_data = (
                    {}
                    if strategy.data is None
                    else json.loads(strategy.data.decode("UTF-8"))
                )
                strategy_data["max_concurrent_bids"] = new_max_concurrent_bids
                strategy.data = json.dumps(strategy_data).encode("UTF-8")

            self.updateDB(strategy, cursor, ["record_id"])
        finally:
            self.closeDB(cursor)

    def getLinkedStrategy(self, linked_type: int, linked_id):
        try:
            cursor = self.openDB()
            query_str = (
                "SELECT links.strategy_id, strats.label FROM automationlinks links"
                + " LEFT JOIN automationstrategies strats ON strats.record_id = links.strategy_id"
                + " WHERE links.linked_type = :linked_type AND links.linked_id = :linked_id AND links.active_ind = 1"
            )
            query_data: dict = {"linked_type": int(linked_type), "linked_id": linked_id}
            q = cursor.execute(query_str, query_data).fetchone()
            return q
        finally:
            self.closeDB(cursor, commit=False)

    def getSMSGKeysAccount(self) -> str:
        path: str = "78900"
        derived = self.callrpc("extkey", ["deriveAccount", "smsg keys", path])
        if "account" in derived:
            self.log.info(
                f"Creating smsg keys account {self.log.addr(derived['account'])}."
            )
            return derived["account"]
        reason = derived.get("reason")
        if reason != "Account already exists in db.":
            raise ValueError(f"Failed to derive smsg keys account: {reason}")

        # The wallet keeps the account when the db is replaced
        existing = [
            k["id"]
            for k in self.callrpc("extkey", ["list"])
            if k.get("type") == "Account" and k.get("path") == f"m/{path}"
        ]
        ensure(len(existing) == 1, f"Found {len(existing)} smsg keys accounts.")
        self.log.info(f"Reusing smsg keys account {self.log.addr(existing[0])}.")
        return existing[0]

    def newSMSGAddress(
        self, use_type=AddressTypes.RECV_OFFER, addressnote=None, cursor=None
    ):
        now: int = self.getTime()
        try:
            use_cursor = self.openDB(cursor)

            smsg_chain_id = self.getStringKV("smsg_chain_id", use_cursor)
            if not smsg_chain_id:
                smsg_account_id = self.getSMSGKeysAccount()

                # Disable receiving on all chains
                extkey = self.callrpc("extkey", ["account", smsg_account_id])
                for c in extkey["chains"]:
                    self.callrpc("extkey", ["options", c["id"], "receive_on", "false"])
                    if c["function"] == "active_external":
                        smsg_chain_id = c["id"]

                if not smsg_chain_id:
                    raise ValueError("External chain not found.")

                self.setStringKV("smsg_chain_id", smsg_chain_id, use_cursor)

            smsg_chain = self.callrpc("extkey", ["key", smsg_chain_id])
            num_derives = int(smsg_chain["num_derives"])

            new_addr = self.callrpc(
                "deriverangekeys",
                [num_derives, num_derives, smsg_chain_id, False, True],
            )[0]
            num_derives += 1
            # Update num_derives
            self.callrpc(
                "extkey", ["options", smsg_chain_id, "num_derives", str(num_derives)]
            )

            addr_info = self.callrpc("getaddressinfo", [new_addr])
            self.callrpc("smsgaddlocaladdress", [new_addr])  # Enable receiving smsgs
            self.callrpc("smsglocalkeys", ["anon", "-", new_addr])

            addr_obj = SmsgAddress(
                addr=new_addr,
                use_type=use_type,
                active_ind=1,
                created_at=now,
                pubkey=addr_info["pubkey"],
            )
            if addressnote is not None:
                addr_obj.note = addressnote

            self.add(addr_obj, use_cursor)
            return new_addr, addr_info["pubkey"]
        finally:
            if cursor is None:
                self.closeDB(use_cursor)

    def addSMSGAddress(self, pubkey_hex: str, addressnote: str = None) -> None:
        cursor = self.openDB()
        try:
            now: int = self.getTime()
            ci = self.ci(Coins.PART)
            add_addr = ci.pubkey_to_address(bytes.fromhex(pubkey_hex))
            self.callrpc("smsgaddaddress", [add_addr, pubkey_hex])
            self.callrpc("smsglocalkeys", ["anon", "-", add_addr])

            self.add(
                SmsgAddress(
                    addr=add_addr,
                    use_type=AddressTypes.SEND_OFFER,
                    active_ind=1,
                    created_at=now,
                    note=addressnote,
                    pubkey=pubkey_hex,
                ),
                cursor,
            )
            return add_addr
        finally:
            self.closeDB(cursor)

    def editSMSGAddress(
        self,
        address: str,
        active_ind: int,
        addressnote: str = None,
        use_type=None,
        cursor=None,
    ) -> None:
        use_cursor = self.openDB(cursor)
        try:
            mode = "-" if active_ind == 0 else "+"
            rv = self.callrpc("smsglocalkeys", ["recv", mode, address])
            if active_ind != 0 and "not found" in rv["result"]:
                self.callrpc(
                    "smsgaddlocaladdress",
                    [
                        address,
                    ],
                )
                self.callrpc("smsglocalkeys", ["anon", "-", address])
            values = {"active_ind": active_ind, "addr": address, "use_type": use_type}
            query_str: str = "UPDATE smsgaddresses SET active_ind = :active_ind"
            if addressnote is not None:
                values["note"] = addressnote
                query_str += ", note = :note"
            query_str += " WHERE addr = :addr"

            rv = use_cursor.execute(query_str, values)
            if rv.rowcount < 1:
                query_str: str = (
                    "INSERT INTO smsgaddresses (addr, active_ind, use_type) VALUES (:addr, :active_ind, :use_type)"
                )
                use_cursor.execute(query_str, values)
        finally:
            if cursor is None:
                self.closeDB(use_cursor)

    def disableAllSMSGAddresses(self):
        filters = {
            "exclude_inactive": True,
        }
        cursor = self.openDB()
        rv = {}
        num_disabled = 0
        try:
            active_addresses = self.listAllSMSGAddresses(filters, cursor=cursor)
            for active_address in active_addresses:
                if active_address["addr"] == self.network_addr:
                    continue
                self.editSMSGAddress(
                    active_address["addr"], active_ind=0, cursor=cursor
                )
                num_disabled += 1
        finally:
            self.closeDB(cursor)

        rv["num_disabled"] = num_disabled

        num_core_disabled = 0
        # Check localkeys
        smsg_localkeys = self.callrpc("smsglocalkeys")
        all_keys = smsg_localkeys["wallet_keys"] + smsg_localkeys["smsg_keys"]
        for smsg_addr in all_keys:
            if smsg_addr["address"] == self.network_addr:
                continue
            if int(smsg_addr["receive"]) == 1:
                self.log.warning(
                    "Disabling smsg key found in core and not bsx: {}.".format(
                        self.log.addr(smsg_addr["address"])
                    )
                )
                self.callrpc("smsglocalkeys", ["recv", "-", smsg_addr["address"]])
                num_core_disabled += 1

        if num_core_disabled > 0:
            rv["num_core_disabled"] = num_core_disabled
        return rv

    def reconcileSMSGAddresses(self, local_keys) -> None:
        # particld only saves receive flags on a clean shutdown
        receiving = {
            k["address"]
            for k in local_keys["wallet_keys"] + local_keys["smsg_keys"]
            if int(k["receive"]) == 1
        }
        cursor = self.openDB()
        try:
            live = {
                row[0]
                for row in cursor.execute(
                    self.liveMessageAddressesQuery(), {"now": self.getTime()}
                )
            }
            not_receiving = live - receiving
            for addr in not_receiving:
                self.editSMSGAddress(addr, 1, cursor=cursor)

            num_queued: int = 0
            num_disabled: int = 0
            for addr, use_type in cursor.execute(
                "SELECT addr, use_type FROM smsgaddresses WHERE active_ind = 0"
            ).fetchall():
                if addr not in receiving:
                    continue
                if use_type in (AddressTypes.OFFER, AddressTypes.BID):
                    cursor.execute(
                        "UPDATE smsgaddresses SET active_ind = 1 WHERE addr = :addr",
                        {"addr": addr},
                    )
                    num_queued += 1
                else:
                    self.callrpc("smsglocalkeys", ["recv", "-", addr])
                    num_disabled += 1

            if len(not_receiving) > 0 or num_queued > 0 or num_disabled > 0:
                self.log.info(
                    f"Reconciled SMSG addresses with particld: {len(not_receiving)} in use enabled, {num_queued} queued for retirement, {num_disabled} disabled"
                )
        finally:
            self.closeDB(cursor)

    def retireUnusedSMSGAddresses(self, max_addresses: int = 500) -> None:
        if self._is_locked is True:
            return
        if not any(
            n.get("type") == "smsg" for n in getattr(self, "active_networks", [])
        ):
            return
        cursor = self.openDB()
        try:
            rows = cursor.execute(
                f"""SELECT addr FROM smsgaddresses
                    WHERE active_ind = 1 AND use_type IN (:offer_type, :bid_type)
                    AND COALESCE(note, '') = '' AND addr != :network_addr
                    AND addr NOT IN ({self.liveMessageAddressesQuery()})
                    LIMIT :limit""",
                {
                    "offer_type": int(AddressTypes.OFFER),
                    "bid_type": int(AddressTypes.BID),
                    "network_addr": self.network_addr,
                    "now": self.getTime(),
                    "limit": max_addresses,
                },
            ).fetchall()
            for row in rows:
                self.editSMSGAddress(row[0], 0, cursor=cursor)
            if len(rows) > 0:
                self.log.debug(f"Retired {len(rows)} unused SMSG addresses")
        except Exception as e:
            self.logException(f"retireUnusedSMSGAddresses {e}")
        finally:
            self.closeDB(cursor)

    def prepareSMSGAddress(self, addr_send_from, use_type, cursor):
        if addr_send_from is None:
            return self.newSMSGAddress(use_type=use_type, cursor=cursor)[0]
        use_addr = addr_send_from
        self.editSMSGAddress(
            use_addr, 1, use_type=use_type, cursor=cursor
        )  # Ensure receive is active
        return use_addr

    def createCoinALockRefundSwipeTx(self, ci, bid, offer, xmr_swap, xmr_offer):
        self.log.debug(f"Creating {ci.coin_name()} lock refund swipe tx.")

        reverse_bid: bool = self.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
        a_fee_rate: int = xmr_offer.b_fee_rate if reverse_bid else xmr_offer.a_fee_rate
        coin_from = Coins(offer.coin_to if reverse_bid else offer.coin_from)
        coin_to = Coins(offer.coin_from if reverse_bid else offer.coin_to)

        pubkey_dest = None
        if ci.altruistic() and ci.canSendMercyTx():
            # Derived per swap rather than taken from the address pool: the mercy
            # tx spends this output, and a pooled address is one the coin wallet
            # could spend first.
            pubkey_dest = ci.getPubkey(self.getSwipeKey(bid, offer, xmr_swap))
            pkh_dest = ci.pkh(pubkey_dest)
        else:
            pkh_dest = ci.decodeAddress(self.getReceiveAddressForCoin(ci.coin_type()))
        spend_tx = ci.createSCLockRefundSpendToFTx(
            xmr_swap.a_lock_refund_tx,
            xmr_swap.a_lock_refund_tx_script,
            pkh_dest,
            a_fee_rate,
            xmr_swap.vkbv,
            pubkey_dest,
        )

        vkaf = self.getPathKey(
            coin_from, coin_to, bid.created_at, xmr_swap.contract_count, KeyTypes.KAF
        )
        prevout_amount = ci.getLockRefundTxSwapOutputValue(bid, xmr_swap)
        sig = ci.signTx(
            vkaf, spend_tx, 0, xmr_swap.a_lock_refund_tx_script, prevout_amount
        )

        witness_stack = [
            sig,
            b"",
            xmr_swap.a_lock_refund_tx_script,
        ]

        xmr_swap.a_lock_refund_swipe_tx = ci.setTxSignature(spend_tx, witness_stack)

    def setBidPlan(self, bid_id: bytes, plan_id: bytes) -> None:
        """Mark a bid as one leg of the multi-offer buy identified by plan_id."""
        bid = self.getBid(bid_id)
        ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")

        bid.plan_id = plan_id
        self.saveBid(bid_id, bid)

    def setBidDebugInd(self, bid_id: bytes, debug_ind, add_to_bid: bool = True) -> None:
        self.log.debug(f"Bid {self.log.id(bid_id)} Setting debug flag: {debug_ind}.")

        self._debug_cases.append((bid_id, debug_ind))
        if add_to_bid is False:
            return

        bid = self.getBid(bid_id)
        ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")

        bid.debug_ind = debug_ind

        # Update in memory copy.  TODO: Improve
        bid_in_progress = self.swaps_in_progress.get(bid_id, None)
        if bid_in_progress:
            bid_in_progress[0].debug_ind = debug_ind

        self.saveBid(bid_id, bid)

    def haveDebugInd(self, bid_id: bytes, debug_ind) -> None:
        for entry in self._debug_cases:
            if entry[0] == bid_id and entry[1] == debug_ind:
                return True
        return False

    def storeOfferRevoke(self, offer_id: bytes, addr_from: str) -> bool:
        if (offer_id, addr_from) in self._possibly_revoked_offers:
            return False
        self.log.debug(f"Storing revoke request for offer: {self.log.id(offer_id)}.")
        self._possibly_revoked_offers.appendleft((offer_id, addr_from))
        return True

    def isOfferRevoked(self, offer_id: bytes, offer_addr_from: str) -> bool:
        return (offer_id, offer_addr_from) in self._possibly_revoked_offers

    def updateBidInProgress(self, bid):
        swap_in_progress = self.swaps_in_progress.get(bid.bid_id, None)
        if swap_in_progress is None:
            return
        self.swaps_in_progress[bid.bid_id] = (bid, swap_in_progress[1])

    def getAddressLabel(self, addresses):
        cursor = self.openDB()
        try:
            rv = []
            for a in addresses:
                v = self.queryOne(KnownIdentity, cursor, {"address": a})
                rv.append("" if (not v or not v.label) else v.label)
            return rv
        finally:
            self.closeDB(cursor, commit=False)

    def getLockedState(self):
        try:
            if self._is_encrypted is None or self._is_locked is None:
                self._is_encrypted, self._is_locked = self.ci(
                    Coins.PART
                ).isWalletEncryptedLocked()
            return self._is_encrypted, self._is_locked
        except Exception as e:
            self.log.warning(f"getLockedState failed: {e}")
            return False, False

    def isRateLimitError(self, e) -> bool:
        error_str = str(e)
        return "429" in error_str or "Too Many Requests" in error_str

    def rateSourceBackoffRemaining(self, rate_source: str) -> int:
        with self._price_cache_lock:
            until, _ = self._rate_limit_backoff.get(rate_source, (0, 1))
            return max(0, until - int(time.time()))

    def noteRateSourceLimited(self, rate_source: str) -> int:
        with self._price_cache_lock:
            _, step = self._rate_limit_backoff.get(rate_source, (0, 1))
            backoff_seconds: int = min(20 * step, 120)
            self._rate_limit_backoff[rate_source] = (
                int(time.time()) + backoff_seconds,
                min(step + 1, 6),
            )
        return backoff_seconds

    def clearRateSourceBackoff(self, rate_source: str) -> None:
        with self._price_cache_lock:
            self._rate_limit_backoff.pop(rate_source, None)

    def requestPriceRefresh(self, wait: bool = False) -> None:
        if not self._price_fetch_running or self._is_locked is True:
            return
        with self._price_fetch_done:
            count: int = self._price_fetch_count
            self._price_refresh_requested = True
            self._price_wake.set()
            if wait:
                self._price_fetch_done.wait_for(
                    lambda: self._price_fetch_count != count, timeout=PRICE_API_WAIT
                )

    def _backgroundPriceFetchLoop(self):
        while self._price_fetch_running:
            wait_seconds: int = 60
            try:
                now = int(time.time())
                due: bool = (
                    now - self._last_price_fetch >= self.price_fetch_interval
                    and now - self._last_price_read < PRICE_IDLE_SECONDS
                )
                since_attempt: int = now - self._last_price_fetch_attempt
                if self._is_locked is True:
                    self._price_refresh_requested = False
                elif (self._price_refresh_requested or due) and (
                    since_attempt < PRICE_REFRESH_MIN_GAP
                ):
                    wait_seconds = PRICE_REFRESH_MIN_GAP - since_attempt
                elif self._price_refresh_requested or due:
                    self._price_refresh_requested = False
                    self._last_price_fetch_attempt = now
                    try:
                        self._fetchPricesAndVolumeBackground()
                        self._last_price_fetch = now
                    except Exception as e:
                        self.log.warning(f"Background price/volume fetch failed: {e}")
                    # Recheck bids delayed for a fresh price
                    self._last_checked_delayed_auto_accept = 0
                    with self._price_fetch_done:
                        self._last_price_fetch_done = now
                        self._price_fetch_count += 1
                        self._price_fetch_done.notify_all()
            except Exception as e:
                self.log.error(f"Background price/volume fetch error: {e}")

            self._price_wake.wait(wait_seconds)
            self._price_wake.clear()

    def _coingeckoAuth(self) -> tuple[str, dict]:
        api_key: str = get_api_key_setting(
            self.settings,
            "coingecko_api_key",
            "",
        )
        headers: dict = {"User-Agent": "Mozilla/5.0", "Connection": "close"}
        plan: str = self.settings.get("coingecko_api_plan", "demo")
        if api_key == "":
            root = "https://api.coingecko.com/api/v3"
        elif plan == "pro":
            root = "https://pro-api.coingecko.com/api/v3"
            headers["x-cg-pro-api-key"] = api_key
        else:
            root = "https://api.coingecko.com/api/v3"
            headers["x-cg-demo-api-key"] = api_key
        return root, headers

    def getChartCoins(self) -> list:
        enabled_chart_coins = []
        enabled_chart_coins_setting = self.settings.get("enabled_chart_coins", "")
        if enabled_chart_coins_setting.lower() == "all":
            for coin_ticker in ticker_map:
                enabled_chart_coins.append(coin_ticker.upper())
        elif enabled_chart_coins_setting.strip() == "":
            for coin_id in self.coin_clients:
                if not self.isCoinActive(coin_id):
                    continue
                try:
                    enabled_ticker = self.ci(coin_id).ticker_mainnet()
                except Exception:
                    continue
                if (
                    enabled_ticker not in enabled_chart_coins
                    and enabled_ticker.lower() in ticker_map
                ):
                    enabled_chart_coins.append(enabled_ticker)
        else:
            for ticker in enabled_chart_coins_setting.split(","):
                upcased_ticker = ticker.strip().upper()

                if (
                    upcased_ticker not in enabled_chart_coins
                    and upcased_ticker.lower() in ticker_map
                ):
                    enabled_chart_coins.append(upcased_ticker)
        return enabled_chart_coins

    def isRateSourceEnabled(self, rate_source: str) -> bool:
        return self.settings.get("rate_sources", {}).get(rate_source, True)

    def getRateSources(self) -> list:
        return [
            (s, rate_source_names[s], self.isRateSourceEnabled(s))
            for s in rate_sources_ordered
        ]

    def nextRateSource(self, rate_source: str):
        if rate_source not in rate_sources_ordered:
            return None
        i: int = rate_sources_ordered.index(rate_source) + 1
        for next_source in rate_sources_ordered[i:]:
            if self.isRateSourceEnabled(next_source):
                return next_source
        return None

    def _fetchPricesAndVolumeBackground(self):
        all_coins = [c for c in Coins if c in chainparams]
        if not all_coins:
            return

        wanted_coins = set(self.activeCoins()) | {
            ticker_map[t.lower()] for t in self.getChartCoins()
        }
        fetched = set()
        retry_sources = []
        for rate_source in rate_sources_ordered:
            if not self.isRateSourceEnabled(rate_source):
                continue
            if rate_source == "coingecko.com":
                coins = all_coins
            else:
                coins = [c for c in wanted_coins if c not in fetched]
            if not coins:
                break
            backoff_remaining: int = self.rateSourceBackoffRemaining(rate_source)
            if backoff_remaining > 0:
                self.log.debug(
                    f"Skipping {rate_source}, rate limited for {backoff_remaining}s"
                )
                retry_sources.append(rate_source)
                continue
            try:
                fetched |= self._fetchPricesAndVolumeForSource(
                    coins, rate_source, Fiat.USD
                )
                self.clearRateSourceBackoff(rate_source)
            except Exception as e:
                if self.isRateLimitError(e):
                    backoff_seconds: int = self.noteRateSourceLimited(rate_source)
                    self.log.warning(
                        f"{rate_source} rate limited, backing off for {backoff_seconds}s"
                    )
                    retry_sources.append(rate_source)
                    continue
                self.log.warning(f"{rate_source} price fetch failed: {e}")
                if not isinstance(e, urllib.error.HTTPError):
                    retry_sources.append(rate_source)

        missing = [Coins(c).name for c in wanted_coins if c not in fetched]
        if retry_sources and missing:
            raise ValueError(
                f"No rate for {', '.join(missing)}, retrying {', '.join(retry_sources)}"
            )

    def _fetchPricesAndVolumeForSource(
        self, coins_list, rate_source, currency_to
    ) -> set:
        now = int(time.time())
        oldest_valid_update: int = now - 15 * 60

        fetcher = oracle_fetchers.get(rate_source)
        if fetcher is None:
            raise ValueError(f"Unknown rate source {rate_source}")
        rates = filterValidRates(
            fetcher(self, coins_list, currency_to, oldest_valid_update)
        )

        with self._price_cache_lock:
            for coin_id, (rate, volume_24h, price_change_24h) in rates.items():
                self._price_cache[(coin_id, currency_to, rate_source)] = {
                    "rate": rate,
                    "timestamp": now,
                }
                self._volume_cache[(coin_id, rate_source)] = {
                    "volume_24h": (
                        float(volume_24h) if volume_24h is not None else None
                    ),
                    "price_change_24h": (
                        float(price_change_24h)
                        if price_change_24h is not None
                        else None
                    ),
                    "timestamp": now,
                }

        cursor = self.openDB()
        try:
            update_query = """
                UPDATE coinrates SET
                    rate=:rate,
                    last_updated=:last_updated
                WHERE currency_from = :currency_from AND currency_to = :currency_to AND source = :rate_source
                """
            insert_query = """INSERT INTO coinrates(currency_from, currency_to, rate, source, last_updated)
                    VALUES(:currency_from, :currency_to, :rate, :rate_source, :last_updated)"""

            for coin_id, (rate, volume_24h, price_change_24h) in rates.items():
                rate_params = {
                    "currency_from": coin_id,
                    "currency_to": currency_to,
                    "rate": rate,
                    "rate_source": rate_source,
                    "last_updated": now,
                }
                cursor.execute(update_query, rate_params)
                if cursor.rowcount < 1:
                    cursor.execute(insert_query, rate_params)

                cursor.execute(
                    "DELETE FROM coinvolume WHERE coin_id = :coin_id AND source = :rate_source",
                    {
                        "coin_id": coin_id,
                        "rate_source": rate_source,
                    },
                )
                cursor.execute(
                    "INSERT INTO coinvolume (coin_id, volume_24h, price_change_24h, source, last_updated) VALUES (:coin_id, :volume_24h, :price_change_24h, :rate_source, :last_updated)",
                    {
                        "coin_id": coin_id,
                        "volume_24h": (
                            str(volume_24h) if volume_24h is not None else "None"
                        ),
                        "price_change_24h": (
                            str(price_change_24h)
                            if price_change_24h is not None
                            else "None"
                        ),
                        "rate_source": rate_source,
                        "last_updated": now,
                    },
                )
            self.commitDB()
        finally:
            self.closeDB(cursor, commit=False)

        return set(rates)

    def lookupFiatRates(
        self,
        coins_list,
        currency_to: int = Fiat.USD,
        rate_source: str | None = None,
        saved_ttl: int | None = None,
        refresh: bool = True,
        wait: bool = False,
    ):
        # A price older than the fetch interval (or saved_ttl, if shorter)
        # wakes the fetch, unless a fetch was attempted within that time, so a
        # failing source can't speed up fetching; wait blocks until it lands,
        # up to PRICE_API_WAIT.
        ensure(len(coins_list) > 0, "Must specify coin/s")
        if saved_ttl is None:
            saved_ttl = 2 * self.price_fetch_interval
        ensure(saved_ttl >= 0, "Invalid saved time")
        self._last_price_read = int(time.time())

        if refresh:
            refresh_age: int = min(saved_ttl, self.price_fetch_interval)
            fresh = self._cachedFiatRates(
                coins_list, currency_to, rate_source, refresh_age
            )
            stale = [c for c in coins_list if c not in fresh]
            if (
                stale
                and int(time.time()) - self._last_price_fetch_attempt >= refresh_age
                and self._cachedFiatRates(
                    stale, currency_to, rate_source, int(time.time())
                )
            ):
                self.requestPriceRefresh(wait)

        return self._cachedFiatRates(coins_list, currency_to, rate_source, saved_ttl)

    def _cachedFiatRates(self, coins_list, currency_to, rate_source, saved_ttl):
        if rate_source is None:
            rate_source = rate_sources_ordered[0]

        if not self.isRateSourceEnabled(rate_source):
            fallback_source = self.nextRateSource(rate_source)
            if fallback_source is None:
                return {}
            return self._cachedFiatRates(
                coins_list, currency_to, fallback_source, saved_ttl
            )

        now: int = int(time.time())
        oldest_time_valid: int = now - saved_ttl
        return_rates = {}

        with self._price_cache_lock:
            for coin_id in coins_list:
                cache_key = (coin_id, currency_to, rate_source)
                if cache_key in self._price_cache:
                    cached = self._price_cache[cache_key]
                    if cached["timestamp"] >= oldest_time_valid:
                        return_rates[coin_id] = cached["rate"]

        cursor = self.openDB()
        try:
            parameters = {
                "rate_source": rate_source,
                "oldest_time_valid": oldest_time_valid,
                "currency_to": currency_to,
            }
            coins_list_query = ""
            for i, coin_id in enumerate(coins_list):
                try:
                    _ = Coins(coin_id)
                except Exception:
                    raise ValueError(f"Unknown coin type {coin_id}")

                param_name = f"coin_{i}"
                if i > 0:
                    coins_list_query += ","
                coins_list_query += f":{param_name}"
                parameters[param_name] = coin_id

            query = f"SELECT currency_from, rate FROM coinrates WHERE currency_from IN ({coins_list_query}) AND currency_to = :currency_to AND source = :rate_source AND last_updated >= :oldest_time_valid"
            rows = cursor.execute(query, parameters)

            for row in rows:
                coin_id = int(row[0])
                if coin_id not in return_rates:
                    return_rates[coin_id] = float(row[1])
        finally:
            self.closeDB(cursor, commit=False)

        fallback_source = self.nextRateSource(rate_source)
        missing = [c for c in coins_list if c not in return_rates]
        if fallback_source and missing:
            return_rates.update(
                self._cachedFiatRates(missing, currency_to, fallback_source, saved_ttl)
            )
        return return_rates

    def lookupVolume(
        self,
        coins_list,
        rate_source: str | None = None,
        saved_ttl: int = 300,
    ):
        ensure(len(coins_list) > 0, "Must specify coin/s")
        ensure(saved_ttl >= 0, "Invalid saved time")
        self._last_price_read = int(time.time())
        if rate_source is None:
            rate_source = rate_sources_ordered[0]

        if not self.isRateSourceEnabled(rate_source):
            fallback_source = self.nextRateSource(rate_source)
            if fallback_source is None:
                return {}
            return self.lookupVolume(coins_list, fallback_source, saved_ttl)

        now: int = int(time.time())
        oldest_time_valid: int = now - saved_ttl
        return_data = {}

        with self._price_cache_lock:
            for coin_id in coins_list:
                cache_key = (coin_id, rate_source)
                if cache_key in self._volume_cache:
                    cached = self._volume_cache[cache_key]
                    if cached["timestamp"] >= oldest_time_valid:
                        return_data[coin_id] = {
                            "volume_24h": cached["volume_24h"],
                            "price_change_24h": cached["price_change_24h"],
                        }

        cursor = self.openDB()
        try:
            parameters = {
                "rate_source": rate_source,
                "oldest_time_valid": oldest_time_valid,
            }
            coins_list_query = ""
            for i, coin_id in enumerate(coins_list):
                try:
                    _ = Coins(coin_id)
                except Exception:
                    raise ValueError(f"Unknown coin type {coin_id}")

                param_name = f"coin_{i}"
                if i > 0:
                    coins_list_query += ","
                coins_list_query += f":{param_name}"
                parameters[param_name] = coin_id

            query = f"SELECT coin_id, volume_24h, price_change_24h FROM coinvolume WHERE coin_id IN ({coins_list_query}) AND source = :rate_source AND last_updated >= :oldest_time_valid"
            rows = cursor.execute(query, parameters)

            for row in rows:
                coin_id = int(row[0])
                if coin_id in return_data:
                    continue
                volume_24h = None
                price_change_24h = None
                try:
                    if row[1] is not None and row[1] != "None":
                        volume_24h = float(row[1])
                except (ValueError, TypeError):
                    pass
                try:
                    if row[2] is not None and row[2] != "None":
                        price_change_24h = float(row[2])
                except (ValueError, TypeError):
                    pass
                return_data[coin_id] = {
                    "volume_24h": volume_24h,
                    "price_change_24h": price_change_24h,
                }
        finally:
            self.closeDB(cursor, commit=False)

        fallback_source = self.nextRateSource(rate_source)
        missing = [c for c in coins_list if c not in return_data]
        if fallback_source and missing:
            return_data.update(self.lookupVolume(missing, fallback_source, saved_ttl))
        return return_data

    def lookupHistoricalData(
        self,
        coins_list,
        days: int = 1,
        rate_source: str = "coingecko.com",
        saved_ttl: int = 3600,
    ):
        ensure(len(coins_list) > 0, "Must specify coin/s")
        ensure(saved_ttl >= 0, "Invalid saved time")
        ensure(days > 0, "Days must be positive")

        now: int = int(time.time())
        oldest_time_valid: int = now - saved_ttl
        return_data = {}

        cursor = self.openDB()
        try:
            parameters = {
                "rate_source": rate_source,
                "oldest_time_valid": oldest_time_valid,
                "days": days,
            }
            coins_list_query = ""
            for i, coin_id in enumerate(coins_list):
                try:
                    _ = Coins(coin_id)
                except Exception:
                    raise ValueError(f"Unknown coin type {coin_id}")

                param_name = f"coin_{i}"
                if i > 0:
                    coins_list_query += ","
                coins_list_query += f":{param_name}"
                parameters[param_name] = coin_id

            query = f"SELECT coin_id, price_data FROM coinhistory WHERE coin_id IN ({coins_list_query}) AND days = :days AND source = :rate_source AND last_updated >= :oldest_time_valid"
            rows = cursor.execute(query, parameters)

            for row in rows:
                return_data[int(row[0])] = json.loads(row[1])

            need_coins = []
            new_values = {}
            for coin_id in coins_list:
                if coin_id not in return_data:
                    need_coins.append(coin_id)

            if len(need_coins) < 1:
                return return_data

            backoff_remaining: int = self.rateSourceBackoffRemaining(rate_source)
            if backoff_remaining > 0:
                self.log.debug(
                    f"Skipping historical data fetch, rate limited for {backoff_remaining}s"
                )
                for coin_id in need_coins:
                    return_data[coin_id] = []
                return return_data

            if rate_source == "coingecko.com":
                root, headers = self._coingeckoAuth()

                for coin_id in need_coins:
                    exchange_name = getExchangeName(coin_id, rate_source)
                    if exchange_name is None:
                        return_data[coin_id] = []
                        continue
                    try:
                        url: str = (
                            f"{root}/coins/{exchange_name}/market_chart?vs_currency=usd&days={days}"
                        )

                        js = json.loads(readPriceURL(self, url, headers))

                        if "prices" in js:
                            return_data[coin_id] = js["prices"]
                            new_values[coin_id] = js["prices"]
                        self.clearRateSourceBackoff(rate_source)
                    except Exception as e:
                        self.log.warning(
                            f"Could not fetch historical data for {Coins(coin_id).name}: {e}"
                        )
                        return_data[coin_id] = []
                        if self.isRateLimitError(e):
                            backoff_seconds: int = self.noteRateSourceLimited(
                                rate_source
                            )
                            self.log.warning(
                                f"CoinGecko rate limited, backing off for {backoff_seconds}s"
                            )
                            for remaining_id in need_coins:
                                if remaining_id not in return_data:
                                    return_data[remaining_id] = []
                            break
            else:
                raise ValueError(f"Unknown rate source {rate_source}")

            if len(new_values) < 1:
                return return_data

            for coin_id, price_data in new_values.items():
                cursor.execute(
                    "DELETE FROM coinhistory WHERE coin_id = :coin_id AND days = :days AND source = :rate_source",
                    {
                        "coin_id": coin_id,
                        "days": days,
                        "rate_source": rate_source,
                    },
                )
                cursor.execute(
                    "INSERT INTO coinhistory (coin_id, days, price_data, source, last_updated) VALUES (:coin_id, :days, :price_data, :rate_source, :last_updated)",
                    {
                        "coin_id": coin_id,
                        "days": days,
                        "price_data": json.dumps(price_data),
                        "rate_source": rate_source,
                        "last_updated": now,
                    },
                )

            self.commitDB()
            return return_data
        finally:
            self.closeDB(cursor, commit=False)

    def marketDriftPercent(
        self,
        coin_given,
        amount_given: int,
        coin_received,
        amount_received: int,
        max_age: int,
    ) -> float | None:
        # Positive when the market values what was given above the agreed rate.
        # None when there is nothing to judge by: price fetching is off, so no
        # price call may be made, or no source has ever priced the coin.
        if not self._price_fetch_running or not any(
            enabled for _, _, enabled in self.getRateSources()
        ):
            return None

        price_coins = [priceCoin(coin_given), priceCoin(coin_received)]
        prices = self.lookupFiatRates(price_coins, saved_ttl=max_age)
        missing = [c for c in price_coins if c not in prices]
        if missing:
            ever_priced = self.lookupFiatRates(
                missing, saved_ttl=int(time.time()), refresh=False
            )
            if any(c not in ever_priced for c in missing):
                return None
            names = ", ".join(Coins(c).name for c in missing)
            raise TemporaryError(f"no recent {names} price")

        ci_given = self.ci(coin_given)
        ci_received = self.ci(coin_received)
        agreed = (amount_received / ci_received.COIN()) / (
            amount_given / ci_given.COIN()
        )
        market = float(prices[price_coins[0]]) / float(prices[price_coins[1]])
        return (market / agreed - 1.0) * 100.0

    def lookupRates(
        self, coin_from, coin_to, output_array=False, max_age=None, wait=False
    ):
        self.log.debug(
            "lookupRates {}, {}.".format(
                Coins(int(coin_from)).name, Coins(int(coin_to)).name
            )
        )

        ci_from = self.ci(int(coin_from))
        ci_to = self.ci(int(coin_to))
        name_from = ci_from.chainparams()["name"]
        name_to = ci_to.chainparams()["name"]
        ticker_from = ci_from.chainparams()["ticker"]
        ticker_to = ci_to.chainparams()["ticker"]
        rv = {}

        if any(enabled for _, _, enabled in self.getRateSources()):
            try:
                price_coin_from = priceCoin(coin_from)
                price_coin_to = priceCoin(coin_to)

                js = self.lookupFiatRates(
                    [price_coin_from, price_coin_to], saved_ttl=max_age, wait=wait
                )
                missing = [
                    Coins(c).name
                    for c in (price_coin_from, price_coin_to)
                    if c not in js
                ]
                if missing:
                    rv["oracle_error"] = f"no recent {', '.join(missing)} price"
                else:
                    if price_coin_from == price_coin_to:
                        rate = 1.0
                        usd_price = js[price_coin_from]
                        js["rate_inferred"] = ci_to.format_amount(
                            rate, conv_int=True, r=1
                        )
                        js[name_from] = {"usd": usd_price}
                        js[name_to] = {"usd": usd_price}
                        js.pop(price_coin_from)
                    else:
                        rate = float(js[price_coin_from]) / float(js[price_coin_to])
                        js["rate_inferred"] = ci_to.format_amount(
                            rate, conv_int=True, r=1
                        )
                        js[name_from] = {"usd": js[price_coin_from]}
                        js.pop(price_coin_from)
                        js[name_to] = {"usd": js[price_coin_to]}
                        js.pop(price_coin_to)
                    rv["oracle"] = js
            except Exception as e:
                rv["oracle_error"] = str(e)
                if self.debug_logs:
                    self.log.error(traceback.format_exc())

        if output_array:

            def format_float(f):
                return "{:.12f}".format(f).rstrip("0").rstrip(".")

            rv_array = []
            if "oracle_error" in rv:
                rv_array.append(("oracle", "error", rv["oracle_error"]))
            elif "oracle" in rv:
                js = rv["oracle"]
                rv_array.append(
                    (
                        "oracle",
                        ticker_from,
                        ticker_to,
                        format_float(float(js[name_from]["usd"])),
                        format_float(float(js[name_to]["usd"])),
                        format_float(float(js["rate_inferred"])),
                    )
                )
            return rv_array

        return rv

    def _ws_origin_allowed(self, headers) -> bool:
        # Cross-site WebSocket hijacking guard, verify-when-present: a browser
        # always sends Origin, so a header-less client (bots/scripts consuming the
        # feed) is allowed; when present the full Origin is validated via the
        # shared is_origin_allowed (also used by the HTTP same-origin check). The
        # Origin is the page that opened the socket (the html UI), so it is
        # matched against the html host/port, not the WebSocket port. "*" is a
        # Host-check opt-out only and does not disable this check.
        origin = headers.get("origin")
        if not origin:
            return True
        return is_origin_allowed(
            origin,
            self.settings.get("htmlhost"),
            self.settings.get("htmlport"),
            self.settings.get("allowed_hosts", []),
        )

    def ws_new_client(self, client, server):
        pass

    def ws_client_left(self, client, server):
        pass

    def ws_message_received(self, client, server, message):
        if len(message) > 200:
            message = message[:200] + ".."
        self.log.debug(f'ws_message_received {client["id"]} {message}')
