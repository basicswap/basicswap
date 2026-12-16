# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import json

from basicswap.basicswap_util import strBidState
from basicswap.glue.db import GlueSwapOutcomes
from basicswap.util import ensure
from basicswap.ui.util import (
    PAGE_LIMIT,
    get_data_entry,
    have_data_entry,
    setCoinFilter,
)

SWAPS_SORT_COLUMNS = ("created_at", "expire_at", "state")
REQUESTS_SORT_COLUMNS = ("created_at", "expire_at", "state")
CLIENTS_SORT_COLUMNS = ("created_at", "last_seen_at", "misbehaving", "num_requests")


def parseGlueFilters(post_string: str, is_json: bool, sort_columns) -> dict:
    filters = {
        "sort_by": sort_columns[0],
        "sort_dir": "desc",
        "limit": PAGE_LIMIT,
    }
    if post_string == "":
        return filters

    from basicswap.js_server import getFormData

    post_data = getFormData(post_string, is_json)

    if have_data_entry(post_data, "sort_by"):
        sort_by = get_data_entry(post_data, "sort_by")
        ensure(sort_by in sort_columns, "Invalid sort by")
        filters["sort_by"] = sort_by
    if have_data_entry(post_data, "sort_dir"):
        sort_dir = get_data_entry(post_data, "sort_dir")
        ensure(sort_dir in ("asc", "desc"), "Invalid sort dir")
        filters["sort_dir"] = sort_dir
    if have_data_entry(post_data, "limit"):
        filters["limit"] = int(get_data_entry(post_data, "limit"))
        ensure(filters["limit"] > 0 and filters["limit"] <= PAGE_LIMIT, "Invalid limit")
    if have_data_entry(post_data, "offset"):
        filters["offset"] = int(get_data_entry(post_data, "offset"))
    if have_data_entry(post_data, "coin_from"):
        filters["coin_from"] = setCoinFilter(post_data, "coin_from")
    if have_data_entry(post_data, "coin_to"):
        filters["coin_to"] = setCoinFilter(post_data, "coin_to")
    if have_data_entry(post_data, "state"):
        filters["state"] = int(get_data_entry(post_data, "state"))

    return filters


def formatSwaps(swap_client, swaps) -> list:
    bridges = swap_client.glue_server.swapBridges([swap.bid_id for swap in swaps])
    clients = swap_client.glue_server.requestClients(
        [swap.request_id for swap in swaps if swap.request_id is not None]
    )
    rv = []
    for swap in swaps:
        ci_from = swap_client.ci(swap.coin_from)
        ci_to = swap_client.ci(swap.coin_to)
        rv.append(
            {
                "swap_id": swap.bid_id.hex(),
                "request_id": (
                    None if swap.request_id is None else swap.request_id.hex()
                ),
                "client": clients.get(swap.request_id),
                "state": strBidState(swap.state),
                "state_time": swap.state_time,
                "outcome": swapOutcome(swap.outcome),
                "ended_at": swap.ended_at,
                "created_at": swap.created_at,
                "expire_at": swap.expire_at,
                "coin_from": ci_from.coin_name(),
                "coin_to": ci_to.coin_name(),
                "amount_from": ci_from.format_amount(swap.amount_from),
                "amount_to": ci_to.format_amount(swap.amount_to),
                "was_sent": swap.was_sent,
                "bridge": formatBridge(bridges.get(swap.bid_id)),
            }
        )
    return rv


def swapOutcome(outcome: int | None) -> str | None:
    return None if outcome is None else GlueSwapOutcomes(outcome).name


def formatBridge(bridge) -> dict | None:
    from basicswap.glue.server import SwapBridgeStates

    if bridge is None:
        return None
    return {
        "state": SwapBridgeStates(bridge.state).name,
        "app_end_state": (
            None if bridge.app_end_state is None else strBidState(bridge.app_end_state)
        ),
    }


def hexOrNone(value):
    return None if value is None else value.hex()


def formatEvents(swap_client, swap_id: bytes) -> list:
    from basicswap.basicswap_util import EventLogTypes, describeEventEntry
    from basicswap.db import Concepts

    rv = []
    # Concepts.BID keyed by the swap id: the glue server logs against the bid it
    # is standing in for, not against GlueConcepts.
    for event in swap_client.getEvents(Concepts.BID, swap_id):
        try:
            type_name = EventLogTypes(event.event_type).name
        except ValueError:
            type_name = str(event.event_type)
        # describeEventEntry has no fallback and returns None for anything it does
        # not know, which includes the glue server's own event types.
        describe = describeEventEntry(event.event_type, event.event_msg)
        if not describe:
            describe = event.event_msg if event.event_msg else type_name
        rv.append(
            {
                "created_at": event.created_at,
                "event_type": type_name,
                "event_msg": event.event_msg,
                "describe": describe,
            }
        )
    return rv


def formatSwap(swap_client, swap, request, bridge) -> dict:
    from basicswap.glue.server import SwapRequestStates

    ci_from = swap_client.ci(swap.coin_from)
    ci_to = swap_client.ci(swap.coin_to)

    rv = {
        "swap_id": swap.bid_id.hex(),
        "request_id": hexOrNone(swap.request_id),
        "client": None if request is None else request.client,
        "state": strBidState(swap.state),
        "state_time": swap.state_time,
        "outcome": swapOutcome(swap.outcome),
        "ended_at": swap.ended_at,
        "created_at": swap.created_at,
        "expire_at": swap.expire_at,
        "coin_from": ci_from.coin_name(),
        "coin_to": ci_to.coin_name(),
        "amount_from": ci_from.format_amount(swap.amount_from),
        "amount_to": ci_to.format_amount(swap.amount_to),
        "was_sent": swap.was_sent,
        "was_received": swap.was_received,
        "in_progress": swap.in_progress,
        "protocol_version": swap.protocol_version,
        "contract_count": swap.contract_count,
        "debug_ind": swap.debug_ind,
        "fee_rate_from": swap.fee_rate_from,
        "fee_rate_to": swap.fee_rate_to,
        # Delays, not timestamps: lock_time_1 gates mining the chain a lock
        # refund tx, lock_time_2 gates the follower spending from it.
        "lock_time_1": swap.lock_time_1,
        "lock_time_2": swap.lock_time_2,
        "chain_a_height_start": swap.chain_a_height_start,
        "chain_b_height_start": swap.chain_b_height_start,
        # Which swap this is, in the terms the module uses. Bridged swaps are
        # mirrored, so the client is the follower there and the leader otherwise.
        "bridged": bridge is not None,
    }

    # Only the swipe tx has no stored id, so it is the one worth deriving: it is
    # also the tx that says the follower recovered rather than the leader.
    swipe_tx = swap.a_lock_refund_swipe_tx
    rv["txids"] = {
        "a_lock": hexOrNone(swap.a_lock_tx_id),
        "a_lock_spend": hexOrNone(swap.a_lock_spend_tx_id),
        "a_lock_refund": hexOrNone(swap.a_lock_refund_tx_id),
        "a_lock_refund_spend": hexOrNone(swap.a_lock_refund_spend_tx_id),
        "a_lock_refund_swipe": (
            None if not swipe_tx else ci_from.getTxid(swipe_tx).hex()
        ),
        "b_lock": hexOrNone(swap.b_lock_tx_id),
    }
    rv["a_lock_tx_vout"] = swap.a_lock_tx_vout
    rv["a_swap_refund_value"] = (
        None
        if swap.a_swap_refund_value is None
        else ci_from.format_amount(swap.a_swap_refund_value)
    )

    if request is None:
        rv["request"] = None
    else:
        rv["request"] = {
            "state": SwapRequestStates(request.state).name,
            "created_at": request.created_at,
            "expire_at": request.expire_at,
            "client_pkh": hexOrNone(request.client_pkh),
            "amount_from": ci_from.format_amount(request.amount_from),
            "min_amount_to": ci_to.format_amount(request.min_amount_to),
        }

    rv["bridge"] = formatBridge(bridge)
    if bridge is not None:
        rv["bridge"]["offer_id"] = hexOrNone(bridge.offer_id)
        rv["bridge"]["bid_id"] = hexOrNone(bridge.bid_id)

    rv["events"] = formatEvents(swap_client, swap.bid_id)

    return rv


def formatRequest(swap_client, request) -> dict:
    from basicswap.glue.server import SwapRequestStates

    ci_from = swap_client.ci(request.coin_from)
    ci_to = swap_client.ci(request.coin_to)
    return {
        "request_id": request.request_id.hex(),
        "state": SwapRequestStates(request.state).name,
        "state_time": request.state_time,
        "created_at": request.created_at,
        "expire_at": request.expire_at,
        "client_pkh": hexOrNone(request.client_pkh),
        "client": request.client,
        "coin_from": ci_from.coin_name(),
        "coin_to": ci_to.coin_name(),
        "amount_from": ci_from.format_amount(request.amount_from),
        "min_amount_to": ci_to.format_amount(request.min_amount_to),
    }


def formatRequests(swap_client, requests) -> list:
    return [formatRequest(swap_client, request) for request in requests]


def formatClients(clients) -> list:
    from basicswap.glue.server import LiteClientStates

    rv = []
    for glue_client, client in clients:
        client_data = {
            "pkh": glue_client.client_pkh.hex(),
            "connected": client is not None,
            "protocol_version": glue_client.client_protocol_version,
            "created_at": glue_client.created_at,
            "last_seen_at": glue_client.last_seen_at,
            "misbehaving": glue_client.misbehaving,
            "banned_until": glue_client.banned_until,
            "num_requests": glue_client.num_requests,
            "num_successful_swaps": glue_client.num_successful_swaps,
            "num_missing_fees": glue_client.num_missing_fees,
            "num_failed_refunded": glue_client.num_failed_refunded,
            "num_failed_swiped_gain": glue_client.num_failed_swiped_gain,
            "num_failed_swiped_loss": glue_client.num_failed_swiped_loss,
            "num_failed_swiped_mercy": glue_client.num_failed_swiped_mercy,
            "num_failed_error": glue_client.num_failed_error,
            # Only known while the client is connected
            "coins": None,
            "state": None,
        }
        if client is not None:
            liteclient = client["liteclient"]
            client_data["coins"] = liteclient.coins
            client_data["state"] = LiteClientStates(liteclient.state).name
        rv.append(client_data)
    return rv


def js_glue(self, url_split, post_string, is_json) -> bytes:
    swap_client = self.server.swap_client
    swap_client.checkSystemStatus()

    glue_server = swap_client.glue_server
    if glue_server is None:
        return bytes(json.dumps({"error": "Glue server not enabled"}), "UTF-8")

    command: str = url_split[3] if len(url_split) > 3 else ""

    if command == "swaps":
        filters = parseGlueFilters(post_string, is_json, SWAPS_SORT_COLUMNS)
        swaps = glue_server.listSwaps(filters)
        return bytes(json.dumps({"swaps": formatSwaps(swap_client, swaps)}), "UTF-8")

    if command == "swap":
        swap_id_hex: str = url_split[4] if len(url_split) > 4 else ""
        if swap_id_hex == "" and post_string != "":
            from basicswap.js_server import getFormData

            post_data = getFormData(post_string, is_json)
            if have_data_entry(post_data, "swap_id"):
                swap_id_hex = get_data_entry(post_data, "swap_id")
        try:
            swap_id = bytes.fromhex(swap_id_hex)
            ensure(len(swap_id) > 0, "Missing swap_id")
        except ValueError:
            return bytes(json.dumps({"error": "Invalid swap_id"}), "UTF-8")

        swap, request, bridge = glue_server.getSwap(swap_id)
        if swap is None:
            return bytes(json.dumps({"error": "Swap not found"}), "UTF-8")
        return bytes(
            json.dumps(formatSwap(swap_client, swap, request, bridge)), "UTF-8"
        )

    if command == "clients":
        filters = parseGlueFilters(post_string, is_json, CLIENTS_SORT_COLUMNS)
        clients = glue_server.listClients(filters)
        return bytes(json.dumps({"clients": formatClients(clients)}), "UTF-8")

    if command == "getinfo":
        return bytes(json.dumps(glue_server.getCounts()), "UTF-8")

    if command == "requests":
        filters = parseGlueFilters(post_string, is_json, REQUESTS_SORT_COLUMNS)
        requests = glue_server.listRequests(filters)
        return bytes(
            json.dumps({"requests": formatRequests(swap_client, requests)}), "UTF-8"
        )

    if command == "request":
        request_id_hex: str = url_split[4] if len(url_split) > 4 else ""
        if request_id_hex == "" and post_string != "":
            from basicswap.js_server import getFormData

            post_data = getFormData(post_string, is_json)
            if have_data_entry(post_data, "request_id"):
                request_id_hex = get_data_entry(post_data, "request_id")
        try:
            request_id = bytes.fromhex(request_id_hex)
            ensure(len(request_id) > 0, "Missing request_id")
        except ValueError:
            return bytes(json.dumps({"error": "Invalid request_id"}), "UTF-8")

        request, swaps = glue_server.getRequest(request_id)
        if request is None:
            return bytes(json.dumps({"error": "Request not found"}), "UTF-8")
        rv = formatRequest(swap_client, request)
        rv["swaps"] = [swap.bid_id.hex() for swap in swaps]
        return bytes(json.dumps(rv), "UTF-8")

    return bytes(json.dumps({"error": f"Unknown glue command: {command}"}), "UTF-8")


glue_endpoints = {"glue": js_glue}

# Read sub-commands of /json/glue/<cmd>; any other sub-command requires POST
GLUE_GET_COMMANDS = frozenset(
    {"swaps", "swap", "clients", "getinfo", "requests", "request"}
)
