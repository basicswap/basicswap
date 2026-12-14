# -*- coding: utf-8 -*-

# Copyright (c) 2025 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import json

from basicswap.basicswap_util import AddressTypes
from basicswap.db import getOrderByStr
from basicswap.util import zeroIfNone


def ownSMSGAddressesQuery() -> tuple:
    return (
        "SELECT addr FROM smsgaddresses"
        + " WHERE use_type IN (:offer_type, :bid_type, :recv_offer_type, :portal_local_type)",
        {
            "offer_type": int(AddressTypes.OFFER),
            "bid_type": int(AddressTypes.BID),
            "recv_offer_type": int(AddressTypes.RECV_OFFER),
            "portal_local_type": int(AddressTypes.PORTAL_LOCAL),
        },
    )


class UIApp:
    def __init__(self, **kwargs):
        pass

    def setFilters(self, prefix, filters):
        key_str = "saved_filters_" + prefix
        value_str = json.dumps(filters)
        self.setStringKV(key_str, value_str)

    def getFilters(self, prefix):
        key_str = "saved_filters_" + prefix
        value_str = self.getStringKV(key_str)
        return None if not value_str else json.loads(value_str)

    def clearFilters(self, prefix) -> None:
        key_str = "saved_filters_" + prefix
        self.clearStringKV(key_str)

    def getIdentitiesSummary(self) -> dict:
        """Counterparties only: each swap is counted once."""
        own_query, query_data = ownSMSGAddressesQuery()
        try:
            cursor = self.openDB()
            row = cursor.execute(
                "SELECT"
                + " SUM(COALESCE(num_recv_bids_successful, 0) + COALESCE(num_recv_bids_failed, 0) > 0),"
                + " SUM(COALESCE(num_sent_bids_successful, 0) + COALESCE(num_sent_bids_failed, 0) > 0),"
                + " SUM(COALESCE(num_sent_bids_successful, 0) + COALESCE(num_recv_bids_successful, 0)),"
                + " SUM(COALESCE(num_sent_bids_failed, 0) + COALESCE(num_recv_bids_failed, 0))"
                + f" FROM knownidentities WHERE active_ind = 1 AND address NOT IN ({own_query})",
                query_data,
            ).fetchone()
            return {
                "num_makers": zeroIfNone(row[0]),
                "num_takers": zeroIfNone(row[1]),
                "num_successful": zeroIfNone(row[2]),
                "num_failed": zeroIfNone(row[3]),
            }
        finally:
            self.closeDB(cursor, commit=False)

    def listMessageRoutes(self, filters={}, action=None):
        cursor = self.openDB()
        try:
            rv = []

            query_data: dict = {}
            filter_query_str: str = ""
            address_from: str = filters.get("address_from", None)
            if address_from is not None:
                filter_query_str += " AND smsg_addr_local = :address_from "
                query_data["address_from"] = address_from

            address_to: str = filters.get("address_to", None)
            if address_from is not None:
                filter_query_str += " AND smsg_addr_remote = :address_to "
                query_data["address_to"] = address_to

            if action is None:
                pass
            elif action == "clear":
                self.log.info("Clearing message routes")
                query_str: str = (
                    "SELECT record_id, network_id, route_data"
                    + " FROM direct_message_routes "
                )
                query_str += filter_query_str
                rows = cursor.execute(query_str, query_data).fetchall()
                for row in rows:
                    record_id, network_id, route_data = row
                    route_data = json.loads(route_data.decode("UTF-8"))
                    self.closeMessageRoute(record_id, network_id, route_data, cursor)

            else:
                raise ValueError("Unknown action")

            query_str: str = (
                "SELECT record_id, network_id, active_ind, linked_type, linked_id, "
                + "       smsg_addr_local, smsg_addr_remote, route_data, created_at"
                + " FROM direct_message_routes "
                + " WHERE active_ind > 0 "
            )

            query_str += filter_query_str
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
                (
                    record_id,
                    network_id,
                    active_ind,
                    linked_type,
                    linked_id,
                    smsg_addr_local,
                    smsg_addr_remote,
                    route_data,
                    created_at,
                ) = row
                rv.append(
                    {
                        "record_id": record_id,
                        "network_id": network_id,
                        "active_ind": active_ind,
                        "smsg_addr_local": smsg_addr_local,
                        "smsg_addr_remote": smsg_addr_remote,
                        "route_data": json.loads(route_data.decode("UTF-8")),
                    }
                )

            return rv
        finally:
            self.closeDB(cursor, commit=False)
