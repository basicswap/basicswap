# -*- coding: utf-8 -*-

# Copyright (c) 2023-2026 The Basicswap Developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

from .basicswap_util import BidStates
from .db import (
    Concepts,
)

# bids last, the bid id subquery may read it
BID_DELETES = (
    "DELETE FROM transactions WHERE transactions.bid_id IN ({bids})",
    "DELETE FROM eventlog WHERE eventlog.linked_type = :bid_type_ind AND eventlog.linked_id IN ({bids})",
    "DELETE FROM automationlinks WHERE automationlinks.linked_type = :bid_type_ind AND automationlinks.linked_id IN ({bids})",
    "DELETE FROM prefunded_transactions WHERE prefunded_transactions.linked_type = :bid_type_ind AND prefunded_transactions.linked_id IN ({bids})",
    "DELETE FROM history WHERE history.concept_type = :bid_type_ind AND history.concept_id IN ({bids})",
    "DELETE FROM xmr_swaps WHERE xmr_swaps.bid_id IN ({bids})",
    "DELETE FROM evm_xmr_swaps WHERE evm_xmr_swaps.bid_id IN ({bids})",
    "DELETE FROM actions WHERE actions.linked_id IN ({bids})",
    "DELETE FROM addresspool WHERE addresspool.bid_id IN ({bids})",
    "DELETE FROM xmr_split_data WHERE xmr_split_data.bid_id IN ({bids})",
    "DELETE FROM message_links WHERE linked_type = :bid_type_ind AND linked_id IN ({bids})",
    "DELETE FROM direct_message_route_links WHERE linked_type = :bid_type_ind AND linked_id IN ({bids})",
    "DELETE FROM message_network_links WHERE linked_type = :bid_type_ind AND linked_id IN ({bids})",
    "DELETE FROM bids WHERE bid_id IN ({bids})",
)

# States a received bid can pass through before it is accepted
UNACCEPTED_BID_STATES = (
    BidStates.BID_RECEIVING,
    BidStates.BID_RECEIVED,
    BidStates.BID_AACCEPT_DELAY,
    BidStates.BID_AACCEPT_FAIL,
    BidStates.SWAP_DELAYING,
    BidStates.BID_ERROR,
    BidStates.BID_EXPIRED,
    BidStates.BID_REJECTED,
)


def delete_bids(cursor, bid_ids: str, query_data: dict) -> None:
    for query_str in BID_DELETES:
        cursor.execute(query_str.format(bids=bid_ids), query_data)


def never_accepted(packed_states: bytes | None) -> bool:
    if not packed_states:
        return False
    for i in range(0, len(packed_states) - 11, 12):
        if (
            int.from_bytes(packed_states[i : i + 4], "little")
            not in UNACCEPTED_BID_STATES
        ):
            return False
    return True


def active_makers_history(cursor, now: int) -> dict:
    """Seconds between each live maker's oldest stored and latest offers, and days posted on."""
    rows = cursor.execute(
        "SELECT addr_from, MAX(received_at) - MIN(received_at), COUNT(DISTINCT received_at / 86400) FROM ("
        + "SELECT o.addr_from, MIN(l.created_at) AS received_at "
        + "FROM offers o CROSS JOIN message_network_links l "  # CROSS JOIN scans offers first
        + "WHERE l.linked_type = :offer_type_ind AND l.linked_id = o.offer_id "
        + "AND o.addr_from IN (SELECT addr_from FROM offers WHERE expire_at > :now AND active_ind = 1) "
        + "GROUP BY o.offer_id) GROUP BY addr_from",
        {"now": now, "offer_type_ind": int(Concepts.OFFER)},
    )
    return {addr: (active_for, days) for addr, active_for, days in rows}


def remove_expired_data(
    self, time_offset: int = 0, unused_offers_only: bool = False
) -> None:
    now: int = self.getTime()
    try:
        cursor = self.openDB()

        if unused_offers_only:
            # Offers that expired without ever receiving a bid.  The bid deletes
            # below match nothing for these, only the offer rows are removed.
            offers_filter: str = (
                "NOT EXISTS (SELECT 1 FROM bids b2 WHERE b2.offer_id = o.offer_id)"
            )
        else:
            active_bids_insert: str = self.activeBidsQueryStr("", "b2")
            offers_filter = f"0 = (SELECT COUNT(*) FROM bids b2 WHERE b2.offer_id = o.offer_id AND {active_bids_insert})"

        batch_size: int = 500
        max_batches: int = 100
        query_data = {
            "offer_type_ind": int(Concepts.OFFER),
            "bid_type_ind": int(Concepts.BID),
            "now": now,
            "expired_at": now - time_offset,
            "batch_size": batch_size,
        }

        # ORDER BY keeps the batch identical across the statements below, which
        # each re-evaluate the subquery.  offer_id is the primary key.
        expired_offers: str = f"""SELECT o.offer_id FROM offers o
                    WHERE o.expire_at <= :expired_at AND {offers_filter}
                    ORDER BY o.offer_id LIMIT :batch_size"""
        expired_bids: str = (
            f"SELECT bid_id FROM bids WHERE offer_id IN ({expired_offers})"
        )

        num_offers: int = 0
        num_bids: int = 0
        # Cap the work per call so a large backlog drains over several passes of
        # the main loop instead of holding mxDB for the whole prune.
        for _ in range(max_batches):
            num_bids += list(
                cursor.execute(
                    f"SELECT COUNT(*) FROM bids WHERE offer_id IN ({expired_offers})",
                    query_data,
                )
            )[0][0]

            # Each list must run before the rows its subquery reads are removed,
            # so bids and offers are always deleted last.
            delete_bids(cursor, expired_bids, query_data)
            for query_str in [
                f"DELETE FROM eventlog WHERE eventlog.linked_type = :offer_type_ind AND eventlog.linked_id IN ({expired_offers})",
                f"DELETE FROM automationlinks WHERE automationlinks.linked_type = :offer_type_ind AND automationlinks.linked_id IN ({expired_offers})",
                f"DELETE FROM prefunded_transactions WHERE prefunded_transactions.linked_type = :offer_type_ind AND prefunded_transactions.linked_id IN ({expired_offers})",
                f"DELETE FROM history WHERE history.concept_type = :offer_type_ind AND history.concept_id IN ({expired_offers})",
                f"DELETE FROM xmr_offers WHERE xmr_offers.offer_id IN ({expired_offers})",
                f"DELETE FROM sentoffers WHERE sentoffers.offer_id IN ({expired_offers})",
                f"DELETE FROM actions WHERE actions.linked_id IN ({expired_offers})",
                f"DELETE FROM message_links WHERE linked_type = :offer_type_ind AND linked_id IN ({expired_offers})",
                f"DELETE FROM direct_message_route_links WHERE linked_type = :offer_type_ind AND linked_id IN ({expired_offers})",
                f"DELETE FROM message_network_links WHERE linked_type = :offer_type_ind AND linked_id IN ({expired_offers})",
            ]:
                cursor.execute(query_str, query_data)

            cursor.execute(
                f"DELETE FROM offers WHERE offer_id IN ({expired_offers})", query_data
            )
            num_offers += cursor.rowcount
            if cursor.rowcount < batch_size:
                break

        if num_offers > 0 or num_bids > 0:
            self.log.info(
                "Removed data for {} expired {}{} and {} bid{}.".format(
                    num_offers,
                    "unused offer" if unused_offers_only else "offer",
                    "s" if num_offers != 1 else "",
                    num_bids,
                    "s" if num_bids != 1 else "",
                )
            )

        if not unused_offers_only:
            cursor.execute(
                "DELETE FROM checkedblocks WHERE created_at <= :expired_at",
                {"expired_at": now - time_offset},
            )

    finally:
        self.closeDB(cursor)


def remove_message_events(self, time_offset: int) -> None:
    # Same per-pass cap as remove_expired_data, 100 batches of 500
    max_rows: int = 50000
    cursor = self.openDB()
    try:
        cursor.execute(
            """DELETE FROM eventlog WHERE event_id IN (
                   SELECT event_id FROM eventlog
                   WHERE linked_type = :linked_type AND created_at <= :expired_at
                   LIMIT :max_rows)""",
            {
                "linked_type": int(Concepts.NETWORK_MESSAGE),
                "expired_at": self.getTime() - time_offset,
                "max_rows": max_rows,
            },
        )
    finally:
        self.closeDB(cursor)


def remove_unaccepted_bids(self, time_offset: int) -> None:
    batch_size: int = 500
    max_batches: int = 100
    end_states: str = ", ".join(
        str(int(s))
        for s in (BidStates.BID_EXPIRED, BidStates.BID_ERROR, BidStates.BID_REJECTED)
    )
    query_data = {
        "bid_type_ind": int(Concepts.BID),
        "expired_at": self.getTime() - time_offset,
        "batch_size": batch_size,
        "after": b"",
    }
    num_bids: int = 0
    cursor = self.openDB()
    try:
        for _ in range(max_batches):
            rows = cursor.execute(
                f"""SELECT b.bid_id, b.states FROM bids b
                    WHERE b.was_received = 1 AND b.state IN ({end_states})
                    AND b.state_time <= :expired_at AND b.contract_count IS NULL
                    AND NOT EXISTS (SELECT 1 FROM xmr_swaps x
                        WHERE x.bid_id = b.bid_id AND x.contract_count IS NOT NULL)
                    AND NOT EXISTS (SELECT 1 FROM transactions t WHERE t.bid_id = b.bid_id)
                    AND b.bid_id > :after
                    ORDER BY b.bid_id LIMIT :batch_size""",
                query_data,
            ).fetchall()
            prune = [bid_id for bid_id, states in rows if never_accepted(states)]
            if prune:
                bid_params = {f"b{i}": bid_id for i, bid_id in enumerate(prune)}
                delete_bids(
                    cursor,
                    ", ".join(f":{k}" for k in bid_params),
                    query_data | bid_params,
                )
                num_bids += len(prune)
            if len(rows) < batch_size:
                break
            query_data["after"] = rows[-1][0]
    finally:
        self.closeDB(cursor)
    if num_bids > 0:
        self.log.info(
            "Removed {} unaccepted bid{}.".format(
                num_bids, "s" if num_bids != 1 else ""
            )
        )
