# -*- coding: utf-8 -*-

# Copyright (c) 2025-2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

from enum import IntEnum

from basicswap.db import (
    Column,
    Index,
    PrimaryKeyConstraint,
    StateRows,
    Table,
    XmrSwap,
    create_table,
    extract_schema,
)
from basicswap.db_upgrades import (
    upgradeDatabaseFromSchema,
)
from basicswap.glue.messages_npb import SwapRequest
from basicswap.util.crypto import hash160

CURRENT_GLUE_DB_VERSION = 21


class GlueConcepts(IntEnum):
    REQUEST = 1000
    SWAP = 1001


class OfferKinds(IntEnum):
    PRIVATE = 1
    BRIDGED = 2


class SwapHistoryKinds(IntEnum):
    PRIVATE = 1
    BRIDGED = 2
    PROVIDER = 3


class GlueSwapOutcomes(IntEnum):
    COMPLETED = 1
    REFUNDED = 2
    SWIPED_GAIN = 3
    SWIPED_LOSS = 4
    SWIPED_MERCY = 5
    ERROR = 6
    ABANDONED = 7


class GlueSwapHistory(Table):
    __tablename__ = "glue_swap_history"

    swap_id = Column("blob")
    request_id = Column("blob")
    kind = Column("integer")
    coin_from = Column("integer")
    coin_to = Column("integer")
    amount_from = Column("integer")
    amount_to = Column("integer")
    started_at = Column("integer")
    ended_at = Column("integer")
    outcome = Column("integer")


class GlueSwapRequest(Table, StateRows):
    __tablename__ = "glue_swap_requests"

    request_id = Column("blob")

    created_at = Column("integer")
    expire_at = Column("integer")

    client_pkh = Column("blob")
    client = Column("string")

    coin_from = Column("integer")
    coin_to = Column("integer")
    amount_from = Column("integer")
    min_amount_to = Column("integer")
    spend_all = Column("bool")
    fee_rate_from = Column("integer")
    replacement = Column("bool")  # replaced the client's open request on its inputs

    request_msg = Column("blob")
    request_received = Column("blob")  # receivedForm

    index = Index("glue_swap_requests_request_id_index", "request_id")


class GlueSwapRequestUtxo(Table):
    __tablename__ = "glue_swap_request_utxos"

    request_id = Column("blob")
    coin_type = Column("integer")
    txid = Column("blob")
    vout = Column("integer")

    primary_key = PrimaryKeyConstraint("request_id", "txid", "vout")
    index = Index("glue_swap_request_utxos_outpoint_index", "coin_type", "txid", "vout")


class GlueSwapRequestKeyImage(Table):
    __tablename__ = "glue_swap_request_key_images"

    request_id = Column("blob")
    coin_type = Column("integer")
    key_image = Column("blob")

    primary_key = PrimaryKeyConstraint("request_id", "key_image")
    index = Index(
        "glue_swap_request_key_images_key_image_index", "coin_type", "key_image"
    )


class GlueSwapBridge(Table, StateRows):
    __tablename__ = "glue_swap_bridges"

    request_id = Column("blob")
    offer_id = Column("blob")
    bid_id = Column("blob")
    swap_id = Column("blob")
    app_end_state = Column("integer")  # As the app's SwapEnded reported it


class GlueOffer(Table, StateRows):
    __tablename__ = "glue_offers"

    # The payload id of the PrivateOffer or BridgedOffer message sent to the client
    offer_id = Column("blob", unique=True)
    request_id = Column("blob")
    kind = Column("integer")
    # The network offer a bridged offer names
    bsx_offer_id = Column("blob")
    client_pkh = Column("blob")

    created_at = Column("integer")
    expire_at = Column("integer")

    coin_from = Column("integer")
    coin_to = Column("integer")
    amount_from = Column("integer")
    amount_to = Column("integer")
    lock_type = Column("integer")
    lock_time_1 = Column("integer")
    lock_time_2 = Column("integer")
    fee_rate_from = Column("integer")
    fee_rate_to = Column("integer")
    fee_outputs = Column("blob")  # packFeeOutputs, as offered
    # The kv key of the collapse turn these fees used, advanced when they are committed
    fee_turn = Column("string")

    accepted_at = Column("integer")
    accept_received = Column("blob")  # receivedForm: its time is the swap keys' time
    offer_smsg = Column("blob")  # As sent, so its offer id can be derived again
    pubkey_a = Column("blob")
    pubkey_b = Column("blob")
    kbs_dleag = Column("blob")
    kbv = Column("blob")
    utxos = Column("blob")
    change_script = Column("blob")
    coin_to_dest = Column("blob")

    # Set once the bid is posted; a repeat accept returns this rather than bidding again
    bid_id = Column("blob")
    # The SwapSetup this offer's accept produced, private or bridged
    swap_id = Column("blob")


class GlueSwapOffer(XmrSwap, StateRows):
    __tablename__ = "glue_swap_offers"
    # Index names are per database file, and xmr_swaps' own sits in the same one
    index = Index("glue_swap_offers_bid_id_index", "bid_id")

    request_id = Column("blob")
    protocol_version = Column("integer")
    created_at = Column("integer")
    expire_at = Column("integer")
    coin_from = Column("integer")
    coin_to = Column("integer")
    amount_from = Column("integer")
    amount_to = Column("integer")

    in_progress = Column("integer")
    # When the app's SwapEnded arrived; recovery keeps the swap until then
    app_ended_at = Column("integer")
    ended_at = Column("integer")  # When the glue deactivated it
    outcome = Column("integer")  # A GlueSwapOutcomes, set with ended_at

    was_sent = Column("bool")  # Sent by node
    was_received = Column("bool")
    contract_count = Column("integer")
    debug_ind = Column("integer")
    fee_rate_from = Column("integer")
    fee_rate_to = Column("integer")

    lock_type = Column("integer")
    # Delay before the chain a lock refund tx can be mined
    lock_time_1 = Column("integer")
    # Delay before the follower can spend from the chain a lock refund tx
    lock_time_2 = Column("integer")

    af_lock_spend_tx_sig = Column("blob")

    chain_a_height_start = Column("integer")  # Height of script chain before the swap
    # Height of scriptless chain before the swap
    chain_b_height_start = Column("integer")
    sign_received = Column("blob")  # The app's SwapSign, receivedForm
    release_received = Column("blob")  # The app's SwapRelease, receivedForm


class GlueCachedMessage(Table, StateRows):
    __tablename__ = "glue_cached_messages"

    record_id = Column("integer", primary_key=True, autoincrement=True)
    active_ind = Column("integer")
    created_at = Column("integer")
    expire_at = Column("integer")
    last_sent_at = Column("integer")
    client_pkh = Column("blob")
    swap_id = Column("blob")
    msg_type = Column("integer")
    message_data = Column("blob")


class GlueClient(Table, StateRows):
    __tablename__ = "glue_clients"

    client_pkh = Column("blob", unique=True)
    client_pubkey = Column("blob", unique=True)
    misbehaving = Column("integer")
    banned_until = Column("integer")

    created_at = Column("integer")
    last_seen_at = Column("integer")
    client_protocol_version = Column("integer")
    num_requests = Column("integer")
    num_successful_swaps = Column("integer")
    num_missing_fees = Column("integer")
    # How the failed ones failed, from **this server's** side of the swap, though
    # the row belongs to the client: a gain here is the client's loss, and a loss
    # here is the client's gain.
    num_failed_refunded = Column("integer")
    num_failed_swiped_gain = Column("integer")
    num_failed_swiped_loss = Column("integer")
    num_failed_swiped_mercy = Column("integer")
    num_failed_error = Column("integer")


class GlueHeaderMerkle(Table):
    __tablename__ = "glue_header_merkle"

    coin_type = Column("integer", unique=True)
    depth_higher = Column("integer")
    length = Column("integer")
    level = Column("blob")


def rekeyClientsByPkh(cursor, expect_schema: dict) -> None:
    cursor.connection.create_function(
        "hash160", 1, lambda b: None if b is None else hash160(b), deterministic=True
    )
    for table_name, table in expect_schema.items():
        if "client_pkh" not in table["columns"]:
            continue
        have = {
            row[1]: row[2]
            for row in cursor.execute(f"PRAGMA table_info({table_name})").fetchall()
        }
        if "client_pubkey" not in have:
            continue
        # Keep columns another schema owns
        others = [c for c in have if c not in table["columns"] and c != "client_pubkey"]
        columns = ", ".join([c for c in table["columns"] if c in have] + others)
        cursor.execute(f"ALTER TABLE {table_name} RENAME TO {table_name}_old")
        create_table(cursor, table_name, table)
        for column in others:
            cursor.execute(
                f"ALTER TABLE {table_name} ADD COLUMN {column} {have[column]}"
            )
        cursor.execute(
            f"INSERT INTO {table_name} ({columns}, client_pkh)"
            f" SELECT {columns}, hash160(client_pubkey) FROM {table_name}_old"
        )
        cursor.execute(f"DROP TABLE {table_name}_old")


def fillRequestColumns(self, cursor) -> None:
    from basicswap.glue.server import outpoint_key, parse_request_utxos

    rows = cursor.execute(
        "SELECT request_id, coin_from, request_msg FROM glue_swap_requests"
    ).fetchall()
    for request_id, coin_from, request_msg in rows:
        try:
            msg = SwapRequest(init_all=False)
            msg.from_bytes(request_msg)
            outpoints = parse_request_utxos(self.ci(coin_from), msg.utxos)
        except Exception as e:
            self.log.warning(f"Request {request_id.hex()} not filled: {e}")
            continue
        cursor.execute(
            "UPDATE glue_swap_requests SET spend_all = :spend_all,"
            " fee_rate_from = :fee_rate_from WHERE request_id = :request_id",
            {
                "spend_all": msg.spend_all != 0,
                "fee_rate_from": msg.fee_rate_from,
                "request_id": request_id,
            },
        )
        cursor.executemany(
            "INSERT OR IGNORE INTO glue_swap_request_utxos"
            " (request_id, coin_type, txid, vout) VALUES (?, ?, ?, ?)",
            [(request_id, coin_from, *outpoint_key(prevout)) for prevout in outpoints],
        )


def upgradeDatabase(self, glue_db_version: int):
    if self._force_db_upgrade is False and glue_db_version >= CURRENT_GLUE_DB_VERSION:
        return

    self.log.info(
        f"Upgrading glue database from version {glue_db_version} to {CURRENT_GLUE_DB_VERSION}."
    )
    expect_schema = extract_schema(globals())
    try:
        cursor = self.openDB()
        if (
            glue_db_version < 3
            and cursor.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'glue_bridged_offers'"
            ).fetchone()
        ):
            for statement in (
                "ALTER TABLE glue_bridged_offers RENAME COLUMN offer_id TO bsx_offer_id",
                "ALTER TABLE glue_bridged_offers RENAME COLUMN bridged_offer_id TO offer_id",
                "ALTER TABLE glue_bridged_offers RENAME TO glue_offers",
            ):
                cursor.execute(statement)
        if glue_db_version < 5:
            rekeyClientsByPkh(cursor, expect_schema)
        upgradeDatabaseFromSchema(self, cursor, expect_schema)
        if glue_db_version < 10 and any(
            row[1] == "smsg_version"
            for row in cursor.execute("PRAGMA table_info(glue_clients)")
        ):
            cursor.execute("ALTER TABLE glue_clients DROP COLUMN smsg_version")
        if glue_db_version < 13 and any(
            row[1] == "accept_sent_at"
            for row in cursor.execute("PRAGMA table_info(glue_offers)")
        ):
            cursor.execute("ALTER TABLE glue_offers DROP COLUMN accept_sent_at")
        if glue_db_version < 14:
            fillRequestColumns(self, cursor)
        if glue_db_version < 6:
            # Counted from the requests still stored: expired ones are pruned
            cursor.execute(
                "UPDATE glue_clients SET num_requests = (SELECT COUNT(*)"
                " FROM glue_swap_requests"
                " WHERE glue_swap_requests.client_pkh = glue_clients.client_pkh)"
            )
        if glue_db_version < 3:
            cursor.execute(
                "UPDATE glue_offers SET kind = :kind WHERE kind IS NULL",
                {"kind": int(OfferKinds.BRIDGED)},
            )
        if CURRENT_GLUE_DB_VERSION != glue_db_version:
            self.glue_db_version = CURRENT_GLUE_DB_VERSION
            self.setIntKV("glue_db_version", CURRENT_GLUE_DB_VERSION, cursor)
            self.log.info(f"Upgraded glue database to version {self.glue_db_version}")
        self.commitDB()
    except Exception as e:
        self.log.error(f"Upgrade failed {e}")
        self.rollbackDB()
    finally:
        self.closeDB(cursor, commit=False)
