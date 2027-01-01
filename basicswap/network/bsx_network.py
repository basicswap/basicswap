# -*- coding: utf-8 -*-

# Copyright (c) 2025 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import base64
import json
import threading
import traceback
import zmq

from collections import OrderedDict

from basicswap.basicswap_util import (
    AddressTypes,
    BidStates,
    EventLogTypes,
    MessageNetworkLinkTypes,
    MessageNetworks,
    MessageTypes,
)
from basicswap.chainparams import (
    Coins,
    chainparams,
)
from basicswap.db import (
    Concepts,
    DirectMessageRoute,
    NetworkPortal,
    Offer,
    SmsgAddress,
    SmsgSendQueue,
)
from basicswap.messages_npb import (
    MessagePortalOffer,
    MessagePortalSend,
)
from basicswap.network.nostr.nostr import (
    forwardNostrMsg,
    initialiseNostrNetwork,
    nostrPubkeyFromHex,
    readNostrMsgs,
    sendNostrMsg,
)
from basicswap.network.nostr.routes import resendNostrConnectReq
from basicswap.network.simplex.routes import sendSimplexRouteMsg
from basicswap.network.simplex.simplex import (
    closeSimplexRoute,
    encryptMsg,
    forwardSimplexMsg,
    initialiseSimplexNetwork,
    readSimplexMsgs,
    sendSimplexMsg,
)
from basicswap.util import TemporaryError, ensure, toBool
from basicswap.util.address import (
    b58decode,
)
from basicswap.util.logging import LogCategories as LC
from basicswap.util.smsg import (
    SMSG_VERSION_HEADER_SIGNED,
    SMSG_VERSION_LEGACY,
    smsgGetID,
    smsgGetTimestamp,
    smsgGetTTL,
    smsgSendWorkAboveLimit,
    smsgSetPOW,
    smsgTargetFromCompact,
)

# Above this multiple of the floor's work, messages go on networks without SMSG proof of work
SMSG_SWITCH_WORK: int = 16

# particld's smsgsend refusals that a later send can get past, once the difficulty changes
SMSG_SEND_TEMPORARY_ERRORS = (
    "Difficulty above maxSendWork",
    "Difficulty target is zero",
)


def networkTypeToID(type: str) -> int:
    # TODO: remove
    if type == "smsg":
        return MessageNetworks.SMSG
    elif type == "simplex":
        return MessageNetworks.SIMPLEX
    elif type == "nostr":
        return MessageNetworks.NOSTR
    raise RuntimeError(f"Unknown message network type: {type}")


def networkIDToType(id: int, bridged: bool = False) -> str:
    network_name = None
    if id == MessageNetworks.SMSG:
        network_name = "smsg"
    elif id == MessageNetworks.SIMPLEX:
        network_name = "simplex"
    elif id == MessageNetworks.NOSTR:
        network_name = "nostr"
    else:
        raise RuntimeError(f"Unknown message network id: {id}")
    return ("b." if bridged else "") + network_name


class BSXNetwork:
    _read_zmq_queue: bool = True

    def __init__(self, data_dir, settings, **kwargs):
        self._bridge_networks = self.settings.get("bridge_networks", False)
        self._smsg_pow_without_smsg = toBool(
            self.settings.get("smsg_pow_without_smsg", True)
        )
        self._use_direct_message_routes = True
        self._have_smsg_rpc = False  # Set in startNetworks
        self._smsg_send_event = threading.Event()
        self._privkey_cache = OrderedDict()
        self._privkey_cache_size: int = 256

        self._expire_message_routes_after = self._expire_db_records_after = (
            self.get_int_setting(
                "expire_message_routes_after", 48 * 3600, 10 * 60, 31 * 86400
            )
        )  # Seconds
        self._connect_request_times = {}
        self._sender_connect_request_times = {}
        self._max_connect_requests_per_hour = self.settings.get(
            "max_connect_requests_per_hour", 100
        )
        self._max_connect_requests_per_sender_per_hour = self.settings.get(
            "max_connect_requests_per_sender_per_hour", 5
        )
        self.check_smsg_seconds = self.get_int_setting(
            "check_smsg_seconds", 10, 1, 10 * 60
        )
        self._last_checked_smsg = 0
        self.check_bridges_seconds = self.get_int_setting(
            "check_bridges_seconds", 10, 1, 10 * 60
        )
        self._smsg_rpc_bulk_timeout = self.get_int_setting(
            "smsg_rpc_bulk_timeout", 30, 10, 120
        )
        self._smsg_rpc_bulk_limit = self.get_int_setting("smsg_rpc_bulk_limit", 5000, 1)
        self._last_checked_bridges = 0
        self._forget_portals_after = 86400 * 7
        self._portal_time_valid = 30 * 60
        self._max_known_portals = self.get_int_setting("max_known_portals", 20, 1, 1000)

        self._zmq_queue_enabled = self.settings.get("zmq_queue_enabled", True)
        self._poll_smsg = self.settings.get("poll_smsg", False)
        self.zmqContext = None
        self.zmqSubscriber = None
        self.zmq_server_key = self.settings.get("zmq_server_pubkey", None)

        self.SMSG_SECONDS_IN_HOUR = (
            60 * 60
        )  # Note: Set smsgsregtestadjust=0 for regtest

        self.num_group_simplex_messages_received = 0
        self.num_group_simplex_messages_sent = 0
        self.num_direct_simplex_messages_received = 0
        self.num_direct_simplex_messages_sent = 0

        self.num_nostr_messages_received = 0
        self.num_nostr_messages_sent = 0

        self.num_smsg_messages_received = 0
        self.num_smsg_messages_sent = 0

        self.known_portals = {}
        self.own_portals = {}

        super().__init__(data_dir=data_dir, settings=settings, **kwargs)

    def finalise(self):
        if self.zmqContext:
            self.zmqContext.destroy()

    def startNetworks(self):
        if self._zmq_queue_enabled and self._poll_smsg:
            self.log.warning("SMSG polling and zmq listener enabled.")
        self.active_networks = []
        network_config_list = self.settings.get("networks", [])
        if len(network_config_list) < 1:
            network_config_list = [{"type": "smsg", "enabled": True}]

        have_smsg: bool = False
        for network in network_config_list:
            if network.get("enabled", True) is False:
                continue
            if network["type"] == "smsg":
                have_smsg = True
                add_network = {"type": "smsg"}
                if "bridged" in network:
                    add_network["bridged"] = network["bridged"]
                self.active_networks.append(add_network)
            elif network["type"] == "simplex":
                initialiseSimplexNetwork(self, network)
            elif network["type"] == "nostr":
                initialiseNostrNetwork(self, network)

        if have_smsg:
            self._have_smsg_rpc = True
            self.callrpc("smsgoptions", ["set", "newAddressAnon", False])
            self.callrpc("smsgoptions", ["set", "addReceivedPubkeys", False])
            smsg_options = self.callrpc("smsgoptions", ["list"])["options"]
            if any(o["name"] == "maxSendWork" for o in smsg_options):
                self.callrpc(
                    "smsgoptions",
                    [
                        "set",
                        "maxSendWork",
                        self._smsg_max_send_work,
                    ],
                )
            if self._zmq_queue_enabled:
                self.zmqContext = zmq.Context()
                self.zmqSubscriber = self.zmqContext.socket(zmq.SUB)
                if self.zmq_server_key is not None:
                    zmq_server_key = base64.b64decode(self.zmq_server_key)
                    zmq_client_key = base64.b64decode(self.settings["zmq_client_key"])
                    zmq_client_pubkey = base64.b64decode(
                        self.settings["zmq_client_pubkey"]
                    )

                    self.zmqSubscriber.setsockopt(
                        zmq.CURVE_PUBLICKEY, zmq_client_pubkey
                    )
                    self.zmqSubscriber.setsockopt(zmq.CURVE_SECRETKEY, zmq_client_key)
                    self.zmqSubscriber.setsockopt(zmq.CURVE_SERVERKEY, zmq_server_key)
                self.zmqSubscriber.setsockopt_string(zmq.SUBSCRIBE, "smsg")
                self.zmqSubscriber.setsockopt_string(zmq.SUBSCRIBE, "hashwtx")
                self.zmqSubscriber.connect(
                    self.settings["zmqhost"] + ":" + str(self.settings["zmqport"])
                )

            local_keys = self.callrpc("smsglocalkeys")
            found = False
            for k in local_keys["smsg_keys"]:
                if k["address"] == self.network_addr:
                    found = True
                    break
            if not found:
                self.log.info("Importing network key to SMSG")
                self.callrpc(
                    "smsgimportprivkey", [self.network_key, "basicswap offers"]
                )
                ro = self.callrpc("smsglocalkeys", ["anon", "-", self.network_addr])
                ensure(ro["result"] == "Success.", "smsglocalkeys failed")
            self.reconcileSMSGAddresses(local_keys)
        else:
            now = self.getTime()
            try:
                cursor = self.openDB()
                query: str = "SELECT addr_id FROM smsgaddresses WHERE addr = :addr"
                addresses = cursor.execute(
                    query, {"addr": self.network_addr}
                ).fetchall()
                if len(addresses) < 1:
                    query: str = (
                        "INSERT INTO smsgaddresses (active_ind, created_at, addr, pubkey, use_type) VALUES (:active_ind, :created_at, :addr, :pubkey, :use_type)"
                    )
                    cursor.execute(
                        query,
                        {
                            "active_ind": 1,
                            "created_at": now,
                            "addr": self.network_addr,
                            "pubkey": self.network_pubkey,
                            "use_type": AddressTypes.OFFER,
                        },
                    )
            finally:
                self.closeDB(cursor)

        t = threading.Thread(target=self.threadSmsgSendQueue)
        self.threads.append(t)
        t.start()

        now: int = self.getTime()

        # Load portal data
        try:
            cursor = self.openDB()
            portals = self.query(
                NetworkPortal,
                cursor,
            )
            for portal_data in portals:
                if portal_data.time_start + portal_data.time_valid < now:
                    # Database records are kept longer
                    continue

                if portal_data.own_portal == 1:
                    self.own_portals.setdefault(portal_data.network_from, {})[
                        portal_data.network_to
                    ] = portal_data
                else:
                    self.known_portals.setdefault(
                        portal_data.network_from, {}
                    ).setdefault(portal_data.network_to, []).append(portal_data)

        finally:
            self.closeDB(cursor)

    def getNetworksInfo(self) -> list:
        network_config_list = self.settings.get("networks", [])
        if len(network_config_list) < 1:
            network_config_list = [{"type": "smsg", "enabled": True}]

        active_by_type = {}
        for network in getattr(self, "active_networks", []):
            active_by_type[network.get("type", "unknown")] = network

        rv = []
        for network in network_config_list:
            network_type: str = network.get("type", "unknown")
            info = {
                "type": network_type,
                "enabled": network.get("enabled", True),
                "active": network_type in active_by_type,
                "bridged": [
                    n.get("type", "unknown") for n in network.get("bridged", [])
                ],
            }
            if network_type == "smsg":
                info["messages_received"] = self.num_smsg_messages_received
                info["messages_sent"] = self.num_smsg_messages_sent
            elif network_type == "simplex":
                info["server_address"] = network.get("server_address", "")
                info["ws_port"] = network.get("ws_port", "")
                info["group_link"] = network.get("group_link", "")
                info["messages_received_broadcast"] = (
                    self.num_group_simplex_messages_received
                )
                info["messages_sent_broadcast"] = self.num_group_simplex_messages_sent
                info["messages_received_direct"] = (
                    self.num_direct_simplex_messages_received
                )
                info["messages_sent_direct"] = self.num_direct_simplex_messages_sent
                info["messages_received"] = (
                    info["messages_received_broadcast"]
                    + info["messages_received_direct"]
                )
                info["messages_sent"] = (
                    info["messages_sent_broadcast"] + info["messages_sent_direct"]
                )
            elif network_type == "nostr":
                info["relays"] = network.get("relays", [])
                info["pow_target"] = network.get("pow_target", 0)
                info["min_incoming_pow"] = network.get("min_incoming_pow", 0)
                info["messages_received"] = self.num_nostr_messages_received
                info["messages_sent"] = self.num_nostr_messages_sent
                config_pubkey = nostrPubkeyFromHex(network.get("private_key", ""))
                info["pubkey"] = config_pubkey
                info["active_pubkey"] = ""
                info["key_pending_restart"] = False
                active_network = active_by_type.get("nostr")
                if active_network is not None:
                    client_info = active_network["client"].get_info()
                    info["active_pubkey"] = client_info.get("pubkey", "")
                    info["relay_status"] = client_info["relays"]
                    info["relays_receiving"] = sum(
                        1 for r in client_info["relays"] if r.get("receiving")
                    )
                    if config_pubkey and info["active_pubkey"] != config_pubkey:
                        info["key_pending_restart"] = True
            info["restart_required"] = (
                (info["enabled"] and not info["active"])
                or (not info["enabled"] and info["active"])
                or info.get("key_pending_restart", False)
            )
            rv.append(info)
        return rv

    def liveMessageAddressesQuery(self) -> str:
        # An errored bid can still be moved on by a lock release message
        bid_error: int = int(BidStates.BID_ERROR)
        return f"""SELECT DISTINCT address FROM (
        SELECT b.bid_addr AS address FROM bids b
               JOIN bidstates s ON b.state = s.state_id
               WHERE b.active_ind = 1 AND b.was_sent = 1
                     AND (b.in_progress OR s.in_progress OR b.state = {bid_error} OR (s.swap_ended = 0 AND b.expire_at > :now))
        UNION
        SELECT o.addr_from AS address FROM bids b
               JOIN bidstates s ON b.state = s.state_id
               JOIN offers o ON o.offer_id = b.offer_id
               WHERE b.active_ind = 1 AND b.was_received = 1
                     AND (b.in_progress OR s.in_progress OR b.state = {bid_error} OR (s.swap_ended = 0 AND b.expire_at > :now))
        UNION
        SELECT addr_from AS address FROM offers
               WHERE active_ind = 1 AND was_sent = 1 AND expire_at > :now
        UNION
        SELECT smsg_addr_local AS address FROM direct_message_routes
               WHERE active_ind = 2
        UNION
        SELECT addr AS address FROM smsgaddresses
               WHERE active_ind = 1 AND use_type IN ({int(AddressTypes.PORTAL_LOCAL)}, {int(AddressTypes.RECV_OFFER)})
        ) WHERE address IS NOT NULL"""

    def getPrivkeyForAddress(self, cursor, addr: str) -> bytes:
        cached = self._privkey_cache.get(addr)
        if cached is not None:
            self._privkey_cache.move_to_end(addr)
            return cached
        privkey = self._lookupPrivkeyForAddress(addr)
        self._privkey_cache[addr] = privkey
        while len(self._privkey_cache) > self._privkey_cache_size:
            self._privkey_cache.popitem(last=False)
        return privkey

    def _lookupPrivkeyForAddress(self, addr: str) -> bytes:
        ci_part = self.ci(Coins.PART)
        try:
            return ci_part.decodeKey(
                self.callrpc(
                    "smsgdumpprivkey",
                    [
                        addr,
                    ],
                )
            )
        except Exception as e:  # noqa: F841
            pass
        try:
            return ci_part.decodeKey(
                ci_part.rpc_wallet(
                    "dumpprivkey",
                    [
                        addr,
                    ],
                )
            )
        except Exception as e:  # noqa: F841
            pass
        raise ValueError("key not found")

    def getPubkeyForAddress(self, cursor, addr: str) -> bytes:
        if addr == self.network_addr:
            return bytes.fromhex(self.network_pubkey)

        use_cursor = self.openDB(cursor)
        try:
            query: str = (
                "SELECT pk_from FROM offers WHERE addr_from = :addr AND pk_from IS NOT NULL LIMIT 1"
            )
            rows = use_cursor.execute(query, {"addr": addr}).fetchall()
            if len(rows) > 0:
                return rows[0][0]
            query: str = (
                "SELECT pk_bid_addr FROM bids WHERE bid_addr = :addr AND pk_bid_addr IS NOT NULL LIMIT 1"
            )
            rows = use_cursor.execute(query, {"addr": addr}).fetchall()
            if len(rows) > 0:
                return rows[0][0]
            query: str = (
                "SELECT pubkey FROM smsgaddresses WHERE addr = :addr AND pubkey IS NOT NULL LIMIT 1"
            )
            rows = use_cursor.execute(query, {"addr": addr}).fetchall()
            if len(rows) > 0:
                return bytes.fromhex(rows[0][0])
        finally:
            if cursor is None:
                self.closeDB(use_cursor, commit=False)
        if self._have_smsg_rpc:
            try:
                rv = self.callrpc(
                    "smsggetpubkey",
                    [
                        addr,
                    ],
                )
                return b58decode(rv["publickey"])
            except Exception as e:  # noqa: F841
                pass
        raise ValueError(f"Could not get public key for address: {addr}")

    def addMessageNetworkLink(
        self, linked_type, linked_id, link_type, network_id, cursor
    ) -> None:
        now: int = self.getTime()
        query = """INSERT INTO message_network_links
                   (active_ind, linked_type, linked_id, link_type, network_id, created_at)
                   VALUES
                   (1, :linked_type, :linked_id, :link_type, :network_id, :created_at)"""
        cursor.execute(
            query,
            {
                "linked_type": linked_type,
                "linked_id": linked_id,
                "link_type": link_type,
                "network_id": network_id,
                "created_at": now,
            },
        )

    def getSentOnNetworks(self, linked_type, linked_id: bytes, cursor) -> list:
        query = """SELECT DISTINCT network_id FROM message_network_links
                   WHERE linked_type = :linked_type AND linked_id = :linked_id AND link_type = :link_type
                   ORDER BY network_id"""
        rows = cursor.execute(
            query,
            {
                "linked_type": linked_type,
                "linked_id": linked_id,
                "link_type": MessageNetworkLinkTypes.SENT_ON,
            },
        )
        return [row[0] for row in rows]

    def recordSentOn(self, linked_type, linked_id: bytes, network_ids, cursor) -> None:
        use_cursor = self.openDB(cursor)
        try:
            known = self.getSentOnNetworks(linked_type, linked_id, use_cursor)
            for network_id in sorted(set(network_ids) - set(known)):
                self.addMessageNetworkLink(
                    linked_type,
                    linked_id,
                    MessageNetworkLinkTypes.SENT_ON,
                    network_id,
                    use_cursor,
                )
        finally:
            if cursor is None:
                self.closeDB(use_cursor)

    def addReceivedOnLink(self, linked_type, linked_id: bytes, msg, cursor) -> None:
        self.addMessageNetworkLink(
            linked_type,
            linked_id,
            MessageNetworkLinkTypes.RECEIVED_ON,
            networkTypeToID(msg.get("msg_net", "smsg")),
            cursor,
        )

    def replyMessageNets(self, msg, remote_message_nets: str) -> str:
        return self.selectMessageNetString(
            [networkTypeToID(msg.get("msg_net", "smsg"))], remote_message_nets
        )

    def getActiveNetwork(self, network_id: int):
        for network in self.active_networks:
            if networkTypeToID(network["type"]) == network_id:
                return network
        raise RuntimeError("Network not found.")

    def getActiveNetworkInterface(self, network_id: int):
        network = self.getActiveNetwork(network_id)
        if "ws_thread" in network:
            return network["ws_thread"]
        return network["client"]

    def getMessageNetsString(self, with_bridged: bool = False) -> str:
        active_networks_set = set()
        bridged_networks_set = set()
        for network in self.active_networks:
            network_type = network.get("type", "smsg")
            active_networks_set.add(network_type)
            if with_bridged is False:
                continue
            for bridged_network in network.get("bridged", []):
                bridged_network_type = bridged_network.get("type", "smsg")
                bridged_networks_set.add(bridged_network_type)
        all_networks = active_networks_set
        # Join without duplicates, bridged networks are prefixed with "b."
        for bridged_network in bridged_networks_set:
            if bridged_network not in active_networks_set:
                all_networks.add("b." + bridged_network)
        return ",".join(sorted(all_networks))

    def selectMessageNetString(
        self, received_on_network_ids, remote_message_nets: str
    ) -> str:
        active_networks_set = set()
        bridged_networks_set = set()
        for network in self.active_networks:
            network_type: str = network.get("type", "smsg")
            active_networks_set.add(networkTypeToID(network_type))
            for bridged_network in network.get("bridged", []):
                bridged_network_type = bridged_network.get("type", "smsg")
                bridged_networks_set.add(networkTypeToID(bridged_network_type))
        remote_active_network_ids, remote_bridged_network_ids = self.expandMessageNets(
            remote_message_nets
        )
        if len(received_on_network_ids) < 1:
            self.log.debug("selectMessageNetString: received_on_network_ids is empty.")
            received_on_network_ids.append(MessageNetworks.SMSG)
        # If no data was sent it must be from an old version
        if len(remote_active_network_ids) < 1 and len(remote_bridged_network_ids) < 1:
            return networkIDToType(received_on_network_ids[0])

        # Choose which network to respond on
        # Pick the received on network if it's in the local node's active networks and the list of remote node's active networks
        # else prefer a network the local node has active
        for received_on_id in received_on_network_ids:
            if (
                received_on_id in active_networks_set
                and received_on_id in remote_active_network_ids
            ):
                return networkIDToType(received_on_id)
        # Prefer to use a network both nodes have active
        for local_net_id in active_networks_set:
            if local_net_id in remote_active_network_ids:
                return networkIDToType(local_net_id)
        # Else prefer to use a network this node has active
        for local_net_id in active_networks_set:
            if local_net_id in remote_bridged_network_ids:
                return networkIDToType(local_net_id, True)

        for local_net_id in bridged_networks_set:
            if local_net_id in remote_active_network_ids:
                return networkIDToType(local_net_id, True)
        for local_net_id in bridged_networks_set:
            if local_net_id in remote_bridged_network_ids:
                return networkIDToType(local_net_id, True)
        raise RuntimeError("Unable to select network to respond on")

    def selectMessageNetStringForConcept(
        self, linked_type: int, linked_id: bytes, remote_message_nets: str, cursor
    ) -> str:
        local_network_ids = {
            networkTypeToID(network["type"]) for network in self.active_networks
        }
        remote_active_network_ids, _ = self.expandMessageNets(remote_message_nets)
        # TODO: revisit the preference between nostr and simplex
        shared_network_ids = [
            network_id
            for network_id in (MessageNetworks.NOSTR, MessageNetworks.SIMPLEX)
            if network_id in local_network_ids
            and network_id in remote_active_network_ids
        ]
        if (
            MessageNetworks.SMSG in local_network_ids
            and len(shared_network_ids) > 0
            and self.smsgWorkAboveSwitch(self.callrpc("smsggetdifficulty", [-1, True]))
        ):
            network_type: str = networkIDToType(shared_network_ids[0])
            self.log.info(f"SMSG work above {SMSG_SWITCH_WORK}x, using {network_type}.")
            return network_type

        received_on_network_ids = set()
        query = """SELECT network_id FROM message_network_links
                   WHERE linked_type = :linked_type AND linked_id = :linked_id AND link_type = :link_type"""
        rows = cursor.execute(
            query,
            {
                "linked_type": linked_type,
                "linked_id": linked_id,
                "link_type": MessageNetworkLinkTypes.RECEIVED_ON,
            },
        )
        for row in rows:
            # TODO: rank networks
            network_id = row[0]
            received_on_network_ids.add(network_id)
        return self.selectMessageNetString(
            list(received_on_network_ids), remote_message_nets
        )

    def expandMessageNets(self, message_nets: str) -> (list, list):
        if message_nets is None or len(message_nets) < 1:
            return [], []
        if len(message_nets) > 256:
            raise ValueError("message_nets string is too large")
        active_networks = []
        bridged_networks = []
        for network_string in message_nets.split(","):
            add_to_list = active_networks
            if network_string.startswith("b."):
                network_string = network_string[2:]
                add_to_list = bridged_networks
            try:
                network_id: int = networkTypeToID(network_string)
            except Exception as e:  # noqa: F841
                self.log.debug(f"Unknown message_net {network_string}")
                continue
            if network_id in active_networks or network_id in bridged_networks:
                raise ValueError("Malformed networks data.")
            add_to_list.append(network_id)
        return active_networks, bridged_networks

    def validateMessageNets(self, message_nets: str) -> None:
        # Decode to validate
        _, _ = self.expandMessageNets(message_nets)

    def getMessageRoute(
        self, network_id: int, address_from: str, address_to: str, cursor=None
    ):
        try:
            use_cursor = self.openDB(cursor)
            route = self.queryOne(
                DirectMessageRoute,
                use_cursor,
                {
                    "network_id": network_id,
                    "smsg_addr_local": address_from,
                    "smsg_addr_remote": address_to,
                },
            )
            return route
        finally:
            if cursor is None:
                self.closeDB(use_cursor)

    def setMsgSplitInfo(self, xmr_swap) -> None:
        small_split_networks = ("simplex", "nostr")
        for network in self.active_networks:
            if network["type"] in small_split_networks:
                xmr_swap.msg_split_info = "9000:11000"
                return
            for bridged_network in network.get("bridged", []):
                if bridged_network["type"] in small_split_networks:
                    xmr_swap.msg_split_info = "9000:11000"
                    return
        xmr_swap.msg_split_info = "16000:17000"

    def sendMessage(
        self,
        addr_from: str,
        addr_to: str,
        payload_hex: bytes,
        msg_valid: int,
        cursor,
        linked_type=None,
        linked_id=None,
        timestamp=None,
        deterministic=False,
        message_nets=None,  # None|empty -> all
        sign_privkey: bytes = None,  # Nostr only, overrides the node key
        header_signed: bool = False,  # Both peers read smsg 2.3
        expire_at: int = None,  # Nostr only, when the message is useless before its TTL ends
        always_smsg: bool = False,  # Still queued for SMSG when other networks are used
    ) -> bytes:
        message_id: bytes = None
        active_networks_list, bridged_networks_list = self.expandMessageNets(
            message_nets
        )
        # Empty list means send to all networks
        networks_list = active_networks_list + bridged_networks_list
        smsg_version: bytes = (
            SMSG_VERSION_HEADER_SIGNED if header_signed else SMSG_VERSION_LEGACY
        )

        message_route = self.getMessageRoute(
            int(MessageNetworks.NOSTR), addr_from, addr_to, cursor=cursor
        )
        if message_route:
            route_data = json.loads(message_route.route_data.decode("UTF-8"))
            remote_pubkey = route_data.get("remote_pubkey", None)
            network = None
            if remote_pubkey is not None:
                try:
                    network = self.getActiveNetwork(MessageNetworks.NOSTR)
                except RuntimeError:
                    self.log.warning(
                        "Nostr direct message route exists but the nostr network is not active, falling back to broadcast."
                    )
            if remote_pubkey is not None and network is not None:
                route_privkey_hex = route_data.get("local_privkey", None)
                if route_privkey_hex is not None:
                    sign_privkey = bytes.fromhex(route_privkey_hex)
                message_id = sendNostrMsg(
                    self,
                    network,
                    addr_from,
                    addr_to,
                    bytes.fromhex(payload_hex),
                    msg_valid,
                    cursor,
                    timestamp,
                    deterministic,
                    difficulty_target=self.routeSmsgDifficulty(),
                    sign_privkey=sign_privkey,
                    smsg_version=smsg_version,
                )
                return message_id
            # Route not established or network inactive, fall through to broadcast

        # Message routes work only with simplex messages for now.
        message_route = self.getMessageRoute(1, addr_from, addr_to, cursor=cursor)
        if message_route:
            raise RuntimeError("Trying to send through an unestablished direct route.")

        message_route = self.getMessageRoute(2, addr_from, addr_to, cursor=cursor)
        if message_route:
            return sendSimplexRouteMsg(
                self,
                message_route,
                addr_from,
                addr_to,
                payload_hex,
                msg_valid,
                cursor,
                timestamp,
                deterministic,
                difficulty_target=self.routeSmsgDifficulty(),
                smsg_version=smsg_version,
            )

        smsg_difficulty: int = 0x1EFFFFFF
        if self._have_smsg_rpc:
            smsg_difficulty = self.callrpc("smsggetdifficulty", [-1, True])
        else:
            self.log.debug("TODO, get difficulty from a portal")

        active_other_ids = []
        other_network_ids = []
        for network in self.active_networks:
            network_types = [network["type"]] + [
                bridged_network["type"]
                for bridged_network in network.get("bridged", [])
            ]
            for i, network_type in enumerate(network_types):
                network_id: int = networkTypeToID(network_type)
                if network_id == MessageNetworks.SMSG or (
                    len(networks_list) > 0 and network_id not in networks_list
                ):
                    continue
                if i == 0:
                    active_other_ids.append(network_id)
                if network_id not in other_network_ids:
                    other_network_ids.append(network_id)
        if (
            self.sendsOnActiveNetwork(networks_list, MessageNetworks.SMSG)
            and len(active_other_ids) > 0
            and self.smsgWorkAboveSwitch(smsg_difficulty)
        ):
            self.log.info(f"SMSG work above {SMSG_SWITCH_WORK}x, skipping SMSG.")
            if always_smsg:
                try:
                    self.queueSmsg(
                        addr_from,
                        addr_to,
                        payload_hex,
                        msg_valid,
                        cursor,
                        linked_type,
                        linked_id,
                        timestamp,
                        deterministic,
                        networkIDToType(MessageNetworks.SMSG),
                        smsg_version,
                        smsg_difficulty,
                    )
                except TemporaryError as e:
                    self.log.warning(f"Not sent on SMSG: {e}")
            networks_list = other_network_ids
            smsg_difficulty = self.routeSmsgDifficulty()
        elif self.sendsOnActiveNetwork(networks_list, MessageNetworks.SMSG):
            return self.queueSmsg(
                addr_from,
                addr_to,
                payload_hex,
                msg_valid,
                cursor,
                linked_type,
                linked_id,
                timestamp,
                deterministic,
                message_nets,
                smsg_version,
                smsg_difficulty,
            )

        if not self._smsg_pow_without_smsg and not self.sendsToSmsg(networks_list):
            smsg_difficulty = None

        return self.sendToNetworks(
            addr_from,
            addr_to,
            payload_hex,
            msg_valid,
            cursor,
            timestamp,
            deterministic,
            networks_list,
            sign_privkey,
            smsg_version,
            smsg_difficulty,
            linked_type,
            linked_id,
            expire_at=expire_at,
        )

    def sendsOnActiveNetwork(self, networks_list: list, network_type: int) -> bool:
        # An empty list means all networks
        if len(networks_list) > 0 and network_type not in networks_list:
            return False
        return any(
            networkTypeToID(network.get("type", "smsg")) == network_type
            for network in self.active_networks
        )

    def sendToNetworks(
        self,
        addr_from: str,
        addr_to: str,
        payload_hex: str,
        msg_valid: int,
        cursor,
        timestamp,
        deterministic: bool,
        networks_list: list,
        sign_privkey: bytes,
        smsg_version: bytes,
        smsg_difficulty: int,
        linked_type=None,
        linked_id: bytes = None,
        smsg_msg: bytes = None,
        networks_sent_to: set = None,
        expire_at: int = None,
    ) -> bytes:
        # First network in list will set message_id
        message_id: bytes = None if smsg_msg is None else smsgGetID(smsg_msg)
        if networks_sent_to is None:
            networks_sent_to = set()
        for network in self.active_networks:
            net_message_id = None
            network_type: int = networkTypeToID(network.get("type", "smsg"))
            if network_type in networks_sent_to:
                self.logD(
                    LC.NET, f"Skipping active network {network_type}, already sent to"
                )
                continue
            if len(networks_list) > 0 and network_type not in networks_list:
                self.logD(
                    LC.NET,
                    f"Skipping active network {network_type}, not in networks_list",
                )
                continue

            if network_type == MessageNetworks.SMSG:
                ensure(smsg_msg is not None, "SMSG messages are sent from the queue")
                self.forwardSmsg(smsg_msg)
            elif network_type == MessageNetworks.SIMPLEX:
                if smsg_msg:
                    forwardSimplexMsg(self, network, smsg_msg)
                else:
                    net_message_id, smsg_msg = sendSimplexMsg(
                        self,
                        network,
                        addr_from,
                        addr_to,
                        bytes.fromhex(payload_hex),
                        msg_valid,
                        cursor,
                        timestamp,
                        deterministic,
                        return_msg=True,
                        difficulty_target=smsg_difficulty,
                        smsg_version=smsg_version,
                    )
            elif network_type == MessageNetworks.NOSTR:
                if smsg_msg:
                    forwardNostrMsg(self, network, smsg_msg, expire_at)
                else:
                    net_message_id, smsg_msg = sendNostrMsg(
                        self,
                        network,
                        addr_from,
                        addr_to,
                        bytes.fromhex(payload_hex),
                        msg_valid,
                        cursor,
                        timestamp,
                        deterministic,
                        return_msg=True,
                        difficulty_target=smsg_difficulty,
                        sign_privkey=sign_privkey,
                        smsg_version=smsg_version,
                        expire_at=expire_at,
                    )
            else:
                raise ValueError("Unknown network: {}".format(network["type"]))
            networks_sent_to.add(network_type)
            if not message_id:
                message_id = net_message_id

        for network in self.active_networks:
            net_message_id = None
            network_type_from = networkTypeToID(network.get("type", "smsg"))
            if network_type_from not in self.known_portals:
                self.known_portals[network_type_from] = {}
            portals_from = self.known_portals[network_type_from]

            for bridged_network in network.get("bridged", []):
                network_type_to = networkTypeToID(bridged_network["type"])
                if network_type_to in networks_sent_to:
                    self.logD(
                        LC.NET,
                        f"Skipping bridged network {network_type_to}, already sent to",
                    )
                    continue
                if len(networks_list) > 0 and network_type_to not in networks_list:
                    self.logD(
                        LC.NET,
                        f"Skipping bridged network {network_type_to}, not in networks_list",
                    )
                    continue

                if network_type_to not in portals_from:
                    portals_from[network_type_to] = []
                if network_type_to == MessageNetworks.SMSG:
                    if smsg_msg is None:
                        smsg_msg = encryptMsg(
                            self,
                            addr_from,
                            addr_to,
                            bytes.fromhex(payload_hex),
                            msg_valid,
                            cursor,
                            timestamp,
                            deterministic,
                            None,
                            smsg_version=smsg_version,
                        )
                        if not message_id:
                            message_id = smsgGetID(smsg_msg)
                    self.queuePortalSmsg(
                        addr_from,
                        smsg_msg,
                        network_type_from,
                        linked_type,
                        linked_id,
                        cursor,
                    )
                    networks_sent_to.add(network_type_to)
                    continue
                # Only SMSG checks the proof of work, so a portal to another network takes the envelope as it is
                use_portal = self.pickPortal(portals_from[network_type_to])
                if use_portal is None:
                    self.log.warning(
                        f"Could not pick portal to network {network_type_to}, msg {self.logIDM(net_message_id)}"
                    )
                else:
                    if smsg_msg is None:
                        smsg_msg = encryptMsg(
                            self,
                            addr_from,
                            addr_to,
                            bytes.fromhex(payload_hex),
                            msg_valid,
                            cursor,
                            timestamp,
                            deterministic,
                            smsg_difficulty,
                            smsg_version=smsg_version,
                        )
                        if not message_id:
                            message_id = smsgGetID(smsg_msg)

                    forward_to = None  # TODO - simplex username
                    self.usePortal(use_portal, smsg_msg, addr_from, forward_to, cursor)
                    networks_sent_to.add(network_type_to)

        # An offer's id is its own message's id, so only the offer itself is sent without one.
        # SMSG is only queued for a portal here, and recorded once the portal has it.
        if (
            linked_type == Concepts.OFFER
            and linked_id is None
            and message_id is not None
        ):
            self.recordSentOn(
                Concepts.OFFER,
                message_id,
                networks_sent_to - {MessageNetworks.SMSG},
                cursor,
            )

        return message_id

    def sendSmsg(
        self,
        addr_from: str,
        addr_to: str,
        payload_hex: bytes,
        msg_valid: int,
        cursor=None,
        smsg_version: bytes = SMSG_VERSION_LEGACY,
    ) -> bytes:
        options = {
            "decodehex": True,
            "ttl_is_seconds": True,
            "payload_format_version": 2,
            "compression": 0,
            "savemsg": False,
        }
        if smsg_version == SMSG_VERSION_HEADER_SIGNED:
            options["smsg_version"] = "2.3"
        send_to = self.getPubkeyForAddress(cursor, addr_to).hex()

        ro = None
        try:
            ro = self.callrpc(
                "smsgsend",
                [addr_from, send_to, payload_hex, False, msg_valid, False, options],
            )
            if "msgid" not in ro:
                error = ro.get("error", ro.get("result"))
                if error in SMSG_SEND_TEMPORARY_ERRORS:
                    raise TemporaryError(f"smsgsend refused: {error}")
                raise ValueError(f"smsgsend refused: {error}")
            self.num_smsg_messages_sent += 1
            return bytes.fromhex(ro["msgid"])
        except Exception as e:
            if self.debug_logs:
                if ro is None:
                    self.log.error(f"smsgsend failed {e}")
                else:
                    self.log.error(
                        f"smsgsend failed {e}, response {json.dumps(ro, indent=4)}"
                    )
            raise

    def forwardSmsg(self, smsg_msg: bytes) -> None:
        options = {"submitmsg": True, "rehashmsg": False}
        self.callrpc("smsgimport", [smsg_msg.hex(), options])
        self.num_smsg_messages_sent += 1

    def smsgWorkAboveLimit(self, difficulty_target: int) -> bool:
        return smsgSendWorkAboveLimit(
            self._smsg_max_send_work,
            difficulty_target,
            chainparams[Coins.PART][self.chain]["smsg_min_difficulty"],
        )

    def smsgWorkAboveSwitch(self, difficulty_target: int) -> bool:
        return smsgSendWorkAboveLimit(
            SMSG_SWITCH_WORK,
            difficulty_target,
            chainparams[Coins.PART][self.chain]["smsg_min_difficulty"],
        )

    def sendsToSmsg(self, networks_list: list) -> bool:
        # An empty list means all networks, and a bridged network is reached through a portal
        if len(networks_list) > 0 and MessageNetworks.SMSG not in networks_list:
            return False
        for network in self.active_networks:
            if networkTypeToID(network.get("type", "smsg")) == MessageNetworks.SMSG:
                return True
            for bridged_network in network.get("bridged", []):
                if networkTypeToID(bridged_network["type"]) == MessageNetworks.SMSG:
                    return True
        return False

    def routeSmsgDifficulty(self) -> int | None:
        return 0x1EFFFFFF if self._smsg_pow_without_smsg else None

    def smsgDifficultyUsable(self, difficulty_target: int) -> bool:
        return smsgTargetFromCompact(
            difficulty_target
        ) != 0 and not self.smsgWorkAboveLimit(difficulty_target)

    def portalSendDifficulty(self, portal) -> int | None:
        difficulty: int = portal.smsg_difficulty
        if self._have_smsg_rpc:
            own_difficulty: int = self.callrpc("smsggetdifficulty", [-1, True])
            own_target: int = smsgTargetFromCompact(own_difficulty)
            portal_target: int = smsgTargetFromCompact(difficulty)
            # Twice the work covers one block's largest vote step up to the cap
            if portal_target > own_target * 2 or own_target > portal_target * 2:
                difficulty = own_difficulty
        return difficulty if self.smsgDifficultyUsable(difficulty) else None

    def queueSmsg(
        self,
        addr_from: str,
        addr_to: str,
        payload_hex: str,
        msg_valid: int,
        cursor,
        linked_type,
        linked_id,
        timestamp,
        deterministic: bool,
        message_nets,
        smsg_version: bytes,
        smsg_difficulty: int,
    ) -> bytes:
        # Verifiers judge a message by the block at its own time, which for a given timestamp can be an earlier one than the tip
        if timestamp is not None:
            smsg_difficulty = self.getSmsgDifficultyAt(timestamp)
        if smsgTargetFromCompact(smsg_difficulty) == 0:
            raise TemporaryError("SMSG difficulty target is zero")
        if self.smsgWorkAboveLimit(smsg_difficulty):
            raise TemporaryError(
                f"SMSG difficulty above smsg_max_send_work {self._smsg_max_send_work}"
            )
        smsg: bytes = encryptMsg(
            self,
            addr_from,
            addr_to,
            bytes.fromhex(payload_hex),
            msg_valid,
            cursor,
            timestamp,
            deterministic,
            difficulty_target=None,
            smsg_version=smsg_version,
        )
        message_id: bytes = smsgGetID(smsg)
        use_cursor = self.openDB(cursor)
        try:
            self.add(
                SmsgSendQueue(
                    created_at=self.getTime(),
                    linked_type=linked_type,
                    # An offer's or bid's id is its own message's id
                    linked_id=message_id if linked_id is None else linked_id,
                    addr_from=addr_from,
                    message_nets=message_nets,
                    smsg=smsg,
                ),
                use_cursor,
            )
        finally:
            if cursor is None:
                self.closeDB(use_cursor)
        self._smsg_send_event.set()
        return message_id

    def queuePortalSmsg(
        self,
        addr_from: str,
        smsg: bytes,
        network_from: int,
        linked_type,
        linked_id: bytes,
        cursor,
    ) -> None:
        # Hashed on the send queue thread, to the difficulty of the portal picked when it's sent
        use_cursor = self.openDB(cursor)
        try:
            self.add(
                SmsgSendQueue(
                    created_at=self.getTime(),
                    linked_type=linked_type,
                    linked_id=smsgGetID(smsg) if linked_id is None else linked_id,
                    addr_from=addr_from,
                    smsg=smsg,
                    portal_network_from=network_from,
                ),
                use_cursor,
            )
        finally:
            if cursor is None:
                self.closeDB(use_cursor)
        self._smsg_send_event.set()

    def threadSmsgSendQueue(self) -> None:
        while not self.delay_event.is_set():
            try:
                self.processSmsgSendQueue()
            except Exception as e:
                self.log.error(f"processSmsgSendQueue: {e}")
                if self.debug:
                    self.log.error(traceback.format_exc())
            self._smsg_send_event.wait(self.check_smsg_send_queue_seconds)

    def processSmsgSendQueue(self) -> None:
        self._smsg_send_event.clear()
        cursor = self.openDB()
        try:
            rows = list(
                self.query(SmsgSendQueue, cursor, order_by={"record_id": "asc"})
            )
        finally:
            self.closeDB(cursor, commit=False)
        # Swap messages go before offers, keeping the queued order within each
        rows.sort(key=lambda row: row.linked_type == Concepts.OFFER)
        # A failed message holds back the later ones linked to the same offer or bid
        held = set()
        for row in rows:
            if self.delay_event.is_set():
                return
            if (row.linked_type, row.linked_id) in held:
                continue
            if not self.sendQueuedSmsg(row):
                held.add((row.linked_type, row.linked_id))
            # A message queued meanwhile restarts the pass, so it can go ahead of the offers left
            if self._smsg_send_event.is_set():
                return

    def getSmsgDifficultyAt(self, smsg_timestamp: int) -> int:
        # As particld's own send queue: the difficulty at the message's time, the tip's for a later time
        tip_time: int = self.callrpc("getblockchaininfo")["time"]
        return self.callrpc(
            "smsggetdifficulty",
            [smsg_timestamp if smsg_timestamp <= tip_time else -1, True],
        )

    def sendQueuedSmsg(self, row) -> bool:
        smsg: bytes = row.smsg
        message_id: bytes = smsgGetID(smsg)
        smsg_timestamp: int = smsgGetTimestamp(smsg)
        if self.getTime() >= smsg_timestamp + smsgGetTTL(smsg):
            self.finishQueuedSmsg(row, message_id, "expired before it was sent")
            return True
        if row.portal_network_from is not None:
            return self.sendQueuedPortalSmsg(row, smsg, message_id)
        try:
            difficulty: int = self.getSmsgDifficultyAt(smsg_timestamp)
            if smsgTargetFromCompact(difficulty) == 0:
                raise TemporaryError("difficulty target is zero")
            if self.smsgWorkAboveLimit(difficulty):
                raise TemporaryError(
                    f"difficulty above smsg_max_send_work {self._smsg_max_send_work}"
                )
            smsg = smsgSetPOW(smsg, difficulty, self.delay_event)
            self.forwardSmsg(smsg)
        except Exception as e:
            if not self.delay_event.is_set():
                self.holdQueuedSmsg(row, message_id, f"{e}, retrying")
            return False

        active_networks_list, bridged_networks_list = self.expandMessageNets(
            row.message_nets
        )
        networks_sent_to = {MessageNetworks.SMSG}
        cursor = self.openDB()
        try:
            offer = (
                self.queryOne(Offer, cursor, {"offer_id": row.linked_id})
                if row.linked_type == Concepts.OFFER
                else None
            )
            try:
                self.sendToNetworks(
                    row.addr_from,
                    None,
                    None,
                    None,
                    cursor,
                    None,
                    False,
                    active_networks_list + bridged_networks_list,
                    None,
                    None,
                    None,
                    smsg_msg=smsg,
                    networks_sent_to=networks_sent_to,
                    expire_at=None if offer is None else offer.expire_at,
                )
            except Exception as e:
                self.logQueuedSmsgEvent(
                    row, message_id, f"sent on SMSG, not forwarded: {e}", cursor
                )
            # An offer's id is its own message's id, a revoke of it has another
            if row.linked_type == Concepts.OFFER and row.linked_id == message_id:
                self.recordSentOn(Concepts.OFFER, message_id, networks_sent_to, cursor)
            cursor.execute(
                "DELETE FROM smsg_send_queue WHERE record_id = :record_id",
                {"record_id": row.record_id},
            )
        finally:
            self.closeDB(cursor)
        self.logD(LC.NET, f"Sent queued smsg {self.logIDM(message_id)}")
        return True

    def sendQueuedPortalSmsg(self, row, smsg: bytes, message_id: bytes) -> bool:
        try:
            portal = self.pickPortal(
                self.known_portals.get(row.portal_network_from, {}).get(
                    MessageNetworks.SMSG, []
                )
            )
            difficulty = None if portal is None else self.portalSendDifficulty(portal)
            if difficulty is None:
                raise TemporaryError("no usable portal to SMSG")
            smsg = smsgSetPOW(smsg, difficulty, self.delay_event)
        except Exception as e:
            if not self.delay_event.is_set():
                self.holdQueuedSmsg(row, message_id, f"{e}, retrying")
            return False

        cursor = self.openDB()
        try:
            self.usePortal(portal, smsg, row.addr_from, None, cursor)
            if row.linked_type == Concepts.OFFER and row.linked_id == message_id:
                self.recordSentOn(
                    Concepts.OFFER, message_id, {MessageNetworks.SMSG}, cursor
                )
            cursor.execute(
                "DELETE FROM smsg_send_queue WHERE record_id = :record_id",
                {"record_id": row.record_id},
            )
        except Exception as e:
            self.closeDB(cursor, commit=False)
            self.holdQueuedSmsg(row, message_id, f"{e}, retrying")
            return False
        self.closeDB(cursor)
        self.logD(
            LC.NET, f"Sent queued smsg {self.logIDM(message_id)} through a portal"
        )
        return True

    def holdQueuedSmsg(self, row, message_id: bytes, error: str) -> None:
        if error == row.last_error:
            return
        cursor = self.openDB()
        try:
            cursor.execute(
                "UPDATE smsg_send_queue SET last_error = :last_error WHERE record_id = :record_id",
                {"last_error": error, "record_id": row.record_id},
            )
            self.logQueuedSmsgEvent(row, message_id, error, cursor)
        finally:
            self.closeDB(cursor)

    def finishQueuedSmsg(self, row, message_id: bytes, reason: str) -> None:
        cursor = self.openDB()
        try:
            self.logQueuedSmsgEvent(row, message_id, reason, cursor)
            cursor.execute(
                "DELETE FROM smsg_send_queue WHERE record_id = :record_id",
                {"record_id": row.record_id},
            )
        finally:
            self.closeDB(cursor)

    def logQueuedSmsgEvent(
        self, row, message_id: bytes, event_msg: str, cursor
    ) -> None:
        self.log.warning(f"Queued smsg {self.logIDM(message_id)}: {event_msg}")
        if row.linked_type is None:
            return
        if row.linked_type == Concepts.BID:
            self.logBidEvent(
                row.linked_id, EventLogTypes.SMSG_SEND_FAILED, event_msg, cursor
            )
        else:
            self.logEvent(
                row.linked_type,
                row.linked_id,
                EventLogTypes.SMSG_SEND_FAILED,
                event_msg,
                cursor,
            )

    def closeMessageRoute(self, record_id, network_id, route_data, cursor):
        if network_id == MessageNetworks.SIMPLEX:
            closeSimplexRoute(self, route_data)

        self.log.debug(f"Removing direct message route: {record_id}.")
        cursor.execute(
            "DELETE FROM direct_message_routes WHERE record_id = :record_id ",
            {"record_id": record_id},
        )
        self.commitDB()

    def closeUnusedPendingRoute(
        self, network_id: int, addr_from: str, addr_to: str, cursor
    ) -> None:
        message_route = self.getMessageRoute(
            network_id, addr_from, addr_to, cursor=cursor
        )
        if message_route is None or message_route.active_ind != 2:
            return
        num_waiting_bids = cursor.execute(
            "SELECT COUNT(*) FROM direct_message_route_links rl "
            "INNER JOIN bids b ON b.bid_id = rl.linked_id "
            "WHERE rl.direct_message_route_id = :route_id AND rl.linked_type = :link_type_bid "
            "AND b.state = :waiting_state AND b.expire_at > :now",
            {
                "route_id": message_route.record_id,
                "link_type_bid": int(Concepts.BID),
                "waiting_state": int(BidStates.CONNECT_REQ_SENT),
                "now": self.getTime(),
            },
        ).fetchone()[0]
        if num_waiting_bids > 0:
            return
        self.closeMessageRoute(
            message_route.record_id,
            network_id,
            json.loads(message_route.route_data.decode("UTF-8")),
            cursor,
        )

    def checkConnectRequestRateLimit(
        self, network_id: int, addr_from: str, new_route: bool = True
    ) -> None:
        now_rl: int = self.getTime()
        for key, times in list(self._sender_connect_request_times.items()):
            if now_rl - times[-1] >= 3600:
                del self._sender_connect_request_times[key]
        sender_key = (network_id, addr_from)
        sender_times = [
            t
            for t in self._sender_connect_request_times.get(sender_key, [])
            if now_rl - t < 3600
        ]
        ensure(
            len(sender_times) < self._max_connect_requests_per_sender_per_hour,
            "Connection request rate limit exceeded for sender",
        )
        if new_route:
            request_times = [
                t
                for t in self._connect_request_times.get(network_id, [])
                if now_rl - t < 3600
            ]
            ensure(
                len(request_times) < self._max_connect_requests_per_hour,
                "Connection request rate limit exceeded",
            )
            request_times.append(now_rl)
            self._connect_request_times[network_id] = request_times
        sender_times.append(now_rl)
        self._sender_connect_request_times[sender_key] = sender_times

    def expireMessageRoutes(self) -> None:
        if self._is_locked is True:
            self.log.debug("Not expiring message routes while system is locked")
            return

        num_removed: int = 0
        now: int = self.getTime()
        cursor = self.openDB()
        try:
            query_str = (
                "SELECT record_id, network_id, created_at, active_ind, route_data FROM direct_message_routes "
                + "WHERE 1 = 1 "
            )
            rows = cursor.execute(query_str).fetchall()
            for row in rows:
                record_id, network_id, created_at, active_ind, route_data = row

                route_data = json.loads(route_data.decode("UTF-8"))

                if now - created_at < self._expire_message_routes_after:
                    continue

                # unestablished routes
                if active_ind == 2:
                    pass
                else:
                    query_str = (
                        "SELECT MAX(created_at) FROM direct_message_route_links "
                        + "WHERE direct_message_route_id = :message_route_id "
                    )
                    max_link_created_at = cursor.execute(
                        query_str, {"message_route_id": record_id}
                    ).fetchone()[0]
                    if max_link_created_at is None:
                        max_link_created_at = created_at

                    if now - max_link_created_at < self._expire_message_routes_after:
                        continue

                    query_str = (
                        "SELECT COUNT(*) FROM direct_message_route_links rl "
                        + "INNER JOIN bids b ON b.bid_id = rl.linked_id "
                        + "INNER JOIN bidstates s ON s.state_id = b.state "
                        + "WHERE rl.direct_message_route_id = :message_route_id AND rl.linked_type = :link_type_bid "
                        + "AND (b.in_progress OR s.in_progress OR (s.swap_ended = 0 AND b.expire_at > :now))"
                    )
                    num_active_bids = cursor.execute(
                        query_str,
                        {
                            "message_route_id": record_id,
                            "link_type_bid": Concepts.BID,
                            "now": now,
                        },
                    ).fetchone()[0]
                    if num_active_bids > 0:
                        self.log.warning(
                            f"Not expiring message route {record_id} with {num_active_bids} active bids."
                        )
                        continue

                self.closeMessageRoute(record_id, network_id, route_data, cursor)
                num_removed += 1
        finally:
            self.closeDB(cursor)

        if num_removed > 0:
            self.log.info(
                "Expired {} message route{}.".format(
                    num_removed,
                    "s" if num_removed != 1 else "",
                )
            )

    def dispatchPendingRouteBids(self, route_id: int, cursor) -> int:
        query_str = (
            "SELECT record_id, linked_type, linked_id FROM direct_message_route_links "
            + "WHERE active_ind = 1 AND direct_message_route_id = :route_id"
        )
        rows = cursor.execute(query_str, {"route_id": route_id}).fetchall()
        num_completed: int = 0
        for row in rows:
            record_id, linked_type, linked_id = row

            if linked_type == Concepts.BID:
                try:
                    self.routeEstablishedForBid(linked_id, cursor)
                except Exception as e:
                    self.log.warning(
                        f"Bid {self.log.id(linked_id)} not sent on route {route_id}, will retry: {e}"
                    )
                    if self.debug_logs:
                        self.log.error(traceback.format_exc())
                    continue
                query = "UPDATE direct_message_route_links SET active_ind = 2 WHERE record_id = :record_id "
                cursor.execute(query, {"record_id": record_id})
                num_completed += 1
            elif linked_type == Concepts.OFFER:
                pass
            else:
                self.log.warning(
                    f"Unknown direct_message_route_link type: {linked_type}, {self.log.id(linked_id)}."
                )
        return num_completed

    def checkPendingMessageRoutes(self) -> None:
        if self._is_locked is True:
            return

        cursor = self.openDB()
        try:
            query_str = (
                "SELECT r.record_id, r.network_id, r.active_ind, r.created_at, "
                + "r.smsg_addr_local, r.smsg_addr_remote, r.route_data "
                + "FROM direct_message_routes r "
                + "WHERE r.active_ind IN (1, 2) AND EXISTS ("
                + "SELECT 1 FROM direct_message_route_links rl "
                + "WHERE rl.direct_message_route_id = r.record_id "
                + "AND rl.active_ind = 1 AND rl.linked_type = :link_type_bid)"
            )
            rows = cursor.execute(
                query_str, {"link_type_bid": int(Concepts.BID)}
            ).fetchall()
            for row in rows:
                (
                    record_id,
                    network_id,
                    active_ind,
                    created_at,
                    addr_local,
                    addr_remote,
                    route_data,
                ) = row
                try:
                    if active_ind == 1:
                        self.dispatchPendingRouteBids(record_id, cursor)
                    elif network_id == MessageNetworks.NOSTR:
                        resendNostrConnectReq(
                            self,
                            record_id,
                            created_at,
                            addr_local,
                            addr_remote,
                            json.loads(route_data.decode("UTF-8")),
                            cursor,
                        )
                except Exception as e:
                    self.log.warning(
                        f"checkPendingMessageRoutes route {record_id}: {e}"
                    )
                    if self.debug_logs:
                        self.log.error(traceback.format_exc())
        finally:
            self.closeDB(cursor)

    def getSmsgMsgBytes(self, msg) -> bytes:
        return bytes.fromhex(msg["hex"][2:])

    def processZmqSmsg(self, message) -> None:
        if message[0] == 3:  # Paid smsg
            return  # TODO: Switch to paid?

        msg_id = message[2:]
        options = {"encoding": "hex", "setread": True, "pubkey_from": True}
        num_tries = 5
        for i in range(num_tries + 1):
            try:
                msg = self.callrpc("smsg", [msg_id.hex(), options])
                break
            except Exception as e:
                if "Unknown message id" in str(e) and i < num_tries:
                    self.delay_event.wait(1)
                else:
                    raise RuntimeError(f'"smsg" failed for {msg_id.hex()}: {e}')

        self.processMsg(msg)

    def pickPortal(self, portals: list):
        portals = [
            portal
            for portal in portals
            if self.smsgDifficultyUsable(portal.smsg_difficulty)
        ]
        now: int = self.getTime()
        live_portals = [
            portal for portal in portals if portal.time_start + portal.time_valid >= now
        ]
        if len(live_portals) < 1:
            # Portals are refreshed after they expire
            return max(portals, key=lambda portal: portal.time_start, default=None)
        use_portal = None
        for portal in live_portals:
            if use_portal is None:
                use_portal = portal
            else:
                # TODO:  Pick better
                if portal.num_issues < use_portal.num_issues:
                    use_portal = portal
        return use_portal

    def newPortal(self, network_from_id, network_to_id, now):
        addr_to: str = self.network_addr
        cursor = self.openDB()
        try:
            addr_portal: str = self.prepareSMSGAddress(
                None, AddressTypes.PORTAL_LOCAL, cursor
            )
            portal = NetworkPortal()
            portal.set(
                now,
                self._portal_time_valid,
                network_from_id,
                network_to_id,
                addr_portal,
                addr_to,
            )
            portal.created_at = now
            portal.own_portal = True
            portal.record_id = self.add(portal, cursor)
        finally:
            self.closeDB(cursor)

        smsg_difficulty: int = 0x1EFFFFFF
        if self._have_smsg_rpc:
            smsg_difficulty = self.callrpc("smsggetdifficulty", [-1, True])

        msg_buf = MessagePortalOffer()
        msg_buf.network_type_from = network_from_id
        msg_buf.network_type_to = network_to_id
        msg_buf.time_valid = portal.time_valid
        msg_buf.smsg_difficulty = smsg_difficulty
        payload_hex = (
            str.format("{:02x}", MessageTypes.PORTAL_OFFER) + msg_buf.to_bytes().hex()
        )

        msg_valid: int = max(self.SMSG_SECONDS_IN_HOUR, portal.time_valid)
        if network_from_id == MessageNetworks.SMSG:
            net_message_id = self.sendSmsg(
                addr_portal, addr_to, payload_hex, msg_valid, cursor=cursor
            )
        elif network_from_id in (MessageNetworks.SIMPLEX, MessageNetworks.NOSTR):
            network = self.getActiveNetwork(network_from_id)
            send_func = (
                sendSimplexMsg
                if network_from_id == MessageNetworks.SIMPLEX
                else sendNostrMsg
            )

            deterministic: bool = True
            cursor = self.openDB()
            try:
                net_message_id = send_func(
                    self,
                    network,
                    addr_portal,
                    addr_to,
                    bytes.fromhex(payload_hex),
                    msg_valid,
                    cursor,
                    portal.time_start,
                    deterministic,
                )
            finally:
                self.closeDB(cursor)
        else:
            raise RuntimeError(f"Unknown network id {network_from_id}")
        if network_from_id not in self.own_portals:
            self.own_portals[network_from_id] = {}
        self.own_portals[network_from_id][network_to_id] = portal
        portal = self.own_portals.get(network_from_id, {}).get(network_to_id, None)
        self.logD(
            LC.NET,
            f"Opened new portal {addr_portal} {network_from_id} -> {network_to_id}, {self.logIDM(net_message_id)}",
        )

    def refreshPortal(self, portal):
        # TODO: Add random delay between refreshes

        now: int = self.getTime()
        addr_portal: str = portal.address_from
        addr_to: str = self.network_addr
        smsg_difficulty: int = 0x1EFFFFFF
        if self._have_smsg_rpc:
            smsg_difficulty = self.callrpc("smsggetdifficulty", [-1, True])

        msg_buf = MessagePortalOffer()
        msg_buf.network_type_from = portal.network_from
        msg_buf.network_type_to = portal.network_to
        msg_buf.time_valid = portal.time_valid
        msg_buf.smsg_difficulty = smsg_difficulty
        payload_hex = (
            str.format("{:02x}", MessageTypes.PORTAL_OFFER) + msg_buf.to_bytes().hex()
        )
        cursor = self.openDB()
        try:
            msg_valid: int = max(self.SMSG_SECONDS_IN_HOUR, portal.time_valid)
            if portal.network_from == MessageNetworks.SMSG:
                net_message_id = self.sendSmsg(
                    addr_portal, addr_to, payload_hex, msg_valid, cursor=cursor
                )
            elif portal.network_from in (
                MessageNetworks.SIMPLEX,
                MessageNetworks.NOSTR,
            ):
                network = self.getActiveNetwork(portal.network_from)
                send_func = (
                    sendSimplexMsg
                    if portal.network_from == MessageNetworks.SIMPLEX
                    else sendNostrMsg
                )
                net_message_id = send_func(
                    self,
                    network,
                    addr_portal,
                    addr_to,
                    bytes.fromhex(payload_hex),
                    msg_valid,
                    cursor,
                    portal.time_start,
                )
            else:
                raise RuntimeError(f"Unknown network id {portal.network_from}")
        finally:
            self.closeDB(cursor)

        portal.time_start = now
        self.logD(
            LC.NET,
            f"Refreshed portal {addr_portal} {portal.network_from} -> {portal.network_to}, {self.logIDM(net_message_id)}",
        )

    def usePortal(self, portal, smsg, addr_from: str, forward_to: str, cursor):
        if forward_to is not None:
            raise ValueError("TODO")
        now: int = self.getTime()
        msg_buf = MessagePortalSend()
        msg_buf.message_bytes = smsg
        payload_hex = (
            str.format("{:02x}", MessageTypes.PORTAL_SEND) + msg_buf.to_bytes().hex()
        )
        msg_valid: int = max(self.SMSG_SECONDS_IN_HOUR, portal.time_valid)
        addr_to: str = portal.address_from

        if portal.network_from == MessageNetworks.SMSG:
            net_message_id = self.sendSmsg(
                addr_from, addr_to, payload_hex, msg_valid, cursor=cursor
            )
        elif portal.network_from in (MessageNetworks.SIMPLEX, MessageNetworks.NOSTR):
            network = self.getActiveNetwork(portal.network_from)
            send_func = (
                sendSimplexMsg
                if portal.network_from == MessageNetworks.SIMPLEX
                else sendNostrMsg
            )

            net_message_id = send_func(
                self,
                network,
                addr_from,
                addr_to,
                bytes.fromhex(payload_hex),
                msg_valid,
                cursor,
                now,
            )
        else:
            raise ValueError("Unknown network from ind.")
        self.logD(
            LC.NET,
            f"Sending through portal {portal.address_from} {portal.network_from} -> {portal.network_to}, {self.logIDM(net_message_id)}",
        )

    def processPortalOffer(self, msg) -> None:
        self.log.debug(
            "Processing network portal offer {}.".format(self.log.id(msg["msgid"]))
        )
        network_received_on: int = networkTypeToID(msg.get("msg_net", "smsg"))

        time_start: int = msg["sent"]
        addr_portal: str = msg["from"]
        msg_bytes = self.getSmsgMsgBytes(msg)
        portal_data = MessagePortalOffer(init_all=False)
        portal_data.from_bytes(msg_bytes)
        if portal_data.network_type_from != network_received_on:
            raise RuntimeError("Network from must match network received on.")
        smsg_difficulty: int = portal_data.smsg_difficulty

        network_from = self.getActiveNetwork(portal_data.network_type_from)

        # Ignore own portals
        for network_to_id, portal in self.own_portals.get(
            portal_data.network_type_from, {}
        ).items():
            if portal.address_from == addr_portal:
                self.log.debug("Ignoring own portal.")
                return

        # Skip portals to networks this node is not using
        found_enabled_bridge: bool = False
        enabled_bridged = network_from.get("bridged", [])
        for network_to_cross in enabled_bridged:
            if network_to_cross.get("enabled", True) is False:
                continue
            if (
                networkTypeToID(network_to_cross.get("type", "smsg"))
                == portal_data.network_type_to
            ):
                found_enabled_bridge = True
                break

        if found_enabled_bridge is False:
            self.log.debug("Ignoring portal to an unbridged network.")
            return

        now: int = self.getTime()
        time_valid: int = min(portal_data.time_valid, self._portal_time_valid)
        if time_start + time_valid < now:
            self.log.warning("Offered portal is expired.")
            return

        cursor = self.openDB()
        try:
            received_portal = self.queryOne(
                NetworkPortal,
                cursor,
                {
                    "address_from": addr_portal,
                },
            )
            if received_portal is None:
                if not self.smsgDifficultyUsable(smsg_difficulty):
                    self.log.debug(
                        f"Ignoring portal, smsg difficulty {smsg_difficulty:x} is out of range."
                    )
                    return
                portals_from_to = self.known_portals.get(
                    portal_data.network_type_from, {}
                ).get(portal_data.network_type_to, [])
                num_live: int = sum(
                    1
                    for portal in portals_from_to
                    if portal.time_start + portal.time_valid >= now
                )
                if num_live >= self._max_known_portals:
                    self.log.debug(f"Ignoring portal, {num_live} are already known.")
                    return
                received_portal = NetworkPortal()
                received_portal.set(
                    time_start,
                    time_valid,
                    portal_data.network_type_from,
                    portal_data.network_type_to,
                    addr_portal,
                    portal_data.portal_address_to,
                )
                received_portal.created_at = now
            else:
                received_portal.num_refreshes += 1
            received_portal.smsg_difficulty = portal_data.smsg_difficulty
            received_portal.time_start = time_start
            received_portal.time_valid = time_valid

            self.add(received_portal, cursor, upsert=True)

            address_record = self.queryOne(
                SmsgAddress,
                cursor,
                {
                    "addr": addr_portal,
                },
            )
            if address_record is None or len(address_record.pubkey) < 33:
                if address_record is None:
                    address_record = SmsgAddress()
                    address_record.active_ind = 1
                    address_record.created_at = now
                    address_record.addr = received_portal.address_from
                    address_record.use_type = AddressTypes.PORTAL
                address_record.pubkey = msg["pubkey_from"]
                self.add(address_record, cursor, upsert=True)
        finally:
            self.closeDB(cursor)

        if received_portal.network_from not in self.known_portals:
            self.known_portals[received_portal.network_from] = {}
        portals_from = self.known_portals[received_portal.network_from]

        if received_portal.network_to not in portals_from:
            portals_from[received_portal.network_to] = []

        portals_from_to = portals_from[received_portal.network_to]

        for portal in portals_from_to:
            if portal.address_from == received_portal.address_from:
                portal.num_refreshes = received_portal.num_refreshes
                portal.time_start = received_portal.time_start
                portal.time_valid = received_portal.time_valid
                portal.smsg_difficulty = received_portal.smsg_difficulty
                return

        portals_from_to.append(received_portal)

    def processPortalMessage(self, msg):
        msg_id = msg["msgid"]
        self.log.debug(f"Processing network portal message {msg_id}.")

        addr_to: str = msg["to"]
        network_from_id: int = networkTypeToID(msg.get("msg_net", "smsg"))
        from_portals = self.own_portals.get(network_from_id, {})
        portal = None
        for network_to_id, to_portal in from_portals.items():
            if to_portal.address_from == addr_to:
                portal = to_portal
                break
        if portal is None:
            self.log.debug(f"Portal not found for portal message {msg_id}")
            return
        network_to_id = portal.network_to

        msg_bytes = self.getSmsgMsgBytes(msg)
        portal_msg = MessagePortalSend(init_all=False)
        portal_msg.from_bytes(msg_bytes)

        if network_to_id == MessageNetworks.SMSG:
            self.forwardSmsg(portal_msg.message_bytes)
        elif network_to_id == MessageNetworks.SIMPLEX:
            network = self.getActiveNetwork(MessageNetworks.SIMPLEX)
            forwardSimplexMsg(self, network, portal_msg.message_bytes)
        elif network_to_id == MessageNetworks.NOSTR:
            network = self.getActiveNetwork(MessageNetworks.NOSTR)
            forwardNostrMsg(self, network, portal_msg.message_bytes)
        else:
            raise ValueError(f"Unknown network ID {network_to_id}")

        portal.messages_sent += 1
        cursor = self.openDB()
        try:
            portal_record = self.queryOne(
                NetworkPortal,
                cursor,
                {
                    "address_from": portal.address_from,
                },
            )
            portal_record.messages_sent = portal.messages_sent
            self.add(portal_record, cursor, upsert=True)
        finally:
            self.closeDB(cursor)

    def updateNetworkBridges(self, now: int) -> None:
        if self._is_locked:
            return
        for network in self.active_networks:
            network_from_id: int = networkTypeToID(network["type"])

            for other_network in self.active_networks:
                if network == other_network:
                    continue
                network_id: int = networkTypeToID(other_network["type"])
                portal = self.own_portals.get(network_from_id, {}).get(network_id, None)

                if portal is None:
                    self.newPortal(network_from_id, network_id, now)
                else:
                    if portal.time_start + portal.time_valid <= now - (5 * 60):
                        self.refreshPortal(portal)

        time_delete: int = now - self._forget_portals_after
        cursor = self.openDB()
        try:
            query: str = "DELETE FROM network_portals WHERE time_start < :time_delete"
            cursor.execute(query, {"time_delete": time_delete})
            cursor.execute(
                "DELETE FROM smsgaddresses WHERE use_type = :use_type AND addr NOT IN (SELECT address_from FROM network_portals)",
                {"use_type": int(AddressTypes.PORTAL)},
            )
        finally:
            self.closeDB(cursor)
        for portals_from in self.known_portals.values():
            for network_to, portals in portals_from.items():
                portals_from[network_to] = [
                    portal for portal in portals if portal.time_start >= time_delete
                ]
        self._last_checked_bridges = now

    def updateNetwork(self) -> None:
        now: int = self.getTime()

        if self._poll_smsg:
            if self.checkDue(now, self._last_checked_smsg, self.check_smsg_seconds):
                self._last_checked_smsg = now
                options = {
                    "encoding": "hex",
                    "updatestatus": True,
                    "max_results": self._smsg_rpc_bulk_limit,
                    "pubkey_from": True,
                }
                msgs = self.callrpc(
                    "smsginbox",
                    ["unread", "", options],
                    timeout=self._smsg_rpc_bulk_timeout,
                )
                for msg in msgs["messages"]:
                    self.processMsg(msg)

        try:
            if self._bridge_networks:
                if len(self.active_networks) > 1:
                    if self.checkDue(
                        now, self._last_checked_bridges, self.check_bridges_seconds
                    ):
                        self.updateNetworkBridges(now)
            for network in self.active_networks:
                if network["type"] == "simplex":
                    readSimplexMsgs(self, network)
                elif network["type"] == "nostr":
                    readNostrMsgs(self, network)

        except Exception as ex:
            self.logException(f"updateNetwork {ex}")
