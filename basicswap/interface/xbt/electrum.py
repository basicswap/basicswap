# -*- coding: utf-8 -*-

# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Electrum network verification and tip polling for the Bitcoin Blake2b fork."""

import threading
import time

from basicswap.interface.electrum_blockchain import (
    Blockchain,
    InvalidHeader,
    hash_header,
)
from basicswap.interface.electrumx import ElectrumConnection, ElectrumServer
from basicswap.interface.xbt.chainparams import params
from basicswap.interface.xbt.headers import XBTHeaderNet
from basicswap.util import TemporaryError


def electrum_network(chain, clearnet_servers, onion_servers=None, use_tor=False) -> str:
    clearnet = ElectrumServer._parse_servers(clearnet_servers)
    onion = ElectrumServer._parse_servers(onion_servers)
    if not use_tor and any(s["host"].lower().endswith(".onion") for s in clearnet):
        raise ValueError("An onion Electrum server in the clearnet list requires Tor")
    if chain == "mainnet":
        if onion and not (use_tor or clearnet):
            raise ValueError("An onion-only Electrum server list requires Tor")
        return params["name"]
    if chain == "regtest":
        if not (clearnet or (use_tor and onion)):
            raise ValueError("XBT Electrum requires an explicit regtest server")
        return "bitcoinblake2b-regtest"
    raise ValueError(f"XBT Electrum does not support {chain}")


class XBTElectrumTip:
    """XBT indexers can keep serving wallet requests after header pushes stop."""

    def __init__(self):
        self._tip = ((None, 0, None), 0, False)
        self.verified_tip = None
        self._poll_lock = threading.Lock()

    @staticmethod
    def poll(call):
        reply = call("blockchain.headers.subscribe", [])
        height = reply.get("height") if isinstance(reply, dict) else None
        if type(height) is not int or height <= 0:
            raise TemporaryError("Missing XBT Electrum tip")
        wire = reply.get("hex")
        if wire is None:
            wire = call("blockchain.block.header", [height])
        if not isinstance(wire, str) or not wire:
            raise TemporaryError("Missing XBT Electrum tip header")
        return height, bytes.fromhex(wire)

    def read(self, backend, *, fresh=False):
        with self._poll_lock:
            last_tip, last_update, poll_ok = self._tip
            peer = backend.getServer().primary_key()
            if (
                not fresh
                and poll_ok
                and peer == last_tip[0]
                and time.time() - last_update < backend._height_cache_ttl
            ):
                return last_tip
            try:
                height, raw = self.poll(backend._call)
                current = backend.getServer().primary_key()
                if current is None or (peer is not None and peer != current):
                    raise TemporaryError("XBT Electrum primary changed during tip poll")
            except Exception as e:
                self._tip = (last_tip, last_update, False)
                raise TemporaryError(f"Could not verify XBT Electrum tip: {e}") from e
            tip = (current, height, raw)
            self._tip = (tip, time.time(), True)
            return tip

    def sync_status(self, peer) -> dict:
        tip, last_update, poll_ok = self._tip
        return {
            "height": tip[1],
            "synced": poll_ok
            and peer == tip[0]
            and tip == self.verified_tip
            and time.time() - last_update < 300,
            "last_update": last_update,
        }


class XBTElectrumConnection(ElectrumConnection):
    def connect(self):
        super().connect()
        try:
            self._verify_network()
        except Exception:
            self.disconnect()
            raise

    def _verify_network(self):
        self._version = self.call("server.version", ["BasicSwap", ["1.4", "1.8"]])
        if not isinstance(self._version, list) or len(self._version) != 2:
            raise ValueError("Unsupported XBT Electrum protocol")
        protocol = self._version[1]
        parts = protocol.split(".") if isinstance(protocol, str) else []
        if len(parts) not in (2, 3) or not all(p.isdigit() for p in parts):
            raise ValueError("Invalid XBT Electrum protocol version")
        if not (1, 4) <= tuple(map(int, parts)) <= (1, 8, 0):
            raise ValueError("Unsupported XBT Electrum protocol")

        network = "mainnet" if self._coin_name == "bitcoinblake2b" else "regtest"
        net = XBTHeaderNet(network)
        genesis = bytes.fromhex(self.call("blockchain.block.header", [0]))
        if hash_header(net.decode_header(genesis, 0)) != net.GENESIS:
            raise ValueError("Wrong XBT Electrum network")
        raw = bytes.fromhex(self.call("blockchain.block.header", [net.activation]))
        # The mainnet decoder pins this header to the fork checkpoint.
        header = net.decode_header(raw, net.activation)
        if network == "regtest" and (
            header["prev_block_hash"] != net.GENESIS
            or header["bits"] != Blockchain.target_to_bits(net.FIRST_TARGET)
            or int(hash_header(header), 16) > net.FIRST_TARGET
        ):
            raise InvalidHeader("Invalid XBT regtest fork header")

    def get_server_version(self):
        return self._version
