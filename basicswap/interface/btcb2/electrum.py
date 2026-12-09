# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Electrum network verification for the Bitcoin Blake2b fork."""

from basicswap.interface.electrum_blockchain import (
    Blockchain,
    InvalidHeader,
    hash_header,
)
from basicswap.interface.electrumx import ElectrumConnection, ElectrumServer
from basicswap.interface.btcb2.headers import BTCB2HeaderNet


def electrum_network(
    chain, clearnet_servers, onion_servers=None, use_tor=False
) -> None:
    def parse(servers):
        if isinstance(servers, str):
            servers = [line.strip() for line in servers.splitlines() if line.strip()]
        return ElectrumServer._parse_servers(servers)

    clearnet = parse(clearnet_servers)
    onion = parse(onion_servers)
    if not use_tor and any(s["host"].lower().endswith(".onion") for s in clearnet):
        raise ValueError("An onion Electrum server in the clearnet list requires Tor")
    if chain == "mainnet":
        if onion and not (use_tor or clearnet):
            raise ValueError("An onion-only Electrum server list requires Tor")
        return
    if chain == "regtest":
        if not (clearnet or (use_tor and onion)):
            raise ValueError("BTCB2 Electrum requires an explicit regtest server")
        return
    raise ValueError(f"BTCB2 Electrum does not support {chain}")


class BTCB2ElectrumConnection(ElectrumConnection):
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
            raise ValueError("Unsupported BTCB2 Electrum protocol")
        protocol = self._version[1]
        parts = protocol.split(".") if isinstance(protocol, str) else []
        if len(parts) not in (2, 3) or not all(p.isdigit() for p in parts):
            raise ValueError("Invalid BTCB2 Electrum protocol version")
        if not (1, 4) <= tuple(map(int, parts)) <= (1, 8, 0):
            raise ValueError("Unsupported BTCB2 Electrum protocol")

        net = BTCB2HeaderNet(self._network)
        genesis = bytes.fromhex(self.call("blockchain.block.header", [0]))
        if hash_header(net.decode_header(genesis, 0)) != net.GENESIS:
            raise ValueError("Wrong BTCB2 Electrum network")
        raw = bytes.fromhex(self.call("blockchain.block.header", [net.activation]))
        # The mainnet decoder pins this header to the fork checkpoint.
        header = net.decode_header(raw, net.activation)
        if self._network == "regtest" and (
            header["prev_block_hash"] != net.GENESIS
            or header["bits"] != Blockchain.target_to_bits(net.FIRST_TARGET)
            or int(hash_header(header), 16) > net.FIRST_TARGET
        ):
            raise InvalidHeader("Invalid BTCB2 regtest fork header")

    def get_server_version(self):
        return self._version
