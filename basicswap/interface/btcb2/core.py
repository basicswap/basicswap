# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import os

from basicswap.interface.prepare_util import (
    CoinPrepareModule,
    PrepareContext,
)
from basicswap.interface.btcb2.chainparams import params

BTCB2_VERSION = os.getenv("BTCB2_VERSION", "29.5.1.knots20260508")
BTCB2_PORT = int(os.getenv("BTCB2_PORT", 29500))
BTCB2_RPC_PORT = int(os.getenv("BTCB2_RPC_PORT", 29332))
BTCB2_ONION_PORT = int(os.getenv("BTCB2_ONION_PORT", 29600))


class BTCB2Prepare(CoinPrepareModule):
    def getConfigSegment(self, ctx: PrepareContext) -> dict:
        config = {
            "connection_type": "rpc",
            "manage_daemon": ctx.should_manage_daemon(self.ticker),
            "rpchost": os.getenv("BTCB2_RPC_HOST", "127.0.0.1"),
            "rpcport": BTCB2_RPC_PORT + ctx.port_offset,
            "port": BTCB2_PORT + ctx.port_offset,
            "onionport": self.onion_port + ctx.port_offset,
            "datadir": os.getenv(
                "BTCB2_DATA_DIR", os.path.join(ctx.data_dir, self.name)
            ),
            "bindir": os.path.join(ctx.bin_dir, self.name),
            "config_filename": "bitcoin.conf",
            "use_segwit": True,
            "blocks_confirmed": 3,
            "conf_target": 2,
            "core_version_no": self.version,
            "core_version_group": 28,
        }
        if self.rpc_user:
            config["rpcuser"] = self.rpc_user
            config["rpcpassword"] = self.rpc_password
        return config

    def getReleaseFilename(self, ctx: PrepareContext, arch_name: str) -> str:
        if arch_name == "win64":
            arch_name = "win64-pgpverifiable"
        return f"bitcoin-{self.version}-{arch_name}.{ctx.file_ext}"

    def getReleaseUrl(self, ctx: PrepareContext, release_filename: str) -> str:
        major = self.version.split(".")[0]
        return f"https://bitcoinknots.org/files/{major}.x/{self.version}/{release_filename}"

    def getAssertUrl(
        self,
        ctx: PrepareContext,
        os_name: str,
        os_dir_name: str,
        signing_key_name: str,
        use_guix: bool,
    ) -> str:
        return f"https://raw.githubusercontent.com/bitcoinknots/guix.sigs/knots/{self.version}/{signing_key_name}/all.SHA256SUMS"

    def getExtractBins(self) -> list:
        return ["bitcoind", "bitcoin-cli", "bitcoin-wallet", "bitcoin-tx"]

    def getExtractPath(
        self, ctx: PrepareContext, bin_name: str, release_path: str, extra_opts: dict
    ) -> str:
        return f"bitcoin-{self.version}/bin/{bin_name}"

    def prepareDataDir(
        self, ctx: PrepareContext, settings: dict, chain: str, extra_opts: dict
    ) -> None:
        chain = params[chain].get("chain_arg", chain)
        super().prepareDataDir(ctx, settings, chain, extra_opts)

    def writeCoinConfig(
        self,
        ctx: PrepareContext,
        fp,
        chain: str,
        salt: str,
        settings: dict,
        extra_opts: dict,
    ) -> None:
        self.writeRpcAuth(fp, salt)
        if not settings["chainclients"][self.name].get("use_descriptors", False):
            fp.write("deprecatedrpc=create_bdb\n")
        fp.write("prune=2000\n")
        fp.write("pid=bitcoinblake2b.pid\n")
        fp.write("addresstype=bech32\n")
        fp.write("changetype=bech32\n")
        fp.write("fallbackfee=0.00002\n")
        if chain == "regtest":
            fp.write("testactivationheight=blake2b@1\n")


prepare_module = BTCB2Prepare(
    name=params["name"],
    ticker=params["ticker"],
    version=BTCB2_VERSION,
    version_tag="",
    signers={"luke-jr": ("1A3E761F19D2CC7785C5502EA291A2C45D0C504A",)},
    rpc_user=os.getenv("BTCB2_RPC_USER", ""),
    rpc_password=os.getenv("BTCB2_RPC_PWD", ""),
    onion_port=BTCB2_ONION_PORT,
    creates_wallet=True,
)
