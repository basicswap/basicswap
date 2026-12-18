# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import os
import platform

from basicswap.interface.xcl.chainparams import params
from basicswap.interface.prepare_util import (
    CoinPrepareModule,
    PrepareContext,
)

XCL_VERSION = os.getenv("XCL_VERSION", "0.21.7.3")
XCL_VERSION_TAG = os.getenv("XCL_VERSION_TAG", "")
# Release SHA256SUMS are signed with a detached signature (SHA256SUMS.asc) by this key.
xcl_signers = {"ProjectExcelsior": ("C3794D3391289D5EC54DDB25B7DF4E722DC23C33",)}

XCL_RPC_HOST = os.getenv("XCL_RPC_HOST", "127.0.0.1")
XCL_RPC_PORT = int(os.getenv("XCL_RPC_PORT", 19933))
XCL_PORT = int(os.getenv("XCL_PORT", 19890))
XCL_ONION_PORT = int(os.getenv("XCL_ONION_PORT", 9889))
XCL_RPC_USER = os.getenv("XCL_RPC_USER", "")
XCL_RPC_PWD = os.getenv("XCL_RPC_PWD", "")

RELEASES_URL = "https://github.com/projectxcel/projectxcl/releases/download"


class XCLPrepare(CoinPrepareModule):
    def getConfigSegment(self, ctx: PrepareContext) -> dict:
        config = {
            "connection_type": "rpc",
            "manage_daemon": ctx.should_manage_daemon(self.ticker),
            "rpchost": XCL_RPC_HOST,
            "rpcport": XCL_RPC_PORT + ctx.port_offset,
            "onionport": XCL_ONION_PORT + ctx.port_offset,
            "datadir": os.getenv("XCL_DATA_DIR", os.path.join(ctx.data_dir, self.name)),
            "bindir": os.path.join(ctx.bin_dir, self.name),
            "port": XCL_PORT + ctx.port_offset,
            "use_segwit": True,
            "use_csv": True,
            "blocks_confirmed": 2,
            "conf_target": 2,
            "core_version_no": self.version + self.version_tag,
            "core_version_group": 20,  # Litecoin Core 0.21 based
            "min_relay_fee": 0.00001,  # DEFAULT_MIN_RELAY_TX_FEE
        }

        if self.rpc_user != "":
            config["rpcuser"] = self.rpc_user
            config["rpcpassword"] = self.rpc_password

        return config

    def useGuix(self) -> bool:
        # Not Guix builds, but the signature over SHA256SUMS is a detached
        # ASCII-armoured file (SHA256SUMS.asc), which is what the guix path fetches.
        return True

    def getArchName(self, ctx: PrepareContext, os_name: str, use_guix: bool) -> str:
        # Platform names used in XCL Core release filenames.
        if os_name == "osx":
            if platform.machine() != "arm64":
                raise ValueError(
                    "XCL Core releases are built for Apple Silicon Macs only (Intel: use 0.21.7.1 manually)."
                )
            return "macos-arm64"
        if os_name == "win":
            return "win64"
        if ctx.bin_arch == "x86_64-linux-gnu":
            return "linux-x86_64"
        raise ValueError(f"No XCL Core release for {ctx.bin_arch}.")

    def getReleaseFilename(self, ctx: PrepareContext, arch_name: str) -> str:
        ext = "zip" if arch_name == "win64" else "tar.gz"
        return f"{self.name}-{self.version}{self.version_tag}-{arch_name}.{ext}"

    def getReleaseUrl(self, ctx: PrepareContext, release_filename: str) -> str:
        return f"{RELEASES_URL}/v{self.version}{self.version_tag}/{release_filename}"

    def getAssertUrl(
        self,
        ctx: PrepareContext,
        os_name: str,
        os_dir_name: str,
        signing_key_name: str,
        use_guix: bool,
    ) -> str:
        return f"{RELEASES_URL}/v{self.version}{self.version_tag}/SHA256SUMS"

    def getPubkeyUrls(self, ctx: PrepareContext) -> list:
        return [
            "https://raw.githubusercontent.com/projectxcel/projectxcl/master/contrib/keys/xcl-release-key.asc"
        ]

    def getExtractPath(
        self,
        ctx: PrepareContext,
        bin_name: str,
        release_path: str,
        extra_opts: dict,
    ) -> str:
        os_name = (
            "osx"
            if "osx" in ctx.bin_arch
            else ("win" if "win" in ctx.bin_arch else "linux")
        )
        arch_name = self.getArchName(ctx, os_name, True)
        return (
            f"{self.name}-{self.version}{self.version_tag}-{arch_name}/bin/{bin_name}"
        )

    def writeCoinConfig(
        self,
        ctx: PrepareContext,
        fp,
        chain: str,
        salt: str,
        settings: dict,
        extra_opts: dict,
    ) -> None:
        fp.write("prune=2000\n")
        fp.write("addresstype=bech32\n")
        fp.write("changetype=bech32\n")
        self.writeRpcAuth(fp, salt)


prepare_module = XCLPrepare(
    name=params["name"],
    ticker=params["ticker"],
    version=XCL_VERSION,
    version_tag=XCL_VERSION_TAG,
    signers=xcl_signers,
    rpc_user=XCL_RPC_USER,
    rpc_password=XCL_RPC_PWD,
    onion_port=XCL_ONION_PORT,
    creates_wallet=True,
)
