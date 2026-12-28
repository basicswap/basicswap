# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import os
import platform
import zipfile

from basicswap.interface.shbc.chainparams import params
from basicswap.interface.prepare_util import (
    CoinPrepareModule,
    PrepareContext,
    getOSDirNames,
    setBinExecPermissions,
)

SHBC_VERSION = os.getenv("SHBC_VERSION", "0.2.11")
SHBC_VERSION_TAG = os.getenv("SHBC_VERSION_TAG", "")
# Signs the SHA256SUMS file of each release (SHA256SUMS.asc).
shbc_signers = {"shbeebsloan": ("F2F40363A323D5E48B6DBBF3481945879C671900",)}

SHBC_RPC_HOST = os.getenv("SHBC_RPC_HOST", "127.0.0.1")
SHBC_RPC_PORT = int(os.getenv("SHBC_RPC_PORT", 19750))
SHBC_PORT = int(os.getenv("SHBC_PORT", 9738))
SHBC_ONION_PORT = int(os.getenv("SHBC_ONION_PORT", 9739))
SHBC_RPC_USER = os.getenv("SHBC_RPC_USER", "")
SHBC_RPC_PWD = os.getenv("SHBC_RPC_PWD", "")

RELEASES_URL = "https://github.com/shbeebsloan-cyber/shbeeb-chain/releases/download"


class SHBCPrepare(CoinPrepareModule):
    def getConfigSegment(self, ctx: PrepareContext) -> dict:
        config = {
            "connection_type": "rpc",
            "manage_daemon": ctx.should_manage_daemon(self.ticker),
            "rpchost": SHBC_RPC_HOST,
            "rpcport": SHBC_RPC_PORT + ctx.port_offset,
            "onionport": SHBC_ONION_PORT + ctx.port_offset,
            "datadir": os.getenv(
                "SHBC_DATA_DIR", os.path.join(ctx.data_dir, self.name)
            ),
            "bindir": os.path.join(ctx.bin_dir, self.name),
            "port": SHBC_PORT + ctx.port_offset,
            "use_segwit": True,
            "use_csv": True,
            "blocks_confirmed": 2,
            "conf_target": 2,
            "core_version_no": self.version + self.version_tag,
            "core_version_group": 32,
            "chain_lookups": "local",
        }

        if self.rpc_user != "":
            config["rpcuser"] = self.rpc_user
            config["rpcpassword"] = self.rpc_password

        return config

    def getPlatformName(self, ctx: PrepareContext) -> str:
        # Name of the platform in the release archive names
        os_name, _ = getOSDirNames(ctx.bin_arch)
        if os_name == "osx":
            if platform.machine() != "arm64":
                raise ValueError(
                    "Shbeeb Coin releases are built for Apple silicon only"
                )
            return "macos-apple-silicon"
        if os_name == "win":
            return "windows"
        if ctx.bin_arch.startswith("x86_64"):
            return "linux-x86_64"
        raise ValueError(f"No Shbeeb Coin release for {ctx.bin_arch}")

    def getReleaseFilename(self, ctx: PrepareContext, arch_name: str) -> str:
        return f"shbeeb-mainnet-{self.getPlatformName(ctx)}.zip"

    def getReleaseUrl(self, ctx: PrepareContext, release_filename: str) -> str:
        return f"{RELEASES_URL}/v{self.version}/{release_filename}"

    def getAssertUrl(
        self,
        ctx: PrepareContext,
        os_name: str,
        os_dir_name: str,
        signing_key_name: str,
        use_guix: bool,
    ) -> str:
        return f"{RELEASES_URL}/v{self.version}/SHA256SUMS"

    def getPubkeyUrls(self, ctx: PrepareContext) -> list:
        # The signing key is published once, with the first release
        return [f"{RELEASES_URL}/v0.1.0/shbeeb-release-key.asc"]

    def downloadCore(
        self,
        ctx: PrepareContext,
        bin_dir: str,
        signing_key_name: str,
        extra_opts: dict,
    ) -> tuple:
        # One zip per platform, plus SHA256SUMS and its detached signature
        release_filename = self.getReleaseFilename(ctx, "")
        release_path = os.path.join(bin_dir, release_filename)
        ctx.download_release(
            self.getReleaseUrl(ctx, release_filename), release_path, extra_opts
        )

        assert_url = self.getAssertUrl(ctx, "", "", signing_key_name, False)
        assert_path = os.path.join(
            bin_dir, f"{self.name}-{self.version}-SHA256SUMS-{signing_key_name}"
        )
        if not os.path.exists(assert_path):
            ctx.download_file(assert_url, assert_path)
        assert_sig_path = assert_path + ".asc"
        if not os.path.exists(assert_sig_path):
            ctx.download_file(assert_url + ".asc", assert_sig_path)
        return release_path, assert_path, assert_sig_path

    def getExtractBins(self) -> list:
        # Releases ship the daemon and cli only
        return [self.name + "d", self.name + "-cli"]

    def extractCore(
        self,
        ctx: PrepareContext,
        bin_dir: str,
        release_path: str,
        extra_opts: dict,
    ) -> None:
        ctx.logger.info(f"Extracting core {self.name} v{self.version}")
        extract_core_overwrite = extra_opts.get("extract_core_overwrite", True)
        os_name, _ = getOSDirNames(ctx.bin_arch)
        suffix = ".exe" if os_name == "win" else ""
        root = os.path.splitext(os.path.basename(release_path))[0]
        with zipfile.ZipFile(release_path) as fz:
            for b in self.getExtractBins():
                b += suffix
                out_path = os.path.join(bin_dir, b)
                if os.path.exists(out_path) and not extract_core_overwrite:
                    continue
                with open(out_path, "wb") as fout:
                    fout.write(fz.read(f"{root}/bin/{b}"))
                setBinExecPermissions(ctx, out_path)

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
        fp.write("fallbackfee=0.0002\n")


prepare_module = SHBCPrepare(
    name=params["name"],
    ticker=params["ticker"],
    version=SHBC_VERSION,
    version_tag=SHBC_VERSION_TAG,
    signers=shbc_signers,
    rpc_user=SHBC_RPC_USER,
    rpc_password=SHBC_RPC_PWD,
    onion_port=SHBC_ONION_PORT,
    creates_wallet=True,
)
