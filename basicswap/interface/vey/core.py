# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import os
import platform
import secrets
import tarfile
import zipfile

from basicswap.interface.vey.chainparams import params
from basicswap.interface.xmr.core import XMRPrepare
from basicswap.interface.prepare_util import (
    PrepareContext,
    getFileHash,
    getOSDirNames,
    setBinExecPermissions,
)

VEYLORAH_VERSION = os.getenv("VEYLORAH_VERSION", "0.20.0.0")
VEYLORAH_VERSION_TAG = os.getenv("VEYLORAH_VERSION_TAG", "")

# Veylorah does not publish signed release hashes yet. Until it does, the
# SHA-256 of each release archive is pinned here, as published with the
# release (github.com/Veylorahlab/veylorah, tag v0.20.0.0, commit
# 36b31aa7284aaef3a801e8ef152124c3375dfd98).
veylorah_release_hashes = {
    "0.20.0.0": {
        "veylorah-v0.20.0.0-linux-x86_64.tar.gz": "498a2c20927c47cda43bdca6da2fa2f3f450465dfc27d1566085d9344e9a1449",
        "veylorah-v0.20.0.0-windows-x86_64.zip": "ee2fd47422ef77bbba9c65f666c6dd76c0db15d06c70966f4fb537569575fb43",
        "veylorah-v0.20.0.0-macos-arm64.tar.gz": "31812723f69c79b12db0a46d4463a9d20ff333ba73b6c23b7f45d36715725719",
        "veylorah-v0.20.0.0-macos-x86_64.tar.gz": "a8ab2f382a16f61f1db79f8c38fd0d75b47eb68688b68d3e9cd64d20927ceb5b",
    },
}
# No signing keys exist yet, the name only labels the pinned hashes in the logs.
veylorah_signers = {
    "pinned_hashes": (),
}

VEY_RPC_HOST = os.getenv("VEY_RPC_HOST", "127.0.0.1")
VEY_RPC_PORT = int(os.getenv("VEY_RPC_PORT", 58798))
VEY_ZMQ_PORT = int(os.getenv("VEY_ZMQ_PORT", 58898))
VEY_WALLET_RPC_PORT = int(os.getenv("VEY_WALLET_RPC_PORT", 58998))
VEY_WALLET_RPC_HOST = os.getenv("VEY_WALLET_RPC_HOST", "127.0.0.1")
VEY_WALLET_RPC_USER = os.getenv("VEY_WALLET_RPC_USER", "vey_wallet_user")
VEY_WALLET_RPC_PWD = os.getenv("VEY_WALLET_RPC_PWD", "") or secrets.token_hex(16)
VEY_RPC_USER = os.getenv("VEY_RPC_USER", "")
VEY_RPC_PWD = os.getenv("VEY_RPC_PWD", "")
# FCMP++ and Carrot activated on mainnet at block 24000
DEFAULT_VEY_RESTORE_HEIGHT = int(os.getenv("DEFAULT_VEY_RESTORE_HEIGHT", 30000))

# Folders of the release archive that hold the executables and what they load
VEY_EXTRACT_DIRS = ("bin", "lib", "libexec")


class VEYPrepare(XMRPrepare):
    def getConfigSegment(self, ctx: PrepareContext) -> dict:
        datadir = os.getenv("VEY_DATA_DIR", os.path.join(ctx.data_dir, self.name))
        config = {
            "connection_type": "rpc",
            "manage_daemon": ctx.should_manage_daemon("VEY"),
            "manage_wallet_daemon": ctx.should_manage_daemon("VEY_WALLET"),
            "rpcport": VEY_RPC_PORT + ctx.port_offset,
            "zmqport": VEY_ZMQ_PORT + ctx.port_offset,
            "walletrpcport": VEY_WALLET_RPC_PORT + ctx.port_offset,
            "rpchost": VEY_RPC_HOST,
            "walletrpchost": VEY_WALLET_RPC_HOST,
            "walletrpcuser": VEY_WALLET_RPC_USER,
            "walletrpcpassword": VEY_WALLET_RPC_PWD,
            "walletsdir": os.getenv("VEY_WALLETS_DIR", datadir),
            "datadir": datadir,
            "bindir": os.path.join(ctx.bin_dir, self.name),
            "blocks_confirmed": 3,
            "rpctimeout": 60,
            "walletrpctimeout": 120,
            "walletrpctimeoutlong": 600,
            "wallet_config_filename": self.getWalletConfFilename(),
            "core_version_no": self.version + self.version_tag,
            "core_type_group": "xmr",
        }

        if self.rpc_user != "":
            config["rpcuser"] = self.rpc_user
            config["rpcpassword"] = self.rpc_password

        return config

    def getReleaseFilename(self, ctx: PrepareContext, arch_name: str = "") -> str:
        os_name, _ = getOSDirNames(ctx.bin_arch)
        machine: str = platform.machine().lower()
        if os_name == "osx":
            arch = "macos-arm64" if machine == "arm64" else "macos-x86_64"
            ext = "tar.gz"
        elif os_name == "win":
            arch = "windows-x86_64"
            ext = "zip"
        else:
            if "aarch64" in ctx.bin_arch or "arm" in ctx.bin_arch:
                raise ValueError(
                    "Veylorah publishes no Linux release for " + ctx.bin_arch
                )
            arch = "linux-x86_64"
            ext = "tar.gz"
        return f"veylorah-v{self.version}{self.version_tag}-{arch}.{ext}"

    def downloadCore(
        self,
        ctx: PrepareContext,
        bin_dir: str,
        signing_key_name: str,
        extra_opts: dict,
    ) -> tuple:
        release_base_url = f"https://github.com/Veylorahlab/veylorah/releases/download/v{self.version}{self.version_tag}"
        release_filename = self.getReleaseFilename(ctx)
        release_url = f"{release_base_url}/{release_filename}"
        release_path = os.path.join(bin_dir, release_filename)
        ctx.download_release(release_url, release_path, extra_opts)

        # The hash file published next to the archive, compared with the pinned hash
        assert_path = release_path + ".sha256"
        if not os.path.exists(assert_path):
            ctx.download_file(release_url + ".sha256", assert_path)

        return release_path, assert_path, None

    def hasDetachedSig(self) -> bool:
        return False

    def getPinnedHash(self, release_filename: str) -> str:
        version: str = self.version + self.version_tag
        pinned = veylorah_release_hashes.get(version, {}).get(release_filename)
        if pinned is None:
            raise ValueError(
                f"No pinned hash for {release_filename}, Veylorah v{version} is not a known release."
            )
        return pinned

    def verifyCoreHash(
        self, ctx: PrepareContext, release_path: str, assert_path: str
    ) -> str:
        release_filename: str = os.path.basename(release_path)
        release_hash: str = getFileHash(release_path)
        ctx.logger.info(f"{release_filename} hash: {release_hash}")

        if release_hash != self.getPinnedHash(release_filename):
            raise ValueError(
                f"Error: {release_filename} hash {release_hash} is not the pinned hash."
            )
        with open(assert_path) as fp:
            published = fp.read().split()
        if len(published) < 1 or published[0].lower() != release_hash:
            raise ValueError(
                f"Error: {release_filename} hash differs from the published {os.path.basename(assert_path)}."
            )
        ctx.logger.info("Release hash matches the pinned and the published hash.")
        return release_hash

    def verifyCoreSignature(
        self,
        ctx: PrepareContext,
        gpg,
        release_path: str,
        assert_path: str,
        assert_sig_path: str,
        signing_key_name: str,
        extra_opts: dict,
    ) -> None:
        # verifyCoreHash has checked the archive against the hash pinned in this file.
        ctx.logger.warning(
            f"{os.path.basename(release_path)} is not signed by its publisher, verified by pinned hash only."
        )

    @staticmethod
    def _memberRelPath(member_name: str) -> str | None:
        """Path of an archive member below the release's top folder, None if
        it is outside the folders that are extracted or not a safe path."""
        parts = member_name.replace("\\", "/").split("/")
        if len(parts) < 3 or parts[1] not in VEY_EXTRACT_DIRS:
            return None
        rel_parts = parts[1:]
        if any(p in ("", ".", "..") for p in rel_parts) or ":" in member_name:
            return None
        return os.path.join(*rel_parts)

    def extractCore(
        self,
        ctx: PrepareContext,
        bin_dir: str,
        release_path: str,
        extra_opts: dict,
    ) -> None:
        # The archive's bin/ (and on Linux lib/ and libexec/) keep their layout:
        # the Linux bin/ wrappers find lib/ and libexec/ relative to themselves.
        ctx.logger.info(
            f"Extracting core {self.name} v{self.version}{self.version_tag}"
        )
        extract_core_overwrite = extra_opts.get("extract_core_overwrite", True)

        def write_member(rel_path: str, data: bytes, executable: bool) -> None:
            out_path = os.path.join(bin_dir, rel_path)
            if os.path.exists(out_path) and not extract_core_overwrite:
                return
            os.makedirs(os.path.dirname(out_path), exist_ok=True)
            with open(out_path, "wb") as fout:
                fout.write(data)
            if executable:
                setBinExecPermissions(ctx, out_path)

        if release_path.endswith(".zip"):
            with zipfile.ZipFile(release_path) as fz:
                for entry in fz.infolist():
                    if entry.is_dir():
                        continue
                    rel_path = self._memberRelPath(entry.filename)
                    if rel_path is None:
                        continue
                    write_member(rel_path, fz.read(entry), True)
            return

        with tarfile.open(release_path, "r|*") as ft:
            for member in ft:
                if not member.isfile():
                    continue
                rel_path = self._memberRelPath(member.name)
                if rel_path is None:
                    continue
                with ft.extractfile(member) as fi:
                    write_member(rel_path, fi.read(), bool(member.mode & 0o111))

    def getWalletConfFilename(self) -> str:
        return self.name + "-wallet-rpc.conf"

    def prepareDataDir(
        self,
        ctx: PrepareContext,
        settings: dict,
        chain: str,
        extra_opts: dict,
    ) -> None:
        super().prepareDataDir(ctx, settings, chain, extra_opts)
        if chain not in ("regtest", "testnet"):
            return
        # The wallet must use the chain's network type: post-quantum frames
        # carry a per-network tag.
        core_settings = settings["chainclients"][self.name]
        wallets_dir = core_settings.get("walletsdir", core_settings["datadir"])
        wallet_conf_path = os.path.join(
            wallets_dir,
            core_settings.get("wallet_config_filename", self.getWalletConfFilename()),
        )
        with open(wallet_conf_path, "a") as fp:
            fp.write(f"{chain}=1\n")


prepare_module = VEYPrepare(
    name=params["name"],
    ticker=params["ticker"],
    version=VEYLORAH_VERSION,
    version_tag=VEYLORAH_VERSION_TAG,
    signers=veylorah_signers,
    rpc_user=VEY_RPC_USER,
    rpc_password=VEY_RPC_PWD,
)
