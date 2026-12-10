# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import os
import secrets
import tarfile
import zipfile

from basicswap.interface.prepare_util import (
    CoinPrepareModule,
    PrepareContext,
    ensureFileHashInFile,
    getFileHash,
    getOSDirNames,
    setBinExecPermissions,
)
from basicswap.interface.tec.chainparams import params
from basicswap.interface.xmr.core import XMRPrepare

# TecnoCoin tags releases v16, v17, v18. v17 is the newest with a Linux
# package; v18 is Windows only. Override with TEC_VERSION to pin another tag.
TEC_VERSION = os.getenv("TEC_VERSION", "17")
TEC_VERSION_TAG = os.getenv("TEC_VERSION_TAG", "")
TEC_RELEASE_URL = (
    "https://github.com/TecnoCoin/tecnocoin/releases/download/v{version}/{asset}"
)

# The binaries keep Monero's version string and report "Monero 'Fluorine
# Fermi' (v0.18.5.1-ea6739b95)" from --version. Recorded for support only.
TEC_UPSTREAM_MONERO_VERSION = "0.18.5.1"

TEC_RPC_HOST = os.getenv("TEC_RPC_HOST", "127.0.0.1")
TEC_RPC_PORT = int(os.getenv("TEC_RPC_PORT", 22581))
TEC_ZMQ_PORT = int(os.getenv("TEC_ZMQ_PORT", 22582))
TEC_WALLET_RPC_PORT = int(os.getenv("TEC_WALLET_RPC_PORT", 22583))
TEC_WALLET_RPC_HOST = os.getenv("TEC_WALLET_RPC_HOST", "127.0.0.1")
TEC_WALLET_RPC_USER = os.getenv("TEC_WALLET_RPC_USER", "tec_wallet_user")
TEC_WALLET_RPC_PWD = os.getenv("TEC_WALLET_RPC_PWD", "") or secrets.token_hex(16)
TEC_RPC_USER = os.getenv("TEC_RPC_USER", "")
TEC_RPC_PWD = os.getenv("TEC_RPC_PWD", "")
# The chain is a few tens of thousands of blocks long, so a fresh wallet can
# scan from genesis without a checkpoint.
DEFAULT_TEC_RESTORE_HEIGHT = int(os.getenv("DEFAULT_TEC_RESTORE_HEIGHT", 0))


class TECPrepare(XMRPrepare):

    def getConfigSegment(self, ctx: PrepareContext) -> dict:
        datadir = os.getenv("TEC_DATA_DIR", os.path.join(ctx.data_dir, self.name))
        config = {
            "connection_type": "rpc",
            "manage_daemon": ctx.should_manage_daemon("TEC"),
            "manage_wallet_daemon": ctx.should_manage_daemon("TEC_WALLET"),
            "rpcport": TEC_RPC_PORT + ctx.port_offset,
            "zmqport": TEC_ZMQ_PORT + ctx.port_offset,
            "walletrpcport": TEC_WALLET_RPC_PORT + ctx.port_offset,
            "rpchost": TEC_RPC_HOST,
            "walletrpchost": TEC_WALLET_RPC_HOST,
            "walletrpcuser": TEC_WALLET_RPC_USER,
            "walletrpcpassword": TEC_WALLET_RPC_PWD,
            "walletsdir": os.getenv("TEC_WALLETS_DIR", datadir),
            "datadir": datadir,
            "bindir": os.path.join(ctx.bin_dir, self.name),
            # Monero: 3, Wownero: 2. TEC runs on a handful of machines and can
            # reorganise cheaply, so a coin B lock is only treated as confirmed
            # at 20 blocks. At the 30s target that is 10 minutes, and the
            # confirmation allowance (blocks_confirmed * blocks_target * 3)
            # comes to 1,800s, the same margin Wownero gets. See NOTES.md
            # before lowering either number.
            "blocks_confirmed": 20,
            "rpctimeout": 60,
            "walletrpctimeout": 120,
            "walletrpctimeoutlong": 300,
            "wallet_config_filename": self.getWalletConfFilename(),
            "core_version_no": self.version + self.version_tag,
            "core_type_group": "xmr",
        }

        if self.rpc_user != "":
            config["rpcuser"] = self.rpc_user
            config["rpcpassword"] = self.rpc_password

        return config

    def getReleaseAssets(self, ctx: PrepareContext) -> tuple:
        os_name, _ = getOSDirNames(ctx.bin_arch)
        if os_name == "win":
            if "win64" not in ctx.bin_arch:
                raise ValueError(
                    f"TecnoCoin publishes no 32-bit Windows package, bin_arch: {ctx.bin_arch}"
                )
            return (
                f"TecnoCoin-v{self.version}-windows.zip",
                f"SHA256SUMS-windows.txt",
            )
        if os_name == "osx":
            raise ValueError(
                "TecnoCoin publishes no macOS package. Build from source and set TEC_BINDIR."
            )
        if "aarch64" in ctx.bin_arch or "arm" in ctx.bin_arch:
            raise ValueError(
                f"TecnoCoin publishes no arm64 package, bin_arch: {ctx.bin_arch}"
            )
        return (
            f"TecnoCoin-v{self.version}-linux-x86_64.tar.gz",
            f"SHA256SUMS-linux.txt",
        )

    def downloadCore(
        self,
        ctx: PrepareContext,
        bin_dir: str,
        signing_key_name: str,
        extra_opts: dict,
    ) -> tuple:
        release_filename, assert_filename = self.getReleaseAssets(ctx)
        release_url = TEC_RELEASE_URL.format(
            version=self.version, asset=release_filename
        )
        release_path = os.path.join(bin_dir, release_filename)
        ctx.download_release(release_url, release_path, extra_opts)

        assert_path = os.path.join(bin_dir, assert_filename)
        if not os.path.exists(assert_path):
            ctx.download_file(
                TEC_RELEASE_URL.format(version=self.version, asset=assert_filename),
                assert_path,
            )

        return release_path, assert_path, None

    def verifyCoreHash(
        self, ctx: PrepareContext, release_path: str, assert_path: str
    ) -> str:
        release_hash: str = getFileHash(release_path)
        ctx.logger.info(f"{os.path.basename(release_path)} hash: {release_hash}")
        # TecnoCoin publishes SHA256SUMS-<os>.txt as a plain file, not a
        # clearsigned document. Matching the hash proves the archive is the one
        # that file describes; it does not prove who built it. The signature
        # check below is where that is decided.
        ensureFileHashInFile(release_hash, assert_path, ctx.logger)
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
        # No TecnoCoin release is GPG signed, and the binaries are not code
        # signed on Windows either. Refuse unless the operator has said, in so
        # many words, that they are installing unsigned binaries.
        if os.getenv("TEC_ALLOW_UNSIGNED_BINARIES", "") != "1":
            raise RuntimeError(
                "TecnoCoin releases are not GPG signed, so the download cannot be "
                "verified as the project's own build. Set TEC_ALLOW_UNSIGNED_BINARIES=1 "
                "to install the unsigned release anyway, or SKIP_GPG_VALIDATION=1 to "
                "skip signature checks for every coin."
            )
        ctx.logger.warning(
            "Installing unsigned TecnoCoin binaries, TEC_ALLOW_UNSIGNED_BINARIES=1."
        )

    def getPubkeyUrls(self, ctx: PrepareContext) -> list:
        return []

    def getExtractBins(self) -> list:
        # The base class derives binaries from <name>-<version>/bin and reads
        # versions[1] from the version string, which a tag like "17" does not
        # have. TecnoCoin also ships tecnocoin-wallet-rpc, which BasicSwap needs.
        return ["tecnocoind", "tecnocoin-wallet-rpc", "tecnocoin-wallet-cli"]

    def extractCore(
        self,
        ctx: PrepareContext,
        bin_dir: str,
        release_path: str,
        extra_opts: dict,
    ) -> None:
        """Extract the binaries, and the lib/ directory they load from.

        The Linux package keeps the binaries at the archive root beside a
        bundled lib/ directory, and they carry RPATH $ORIGIN/lib, so the two
        have to be extracted together or the daemon will not start.
        """
        ctx.logger.info(
            f"Extracting core {self.name} v{self.version}{self.version_tag}"
        )
        overwrite: bool = extra_opts.get("extract_core_overwrite", True)
        bins = self.getExtractBins()
        lib_dir = os.path.join(bin_dir, "lib")

        if release_path.endswith(".zip"):
            # Windows layout is unverified: the .exe files need their DLLs
            # beside them, so flatten every exe and dll into bin_dir.
            with zipfile.ZipFile(release_path) as fz:
                for member in fz.namelist():
                    name = os.path.basename(member)
                    if name == "" or not name.lower().endswith((".exe", ".dll")):
                        continue
                    if name.lower().endswith(".exe") and name[:-4] not in bins:
                        continue
                    out_path = os.path.join(bin_dir, name)
                    if os.path.exists(out_path) and not overwrite:
                        continue
                    with open(out_path, "wb") as fout:
                        fout.write(fz.read(member))
                    setBinExecPermissions(ctx, out_path)
            return

        with tarfile.open(release_path) as ft:
            for member in ft.getmembers():
                if not member.isfile():
                    continue
                name = os.path.basename(member.name)
                if name in bins:
                    out_path = os.path.join(bin_dir, name)
                    if os.path.exists(out_path) and not overwrite:
                        continue
                    src = ft.extractfile(member)
                    if src is None:
                        continue
                    with open(out_path, "wb") as fout:
                        fout.write(src.read())
                    setBinExecPermissions(ctx, out_path)
                elif "/lib/" in member.name:
                    if not os.path.exists(lib_dir):
                        os.makedirs(lib_dir)
                    out_path = os.path.join(lib_dir, name)
                    if os.path.exists(out_path) and not overwrite:
                        continue
                    src = ft.extractfile(member)
                    if src is None:
                        continue
                    with open(out_path, "wb") as fout:
                        fout.write(src.read())
                    setBinExecPermissions(ctx, out_path)

    def getWalletConfFilename(self) -> str:
        return self.name + "-wallet-rpc.conf"

    def getSharedRingDbOpt(self) -> str:
        return "tec-shared-ringdb-dir"


prepare_module = TECPrepare(
    name=params["name"],
    ticker=params["ticker"],
    version=TEC_VERSION,
    version_tag=TEC_VERSION_TAG,
    # No signing key exists to check against; verifyCoreSignature is overridden
    # and refuses unsigned releases unless the operator opts in. The single
    # placeholder entry is what bin/prepare.py iterates over.
    signers={"unsigned": ()},
    rpc_user=TEC_RPC_USER,
    rpc_password=TEC_RPC_PWD,
)
