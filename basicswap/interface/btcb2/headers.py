# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Wire format and proof of work from Bitcoin Knots primitives/block.cpp (MIT)."""

from hashlib import blake2b, sha256

from basicswap.interface.electrum_blockchain import (
    Blockchain,
    CHUNK_SIZE,
    ExtendedHeader,
    HEADER_SIZE,
    HeaderNet,
    InvalidHeader,
    RequestCorrupted,
    deserialize_header,
)
from basicswap.interface.btcb2.chainparams import FORK_HEIGHT, BTCB2_FORK_HASH, params

EXTENDED_HEADER_SIZE = 164


def tagged_hash(tag: str, data: bytes) -> bytes:
    prefix = sha256(tag.encode("ascii")).digest()
    return sha256(prefix + prefix + data).digest()


def extended_hash(raw: bytes) -> str:
    # Knots CBlockHeader::GetHash commits to the fields in a different order
    # than the wire header. The last 32 bytes are the merge-mining commitment.
    version = raw[:4]
    prev = raw[4:36][::-1]
    merkle_root_and_time = raw[36:72]
    bits = raw[72:76]
    nonce = raw[76:84]
    nonce3 = raw[84:88]
    extranonce = raw[88:104]
    time_offset = raw[104:108]
    txcount = raw[108:110]
    flags = raw[110]
    xor_key = raw[112:128]
    h1 = tagged_hash(
        "Bitcoin block header 1",
        version
        + prev
        + raw[128:132]
        + merkle_root_and_time
        + bytes(1)  # Reserved high timestamp byte.
        + bits
        + txcount
        + bytes(2)  # Committed as a 32-bit integer.
        + raw[110:112]
        + tagged_hash("Bitcoin block hash PoW XOR key", xor_key),
    )
    hook = tagged_hash("Merge-mining hook", h1 + bytes(32) + raw[132:])
    inner = blake2b(bytes(4) + hook + extranonce, digest_size=32).digest()
    tail = nonce + time_offset + nonce3 + inner
    profile = flags & 3
    if profile == 0:
        hidden = tagged_hash("Bitcoin prevblock header, hashed", prev)
        payload = bytes(6) + hidden[6:] + tail
    elif profile == 1:
        payload = nonce + nonce3 + time_offset + inner + hook
    else:
        payload = bytes(48 if profile == 2 else 80) + hook + tail
    digest = blake2b(payload, digest_size=32).digest()
    if any(xor_key):
        mask = int.from_bytes(
            tagged_hash("Bitcoin block hash PoW XOR mask", xor_key), "big"
        )
        mask &= (1 << (256 - raw[111])) - 1
        digest = (int.from_bytes(digest, "big") ^ mask).to_bytes(32, "big")
    return digest.hex()


class BTCB2HeaderNet(HeaderNet):
    def __init__(self, network, checkpoints=()):
        self.activation = {"mainnet": FORK_HEIGHT, "regtest": 1}[network]
        self.mainnet = network == "mainnet"
        self.no_retargeting = network == "regtest"
        super().__init__(
            genesis=params[network]["genesis_hash"],
            checkpoints=checkpoints[: self.activation // CHUNK_SIZE],
            testnet=False,  # Check proof of work on both networks.
            max_target=(1 << (224 if self.mainnet else 255)) - 1,
            first_target=Blockchain.bits_to_target(
                0x1D00FFFF if self.mainnet else 0x207FFFFF
            ),
            target_timespan=14 * 86400,
        )

    def offset(self, height: int) -> int:
        legacy_height = min(height, self.activation)
        return HEADER_SIZE * legacy_height + EXTENDED_HEADER_SIZE * (
            height - legacy_height
        )

    def height_at_offset(self, offset: int) -> int:
        legacy_bytes = min(offset, HEADER_SIZE * self.activation)
        return (
            legacy_bytes // HEADER_SIZE
            + (offset - legacy_bytes) // EXTENDED_HEADER_SIZE
        )

    def unpack_headers(self, response: dict, start: int) -> list[bytes]:
        if "headers" not in response:
            return super().unpack_headers(response, start)
        items = response["headers"]
        if not isinstance(items, list) or len(items) != response["count"]:
            raise RequestCorrupted("Invalid block.headers array")
        headers = []
        for height, item in enumerate(items, start):
            size = self.header_size(height)
            if not isinstance(item, str) or len(item) != 2 * size:
                raise RequestCorrupted("Invalid BTCB2 header length")
            headers.append(bytes.fromhex(item))
        return headers

    def decode_header(self, raw: bytes, height: int) -> dict:
        if len(raw) != self.header_size(height):
            raise InvalidHeader(f"Unexpected BTCB2 header size at {height}")
        header = deserialize_header(raw[:HEADER_SIZE], height)
        is_extended = bool(header["version"] & (1 << 31))
        if height < self.activation:
            if is_extended:
                raise InvalidHeader(f"Premature BTCB2 extended header at {height}")
            return header
        if (
            not is_extended
            or int.from_bytes(raw[128:132], "little", signed=True) != height
        ):
            raise InvalidHeader(f"Invalid BTCB2 header version or height at {height}")
        # Knots rejects only bits 6 and 7. Bits 3-5 are valid nonce space.
        if raw[110] & 0xC0:
            raise InvalidHeader(f"Reserved BTCB2 header flags at {height}")
        digest = extended_hash(raw)
        if self.mainnet and height == self.activation and digest != BTCB2_FORK_HASH:
            raise InvalidHeader("Unexpected Bitcoin Blake2b fork checkpoint")
        if raw[110] & 4:
            header["timestamp"] = (
                header["timestamp"] + int.from_bytes(raw[104:108], "little")
            ) & 0xFFFFFFFF
        return ExtendedHeader(header, raw, digest)

    def expected_target(self, height: int, epoch_target: int) -> int:
        if (
            self.mainnet
            and height >= self.activation
            and height // CHUNK_SIZE == self.activation // CHUNK_SIZE
        ):
            shifted = min(self.MAX_TARGET, epoch_target << 22)
            return Blockchain.bits_to_target(Blockchain.target_to_bits(shifted))
        return epoch_target

    def epoch_work(self, work_at, start: int, end: int) -> int:
        if start < self.activation < end:
            return (self.activation - start) * work_at(start) + (
                end - self.activation
            ) * work_at(self.activation)
        return super().epoch_work(work_at, start, end)
