# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

# Header rules of BXL, ported from src/consensus.rs of the BXL node.
#
# From randomx_height a block is mined with either SHA256d or RandomX, its version tells which.
# The RandomX proof itself isn't computed here. These blocks have no work, never follow each
# other, and don't change the SHA256d difficulty: a forged one is worth nothing until real SHA256d
# blocks are mined on top of it, which costs as much as forging without it.

import time

from basicswap.interface.electrum_blockchain import (
    Blockchain,
    InvalidHeader,
    MissingHeader,
    hash_header,
)

VERSION_TOP_MASK = 0xE0000000
VERSION_TOP_BITS = 0x20000000
VERSION_ALGO_MASK = 0x0F00  # Outside of the BIP320 bits
VERSION_ALGO_RANDOMX = 0x0200
RANDOMX_VERSION = VERSION_TOP_BITS | VERSION_ALGO_RANDOMX

SPACING = 60
LWMA_WINDOW = 60
HALF_LIFE = 3600
RESCUE_START = 1200
RESCUE_STEP = 600
MAX_FUTURE = 7200
ASERT_MAX_FUTURE = 120
MEDIAN_WINDOW = 11

RANDOMX_HALF_LIFE = 600
RANDOMX_WINDOW = 60
EASED_HEIGHT = 10300

to_target = Blockchain.bits_to_target
to_bits = Blockchain.target_to_bits


def aserti3_2d(bits: int, late: int, half_life: int, limit_bits: int) -> int:
    exp = abs(late << 16) // half_life  # Rounded towards zero, as the reference
    if late < 0:
        exp = -exp
    shifts = (exp >> 16) - 16
    frac = exp & 0xFFFF
    factor = 65536 + (
        (195766423245049 * frac + 971821376 * frac**2 + 5127 * frac**3 + (1 << 47))
        >> 48
    )
    target = to_target(bits) * factor
    target = target << shifts if shifts >= 0 else target >> -shifts
    if target > to_target(limit_bits):
        return limit_bits
    return to_bits(max(target, 1))


def capped(bits: int, parent_bits: int, limit_bits: int) -> int:
    # The difficulty rises by at most 20% per block
    floor = min(to_target(parent_bits) // 6 * 5, to_target(limit_bits))
    return to_bits(max(to_target(bits), floor))


def rescued(bits: int, elapsed: int, limit_bits: int) -> int:
    # The target doubles while no block comes
    if elapsed <= RESCUE_START:
        return bits
    doublings = 1 + (elapsed - RESCUE_START) // RESCUE_STEP
    limit = to_target(limit_bits)
    if doublings > 256 or (target := to_target(bits) << doublings) > limit:
        return limit_bits
    return to_bits(target)


class HeaderRules:
    def __init__(
        self,
        *,
        pow_limit_bits: int = 0x1D00FFFF,
        start_bits: int = 0x1B04B0ED,
        asert_height: int = 2100,
        hard_height: int = 10000,
        hard_limit_bits: int = 0x1A01AD7D,
        eased_height: int | None = EASED_HEIGHT,
        eased_limit_bits: int | None = 0x1B00A7C5,
        randomx_height: int = 10100,
        randomx_limit_bits: int = 0x1F080000,
        known_hashes: dict | None = None,
        clock=time.time,
    ):
        self.pow_limit_bits = pow_limit_bits
        self.start_bits = start_bits
        self.asert_height = asert_height
        self.hard_height = hard_height
        self.hard_limit_bits = hard_limit_bits
        self.eased_height = eased_height
        self.eased_limit_bits = eased_limit_bits
        self.randomx_height = randomx_height
        self.randomx_limit_bits = randomx_limit_bits
        self.known_hashes = {} if known_hashes is None else known_hashes
        self.clock = clock
        self._anchor = None  # (hash, bits)

    def is_randomx(self, header: dict) -> bool:
        if header["block_height"] < self.randomx_height:
            return False
        return header["version"] & VERSION_ALGO_MASK == VERSION_ALGO_RANDOMX

    def header_work(self, header: dict) -> int:
        if self.is_randomx(header):
            return 0
        return 2**256 // (to_target(header["bits"]) + 1)

    def sha_limit_bits(self, height: int) -> int:
        if (
            self.eased_height is not None
            and self.eased_limit_bits is not None
            and height >= self.eased_height
        ):
            return self.eased_limit_bits
        if height >= self.hard_height:
            return self.hard_limit_bits
        return self.pow_limit_bits

    def next_bits(self, header_at, height: int, timestamp: int, randomx: bool) -> int:
        """Bits the block at height needs if it has this timestamp."""

        def get(h: int) -> dict:
            header = header_at(h) if h >= 0 else None
            if header is None:
                raise MissingHeader(h)
            return header

        if randomx:
            return self._randomx_bits(get, height, timestamp)
        if height >= self.randomx_height:
            return self._sha256d_bits(get, height, timestamp)
        if height < self.asert_height:
            return self._lwma_bits(get, height)

        parent = get(height - 1)
        limit = self.sha_limit_bits(height)
        if height > self.hard_height:
            anchor_height = height - 2
            anchor_bits = parent["bits"]
        else:
            anchor_height = self.asert_height - 1
            anchor_bits = self._asert_anchor_bits(get)
        late = parent["timestamp"] - get(anchor_height)["timestamp"]
        late -= SPACING * (height - 1 - anchor_height)
        bits = aserti3_2d(anchor_bits, late, HALF_LIFE, limit)
        bits = capped(bits, parent["bits"], limit)
        return rescued(bits, timestamp - parent["timestamp"], limit)

    def _lwma_bits(self, get, height: int) -> int:
        first = height - 1 - LWMA_WINDOW
        if first < 0:
            return self.start_bits
        limit = to_target(self.pow_limit_bits)
        prev_time = get(first)["timestamp"]
        weighted = 0
        average = 0
        for i in range(1, LWMA_WINDOW + 1):
            header = get(first + i)
            this_time = max(header["timestamp"], prev_time + 1)
            weighted += min(this_time - prev_time, 6 * SPACING) * i
            prev_time = this_time
            average += to_target(header["bits"]) // LWMA_WINDOW
        k = LWMA_WINDOW * (LWMA_WINDOW + 1) * SPACING // 2
        return to_bits(min(average // k * weighted, limit))

    def _asert_anchor_bits(self, get) -> int:
        # The hash of the anchor names all the blocks before it
        anchor_hash = hash_header(get(self.asert_height - 1))
        if self._anchor is None or self._anchor[0] != anchor_hash:
            self._anchor = (anchor_hash, self._lwma_bits(get, self.asert_height))
        return self._anchor[1]

    def _sha256d_bits(self, get, height: int, timestamp: int) -> int:
        # As if the RandomX blocks didn't exist
        def last_sha256d(h: int) -> tuple:
            header = get(h)
            if self.is_randomx(header):
                h -= 1
                header = get(h)
            return h, header

        parent_height, parent = last_sha256d(height - 1)
        _, before = last_sha256d(parent_height - 1)
        limit = self.sha_limit_bits(height)
        late = parent["timestamp"] - before["timestamp"] - SPACING
        bits = aserti3_2d(parent["bits"], late, HALF_LIFE, limit)
        bits = capped(bits, parent["bits"], limit)
        return rescued(bits, timestamp - parent["timestamp"], limit)

    def _randomx_bits(self, get, height: int, timestamp: int) -> int:
        # Follows the time from the SHA256d block that allowed a RandomX block to that block
        limit = self.randomx_limit_bits
        floor = max(height - 1 - RANDOMX_WINDOW, self.randomx_height - 1)

        def last_randomx(top: int):
            for h in range(top, floor, -1):
                if self.is_randomx(get(h)):
                    return h
            return None

        last_height = last_randomx(height - 1)
        if last_height is None:
            return limit
        if last_height == height - 1:
            raise InvalidHeader("two RandomX blocks in a row")
        before = last_randomx(last_height - 1)
        start = get(floor if before is None else before + 1)["timestamp"]
        last = get(last_height)
        late = last["timestamp"] - start - SPACING
        bits = aserti3_2d(last["bits"], late, RANDOMX_HALF_LIFE, limit)
        bits = capped(bits, last["bits"], limit)
        turn = get(last_height + 1)["timestamp"]
        return rescued(bits, timestamp - turn, limit)

    def check_context(self, header: dict, header_at, now: int) -> None:
        """Everything but the hash of the header."""
        height = header["block_height"]
        version = header["version"]
        if version & VERSION_TOP_MASK != VERSION_TOP_BITS:
            raise InvalidHeader(f"bad version: {version:#x}")
        randomx = self.is_randomx(header)
        if height >= self.randomx_height and not randomx:
            if version & VERSION_ALGO_MASK:
                raise InvalidHeader(f"unknown algorithm: {version:#x}")
        if height == 0:
            return  # Known by its hash

        timestamp = header["timestamp"]
        bits = self.next_bits(header_at, height, timestamp, randomx)
        if bits != header["bits"]:
            raise InvalidHeader(f"bits mismatch: {bits:#x} vs {header['bits']:#x}")

        window = range(max(0, height - MEDIAN_WINDOW), height)
        times = sorted(header_at(h)["timestamp"] for h in window)
        oldest = times[len(times) // 2]
        max_future = MAX_FUTURE
        if height >= self.asert_height:
            oldest = max(oldest, header_at(height - 1)["timestamp"])
            max_future = ASERT_MAX_FUTURE
        if timestamp <= oldest:
            raise InvalidHeader(f"time too old: {timestamp}")
        if timestamp > now + max_future:
            raise InvalidHeader(f"time too new: {timestamp}")

    def check_header(self, header: dict, header_hash: str, header_at) -> None:
        known = self.known_hashes.get(header["block_height"])
        if known and known != header_hash:
            raise InvalidHeader(f"not the known block: {header_hash}")
        self.check_context(header, header_at, int(self.clock()))
        if self.is_randomx(header):
            return
        if int(header_hash, 16) > to_target(header["bits"]):
            raise InvalidHeader(f"insufficient proof of work: {header_hash}")
