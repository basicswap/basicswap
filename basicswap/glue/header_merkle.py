# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Merkle root over block hashes, matching the root electrumx's header proofs are against."""

import hashlib
import threading
from typing import Callable


def double_sha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def merkle_root(hashes: list[bytes], depth: int | None = None) -> bytes:
    hashes = list(hashes)
    natural_depth: int = (len(hashes) - 1).bit_length()
    if depth is None:
        depth = natural_depth
    elif depth < natural_depth:
        raise ValueError("depth too small for hashes")
    for _ in range(depth):
        if len(hashes) & 1:
            hashes.append(hashes[-1])
        hashes = [
            double_sha256(hashes[i] + hashes[i + 1]) for i in range(0, len(hashes), 2)
        ]
    return hashes[0]


class MerkleFrontier:
    """The pending node per level of a duplicate-last merkle tree over an
    append-only list; bit k of length set means a node is pending at level k."""

    def __init__(self, length: int = 0, nodes: list[bytes] | None = None):
        self.length = length
        self.pending: list[bytes | None] = []
        nodes = list(nodes) if nodes else []
        level: int = 0
        while length >> level:
            self.pending.append(nodes.pop(0) if (length >> level) & 1 else None)
            level += 1
        if nodes:
            raise ValueError("too many frontier nodes for length")

    def nodes(self) -> list[bytes]:
        return [node for node in self.pending if node is not None]

    def append(self, node: bytes) -> None:
        level: int = 0
        while level < len(self.pending) and self.pending[level] is not None:
            node = double_sha256(self.pending[level] + node)
            self.pending[level] = None
            level += 1
        if level == len(self.pending):
            self.pending.append(node)
        else:
            self.pending[level] = node
        self.length += 1

    def root(self) -> bytes:
        if self.length < 1:
            raise ValueError("empty frontier")
        top: int = len(self.pending) - 1
        level: int = next(i for i, node in enumerate(self.pending) if node is not None)
        node: bytes = self.pending[level]
        while level < top:
            node = double_sha256(node + node)
            level += 1
            while level <= top and self.pending[level] is not None:
                node = double_sha256(self.pending[level] + node)
                level += 1
        return node


class HeaderMerkleCache:
    def __init__(
        self,
        source_func: Callable[[int, int], list[bytes]],
        depth_higher: int = 11,
        length: int = 0,
        level: list[bytes] | None = None,
    ):
        self.source_func = source_func
        self.depth_higher = depth_higher
        self.length = length
        self.level: list[bytes] = level if level is not None else []
        # The hash at length - 1 when extended here; unknown for a cache loaded from the db
        self.tip_hash: bytes | None = None

    def _leaf_start(self, index: int) -> int:
        return (index >> self.depth_higher) << self.depth_higher

    def _level(self, hashes: list[bytes]) -> list[bytes]:
        size: int = 1 << self.depth_higher
        return [
            merkle_root(hashes[n : n + size], self.depth_higher)
            for n in range(0, len(hashes), size)
        ]

    def extend_to(self, length: int) -> None:
        if length <= self.length:
            return
        start: int = self._leaf_start(self.length)
        hashes = self.source_func(start, length - start)
        self.level[start >> self.depth_higher :] = self._level(hashes)
        self.length = length
        self.tip_hash = hashes[-1]

    def truncate(self, length: int) -> None:
        if length >= self.length:
            return
        length = self._leaf_start(length)
        self.length = length
        del self.level[length >> self.depth_higher :]
        self.tip_hash = None

    def stale_segments(self) -> int:
        size: int = 1 << self.depth_higher
        full: int = self.length >> self.depth_higher
        stale: int = 0
        while stale < full:
            start: int = (full - stale - 1) * size
            if merkle_root(self.source_func(start, size), self.depth_higher) == (
                self.level[full - stale - 1]
            ):
                break
            stale += 1
        return stale

    def frontier(
        self, length: int, leaves: Callable[[int, int], list[bytes]] | None = None
    ) -> MerkleFrontier:
        if length < 1:
            raise ValueError("length must be positive")
        self.extend_to(length)
        full_segments: int = length >> self.depth_higher
        upper = MerkleFrontier()
        for node in self.level[:full_segments]:
            upper.append(node)
        leaf_start: int = full_segments << self.depth_higher
        lower = MerkleFrontier()
        hashes = (
            self.source_func(leaf_start, length - leaf_start)
            if leaves is None
            else leaves(leaf_start, length)
        )
        for node in hashes:
            lower.append(node)
        pending = lower.pending + [None] * (self.depth_higher - len(lower.pending))
        pending += upper.pending
        while pending and pending[-1] is None:
            pending.pop()
        return MerkleFrontier(length, [node for node in pending if node is not None])

    def root(self, length: int) -> bytes:
        return self.frontier(length).root()


class RecentLeaves:
    """The leaf hashes of the newest segments, kept between frontier requests."""

    def __init__(
        self,
        source_func: Callable[[int, int], list[bytes]],
        depth_higher: int,
        segments: int = 3,
    ):
        self.source_func = source_func
        self.depth_higher = depth_higher
        self.segment: int = 1 << depth_higher
        self.segments = segments
        self.start: int = 0
        self.leaves: list[bytes] = []
        self.lock = threading.Lock()

    def get(self, start: int, end: int) -> list[bytes]:
        if start >= end:
            return []
        with self.lock:
            keep_from: int = max(start - (self.segments - 1) * self.segment, 0)
            cached_end: int = self.start + len(self.leaves)
            if (
                not self.leaves
                or keep_from > cached_end
                or not self.current(cached_end)
            ):
                self.start, self.leaves, cached_end = keep_from, [], keep_from
            if start < self.start:
                return self.source_func(start, end - start)
            if end > cached_end:
                self.leaves += self.source_func(cached_end, end - cached_end)
            if keep_from > self.start:
                del self.leaves[: keep_from - self.start]
                self.start = keep_from
            return self.leaves[start - self.start : end - self.start]

    def current(self, cached_end: int) -> bool:
        # A reorg below the last cached leaf replaces that leaf too
        try:
            return self.source_func(cached_end - 1, 1) == [self.leaves[-1]]
        except Exception:
            return False
