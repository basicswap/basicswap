# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Funds proofs: a bid proves its sender holds the coin it will send, and the accept
of a reverse bid proves the offerer does."""

import copy

from basicswap.util import ensure
from basicswap.util.crypto import sha256

FUNDS_PROOF_TAG = b"bsx funds proof"
MAX_FUNDS_PROOF_OUTPUTS = 6


def fundsProofCommitment(msg) -> bytes:
    unsigned = copy.copy(msg)
    unsigned.funds_proof = b""
    return sha256(FUNDS_PROOF_TAG + unsigned.to_bytes())


def makeFundsProof(ci, msg, amount: int, **choice) -> bytes:
    """choice: which outputs it may name, and lock_fee, the lock's fee by its number of
    inputs, for the coin's getWalletOwnershipProof."""
    proof: bytes = ci.getWalletOwnershipProof(
        amount, fundsProofCommitment(msg), **choice
    )
    num_outputs: int = len(ci.getOwnershipProofOutpoints(proof))
    ensure(
        num_outputs <= MAX_FUNDS_PROOF_OUTPUTS,
        f"A funds proof can name at most {MAX_FUNDS_PROOF_OUTPUTS} outputs, this one needs {num_outputs}",
    )
    return proof


def receivedFundsProof(msg) -> tuple[bytes, bytes]:
    """A received message's proof and the commitment it must be signed over."""
    return getattr(msg, "funds_proof", b""), fundsProofCommitment(msg)


def fundsProofError(
    ci, proof: bytes | None, commitment: bytes, amount: int
) -> str | None:
    if not proof:
        return "no funds proof"
    outpoints: list = ci.getOwnershipProofOutpoints(proof)
    if len(outpoints) > MAX_FUNDS_PROOF_OUTPUTS:
        return "funds proof names too many outputs"
    if len({(o.hash, o.n) for o in outpoints}) != len(outpoints):
        return "funds proof names an output twice"
    return ci.fundsProofError(proof, outpoints, amount, commitment)


def splitInfoWithFullSplits(xmr_swap, dleag_len: int) -> str:
    """Moves dleag bytes from the bid into its split messages, filled to their limit,
    leaving the proof room in the bid without adding a split message."""
    init, split = xmr_swap.getMsgSplitInfo()
    num_splits: int = max(0, -(-(dleag_len - init) // split))
    return f"{max(0, dleag_len - num_splits * split)}:{split}"
