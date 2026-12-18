# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Funds proofs: a bid proves its sender holds the coin it will send, amount_to of the offer's coin_to."""

import copy

from basicswap.util import ensure
from basicswap.util.crypto import sha256

FUNDS_PROOF_TAG = b"bsx funds proof"
MAX_FUNDS_PROOF_OUTPUTS = 6


def fundsProofCommitment(msg) -> bytes:
    unsigned = copy.copy(msg)
    unsigned.funds_proof = b""
    return sha256(FUNDS_PROOF_TAG + unsigned.to_bytes())


def makeFundsProof(ci, msg, lock_fee: int = 0, held=frozenset(), only=None) -> bytes:
    """The proof covers the bidder's lock with its fee, as the outputs it names fund it."""
    proof: bytes = ci.getWalletOwnershipProof(
        msg.amount_to + lock_fee, fundsProofCommitment(msg), held=held, only=only
    )
    num_outputs: int = len(ci.getOwnershipProofOutpoints(proof))
    ensure(
        num_outputs <= MAX_FUNDS_PROOF_OUTPUTS,
        f"A funds proof can name at most {MAX_FUNDS_PROOF_OUTPUTS} outputs, this one needs {num_outputs}",
    )
    return proof


def fundsProofError(ci, msg) -> str | None:
    proof: bytes = getattr(msg, "funds_proof", b"")
    if len(proof) < 1:
        return "no funds proof"
    outpoints: list = ci.getOwnershipProofOutpoints(proof)
    if len(outpoints) > MAX_FUNDS_PROOF_OUTPUTS:
        return "funds proof names too many outputs"
    return ci.fundsProofError(
        proof, outpoints, msg.amount_to, fundsProofCommitment(msg)
    )


def splitInfoWithFullSplits(xmr_swap, dleag_len: int) -> str:
    """Moves dleag bytes from the bid into its split messages, filled to their limit,
    leaving the proof room in the bid without adding a split message."""
    init, split = xmr_swap.getMsgSplitInfo()
    num_splits: int = max(0, -(-(dleag_len - init) // split))
    return f"{max(0, dleag_len - num_splits * split)}:{split}"
