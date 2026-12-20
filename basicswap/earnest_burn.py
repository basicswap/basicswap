# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Earnest burns: PART a bidder burns, bound to the bid, before the offerer sends lock A."""

import hashlib

from basicswap.basicswap_util import AutomationOverrideOptions
from basicswap.chainparams import Coins
from basicswap.oracles import priceCoin
from basicswap.util import ensure, zeroIfNone

EARNEST_BURN_TAG = b"bsx_earnest_burn"
DEFAULT_MAX_MULTIPLE = 2.0
DEFAULT_PART_FLOOR_USD = 0.1
# Blocks searched again each pass, so a reorg that moves the burn is seen
RESCAN_DEPTH = 3


class BurnTooSmall(ValueError):
    pass


def burnHash(bid_id: bytes, kbvf: bytes) -> bytes:
    """Hashing in kbvf, which only the bid's two parties hold, keeps the bid id off the chain."""
    ensure(len(bid_id) == 28, "Bad bid_id length")
    ensure(len(kbvf) == 32, "Bad kbvf length")
    return hashlib.sha256(EARNEST_BURN_TAG + kbvf + bid_id).digest()


def isWaived(identity) -> bool:
    if identity is None:
        return False
    if identity.automation_override == AutomationOverrideOptions.ALWAYS_ACCEPT:
        return True
    return zeroIfNone(identity.num_sent_bids_successful) > zeroIfNone(
        identity.num_sent_bids_failed
    )


def lockFees(ci_a, fee_rate: int) -> int:
    """What the offerer pays if the bidder stops after lock A: lock, pre-refund and refund txs."""
    return sum(
        ci_a.feeForVSize(fee_rate, vsize)
        for vsize in (
            ci_a.est_lock_tx_vsize(),
            ci_a.xmr_swap_a_lock_refund_tx_vsize(),
            ci_a.xmr_swap_a_lock_spend_tx_vsize(),
        )
    )


def maxBurn(swap_client, ci_a, fee_rate: int) -> int:
    multiple = float(
        swap_client.settings.get("earnest_burn_max_multiple", DEFAULT_MAX_MULTIPLE)
    )
    fees: int = lockFees(ci_a, fee_rate)
    coin_a: int = priceCoin(ci_a.coin_type())
    if coin_a == int(Coins.PART):
        return int(fees * multiple)

    floor = float(
        swap_client.settings.get("earnest_burn_part_floor_usd", DEFAULT_PART_FLOOR_USD)
    )
    ensure(floor > 0, "earnest_burn_part_floor_usd must be above 0")
    prices: dict = swap_client.lookupFiatRates(
        [coin_a, int(Coins.PART)], refresh=swap_client._price_fetch_running
    )
    if coin_a not in prices:
        raise ValueError(
            f"No recent {ci_a.ticker()} price to check the offer's earnest burn against"
        )
    part_price: float = max(float(prices.get(int(Coins.PART), 0.0)), floor)
    fees_usd: float = fees / ci_a.COIN() * float(prices[coin_a])
    ci_part = swap_client.ci(Coins.PART)
    return int(fees_usd / part_price * multiple * ci_part.COIN())


def checkBurnAmount(swap_client, offer, ci_a, fee_rate: int) -> None:
    ci_part = swap_client.ci(Coins.PART)
    max_burn: int = maxBurn(swap_client, ci_a, fee_rate)
    if offer.earnest_burn_amount > max_burn:
        raise ValueError(
            f"The offer's earnest burn of {ci_part.format_amount(offer.earnest_burn_amount)} PART"
            f" is more than the {ci_part.format_amount(max_burn)} PART allowed for its"
            f" {ci_a.ticker()} lock tx fees"
        )
