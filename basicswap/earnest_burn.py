# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""Earnest burns: PART a bidder burns, bound to the bid, before the offerer sends lock A."""

import hashlib

from basicswap.basicswap_util import AutomationOverrideOptions, BidStates
from basicswap.chainparams import Coins, chainparams
from basicswap.oracles import priceCoin
from basicswap.util import ensure, zeroIfNone

EARNEST_BURN_TAG = b"bsx_earnest_burn"
DEFAULT_MAX_MULTIPLE = 2.0
DEFAULT_PART_FLOOR_USD = 0.1
# Bids' worth of completed swaps one failed swap cancels
FAILED_SWAP_WEIGHT = 3
# An unpaid earnest burn's weight, in place of FAILED_SWAP_WEIGHT
UNPAID_BURN_WEIGHT = 1
# Completed swaps worth less than a bid / VALUE_WINDOW don't count toward it
VALUE_WINDOW = 10
# Blocks searched again each pass, so a reorg that moves the burn is seen
RESCAN_DEPTH = 3
REPUTATION_CAP = 10
# A bidder's reputation per USD decade of swap value, kept when its bids are pruned
REPUTATION_COLUMNS = (
    "reputation_usd_under_10",
    "reputation_usd_under_100",
    "reputation_usd_under_1k",
    "reputation_usd_under_10k",
    "reputation_usd_under_100k",
    "reputation_usd_over_100k",
)


class BurnTooSmall(ValueError):
    pass


def burnHash(bid_id: bytes, kbvf: bytes) -> bytes:
    """Hashing in kbvf, which only the bid's two parties hold, keeps the bid id off the chain."""
    ensure(len(bid_id) == 28, "Bad bid_id length")
    ensure(len(kbvf) == 32, "Bad kbvf length")
    return hashlib.sha256(EARNEST_BURN_TAG + kbvf + bid_id).digest()


def usdValue(prices: dict, coin_type: int, amount: int) -> float | None:
    price_coin: int = priceCoin(coin_type)
    if price_coin not in prices:
        return None
    exp: int = chainparams[Coins(price_coin)]["decimal_places"]
    return amount / (10**exp) * float(prices[price_coin])


def failureWeight(state) -> int:
    if state == BidStates.XMR_SWAP_FAILED_EARNEST_BURN_UNPAID:
        return UNPAID_BURN_WEIGHT
    return FAILED_SWAP_WEIGHT


def coversBid(prices: dict, history: list, bid_usd: float) -> bool:
    """Whether completed swaps worth at least bid_usd / VALUE_WINDOW add up to bid_usd,
    plus failureWeight x bid_usd for each failed swap.

    history: (coin, amount, state) of each finished swap."""
    total: float = 0.0
    failed_weight: int = 0
    for coin_type, amount, state in history:
        if state != BidStates.SWAP_COMPLETED:
            failed_weight += failureWeight(state)
            continue
        value = usdValue(prices, coin_type, amount)
        if value is not None and value * VALUE_WINDOW >= bid_usd:
            total += value
    return total >= bid_usd * (1 + failed_weight)


def usdDecade(value: float) -> int:
    decade: int = 0
    while decade < len(REPUTATION_COLUMNS) - 1 and value >= 10 ** (decade + 1):
        decade += 1
    return decade


def swapUsdValue(swap_client, offer, bid) -> float | None:
    coin: int = swap_client.bidAmountCoin(
        offer.swap_type, offer.coin_from, offer.coin_to
    )
    prices: dict = swap_client.lookupFiatRates([priceCoin(coin)], refresh=False)
    return usdValue(prices, coin, bid.amount)


def updateReputation(
    identity, value: float, completed: bool, failed_weight: int = FAILED_SWAP_WEIGHT
) -> None:
    column: str = REPUTATION_COLUMNS[usdDecade(value)]
    reputation: int = zeroIfNone(getattr(identity, column))
    if completed:
        reputation = min(reputation + 1, REPUTATION_CAP)
    else:
        reputation = max(reputation - failed_weight, -REPUTATION_CAP)
    setattr(identity, column, reputation)


def reputationCovers(identity, bid_usd: float) -> bool:
    if identity is None:
        return False
    return (
        sum(
            zeroIfNone(getattr(identity, column))
            for column in REPUTATION_COLUMNS[usdDecade(bid_usd) :]
        )
        > 0
    )


def isWaived(swap_client, identity, bid, offer, cursor) -> bool:
    if (
        identity is not None
        and identity.automation_override == AutomationOverrideOptions.ALWAYS_ACCEPT
    ):
        return True
    history: list = swap_client.getBidderSwapHistory(bid.bid_addr, cursor)
    coins = {priceCoin(offer.coin_from)} | {priceCoin(row[0]) for row in history}
    prices: dict = swap_client.lookupFiatRates(
        sorted(coins), refresh=swap_client._price_fetch_running
    )
    bid_usd = usdValue(prices, offer.coin_from, bid.amount)
    if bid_usd is None or bid_usd <= 0:
        return False
    return coversBid(prices, history, bid_usd) or reputationCovers(identity, bid_usd)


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
