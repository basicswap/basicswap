# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import sys

from basicswap.basicswap_util import (
    BidStates,
    SwapTypes,
    TxLockTypes,
    TxStates,
    failed_swap_states,
    firstStateTimes,
)
from basicswap.chainparams import Coins, Fiat, chainparams
from basicswap.db import EvmXmrSwap
from basicswap.oracles import priceCoin
from basicswap.protocols.atomic_swap_1 import extractScriptLockValue
from basicswap.util import zeroIfNone

# Completed swaps one failed swap cancels
FAILED_SWAP_WEIGHT = 3
REPUTATION_CAP = 10
# An address's reputation per USD decade of swap value, kept when its bids are pruned
REPUTATION_COLUMNS = (
    "reputation_usd_under_10",
    "reputation_usd_under_100",
    "reputation_usd_under_1k",
    "reputation_usd_under_10k",
    "reputation_usd_under_100k",
    "reputation_usd_over_100k",
)
# The mean value in USD cents of the last completed swaps each counter holds
COMPLETED_COLUMNS = (
    "completed_usd_e2_under_10",
    "completed_usd_e2_under_100",
    "completed_usd_e2_under_1k",
    "completed_usd_e2_under_10k",
    "completed_usd_e2_under_100k",
    "completed_usd_e2_over_100k",
)
# The swap values shown on the identity page, the least of each decade
REPUTATION_VALUES = (
    ("$1", 1),
    ("$10", 10),
    ("$100", 100),
    ("$1k", 1_000),
    ("$10k", 10_000),
    ("$100k", 100_000),
)


def usdValue(prices: dict, coin_type: int, amount: int) -> float | None:
    price_coin: int = priceCoin(coin_type)
    if price_coin not in prices:
        return None
    exp: int = chainparams[Coins(price_coin)]["decimal_places"]
    return amount / (10**exp) * float(prices[price_coin])


def usdDecade(value: float) -> int:
    decade: int = 0
    while decade < len(REPUTATION_COLUMNS) - 1 and value >= 10 ** (decade + 1):
        decade += 1
    return decade


def lastPrice(cursor, coin: int) -> str | None:
    # However old, it tells the decade
    row = cursor.execute(
        "SELECT rate FROM coinrates WHERE currency_from = :coin AND currency_to = :usd"
        " ORDER BY last_updated DESC LIMIT 1",
        {"coin": priceCoin(coin), "usd": int(Fiat.USD)},
    ).fetchone()
    return None if row is None else row[0]


def swapUsdValue(swap_client, offer, bid, cursor) -> float | None:
    """By the coin of bid.amount, or the other one where that never had a price."""
    coin: int = swap_client.bidAmountCoin(
        offer.swap_type, offer.coin_from, offer.coin_to
    )
    other: int = offer.coin_to if coin == offer.coin_from else offer.coin_from
    for coin, amount in ((coin, bid.amount), (other, bid.amount_to)):
        price = lastPrice(cursor, coin)
        if price is not None and amount is not None:
            return usdValue({priceCoin(coin): price}, coin, amount)
    return None


def timelockLeft(ci, lock_type: int, lock_value: int, lock_tx, at: int) -> int | None:
    """Seconds from at until lock_tx can be refunded, None if that isn't known."""
    if lock_type in (TxLockTypes.SEQUENCE_LOCK_BLOCKS, TxLockTypes.ABS_LOCK_BLOCKS):
        # Regtest only, with no time to compare
        return sys.maxsize
    if lock_tx is None:
        return None
    if lock_type == TxLockTypes.ABS_LOCK_TIME:
        return extractScriptLockValue(lock_tx.script) - at
    return ci.csvLockRemaining(
        lock_type,
        ci.getExpectedSequence(lock_type, lock_value),
        lock_tx.block_height,
        lock_tx.block_time,
        chain_mtp=at,
    )


def couldGoOn(
    swap_client, offer, bid, ci_a, ci_b, at: int, releasing: bool, cursor
) -> bool:
    """Whether the timelocks left as much time as a node asks for at that time, to send lock B
    or, when releasing, to release."""
    release_margin: int = swap_client._sc_lock_release_min_margin
    if offer.swap_type == SwapTypes.EVM_XMR_SWAP:
        evm_swap = swap_client.queryOne(EvmXmrSwap, cursor, {"bid_id": bid.bid_id})
        left = None if evm_swap is None else evm_swap.timeout1 - at
        margin: int = release_margin
        if not releasing:
            margin += swap_client.getBLockMinMargin(ci_b)
    elif offer.swap_type == SwapTypes.SELLER_FIRST:
        # The participate txn's refund has a timelock of its own, half the offer's
        half: int = offer.lock_value // 2
        margin: int = swap_client.getConfirmAllowance(ci_b)
        if releasing:
            left = timelockLeft(ci_b, offer.lock_type, half, bid.participate_tx, at)
        else:
            left = timelockLeft(
                ci_a, offer.lock_type, offer.lock_value, bid.initiate_tx, at
            )
            margin += half + swap_client.getConfirmAllowance(ci_a)
    else:
        left = timelockLeft(
            ci_a, offer.lock_type, offer.lock_value, bid.xmr_a_lock_tx, at
        )
        margin: int = (
            release_margin if releasing else swap_client.getBLockMinMargin(ci_b)
        )
    return left is not None and left >= margin


def brokenOffBy(swap_client, offer, bid, cursor) -> str | None:
    """The address that broke off a failed swap: the follower if it never locked its coin or
    never redeemed once it could, the leader if it never released a lock confirmed in time.
    None if nothing was locked, the leader was paid anyway, or a slow chain left too little
    time to go on."""
    coins: tuple = (Coins(offer.coin_from), Coins(offer.coin_to))
    leader, follower = offer.addr_from, bid.bid_addr
    if offer.swap_type != SwapTypes.SELLER_FIRST and swap_client.is_coin_from_b_lock(
        *coins
    ):
        leader, follower = follower, leader
        coins = coins[::-1]

    times: dict = firstStateTimes(bid.states)
    a_locked = times.get(
        BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED, times.get(BidStates.SWAP_INITIATED)
    )
    if a_locked is None or bid.getPTxState() == TxStates.TX_REDEEMED:
        return None
    if BidStates.XMR_SWAP_LOCK_RELEASED in times:
        return follower

    b_locked = times.get(
        BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED, times.get(BidStates.SWAP_PARTICIPATING)
    )
    if b_locked is None and bid.xmr_b_lock_tx is not None:
        return None
    ci_a, ci_b = (swap_client.ci(coin) for coin in coins)
    releasing: bool = b_locked is not None
    if not couldGoOn(
        swap_client,
        offer,
        bid,
        ci_a,
        ci_b,
        b_locked if releasing else a_locked,
        releasing,
        cursor,
    ):
        return None
    return leader if releasing else follower


def scoredSides(swap_client, offer, bid, cursor) -> dict[str, bool]:
    """The addresses a finished swap scores, and whether they completed it."""
    refunded: bool = TxStates.TX_REFUNDED in (bid.getITxState(), bid.getPTxState())
    if bid.state == BidStates.SWAP_COMPLETED and not refunded:
        return {offer.addr_from: True, bid.bid_addr: True}
    if bid.state == BidStates.SWAP_COMPLETED or bid.state in failed_swap_states:
        address = brokenOffBy(swap_client, offer, bid, cursor)
        if address is not None:
            return {address: False}
    return {}


def updateReputation(
    identity, value: float, completed: bool, failed_weight: int = FAILED_SWAP_WEIGHT
) -> None:
    decade: int = usdDecade(value)
    column: str = REPUTATION_COLUMNS[decade]
    reputation: int = zeroIfNone(getattr(identity, column))
    if completed:
        # Over as many swaps as the counter can hold, so an old size fades out
        held: int = max(0, min(reputation, REPUTATION_CAP - 1))
        mean: int = zeroIfNone(getattr(identity, COMPLETED_COLUMNS[decade]))
        setattr(
            identity,
            COMPLETED_COLUMNS[decade],
            (mean * held + round(value * 100)) // (held + 1),
        )
        reputation = min(reputation + 1, REPUTATION_CAP)
    else:
        reputation = max(reputation - failed_weight, -REPUTATION_CAP)
    setattr(identity, column, reputation)


def reputationFor(identity, value: float) -> int:
    """The reputation for a swap of this USD value: completed swaps count by how much of it
    they were worth, larger ones in full, and failures count in full at every value."""
    wanted: int = max(round(value * 100), 1)
    total: int = 0
    for column, completed_column in zip(REPUTATION_COLUMNS, COMPLETED_COLUMNS):
        points: int = zeroIfNone(getattr(identity, column))
        mean: int = zeroIfNone(getattr(identity, completed_column))
        total += points * (min(mean, wanted) if points > 0 else wanted)
    return max(-REPUTATION_CAP, min(REPUTATION_CAP, total // wanted))


def reliability(score: int) -> int:
    """A score as it's shown: 0-100, 50 for an address with no record."""
    return (score + REPUTATION_CAP) * 5
