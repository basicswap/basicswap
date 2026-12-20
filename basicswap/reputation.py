# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

from basicswap.chainparams import Coins, chainparams
from basicswap.oracles import priceCoin
from basicswap.util import zeroIfNone

# Completed swaps one failed swap cancels
FAILED_SWAP_WEIGHT = 3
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
REPUTATION_LABELS = (
    "Under $10",
    "Under $100",
    "Under $1k",
    "Under $10k",
    "Under $100k",
    "Over $100k",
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
