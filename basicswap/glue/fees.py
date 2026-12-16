# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import itertools
from collections.abc import Callable

from basicswap.chainparams import Coins, getCoinIdFromTicker
from basicswap.interface.base import CoinInterface
from basicswap.util.integer import encode_varint
from basicswap.glue.messages_npb import (
    MAX_CLIENT_NAME_BYTES,
    MAX_FEE_BPS,
    FeeLock,
    FeeOutput,
    FeeParty,
    FeeRule,
    FeeSpec,
)

PARTIES = {
    "app": (FeeParty.APP,),
    "provider": (FeeParty.PROVIDER,),
    "lock_builder": (FeeParty.APP, FeeParty.PROVIDER),
}
CONFIG_KEYS = ("small", "pairs")
RULE_KEYS = ("pair", "priority", "payer", "fees", "small", "clients", "enabled")
FEE_KEYS = (
    "charge_on",
    "charge_tx",
    "bps",
    "desc",
    "address",
    "view_key",
    "payer",
    "clients",
    "enabled",
)
SMALL_KEYS = ("collapse", "raise_max_bps")
CHARGE_TXS = {
    "lock_a": FeeLock.LOCK_A,
    "lock_b": FeeLock.LOCK_B,
    "lock_a_spend": FeeLock.LOCK_A_SPEND,
    "lock_b_spend": FeeLock.LOCK_B_SPEND,
}
TX_LOCK = {
    FeeLock.LOCK_A: FeeLock.LOCK_A,
    FeeLock.LOCK_B: FeeLock.LOCK_B,
    FeeLock.LOCK_A_SPEND: FeeLock.LOCK_A,
    FeeLock.LOCK_B_SPEND: FeeLock.LOCK_B,
}
TX_PAYER_LOCK = {
    FeeLock.LOCK_A: FeeLock.LOCK_A,
    FeeLock.LOCK_B: FeeLock.LOCK_B,
    FeeLock.LOCK_A_SPEND: FeeLock.LOCK_B,
    FeeLock.LOCK_B_SPEND: FeeLock.LOCK_A,
}
ANY_COIN = "*"
MAX_RAISE_BPS = 500
MAX_PRIORITY = 1000000


class FeeConfigError(ValueError):
    pass


class FeeRefused(Exception):
    pass


def _unknownKeys(entry: dict, keys, where: str) -> None:
    unknown = sorted(set(entry) - set(keys))
    if unknown:
        raise FeeConfigError(f"{where}: unknown keys {unknown}")


def blockEnabled(block, where: str) -> bool:
    """A block with enabled false is skipped unchecked, so it may hold
    placeholders or a coin this server doesn't run."""
    if not isinstance(block, dict):
        raise FeeConfigError(f"{where} must be an object")
    enabled = block.get("enabled", True)
    if not isinstance(enabled, bool):
        raise FeeConfigError(f"{where}: enabled must be true or false")
    return enabled


def _parties(names, where: str) -> tuple:
    if not isinstance(names, list) or len(names) < 1:
        raise FeeConfigError(f"{where}: payer must be a list of parties")
    parties = []
    for name in names:
        if name not in PARTIES:
            raise FeeConfigError(f"{where}: unknown party {name}")
        parties += [p for p in PARTIES[name] if p not in parties]
    return tuple(parties)


def _clients(names, where: str) -> tuple:
    if not isinstance(names, list) or len(names) < 1:
        raise FeeConfigError(f"{where}: clients must be a list of client names")
    for name in names:
        if (
            not isinstance(name, str)
            or name == ""
            or len(name.encode("utf-8")) > MAX_CLIENT_NAME_BYTES
        ):
            raise FeeConfigError(
                f"{where}: a client name must be 1 to {MAX_CLIENT_NAME_BYTES} bytes"
            )
    return tuple(sorted(set(names)))


def _small(small, where: str, default: dict) -> dict:
    if not isinstance(small, dict):
        raise FeeConfigError(f"{where} must be an object")
    _unknownKeys(small, SMALL_KEYS, where)
    out = dict(default, **small)
    if not 0 <= int(out.get("raise_max_bps", 0)) <= MAX_RAISE_BPS:
        raise FeeConfigError(
            f"{where}: raise_max_bps must be between 0 and {MAX_RAISE_BPS}"
        )
    return out


def parseFeeRules(
    config,
    ci: Callable[[int], CoinInterface],
    small_default: dict | None = None,
) -> list:
    """The swap_fees config as wire rules; anything it can't honour is refused.

    Its small settings are the default a pair's own override key by key, over
    small_default.  ci(coin) is the coin's interface: checkFeeDest refuses an
    address or view key its fees can't use, and feeOutputsNeedViewKey says
    whether its fee outputs show only to the address's view key.
    """
    if not isinstance(config, dict):
        raise FeeConfigError(
            'swap_fees must be an object: {"small": {...}, "pairs": [...]}'
        )
    _unknownKeys(config, CONFIG_KEYS, "swap_fees")
    default = _small(config.get("small", {}), "swap_fees.small", small_default or {})
    entries = config.get("pairs", [])
    if not isinstance(entries, list):
        raise FeeConfigError("swap_fees.pairs must be a list")
    rules = []
    pairs = set()
    for n, entry in enumerate(entries):
        where = f"swap_fees.pairs[{n}]"
        if not blockEnabled(entry, where):
            continue
        _unknownKeys(entry, RULE_KEYS, where)
        pair = entry.get("pair")
        if not isinstance(pair, list) or len(pair) != 2:
            raise FeeConfigError(f"{where}: pair must name two coins")
        try:
            coins = tuple(
                0 if c == ANY_COIN else int(getCoinIdFromTicker(c.upper()))
                for c in pair
            )
        except Exception as e:
            raise FeeConfigError(f"{where}: unknown coin in {pair}: {e}")
        if coins[0] == coins[1] and coins[0] != 0:
            raise FeeConfigError(f"{where}: a pair needs two different coins")
        rule_clients = _clients(entry["clients"], where) if "clients" in entry else ()
        if (tuple(sorted(coins)), rule_clients) in pairs:
            raise FeeConfigError(f"{where}: pair {pair} is configured twice")
        pairs.add((tuple(sorted(coins)), rule_clients))
        priority = entry.get("priority")
        if type(priority) is not int or not 0 <= priority <= MAX_PRIORITY:
            raise FeeConfigError(
                f"{where}: priority must be an integer between 0 and {MAX_PRIORITY}"
            )
        payer = _parties(entry.get("payer"), where)

        small = _small(entry.get("small", {}), f"{where}.small", default)
        raise_max_bps = int(small.get("raise_max_bps", 0))

        fees = []
        for i, fee in enumerate(entry.get("fees", [])):
            fee_where = f"{where}.fees[{i}]"
            if not blockEnabled(fee, fee_where):
                continue
            _unknownKeys(fee, FEE_KEYS, fee_where)
            charge_on = fee.get("charge_on")
            try:
                coin = int(getCoinIdFromTicker(str(charge_on).upper()))
            except Exception:
                raise FeeConfigError(f"{fee_where}: unknown charge_on {charge_on}")
            if coin not in coins:
                raise FeeConfigError(f"{fee_where}: {charge_on} is not in {pair}")
            charge_tx = fee.get("charge_tx")
            tx = 0
            if charge_tx is not None:
                if not isinstance(charge_tx, str) or charge_tx not in CHARGE_TXS:
                    raise FeeConfigError(
                        f"{fee_where}: charge_tx must be one of {sorted(CHARGE_TXS)}"
                    )
                tx = CHARGE_TXS[charge_tx]
                if tx == FeeLock.LOCK_B_SPEND and ci(coin).feeOutputsNeedViewKey():
                    raise FeeConfigError(
                        f"{fee_where}: a fee on {charge_tx} can't be checked on {charge_on}"
                    )
            bps = int(fee.get("bps", 0))
            if not 1 <= bps <= MAX_FEE_BPS:
                raise FeeConfigError(f"{fee_where}: bps must be between 1 and 10000")
            address = fee.get("address")
            if not isinstance(address, str) or address == "":
                raise FeeConfigError(
                    f"{fee_where}: address must be a {charge_on} address"
                )
            view_key = fee.get("view_key", "")
            if not isinstance(view_key, str):
                raise FeeConfigError(f"{fee_where}: view_key must be a string")
            try:
                ci(coin).checkFeeDest(address, view_key)
            except Exception as e:
                raise FeeConfigError(f"{fee_where}: bad {charge_on} address: {e}")
            fee_payer = _parties(fee["payer"], fee_where) if "payer" in fee else ()
            fee_clients = (
                _clients(fee["clients"], fee_where) if "clients" in fee else ()
            )
            fees.append(
                FeeSpec(
                    coin,
                    bps,
                    str(fee.get("desc", "")),
                    fee_payer,
                    address,
                    view_key,
                    fee_clients,
                    tx,
                )
            )
        rules.append(
            FeeRule(
                coins[0],
                coins[1],
                payer,
                bool(small.get("collapse", False)),
                raise_max_bps,
                tuple(fees),
                priority,
                rule_clients,
            )
        )
    for client in clientNames(rules):
        client_rules = rulesForClient(rules, client)
        named = [
            rule.coin_a or rule.coin_b
            for rule in client_rules
            if 0 in (rule.coin_a, rule.coin_b)
        ]
        for coin_x, coin_y in itertools.combinations(sorted(set(named) - {0}), 2):
            for group in _matchGroups(client_rules, coin_x, coin_y):
                if len({(rule.collapse, rule.raise_max_bps) for rule in group}) > 1:
                    pair = "/".join(Coins(coin).name for coin in (coin_x, coin_y))
                    raise FeeConfigError(
                        f"swap_fees: the entries applying together to {pair} need the"
                        " same small settings" + (f" for {client}" if client else "")
                    )
    return rules


def rulesForClient(rules, client: str) -> list:
    """The rules a client's swaps follow.  An entry or a fee naming clients applies
    to those only, and an entry left without fees is dropped: only one configured
    with none is free."""
    out = []
    for rule in rules:
        if rule.clients and client not in rule.clients:
            continue
        fees = tuple(f for f in rule.fees if not f.clients or client in f.clients)
        if len(rule.fees) > 0 and len(fees) < 1:
            continue
        out.append(rule._replace(fees=fees))
    return out


def clientNames(rules) -> list:
    """The client names the rules tell apart, then "" for every other client."""
    names = {name for rule in rules for name in rule.clients}
    names |= {name for rule in rules for fee in rule.fees for name in fee.clients}
    return sorted(names) + [""]


def matchFeeRules(rules, coin_x: int, coin_y: int) -> list:
    """The rules a swap of these coins follows, best first, as the module's
    matchFeeRules works them out.

    The entries matching the pair are grouped by priority, then specificity (an
    exact pair, one wildcard, two).  Each group is one rule for the pair, its
    fees in packed order and its small settings the first entry's."""
    lo, hi = sorted((coin_x, coin_y))
    out = []
    for group in _matchGroups(rules, coin_x, coin_y):
        fees = tuple(
            fee._replace(payer=fee.payer or rule.payer)
            for rule in group
            for fee in rule.fees
        )
        out.append(group[0]._replace(coin_a=lo, coin_b=hi, payer=(), fees=fees))
    return out


def _matchGroups(rules, coin_x: int, coin_y: int) -> list:
    lo, hi = sorted((coin_x, coin_y))
    groups: dict = {}
    for rule in sorted(rules, key=_packedOrder):
        a, b = sorted((rule.coin_a, rule.coin_b))
        if (a, b) == (lo, hi) or (a == 0 and b in (0, lo, hi)):
            rank = rule.priority, -(rule.coin_a, rule.coin_b).count(0)
            groups.setdefault(rank, []).append(rule)
    return [groups[rank] for rank in sorted(groups, reverse=True)]


def _packedOrder(rule: FeeRule) -> bytes:
    # A packed rule starts with its pair, and two pairs differ there
    a, b = sorted((rule.coin_a, rule.coin_b))
    return encode_varint(a) + encode_varint(b)


def rulesForCoins(rules, coins) -> list:
    """What an app or provider with these coins can use: a rule whose named coins
    it has, a wildcard needing one more."""
    coins = set(coins)
    out = []
    for rule in rules:
        named = [c for c in (rule.coin_a, rule.coin_b) if c != 0]
        if any(c not in coins for c in named) or len(coins - set(named)) < 2 - len(
            named
        ):
            continue
        out.append(rule)
    return out


def feeValue(value: int, bps: int) -> int:
    return value * bps // 10000


def resolveFees(
    rules: list,
    coin_from: int,
    coin_to: int,
    amount_from: int,
    amount_to: int,
    builders: dict,
    dust: Callable[[int, str], int],
    provider_pays: bool = False,
    turn: int = 0,
    builds_lock_a_spend: bool = False,
) -> list:
    """The fee outputs of a swap: lock tx a and its spend in coin_from, lock tx b
    and its spend in coin_to.

    rules are matchFeeRules', best first.  A fee is paid in the tx it names, or
    without one the lock in its coin, and only where that tx is in its coin; its
    payer is the party the tx is paid by, a lock's builder or a spend's
    recipient: builders maps each lock to FeeParty.APP or FeeParty.PROVIDER, or
    None for the glue and network offerers, which never pay.  A lock A spend
    carries fees only if builds_lock_a_spend, the glue or a provider building
    it; a fee on it is priced on lock tx a's value, one on the lock B spend on
    lock tx b's.  The first rule with no
    fees, or with a fee someone pays, applies; a rule whose fees nobody pays
    falls through to the next.  turn picks a collapsed output's recipient.
    Raises FeeRefused when a tx's fees would be dust and the rule can't lift
    them.
    """
    coins = {FeeLock.LOCK_A: coin_from, FeeLock.LOCK_B: coin_to}
    values = {
        FeeLock.LOCK_A: amount_from,
        FeeLock.LOCK_B: amount_to,
        FeeLock.LOCK_A_SPEND: amount_from,
        FeeLock.LOCK_B_SPEND: amount_to,
    }
    for rule in rules:
        if len(rule.fees) < 1:
            return []
        per_tx: dict = {}
        for fee in rule.fees:
            tx = fee.tx or (FeeLock.LOCK_A if fee.coin == coin_from else FeeLock.LOCK_B)
            if coins[TX_LOCK[tx]] != fee.coin:
                continue
            if tx == FeeLock.LOCK_A_SPEND and not builds_lock_a_spend:
                continue
            payer = builders.get(TX_PAYER_LOCK[tx])
            if payer in fee.payer and (payer == FeeParty.APP or provider_pays):
                per_tx.setdefault(tx, []).append(fee)
        if len(per_tx) < 1:
            continue
        outputs = []
        for tx in FeeLock:
            if tx not in per_tx:
                continue
            if tx not in values:
                raise FeeRefused(f"fees on tx {int(tx)} aren't supported yet")
            outputs += _lockOutputs(
                rule,
                tx,
                coins[TX_LOCK[tx]],
                values[tx],
                per_tx[tx],
                builders[TX_PAYER_LOCK[tx]],
                dust,
                turn,
            )
        return outputs
    return []


def _lockOutputs(rule, lock, coin, value, fees, payer, dust, turn) -> list:
    bps = [fee.bps for fee in fees]
    addresses = [fee.address for fee in fees]
    descs = [fee.desc for fee in fees]
    limits = [dust(coin, address) for address in addresses]

    def anyDust():
        return any(feeValue(value, b) < d for b, d in zip(bps, limits))

    if anyDust() and rule.collapse and len(fees) > 1:
        k = turn % len(fees)
        bps, addresses, descs, limits = (
            [sum(bps)],
            [addresses[k]],
            [descs[k]],
            [limits[k]],
        )
    if anyDust():
        if rule.raise_max_bps < 1:
            raise FeeRefused(f"fees in lock {int(lock)} would be dust")
        bps = [max(b, -(-d * 10000 // value)) for b, d in zip(bps, limits)]
        if sum(bps) > rule.raise_max_bps:
            raise FeeRefused(f"fees in lock {int(lock)} need more than raise_max_bps")
    return [
        FeeOutput(payer, lock, coin, a, feeValue(value, b), desc)
        for b, a, desc in zip(bps, addresses, descs)
    ]
