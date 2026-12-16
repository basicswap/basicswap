# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import functools
import json
import os
import unittest

from basicswap.glue.fees import (
    FeeConfigError,
    FeeRefused,
    matchFeeRules,
    parseFeeRules,
    resolveFees,
    rulesForClient,
    rulesForCoins,
)
from basicswap.glue.messages_npb import (
    FeeLock,
    FeeOutput,
    FeeParty,
    FeeRule,
    FeeSpec,
    isViewKeyHex,
)
from basicswap.interface.btc.btc import BTCInterface
from basicswap.interface.firo.firo import FIROInterface
from basicswap.interface.ltc.ltc import LTCInterface
from basicswap.interface.part.part import PARTInterface
from tests.basicswap.util.common import REQUIRED_SETTINGS

PART, BTC, LTC, FIRO = 1, 2, 3, 13
APP, PROVIDER = FeeParty.APP, FeeParty.PROVIDER
PARTIES = {"app": APP, "provider": PROVIDER}
LOCKS = {"a": FeeLock.LOCK_A, "b": FeeLock.LOCK_B}
# nitro-bsx cpp/tests/fee_vectors.json is the same file, and the two must stay identical
VECTORS_FILE = os.path.join(os.path.dirname(__file__), "fixtures", "fee_vectors.json")

CONFIG = [
    {
        "pair": ["LTC", "*"],
        "priority": 0,
        "payer": ["lock_builder"],
        "fees": [
            {"charge_on": "LTC", "bps": 15, "desc": "first", "address": "ltc_first"},
            {"charge_on": "LTC", "bps": 15, "desc": "second", "address": "ltc_second"},
        ],
    },
    {
        "pair": ["BTC", "*"],
        "priority": 0,
        "payer": ["app"],
        "fees": [
            {"charge_on": "BTC", "bps": 15, "desc": "first", "address": "btc_first"},
            {"charge_on": "BTC", "bps": 15, "desc": "second", "address": "btc_second"},
        ],
    },
    {
        "pair": ["BTC", "PART"],
        "priority": 1,
        "payer": ["app"],
        "fees": [
            {
                "charge_on": "BTC",
                "bps": 15,
                "desc": "Platform fee",
                "address": "btc_platform",
            },
            {
                "charge_on": "BTC",
                "bps": 10,
                "desc": "Partner fee",
                "address": "btc_partner",
            },
            {
                "charge_on": "PART",
                "bps": 20,
                "desc": "Platform fee",
                "address": "part_platform",
                "payer": ["lock_builder"],
            },
        ],
        "small": {"collapse": True, "raise_max_bps": 100},
    },
]


class FakeCI:
    """A coin interface as parseFeeRules asks it: an address starting "bad" is refused."""

    def __init__(self, needs_view_key: bool = False):
        self.needs_view_key = needs_view_key

    def feeOutputsNeedViewKey(self) -> bool:
        return self.needs_view_key

    def checkFeeDest(self, address: str, view_key: str) -> bytes:
        if address.startswith("bad"):
            raise ValueError("invalid")
        if self.needs_view_key:
            if not isViewKeyHex(view_key):
                raise ValueError("not a view key")
        elif view_key != "":
            raise ValueError("takes no view_key")
        return address.encode()


def fakeCi(view_key_coins=()):
    return lambda coin: FakeCI(coin in view_key_coins)


def parse(entries):
    return parseFeeRules({"pairs": entries}, fakeCi())


@functools.cache
def loadVectors() -> dict:
    with open(VECTORS_FILE) as fp:
        return json.load(fp)


def feeVector(section: str, name: str) -> dict:
    (vector,) = [v for v in loadVectors()[section] if v["name"] == name]
    return vector


def vectorRules(vector: dict) -> list:
    rules = []
    for name in vector["rules"]:
        entry = dict(loadVectors()["rules"][name], **vector.get("small", {}))
        fees = tuple(
            FeeSpec(
                coin=fee["coin"],
                bps=fee["bps"],
                desc=fee["desc"],
                payer=tuple(PARTIES[p] for p in fee["payer"]),
                address=fee["address"],
            )
            for fee in entry["fees"]
        )
        rules.append(
            FeeRule(
                coin_a=entry["coin_a"],
                coin_b=entry["coin_b"],
                payer=tuple(PARTIES[p] for p in entry["payer"]),
                collapse=entry["collapse"],
                raise_max_bps=entry["raise_max_bps"],
                fees=fees,
                priority=entry["priority"],
            )
        )
    return rules


def vectorOutputs(vector: dict) -> list:
    return [
        FeeOutput(
            PARTIES[o["payer"]],
            LOCKS[o["lock"]],
            o["coin"],
            o["address"],
            o["amount"],
            o["desc"],
        )
        for o in vector["outputs"]
    ]


def vectorGroup(rule: FeeRule) -> dict:
    names = {party: name for name, party in PARTIES.items()}
    return {
        "priority": rule.priority,
        "coin_a": rule.coin_a,
        "coin_b": rule.coin_b,
        "collapse": rule.collapse,
        "raise_max_bps": rule.raise_max_bps,
        "fees": [
            {
                "coin": fee.coin,
                "bps": fee.bps,
                "desc": fee.desc,
                "payer": [names[p] for p in fee.payer],
                "address": fee.address,
            }
            for fee in rule.fees
        ],
    }


def regtestInterfaces() -> dict:
    settings = {"rpcport": 0, "rpcauth": "none"}
    settings.update(REQUIRED_SETTINGS)
    return {
        coin: cls(dict(settings), "regtest")
        for coin, cls in (
            (PART, PARTInterface),
            (BTC, BTCInterface),
            (LTC, LTCInterface),
            (FIRO, FIROInterface),
        )
    }


class Test(unittest.TestCase):
    def setUp(self):
        self.rules = parse(CONFIG)

    def test_config_parses_and_refuses(self):
        self.assertEqual(len(self.rules), 3)
        wildcard = self.rules[0]
        self.assertEqual((wildcard.coin_a, wildcard.coin_b), (LTC, 0))
        self.assertEqual(wildcard.payer, (APP, PROVIDER))
        self.assertEqual(wildcard.fees[0], FeeSpec(LTC, 15, "first", (), "ltc_first"))
        self.assertTrue(self.rules[2].collapse)
        self.assertEqual(self.rules[2].raise_max_bps, 100)
        self.assertEqual(self.rules[2].fees[2].payer, (APP, PROVIDER))

        def refused(change):
            entry = {
                "pair": ["LTC", "BTC"],
                "priority": 0,
                "payer": ["app"],
                "fees": [{"charge_on": "LTC", "bps": 15, "address": "ltc"}],
            }
            change(entry)
            with self.assertRaises(FeeConfigError):
                parse([entry])

        refused(lambda e: e.pop("priority"))
        refused(lambda e: e.update(priority=-1))
        refused(lambda e: e.update(priority=1000001))
        refused(lambda e: e.update(priority="1"))
        refused(lambda e: e.update(free={}))
        refused(lambda e: e.update(small={"free": {}}))
        refused(lambda e: e.update(payer=["glue"]))
        refused(lambda e: e.update(payer=["app_any_lock"]))
        refused(lambda e: e.update(payer=[]))
        refused(lambda e: e.update(pair=["LTC", "NOTACOIN"]))
        refused(lambda e: e.update(pair=["LTC", "LTC"]))
        refused(lambda e: e.update(pair=["*", "*"]))
        refused(lambda e: e.update(small={"raise_max_bps": 501}))
        for charge_on in ("PART", "*", "lock_a", "lock_b"):
            refused(lambda e: e["fees"][0].update(charge_on=charge_on))
        refused(lambda e: e["fees"][0].update(bps=0))
        refused(lambda e: e["fees"][0].update(bps=10001))
        refused(lambda e: e["fees"][0].update(address="bad"))
        refused(lambda e: e["fees"][0].update(address=""))
        refused(lambda e: e["fees"][0].update(address={"LTC": "ltc"}))
        refused(lambda e: e["fees"][0].pop("address"))
        refused(lambda e: e["fees"][0].update(payer=["nobody"]))
        refused(lambda e: e["fees"][0].update(rate=1))
        refused(lambda e: e["fees"][0].update(view_key="ab" * 32))
        for charge_tx in (
            "lock_c",
            "LTC",
            1,
            ["lock_a"],
        ):
            refused(lambda e: e["fees"][0].update(charge_tx=charge_tx))
        with self.assertRaises(FeeConfigError):
            parse(CONFIG + [dict(CONFIG[2], pair=["PART", "BTC"])])

        def keyed(view_key):
            fee = {"charge_on": "LTC", "bps": 15, "address": "ltc"}
            if view_key is not None:
                fee["view_key"] = view_key
            entry = {"pair": ["LTC", "BTC"], "priority": 0, "payer": ["app"]}
            return parseFeeRules(
                {"pairs": [dict(entry, fees=[fee])]},
                fakeCi((LTC,)),
            )

        for view_key in (None, "", "ab" * 31, "zz" * 32, 1):
            with self.assertRaises(FeeConfigError):
                keyed(view_key)
        self.assertEqual(keyed("Ab" * 32)[0].fees[0].view_key, "Ab" * 32)
        self.assertEqual(self.rules[0].fees[0].view_key, "")

    def test_disabled_blocks_are_skipped(self):
        fee = {"charge_on": "LTC", "bps": 15, "address": "ltc"}
        entry = {
            "pair": ["LTC", "BTC"],
            "priority": 0,
            "payer": ["app"],
            "fees": [fee, {"enabled": False, "charge_on": "DOGE", "address": {}}],
        }
        placeholder = {"enabled": False, "pair": ["LTC", "DOGE"], "fees": "later"}
        (rule,) = parse([placeholder, entry, dict(entry, enabled=False)])
        self.assertEqual(len(rule.fees), 1)
        (rule,) = parse([dict(entry, fees=[dict(fee, enabled=False)])])
        self.assertEqual(rule.fees, ())
        for broken in (
            dict(entry, enabled="false"),
            dict(entry, enabled=None),
            dict(entry, enabeld=False),  # codespell:ignore enabeld
            dict(entry, fees=[dict(fee, enabled=0)]),
        ):
            with self.assertRaises(FeeConfigError):
                parse([broken])

    def test_a_fee_named_on_a_lock(self):
        def entry(*charge_txs) -> dict:
            fee = {"charge_on": "LTC", "bps": 50, "address": "ltc"}
            return {
                "pair": ["LTC", "BTC"],
                "priority": 0,
                "payer": ["app", "provider"],
                "fees": [dict(fee, charge_tx=t) for t in charge_txs] or [fee],
            }

        (named,) = parse([entry("lock_b")])
        self.assertEqual(named.fees[0].tx, FeeLock.LOCK_B)

        def charged(rule: dict, coin_from: int, coin_to: int) -> list:
            outputs = resolveFees(
                matchFeeRules(parse([rule]), coin_from, coin_to),
                coin_from,
                coin_to,
                10**8,
                10**6,
                {FeeLock.LOCK_A: APP, FeeLock.LOCK_B: PROVIDER},
                lambda coin, address: 0,
                provider_pays=True,
            )
            return [(o.payer, o.lock, o.coin, o.amount) for o in outputs]

        for coin_from, coin_to in ((LTC, BTC), (BTC, LTC)):
            ltc_lock = "lock_a" if coin_from == LTC else "lock_b"
            by_coin = charged(entry(), coin_from, coin_to)
            self.assertEqual(len(by_coin), 1)
            for charge_tx in ("lock_a", "lock_b"):
                self.assertEqual(
                    charged(entry(charge_tx), coin_from, coin_to),
                    by_coin if charge_tx == ltc_lock else [],
                )
            self.assertEqual(
                charged(entry("lock_a", "lock_b"), coin_from, coin_to), by_coin
            )

    def test_a_fee_named_on_the_lock_a_spend(self):
        fee = {"charge_on": "LTC", "bps": 50, "address": "ltc"}
        rules = parse(
            [
                {
                    "pair": ["LTC", "BTC"],
                    "priority": 0,
                    "payer": ["app", "provider"],
                    "fees": [dict(fee, charge_tx="lock_a_spend")],
                }
            ]
        )
        self.assertEqual(rules[0].fees[0].tx, FeeLock.LOCK_A_SPEND)

        def charged(coin_from: int, builder_a, builder_b, builds: bool) -> list:
            coin_to = BTC if coin_from == LTC else LTC
            outputs = resolveFees(
                matchFeeRules(rules, coin_from, coin_to),
                coin_from,
                coin_to,
                10**8,
                10**6,
                {FeeLock.LOCK_A: builder_a, FeeLock.LOCK_B: builder_b},
                lambda coin, address: 0,
                provider_pays=True,
                builds_lock_a_spend=builds,
            )
            return [(o.payer, o.lock, o.coin, o.amount) for o in outputs]

        spend = (FeeLock.LOCK_A_SPEND, LTC, 10**8 * 50 // 10000)
        self.assertEqual(charged(LTC, None, APP, True), [(APP, *spend)])
        self.assertEqual(charged(LTC, APP, PROVIDER, True), [(PROVIDER, *spend)])
        self.assertEqual(charged(LTC, APP, None, True), [])
        self.assertEqual(charged(LTC, None, APP, False), [])
        self.assertEqual(charged(BTC, None, APP, True), [])

    def test_a_fee_named_on_the_lock_b_spend(self):
        fee = {"charge_on": "LTC", "bps": 50, "address": "ltc"}
        entry = {
            "pair": ["LTC", "BTC"],
            "priority": 0,
            "payer": ["app", "provider"],
            "fees": [dict(fee, charge_tx="lock_b_spend")],
        }
        rules = parse([entry])
        self.assertEqual(rules[0].fees[0].tx, FeeLock.LOCK_B_SPEND)
        keyed = dict(entry, fees=[dict(entry["fees"][0], view_key="Ab" * 32)])
        with self.assertRaisesRegex(FeeConfigError, "can't be checked on LTC"):
            parseFeeRules(
                {"pairs": [keyed]},
                fakeCi((LTC,)),
            )

        def charged(coin_from: int, builder_a, builder_b) -> list:
            coin_to = BTC if coin_from == LTC else LTC
            outputs = resolveFees(
                matchFeeRules(rules, coin_from, coin_to),
                coin_from,
                coin_to,
                10**8,
                10**6,
                {FeeLock.LOCK_A: builder_a, FeeLock.LOCK_B: builder_b},
                lambda coin, address: 0,
                provider_pays=True,
            )
            return [(o.payer, o.lock, o.coin, o.amount) for o in outputs]

        spend = (FeeLock.LOCK_B_SPEND, LTC, 10**6 * 50 // 10000)
        self.assertEqual(charged(BTC, APP, None), [(APP, *spend)])
        self.assertEqual(charged(BTC, PROVIDER, APP), [(PROVIDER, *spend)])
        self.assertEqual(charged(BTC, None, APP), [])
        self.assertEqual(charged(LTC, APP, None), [])

    def test_clients(self):
        def fee(desc: str, bps: int, **kwargs) -> dict:
            return {
                "charge_on": "LTC",
                "bps": bps,
                "desc": desc,
                "address": f"ltc_{desc}",
                **kwargs,
            }

        def entry(pair, priority: int, fees: list, **kwargs) -> dict:
            return {
                "pair": pair,
                "priority": priority,
                "payer": ["app"],
                "fees": fees,
                **kwargs,
            }

        def charged(entries: list, client: str) -> list:
            outputs = resolveFees(
                matchFeeRules(rulesForClient(parse(entries), client), LTC, BTC),
                LTC,
                BTC,
                10**8,
                10**6,
                {FeeLock.LOCK_A: APP, FeeLock.LOCK_B: None},
                lambda coin, address: 0,
            )
            return [(o.desc, o.amount) for o in outputs]

        per_fee = [
            entry(
                ["LTC", "*"], 100, [fee("nexus", 50, clients=["nexus"]), fee("bsx", 50)]
            )
        ]
        self.assertEqual(
            charged(per_fee, "nexus"), [("nexus", 500000), ("bsx", 500000)]
        )
        for client in ("web", ""):
            self.assertEqual(charged(per_fee, client), [("bsx", 500000)])

        per_entry = [
            entry(
                ["LTC", "*"],
                100,
                [fee("nexus", 50), fee("bsx", 50)],
                clients=["nexus"],
            ),
            entry(["LTC", "*"], 90, [fee("bsx", 100)]),
        ]
        self.assertEqual(
            charged(per_entry, "nexus"), [("nexus", 500000), ("bsx", 500000)]
        )
        self.assertEqual(charged(per_entry, "qt"), [("bsx", 1000000)])

        # Emptied, the entry falls through; written empty, it is free
        emptied = [
            entry(["LTC", "*"], 100, [fee("nexus", 50, clients=["nexus"])]),
            entry(["LTC", "BTC"], 0, [fee("bsx", 30)]),
        ]
        self.assertEqual(charged(emptied, "nexus"), [("nexus", 500000)])
        self.assertEqual(charged(emptied, "web"), [("bsx", 300000)])
        free = emptied + [entry(["LTC", "BTC"], 200, [], clients=["web"])]
        self.assertEqual(charged(free, "web"), [])
        self.assertEqual(charged(free, "nexus"), [("nexus", 500000)])

        with self.assertRaises(FeeConfigError):
            parse(per_entry + [entry(["*", "LTC"], 5, [], clients=["nexus"])])
        for clients in ([], [""], "web", [1], ["x" * 65]):
            with self.subTest(clients=clients):
                with self.assertRaises(FeeConfigError):
                    parse([entry(["LTC", "*"], 0, [], clients=clients)])
                with self.assertRaises(FeeConfigError):
                    parse([entry(["LTC", "*"], 0, [fee("bsx", 50, clients=clients)])])

        # Small settings need only agree where the entries apply together
        btc_fee = dict(fee("bsx", 50), charge_on="BTC", address="btc_bsx")
        apart = [
            entry(["LTC", "*"], 100, [fee("bsx", 50)], clients=["nexus"]),
            entry(
                ["BTC", "*"],
                100,
                [btc_fee],
                clients=["web"],
                small={"collapse": True},
            ),
        ]
        parse(apart)
        with self.assertRaises(FeeConfigError):
            parse([dict(e, clients=["web"]) for e in apart])

    def test_small_defaults_and_pair_overrides(self):
        entry = {
            "pair": ["LTC", "BTC"],
            "priority": 0,
            "payer": ["app"],
            "fees": [{"charge_on": "LTC", "bps": 15, "address": "ltc"}],
        }
        default = {"collapse": True, "raise_max_bps": 150}

        def small(config, **kwargs):
            (rule,) = parseFeeRules(config, fakeCi(), **kwargs)
            return rule.collapse, rule.raise_max_bps

        self.assertEqual(small({"small": default, "pairs": [entry]}), (True, 150))
        own = dict(entry, small={"raise_max_bps": 0})
        self.assertEqual(small({"small": default, "pairs": [own]}), (True, 0))
        self.assertEqual(small({"pairs": [entry]}, small_default=default), (True, 150))
        for config in (
            [entry],
            {"small": {"raise_max_bps": 501}, "pairs": [entry]},
            {"small": {"free": {}}, "pairs": [entry]},
            {"pairs": [entry], "rules": []},
        ):
            with self.assertRaises(FeeConfigError):
                parseFeeRules(config, fakeCi())

    def test_matching_and_what_a_peer_is_sent(self):
        any_pair = {"pair": ["*", "*"], "priority": 0, "payer": ["app"], "fees": []}
        exact = {"pair": ["LTC", "BTC"], "priority": 0, "payer": ["app"], "fees": []}

        def ladder(entries, coin_x, coin_y):
            return [
                [(fee.coin, fee.desc) for fee in rule.fees]
                for rule in matchFeeRules(parse(entries), coin_x, coin_y)
            ]

        # By priority, then specificity, one rule per rank
        self.assertEqual(
            ladder(CONFIG, PART, BTC),
            [
                [(BTC, "Platform fee"), (BTC, "Partner fee"), (PART, "Platform fee")],
                [(BTC, "first"), (BTC, "second")],
            ],
        )
        self.assertEqual(ladder(CONFIG + [any_pair], 13, 18), [[]])
        self.assertEqual(matchFeeRules(self.rules, 13, 18), [])
        self.assertEqual(
            ladder(CONFIG + [exact, any_pair], LTC, BTC),
            [
                [],
                [(BTC, "first"), (BTC, "second"), (LTC, "first"), (LTC, "second")],
                [],
            ],
        )

        # Two wildcards of one priority are one rule, the lower coin's first
        (both,) = matchFeeRules(self.rules, LTC, BTC)
        self.assertEqual((both.coin_a, both.coin_b), (BTC, LTC))
        self.assertEqual(both.fees[0].payer, (APP,))
        self.assertEqual(both.fees[2].payer, (APP, PROVIDER))

        # Entries applying together share their small settings
        collapsing = dict(CONFIG[1], small={"collapse": True})
        with self.assertRaises(FeeConfigError):
            parse([CONFIG[0], collapsing])
        parse([CONFIG[0], dict(collapsing, priority=1)])

        sent = rulesForCoins(self.rules, {LTC, BTC})
        self.assertEqual([(r.coin_a, r.coin_b) for r in sent], [(LTC, 0), (BTC, 0)])
        self.assertEqual(rulesForCoins(self.rules, {LTC}), [])
        self.assertEqual(len(rulesForCoins(self.rules, {LTC, BTC, PART})), 3)


class FeeVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = loadVectors()
        cls.cis = regtestInterfaces()

    def dust(self, coin: int, address: str) -> int:
        ci = self.cis[coin]
        return ci.outputDustThreshold(ci.getDestForAddress(address))

    def resolve(self, vector: dict, amount_from: int) -> list:
        coin_from, coin_to = vector["coin_from"], vector["coin_to"]
        builders = vector.get("builders", {"a": "app", "b": None})
        return resolveFees(
            matchFeeRules(vectorRules(vector), coin_from, coin_to),
            coin_from,
            coin_to,
            amount_from,
            vector.get("amount_to", 0),
            {LOCKS[lock]: PARTIES.get(builders[lock]) for lock in ("a", "b")},
            self.dust,
            provider_pays=vector.get("provider_pays", False),
            turn=vector.get("turn", 0),
        )

    def test_dust(self):
        for vector in self.vectors["dust"]:
            with self.subTest(vector["name"]):
                ci = self.cis[vector["coin"]]
                self.assertEqual(
                    ci.outputDustThreshold(bytes.fromhex(vector["script"])),
                    vector["dust"],
                )

    def test_ladders(self):
        for vector in self.vectors["ladders"]:
            with self.subTest(vector["name"]):
                ladder = matchFeeRules(vectorRules(vector), *vector["coins"])
                self.assertEqual(
                    [vectorGroup(rule) for rule in ladder], vector["groups"]
                )

    def test_outputs(self):
        for vector in self.vectors["outputs"]:
            with self.subTest(vector["name"]):
                if vector.get("refused", False):
                    with self.assertRaises(FeeRefused):
                        self.resolve(vector, vector["amount_from"])
                    continue
                self.assertEqual(
                    self.resolve(vector, vector["amount_from"]), vectorOutputs(vector)
                )

    def test_minimums(self):
        for vector in self.vectors["minimums"]:
            with self.subTest(vector["name"]):
                self.assertNotEqual(self.resolve(vector, vector["minimum"]), [])
                with self.assertRaises(FeeRefused):
                    self.resolve(vector, vector["minimum"] - 1)


if __name__ == "__main__":
    unittest.main()
