# -*- coding: utf-8 -*-

import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from jinja2 import ChoiceLoader, DictLoader, Environment, FileSystemLoader

from basicswap.chainparams import Coins
from basicswap.ui.page_wallet import can_offer_eth_bridge


class TestEthDeposit(unittest.TestCase):
    def setUp(self):
        self.address = "0x" + "1" * 40
        self.client = SimpleNamespace(chain="mainnet", use_tor_proxy=False)
        self.ci = Mock()
        self.ci.coin_type.return_value = Coins.ETH
        self.ci.onMainnetChain.return_value = True
        self.ci.isValidAddress.return_value = True
        self.ci.isAddressMine.return_value = True
        self.wallet = dict(
            cid=str(int(Coins.ETH)),
            symbol="ETH",
            name="Ethereum",
            is_evm=True,
            havedata=True,
            updating=False,
            expected_seed=True,
            locked=False,
            deposit_address=self.address,
        )

    def eligible(self):
        return can_offer_eth_bridge(self.client, self.ci, self.wallet)

    def test_only_ethereum_mainnet(self):
        self.assertTrue(self.eligible())
        for coin in (Coins.ARC, Coins.STABLE, Coins.BTC):
            self.ci.coin_type.return_value = coin
            self.assertFalse(self.eligible())
        self.ci.coin_type.return_value = Coins.ETH
        self.client.chain = "testnet"
        self.assertFalse(self.eligible())
        # A mainnet instance can still be configured with a test chain ID.
        self.client.chain = "mainnet"
        self.ci.onMainnetChain.return_value = False
        self.assertFalse(self.eligible())

    def test_unavailable_or_stale_account(self):
        for key, value in (
            ("locked", True),
            ("locked", "?"),
            ("expected_seed", False),
            ("expected_seed", "?"),
            ("updating", True),
            ("deposit_address", None),
        ):
            with self.subTest(key=key):
                wallet = {**self.wallet, key: value}
                self.assertFalse(can_offer_eth_bridge(self.client, self.ci, wallet))
        self.ci.isValidAddress.return_value = False
        self.assertFalse(self.eligible())
        self.ci.isValidAddress.return_value = True
        self.ci.isAddressMine.return_value = False
        self.assertFalse(self.eligible())

    def test_only_fixed_links_on_a_ready_deposit(self):
        templates = Path(__file__).resolve().parents[2] / "basicswap" / "templates"
        shell = DictLoader(
            {"header.html": "", "inc_messages.html": "", "footer.html": ""}
        )
        env = Environment(loader=ChoiceLoader([shell, FileSystemLoader(templates)]))
        template = env.get_template("wallet.html")

        def render():
            return template.render(
                w={**self.wallet, "offer_eth_bridge": self.eligible()},
                transactions=[],
                tx_total=0,
                tx_page_no=1,
                tx_limit=30,
            )

        page = render()
        self.assertIn(self.address, page)
        panel = page.split('<details id="eth-bridge"', 1)[1].split("</details>", 1)[0]
        self.assertNotIn(self.address, panel)
        self.assertNotIn("<script", panel)
        self.assertNotIn("<button", panel)
        self.assertIn("0.40%", panel)
        self.assertEqual(panel.count('rel="noopener noreferrer"'), 3)
        self.assertEqual(panel.count("href="), 3)
        for network in ("arbitrum", "base", "optimism"):
            self.assertIn(
                f'href="https://www.bitpont.com/bridge/{network}/eth/ethereum/eth/#bridgeTicket"',
                panel,
            )
        self.client.use_tor_proxy = True
        page = render()
        self.assertNotIn("bitpont.com", page)
        self.assertIn(self.address, page)
