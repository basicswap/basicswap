#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2022-2023 tecnovert
# Copyright (c) 2024-2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import logging
import sys
import time

from tests.basicswap.util.common import (
    read_json_api,
)
from util import BSX_0_PORT, get_driver
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait

logger = logging.getLogger()
logger.level = logging.INFO
if not len(logger.handlers):
    logger.addHandler(logging.StreamHandler(sys.stdout))


def wait_for_balance(
    port: int,
    coin: str,
    expect_amount: float,
    balance_key: str = "balance",
    iterations: int = 30,
    delay_time: int = 1,
) -> None:
    logger.info(f"Waiting for balance, port: {port}")
    for i in range(iterations):
        rv_js = read_json_api(port, f"wallets/{coin}")
        if float(rv_js[balance_key]) >= expect_amount:
            return
        time.sleep(delay_time)

    logger.warning(f"{port} wallets/{coin} {rv_js}")
    raise ValueError(f"Expect {balance_key} {expect_amount}")


def clear_offers(port_list) -> None:
    logger.info(f"clear_offers {port_list}")

    for port in port_list:
        offers = read_json_api(port, "offers")
        for offer in offers:
            read_json_api(port, "revokeoffer/{}".format(offer["offer_id"]), {})

    for i in range(30):
        time.sleep(1)
        offers_sum: int = 0
        for port in port_list:
            offers = read_json_api(port, "offers")
            offers_sum += len(offers)
        if offers_sum == 0:
            return
    raise ValueError("clear_offers failed")


def test_swap_dir(driver):
    node_1_port = 12701
    node_2_port = 12702
    node1_url = f"http://localhost:{node_1_port}"
    node2_url = f"http://localhost:{node_2_port}"

    clear_offers((node_1_port, node_2_port))

    offer_data = {
        "addr_from": -1,
        "coin_from": "PART",
        "coin_to": "XMR",
        "amt_from": 1,
        "amt_to": 2,
        "lockhrs": 24,
        "automation_strat_id": 1,
    }
    rv = read_json_api(node_1_port, "offers/new", offer_data)
    try:
        offer_1_id = rv["offer_id"]
    except Exception as e:
        logger.info(f"rv: {rv}")
        raise e

    offer_data = {
        "addr_from": -1,
        "coin_from": "PART",
        "coin_to": "BTC",
        "amt_from": 3,
        "amt_to": 4,
        "lockhrs": 24,
        "automation_strat_id": 1,
    }
    rv = read_json_api(node_1_port, "offers/new", offer_data)
    try:
        offer_2_id = rv["offer_id"]
    except Exception as e:  # noqa: F841
        logger.info(f"rv: {rv}")
        raise

    wait_for_balance(node_2_port, "xmr", 5.0)

    offer_data = {
        "addr_from": -1,
        "coin_from": "XMR",
        "coin_to": "PART",
        "amt_from": 5,
        "amt_to": 6,
        "lockhrs": 24,
        "automation_strat_id": 1,
    }
    rv = read_json_api(node_2_port, "offers/new", offer_data)
    try:
        offer_3_id = rv["offer_id"]
    except Exception as e:  # noqa: F841
        logger.info(f"rv: {rv}")
        raise

    # Wait for offers to propagate
    for i in range(1000):
        offers_1 = read_json_api(node_1_port, "offers")
        if len(offers_1) >= 3:
            break
        time.sleep(0.1)
    assert len(offers_1) >= 3

    for offer in offers_1:
        if offer["offer_id"] == offer_1_id:
            assert offer["coin_to"] == "Monero"
        elif offer["offer_id"] == offer_2_id:
            assert offer["coin_to"] == "Bitcoin"
        elif offer["offer_id"] == offer_3_id:
            assert offer["coin_to"] == "Particl"
        else:
            raise ValueError("Unknown offer id")

    for i in range(1000):
        offers_2 = read_json_api(node_2_port, "offers")
        if len(offers_2) >= 3:
            break
        time.sleep(0.1)
    assert len(offers_2) >= 3

    for offer in offers_2:
        if offer["offer_id"] == offer_1_id:
            assert offer["coin_to"] == "Monero"
        elif offer["offer_id"] == offer_2_id:
            assert offer["coin_to"] == "Bitcoin"
        elif offer["offer_id"] == offer_3_id:
            assert offer["coin_to"] == "Particl"
        else:
            raise ValueError("Unknown offer id")

    driver.get(f"{node1_url}/offers")

    found_rows = []
    for i in range(5):
        try:
            time.sleep(2)
            table = driver.find_element(By.XPATH, "//tbody[@id='offers-body']")
            for row in table.find_elements(By.XPATH, ".//tr"):
                found_rows.append(
                    [row.get_attribute("data-offer-id")]
                    + [
                        td.get_attribute("innerHTML")
                        for td in row.find_elements(By.XPATH, ".//td")
                    ]
                )
            if len(found_rows) >= 3:
                break
        except Exception as e:
            print(e)

    assert len(found_rows) == 3
    for row in found_rows:
        if offer_1_id in row[0]:
            loc_xmr = row[5].find("Monero")
            loc_part = row[5].find("Particl")
            assert loc_xmr < loc_part
            assert "Edit" in row[9]
        elif offer_2_id in row[0]:
            loc_btc = row[5].find("Bitcoin")
            loc_part = row[5].find("Particl")
            assert loc_btc < loc_part
            assert "Edit" in row[9]
        elif offer_3_id in row[0]:
            loc_xmr = row[5].find("Monero")
            loc_part = row[5].find("Particl")
            assert loc_part < loc_xmr
            assert "Swap" in row[9]
        else:
            raise ValueError("Unknown offer id")

    driver.get(f"{node2_url}/offers")

    found_rows = []
    for i in range(5):
        try:
            time.sleep(2)
            table = driver.find_element(By.XPATH, "//tbody[@id='offers-body']")
            for row in table.find_elements(By.XPATH, ".//tr"):
                found_rows.append(
                    [row.get_attribute("data-offer-id")]
                    + [
                        td.get_attribute("innerHTML")
                        for td in row.find_elements(By.XPATH, ".//td")
                    ]
                )
            break
        except Exception as e:
            print(e)

    assert len(found_rows) == 3
    for row in found_rows:
        if offer_1_id in row[0]:
            assert ("Monero") in row[5]
            loc_xmr = row[5].find("Monero")
            loc_part = row[5].find("Particl")
            assert loc_xmr < loc_part
            assert "Swap" in row[9]
        elif offer_2_id in row[0]:
            loc_btc = row[5].find("Bitcoin")
            loc_part = row[5].find("Particl")
            assert loc_btc < loc_part
            assert "Swap" in row[9]
        elif offer_3_id in row[0]:
            loc_xmr = row[5].find("Monero")
            loc_part = row[5].find("Particl")
            assert loc_part < loc_xmr
            assert "Edit" in row[9]
        else:
            raise ValueError("Unknown offer id")

    bid_data = {
        "offer_id": offer_1_id,
        "amount_from": 1,
    }
    rv = read_json_api(node_2_port, "bids/new", bid_data)
    bid_1_id = rv["bid_id"]
    bid_data = {
        "offer_id": offer_3_id,
        "amount_from": 5,
    }
    rv = read_json_api(node_1_port, "bids/new", bid_data)
    bid_3_id = rv["bid_id"]

    bid_ids = [bid_1_id, bid_3_id]
    # Wait for bids to propagate
    for i in range(1000):
        num_found: int = 0
        for bid_id in bid_ids:
            bid = read_json_api(node_1_port, f"bids/{bid_id}")
            if "error" not in bid:
                num_found += 1
        if num_found >= 2:
            break
        time.sleep(0.5)
    assert num_found >= 2

    for i in range(1000):
        num_found: int = 0
        for bid_id in bid_ids:
            bid = read_json_api(node_2_port, f"bids/{bid_id}")
            if "error" not in bid:
                num_found += 1
        if num_found >= 2:
            break
        time.sleep(0.5)
    assert num_found >= 2

    def check_bid_page(url, direction, send_coin, get_coin):
        driver.get(url)
        assert direction == driver.find_element(By.ID, "bidtype").get_attribute(
            "innerHTML"
        )
        send = driver.find_element(By.ID, "bid-send-coin").get_attribute("innerHTML")
        assert send_coin in send
        get = driver.find_element(By.ID, "bid-get-coin").get_attribute("innerHTML")
        assert get_coin in get

    check_bid_page(
        f"{node1_url}/bid/{bid_1_id}", "You received this bid", "Particl", "Monero"
    )
    check_bid_page(
        f"{node2_url}/bid/{bid_1_id}", "You sent this bid", "Monero", "Particl"
    )
    check_bid_page(
        f"{node1_url}/bid/{bid_3_id}",
        "You sent this bid (Transposed)",
        "Particl",
        "Monero",
    )
    check_bid_page(
        f"{node2_url}/bid/{bid_3_id}",
        "You received this bid (Transposed)",
        "Monero",
        "Particl",
    )

    logger.info(f"Waiting for {node1_url}/active")
    driver.get(f"{node1_url}/active")
    bid_rows = dict()
    for i in range(120):
        try:
            bid_rows = dict()
            table = driver.find_element(By.XPATH, "//tbody[@id='active-swaps-body']")
            rows = table.find_elements(By.XPATH, ".//tr")
            if len(rows) == 0:
                time.sleep(2)
                continue
            for row in rows:
                tds = row.find_elements(By.XPATH, ".//td")
                if len(tds) < 6:
                    continue
                td_details = tds[2]
                td_send = tds[5]
                td_recv = tds[3]
                td_send_amount = td_send.find_element(
                    By.XPATH, ".//div[contains(@class, 'font-semibold')]"
                )
                td_recv_amount = td_recv.find_element(
                    By.XPATH, ".//div[contains(@class, 'font-semibold')]"
                )
                row_data = (
                    td_send.get_attribute("innerHTML"),
                    td_send_amount.get_attribute("innerHTML"),
                    td_recv.get_attribute("innerHTML"),
                    td_recv_amount.get_attribute("innerHTML"),
                )
                if bid_1_id in td_details.get_attribute("innerHTML"):
                    bid_rows[bid_1_id] = row_data
                elif bid_3_id in td_details.get_attribute("innerHTML"):
                    bid_rows[bid_3_id] = row_data
            if len(bid_rows) >= 2:
                break
        except Exception as e:
            print(e)
        time.sleep(2)
    assert "Particl" in bid_rows[bid_1_id][0]
    assert float(bid_rows[bid_1_id][1]) == 1.0
    assert "Monero" in bid_rows[bid_1_id][2]
    assert float(bid_rows[bid_1_id][3]) == 2.0

    assert "Particl" in bid_rows[bid_3_id][0]
    assert float(bid_rows[bid_3_id][1]) == 6.0
    assert "Monero" in bid_rows[bid_3_id][2]
    assert float(bid_rows[bid_3_id][3]) == 5.0

    logger.info(f"Waiting for {node2_url}/active")
    driver.get(f"{node2_url}/active")
    bid_rows = dict()
    for i in range(120):
        try:
            bid_rows = dict()
            table = driver.find_element(By.XPATH, "//tbody[@id='active-swaps-body']")
            rows = table.find_elements(By.XPATH, ".//tr")
            if len(rows) == 0:
                time.sleep(2)
                continue
            for row in rows:
                tds = row.find_elements(By.XPATH, ".//td")
                if len(tds) < 6:
                    continue
                td_details = tds[2]
                td_send = tds[5]
                td_recv = tds[3]
                td_send_amount = td_send.find_element(
                    By.XPATH, ".//div[contains(@class, 'font-semibold')]"
                )
                td_recv_amount = td_recv.find_element(
                    By.XPATH, ".//div[contains(@class, 'font-semibold')]"
                )
                row_data = (
                    td_send.get_attribute("innerHTML"),
                    td_send_amount.get_attribute("innerHTML"),
                    td_recv.get_attribute("innerHTML"),
                    td_recv_amount.get_attribute("innerHTML"),
                )
                if bid_1_id in td_details.get_attribute("innerHTML"):
                    bid_rows[bid_1_id] = row_data
                elif bid_3_id in td_details.get_attribute("innerHTML"):
                    bid_rows[bid_3_id] = row_data
            if len(bid_rows) >= 2:
                break
        except Exception as e:
            print(e)
        time.sleep(2)
    assert "Monero" in bid_rows[bid_1_id][0]
    assert float(bid_rows[bid_1_id][1]) == 2.0
    assert "Particl" in bid_rows[bid_1_id][2]
    assert float(bid_rows[bid_1_id][3]) == 1.0

    assert "Monero" in bid_rows[bid_3_id][0]
    assert float(bid_rows[bid_3_id][1]) == 5.0
    assert "Particl" in bid_rows[bid_3_id][2]
    assert float(bid_rows[bid_3_id][3]) == 6.0

    print("Test Passed!")


def test_bitcoin_family_filters(driver):
    coins = {"BTC": "Bitcoin", "BCH": "Bitcoin Cash", "XBT": "Bitcoin Blake2b"}
    for page in ("offers", "bids"):
        driver.get(f"http://localhost:{BSX_0_PORT}/{page}")
        for ticker, name in coins.items():
            matched = driver.execute_script(
                "return arguments[0].filter(label => coinMatches(arguments[1], label));",
                [*coins, *coins.values()],
                name,
            )
            assert matched == [ticker, name], (page, name, matched)


def test_amm_xbt_estimate(driver):
    driver.get(f"http://localhost:{BSX_0_PORT}/amm")
    WebDriverWait(driver, 30).until(
        lambda d: d.execute_script("return !!window.ammTablesManager")
    )
    # Render a local example without saving the AMM configuration or posting an offer.
    for rates, expected in (
        ({"BTC": 90000, "XBT": 42}, "$42.00 USD"),
        ({"BTC": 90000}, "USD: N/A"),
    ):
        text = driver.execute_script(
            """
            const config = document.querySelector('textarea[name="config_content"]');
            config.value = JSON.stringify({offers: [{
                name: "Price test", coin_from: "Bitcoin", coin_to: "Bitcoin Blake2b",
                amount: 1, minrate: 1
            }]});
            window.latestPrices = arguments[0];
            window.ammTablesManager.updateTables();
            return document.getElementById('amm-offers-body').textContent;
            """,
            rates,
        )
        assert expected in text, text


def test_xbt_spot_price_card(driver):
    base = f"http://localhost:{BSX_0_PORT}"

    def save_chart_settings(show_chart, tickers):
        driver.get(base + "/settings")
        form = driver.find_element(By.ID, "general-form")
        driver.execute_script(
            """
            const form = arguments[0];
            form.elements.showchart.value = arguments[1];
            form.elements.enabledchartcoins.value = arguments[2];
            form.requestSubmit(form.elements.apply_chart);
            """,
            form,
            show_chart,
            tickers,
        )
        WebDriverWait(driver, 30).until(
            lambda d: d.find_element(By.ID, "general-form") != form
        )

    driver.get(base + "/settings")
    show_chart = driver.find_element(By.NAME, "showchart").get_property("value")
    tickers = driver.find_element(By.NAME, "enabledchartcoins").get_property("value")
    try:
        for enabled, expected_chart in (("XBT", None), ("XBT,BCH", "BCH")):
            save_chart_settings("True", enabled)
            driver.get(base + "/offers")
            card = driver.find_element(By.ID, "xbt-container")
            assert "Spot price only" in card.text
            assert not card.find_elements(By.TAG_NAME, "button")
            assert bool(driver.find_elements(By.ID, "coin-chart")) == bool(
                expected_chart
            )
            title = driver.find_element(By.ID, "chart-title")
            expected_title = "Price Chart (BCH)" if expected_chart else "Market prices"
            WebDriverWait(driver, 30).until(lambda d: title.text == expected_title)
            card.click()
            assert title.text == expected_title
            assert not card.find_elements(By.CLASS_NAME, "active-container")
            if expected_chart:
                button = driver.find_element(By.CSS_SELECTOR, "[data-chart-coin=BCH]")
                assert button.get_attribute("aria-pressed") == "true"
    finally:
        save_chart_settings(show_chart, tickers)


def run_tests():
    driver = get_driver()
    try:
        test_bitcoin_family_filters(driver)
        test_amm_xbt_estimate(driver)
        test_xbt_spot_price_card(driver)
        test_swap_dir(driver)
    finally:
        driver.close()


if __name__ == "__main__":
    run_tests()
