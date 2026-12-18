# -*- coding: utf-8 -*-

# Copyright (c) 2022-2026 tecnovert
# Copyright (c) 2024 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import math
import traceback
import time

from urllib import parse
from .util import (
    getCoinType,
    get_data_entry,
    get_data_entry_or,
    have_data_entry,
    inputAmount,
    listAvailableCoins,
    listAvailableCoinsWithBalances,
    PAGE_LIMIT,
    setCoinFilter,
    set_pagination_filters,
)
from basicswap.db import (
    Concepts,
)
from basicswap.util import (
    ensure,
    format_amount,
    toBool,
)
from basicswap.basicswap_util import (
    BidStates,
    SwapTypes,
    DebugTypes,
    getLockName,
    strBidState,
    strSwapDesc,
    strSwapType,
    TxLockTypes,
    strOfferState,
)
from basicswap.chainparams import (
    Coins,
)
import basicswap.earnest_burn as earnest_burn
from basicswap.oracles import priceCoin
from basicswap.protocols import evm_xmr_swap_1
from basicswap.offer_tracking import (
    OfferTrackingModes,
    offerTrackingModeFromString,
    offerTrackingModeToString,
    strOfferTrackingMode,
)

MAX_SEND_FROM_ADDRS = 50


def value_or_none(v):
    if v == -1 or v == "-1":
        return None
    return v


def decode_offer_id(v):
    try:
        offer_id = bytes.fromhex(v)
        ensure(len(offer_id) == 28, "Bad offer ID")
        return offer_id
    except Exception:
        raise ValueError("Bad offer ID")


def swap_type_from_string(str_swap_type: str) -> SwapTypes:
    if str_swap_type == "seller_first" or str_swap_type == "secret_hash":
        return SwapTypes.SELLER_FIRST
    elif str_swap_type == "xmr_swap" or str_swap_type == "adaptor_sig":
        return SwapTypes.XMR_SWAP
    elif str_swap_type == "evm_xmr_swap":
        return SwapTypes.EVM_XMR_SWAP
    else:
        raise ValueError("Unknown swap type")


def parseOfferFormData(swap_client, form_data, page_data, options={}):
    errors = []
    parsed_data = {}

    if have_data_entry(form_data, "addr_to"):
        page_data["addr_to"] = get_data_entry(form_data, "addr_to")
        addr_to = value_or_none(page_data["addr_to"])
        if addr_to is not None:
            parsed_data["addr_to"] = addr_to

    if have_data_entry(form_data, "addr_from"):
        page_data["addr_from"] = get_data_entry(form_data, "addr_from")
        parsed_data["addr_from"] = value_or_none(page_data["addr_from"])
    else:
        parsed_data["addr_from"] = None

    try:
        page_data["coin_from"] = getCoinType(get_data_entry(form_data, "coin_from"))
        coin_from = Coins(page_data["coin_from"])
        ci_from = swap_client.ci(coin_from)
        page_data["fee_from_conf"], page_data["fee_from_extra"] = (
            swap_client.getOfferFeeDefaults(coin_from)
        )
        parsed_data["coin_from"] = coin_from
    except Exception:
        errors.append("Unknown Coin From")

    try:
        page_data["coin_to"] = getCoinType(get_data_entry(form_data, "coin_to"))
        coin_to = Coins(page_data["coin_to"])
        ci_to = swap_client.ci(coin_to)
        page_data["fee_to_conf"], page_data["fee_to_extra"] = (
            swap_client.getOfferFeeDefaults(coin_to)
        )
        parsed_data["coin_to"] = coin_to
    except Exception:
        errors.append("Unknown Coin To")

    if coin_from == coin_to:
        errors.append("Coins from and to must be different.")

    try:
        page_data["amt_from"] = get_data_entry(form_data, "amt_from")
        parsed_data["amt_from"] = inputAmount(page_data["amt_from"], ci_from)
    except Exception:
        errors.append("Amount From")

    try:
        if have_data_entry(form_data, "amt_bid_min") is False:
            if options.get("add_min_bid_amt", False) is True:
                parsed_data["amt_bid_min"] = ci_from.min_amount()
            else:
                raise ValueError("missing")
        else:
            page_data["amt_bid_min"] = get_data_entry(form_data, "amt_bid_min")
            parsed_data["amt_bid_min"] = inputAmount(page_data["amt_bid_min"], ci_from)

            if (
                parsed_data["amt_bid_min"] < 0
                or parsed_data["amt_bid_min"] > parsed_data["amt_from"]
            ):
                errors.append("Minimum Purchase Quantity out of range")
    except Exception:
        errors.append("Minimum Purchase Quantity")

    if have_data_entry(form_data, "offer_mode"):
        page_data["offer_mode"] = get_data_entry(form_data, "offer_mode")
        try:
            offer_mode = offerTrackingModeFromString(page_data["offer_mode"])
            parsed_data["offer_mode"] = int(offer_mode)

            if offer_mode == OfferTrackingModes.FIXED_TOTAL:
                if have_data_entry(form_data, "total_to_sell"):
                    page_data["total_to_sell"] = get_data_entry(
                        form_data, "total_to_sell"
                    )
                    total_budget = inputAmount(page_data["total_to_sell"], ci_from)
                    parsed_data["total_budget"] = total_budget
                    if (
                        "amt_from" in parsed_data
                        and total_budget < parsed_data["amt_from"]
                    ):
                        errors.append(
                            "Total to sell must be at least the amount per swap"
                        )
                else:
                    errors.append("Total to sell is required for a fixed total offer")

            if offer_mode == OfferTrackingModes.STANDING:
                if have_data_entry(form_data, "min_wallet_reserve"):
                    page_data["min_wallet_reserve"] = get_data_entry(
                        form_data, "min_wallet_reserve"
                    )
                    parsed_data["min_wallet_reserve"] = inputAmount(
                        page_data["min_wallet_reserve"], ci_from
                    )
        except Exception as e:
            errors.append(str(e))

    if have_data_entry(form_data, "rate") and not have_data_entry(form_data, "amt_to"):
        parsed_data["rate"] = ci_to.make_int(form_data["rate"], r=1)
        page_data["rate"] = ci_to.format_amount(parsed_data["rate"])
    else:
        try:
            page_data["amt_to"] = get_data_entry(form_data, "amt_to")
            parsed_data["amt_to"] = inputAmount(page_data["amt_to"], ci_to)
        except Exception:
            errors.append("Amount To")

    if "amt_to" in parsed_data and "amt_from" in parsed_data:
        parsed_data["rate"] = ci_from.make_int(
            parsed_data["amt_to"] / parsed_data["amt_from"], r=1
        )
        page_data["rate"] = ci_to.format_amount(parsed_data["rate"])

    if (
        "amt_to" not in parsed_data
        and "rate" in parsed_data
        and "amt_from" in parsed_data
    ):
        parsed_data["amt_to"] = int(
            (parsed_data["amt_from"] * parsed_data["rate"]) // ci_from.COIN()
        )

    if swap_client.debug_ui:
        page_data["amt_var"] = True if have_data_entry(form_data, "amt_var") else False
        parsed_data["amt_var"] = page_data["amt_var"]
        page_data["rate_var"] = (
            True if have_data_entry(form_data, "rate_var") else False
        )
        parsed_data["rate_var"] = page_data["rate_var"]
    else:
        page_data["amt_var"] = True
        page_data["rate_var"] = False
        parsed_data["amt_var"] = True
        parsed_data["rate_var"] = False

    page_data["automation_strat_id"] = int(
        get_data_entry_or(form_data, "automation_strat_id", -1)
    )
    parsed_data["automation_strat_id"] = page_data["automation_strat_id"]
    if have_data_entry(form_data, "rate_check_drift"):
        rate_check_drift = float(get_data_entry(form_data, "rate_check_drift"))
        rate_check_tweak = float(get_data_entry_or(form_data, "rate_check_tweak", 0))
        if not math.isfinite(rate_check_drift) or rate_check_drift <= 0:
            errors.append("Rate check drift must be a number greater than zero")
        if not math.isfinite(rate_check_tweak):
            errors.append("Rate check tweak must be a number")
        parsed_data["rate_check"] = {
            "tweak": rate_check_tweak,
            "drift": rate_check_drift,
        }
    swap_type = -1

    if have_data_entry(form_data, "subfee"):
        parsed_data["subfee"] = True
    if (
        parsed_data.get("coin_from") in swap_client.evm_contract_coins
        or parsed_data.get("coin_to") in swap_client.evm_contract_coins
    ):
        # EVM contract-escrow coins are only swappable via EVM_XMR_SWAP; force it
        # regardless of any requested type (they have no other valid swap type).
        page_data["swap_type"] = strSwapType(SwapTypes.EVM_XMR_SWAP)
        parsed_data["swap_type"] = page_data["swap_type"]
        swap_type = SwapTypes.EVM_XMR_SWAP
    elif have_data_entry(form_data, "swap_type"):
        page_data["swap_type"] = get_data_entry(form_data, "swap_type")
        parsed_data["swap_type"] = page_data["swap_type"]
        swap_type = swap_type_from_string(parsed_data["swap_type"])
    elif (
        parsed_data["coin_from"] in swap_client.coins_without_segwit
        and parsed_data["coin_to"] in swap_client.coins_without_segwit
    ):
        parsed_data["swap_type"] = strSwapType(SwapTypes.SELLER_FIRST)
        swap_type = SwapTypes.SELLER_FIRST
    else:
        parsed_data["swap_type"] = strSwapType(SwapTypes.XMR_SWAP)
        swap_type = SwapTypes.XMR_SWAP

    if swap_type in (SwapTypes.XMR_SWAP, SwapTypes.EVM_XMR_SWAP):
        page_data["swap_style"] = "xmr"
    else:
        page_data["swap_style"] = "atomic"
    page_data["funds_proof_allowed"] = (
        swap_type == SwapTypes.XMR_SWAP
        and "coin_to" in parsed_data
        and swap_client.ci(parsed_data["coin_to"]).canProveFunds()
    )

    if "swap_type" in parsed_data:
        try:
            swap_client.validateSwapType(coin_from, coin_to, swap_type)
        except Exception as e:
            errors.append(f"{e}")

    if have_data_entry(form_data, "step1"):
        if len(errors) == 0 and have_data_entry(form_data, "continue"):
            page_data["step2"] = True
        return parsed_data, errors

    page_data["step2"] = True

    if have_data_entry(form_data, "fee_from_conf"):
        page_data["fee_from_conf"] = int(get_data_entry(form_data, "fee_from_conf"))
        parsed_data["fee_from_conf"] = page_data["fee_from_conf"]

    if have_data_entry(form_data, "fee_from_extra"):
        page_data["fee_from_extra"] = int(get_data_entry(form_data, "fee_from_extra"))
        parsed_data["fee_from_extra"] = page_data["fee_from_extra"]

    if have_data_entry(form_data, "fee_to_conf"):
        page_data["fee_to_conf"] = int(get_data_entry(form_data, "fee_to_conf"))
        parsed_data["fee_to_conf"] = page_data["fee_to_conf"]

    if have_data_entry(form_data, "fee_to_extra"):
        page_data["fee_to_extra"] = int(get_data_entry(form_data, "fee_to_extra"))
        parsed_data["fee_to_extra"] = page_data["fee_to_extra"]

    if have_data_entry(form_data, "check_offer"):
        page_data["check_offer"] = True
    if have_data_entry(form_data, "submit_offer"):
        page_data["submit_offer"] = True

    if have_data_entry(form_data, "lockhrs"):
        page_data["lockhrs"] = int(get_data_entry(form_data, "lockhrs"))
        parsed_data["lock_seconds"] = page_data["lockhrs"] * 60 * 60
    elif have_data_entry(form_data, "lockmins"):
        page_data["lockmins"] = int(get_data_entry(form_data, "lockmins"))
        parsed_data["lock_seconds"] = page_data["lockmins"] * 60
    elif have_data_entry(form_data, "lockseconds"):
        parsed_data["lock_seconds"] = int(get_data_entry(form_data, "lockseconds"))

    if have_data_entry(form_data, "earnest_burn"):
        page_data["earnest_burn"] = get_data_entry(form_data, "earnest_burn").strip()
        if page_data["earnest_burn"] != "":
            parsed_data["earnest_burn_amount"] = inputAmount(
                page_data["earnest_burn"], swap_client.ci(Coins.PART)
            )
    if have_data_entry(form_data, "funds_proof") and toBool(
        get_data_entry(form_data, "funds_proof")
    ):
        page_data["funds_proof"] = True
        parsed_data["funds_proof"] = True

    if have_data_entry(form_data, "validhrs"):
        page_data["validhrs"] = int(get_data_entry(form_data, "validhrs"))
        parsed_data["valid_for_seconds"] = page_data["validhrs"] * 60 * 60
    elif have_data_entry(form_data, "valid_for_seconds"):
        parsed_data["valid_for_seconds"] = int(
            get_data_entry(form_data, "valid_for_seconds")
        )

    if swap_client.debug:
        if have_data_entry(form_data, "lock_type"):
            parsed_data["lock_type"] = TxLockTypes(
                int(get_data_entry(form_data, "lock_type"))
            )
        if have_data_entry(form_data, "lock_blocks"):
            parsed_data["lock_blocks"] = int(get_data_entry(form_data, "lock_blocks"))

    try:
        if len(errors) == 0 and page_data["swap_style"] == "xmr":
            if have_data_entry(form_data, "fee_rate_from"):
                page_data["from_fee_override"] = get_data_entry(
                    form_data, "fee_rate_from"
                )
                parsed_data["from_fee_override"] = page_data["from_fee_override"]
            else:
                from_fee_override, page_data["from_fee_src"] = (
                    swap_client.getOfferFeeRate(
                        parsed_data["coin_from"],
                        page_data["fee_from_conf"],
                        page_data["fee_from_extra"],
                    )
                )
                page_data["from_fee_override"] = ci_from.format_amount(
                    ci_from.make_int(from_fee_override, r=1)
                )
                parsed_data["from_fee_override"] = page_data["from_fee_override"]

                from_fee_rate: int = ci_from.make_int(from_fee_override, r=1)
                if parsed_data["coin_from"] in swap_client.evm_contract_coins:
                    lock_spend_tx_fee: int = ci_from.estSwapFee()
                elif swap_client.is_coin_from_b_lock(coin_from, coin_to):
                    lock_spend_tx_fee = ci_from.feeForVSize(
                        from_fee_rate, ci_from.xmr_swap_b_lock_spend_tx_vsize()
                    )
                else:
                    lock_spend_tx_fee = ci_from.estLockSpendFee(from_fee_rate)
                page_data["amt_from_lock_spend_tx_fee"] = ci_from.format_amount(
                    lock_spend_tx_fee
                )
                page_data["tla_from"] = ci_from.ticker()

            if have_data_entry(form_data, "fee_rate_to"):
                page_data["to_fee_override"] = get_data_entry(form_data, "fee_rate_to")
                parsed_data["to_fee_override"] = page_data["to_fee_override"]
            else:
                to_fee_override, page_data["to_fee_src"] = swap_client.getOfferFeeRate(
                    parsed_data["coin_to"],
                    page_data["fee_to_conf"],
                    page_data["fee_to_extra"],
                )
                page_data["to_fee_override"] = ci_to.format_amount(
                    ci_to.make_int(to_fee_override, r=1)
                )
                parsed_data["to_fee_override"] = page_data["to_fee_override"]
    except Exception as e:
        # Error is expected if missing fields
        if swap_client.debug_logs:
            swap_client.log.warning(f"parseOfferFormData failed to set fee: Error {e}")

    return parsed_data, errors


def postNewOfferFromParsed(swap_client, parsed_data):
    swap_type = SwapTypes.SELLER_FIRST

    if "swap_type" in parsed_data:
        str_swap_type = parsed_data["swap_type"].lower()
        swap_type = swap_type_from_string(str_swap_type)
    elif (
        parsed_data["coin_from"] in swap_client.scriptless_coins
        or parsed_data["coin_to"] in swap_client.scriptless_coins
    ):
        swap_type = SwapTypes.XMR_SWAP

    if swap_type in (SwapTypes.XMR_SWAP, SwapTypes.EVM_XMR_SWAP):
        # All coins capable of segwit should be capable of csv; EVM_XMR_SWAP
        # timing is enforced by the contract, not a script lock.
        lock_type = TxLockTypes.SEQUENCE_LOCK_TIME
    else:
        if (
            swap_client.coin_clients[parsed_data["coin_from"]]["use_csv"]
            and swap_client.coin_clients[parsed_data["coin_to"]]["use_csv"]
        ):
            lock_type = TxLockTypes.SEQUENCE_LOCK_TIME
        else:
            lock_type = TxLockTypes.ABS_LOCK_TIME

    extra_options = {}
    lock_value: int = parsed_data.get("lock_seconds", -1)
    if swap_client.debug:
        if "lock_type" in parsed_data:
            lock_type = parsed_data["lock_type"]
        if "lock_blocks" in parsed_data:
            lock_value = parsed_data["lock_blocks"]

    if "fee_from_conf" in parsed_data:
        extra_options["from_fee_conf_target"] = parsed_data["fee_from_conf"]
    if "fee_from_extra" in parsed_data:
        extra_options["from_fee_multiplier_percent"] = parsed_data["fee_from_extra"]
    if "from_fee_override" in parsed_data:
        extra_options["from_fee_override"] = parsed_data["from_fee_override"]

    if "fee_to_conf" in parsed_data:
        extra_options["to_fee_conf_target"] = parsed_data["fee_to_conf"]
    if "fee_to_extra" in parsed_data:
        extra_options["to_fee_multiplier_percent"] = parsed_data["fee_to_extra"]
    if "to_fee_override" in parsed_data:
        extra_options["to_fee_override"] = parsed_data["to_fee_override"]
    if "valid_for_seconds" in parsed_data:
        extra_options["valid_for_seconds"] = parsed_data["valid_for_seconds"]
    if "earnest_burn_amount" in parsed_data:
        extra_options["earnest_burn_amount"] = parsed_data["earnest_burn_amount"]
    if parsed_data.get("funds_proof", False):
        extra_options["funds_proof"] = True

    if "addr_to" in parsed_data:
        extra_options["addr_send_to"] = parsed_data["addr_to"]

    if parsed_data.get("amt_var", False):
        extra_options["amount_negotiable"] = parsed_data["amt_var"]
    if parsed_data.get("rate_var", False):
        extra_options["rate_negotiable"] = parsed_data["rate_var"]

    if parsed_data.get("rate_var", None) is not None:
        extra_options["rate_negotiable"] = parsed_data["rate_var"]

    if parsed_data.get("automation_strat_id", None) is not None:
        extra_options["automation_id"] = parsed_data["automation_strat_id"]
    if parsed_data.get("rate_check", None) is not None:
        extra_options["rate_check"] = parsed_data["rate_check"]

    if parsed_data.get("offer_mode", None) is not None:
        extra_options["offer_mode"] = int(parsed_data["offer_mode"])
        if parsed_data.get("total_budget", None) is not None:
            extra_options["total_budget"] = parsed_data["total_budget"]
        if parsed_data.get("min_wallet_reserve", None) is not None:
            extra_options["min_wallet_reserve"] = parsed_data["min_wallet_reserve"]

    swap_value = parsed_data["amt_from"]
    if parsed_data.get("amt_to", None) is not None:
        extra_options["amount_to"] = parsed_data["amt_to"]
    if parsed_data.get("subfee", False):
        ci_from = swap_client.ci(parsed_data["coin_from"])
        pi = swap_client.pi(swap_type)
        itx = pi.getFundedInitiateTxTemplate(ci_from, swap_value, True)
        itx_decoded = ci_from.describeTx(itx.hex())
        n = pi.findMockVout(ci_from, itx_decoded)
        swap_value = ci_from.make_int(itx_decoded["vout"][n]["value"])
        extra_options["prefunded_itx"] = itx

    offer_id = swap_client.postOffer(
        parsed_data["coin_from"],
        parsed_data["coin_to"],
        swap_value,
        parsed_data["rate"],
        parsed_data["amt_bid_min"],
        swap_type,
        lock_type=lock_type,
        lock_value=lock_value,
        addr_send_from=parsed_data["addr_from"],
        extra_options=extra_options,
    )
    return offer_id


def postNewOffer(swap_client, form_data):
    page_data = {}
    parsed_data, errors = parseOfferFormData(
        swap_client, form_data, page_data, options={"add_min_bid_amt": True}
    )
    if len(errors) > 0:
        raise ValueError("Parse errors: " + " ".join(errors))
    return postNewOfferFromParsed(swap_client, parsed_data)


def offer_to_post_string(self, swap_client, offer_id):

    offer, xmr_offer = swap_client.getXmrOffer(offer_id)
    ensure(offer, "Unknown offer ID")

    ci_from = swap_client.ci(offer.coin_from)
    ci_to = swap_client.ci(offer.coin_to)

    amount_to: int = offer.amount_to
    if amount_to is None:
        amount_to = (offer.amount_from * offer.rate) // ci_from.COIN()
    offer_data = {
        "formid": self.generate_form_id(),
        "addr_to": offer.addr_to,
        "addr_from": offer.addr_from,
        "coin_from": offer.coin_from,
        "coin_to": offer.coin_to,
        # TODO store fee conf, or pass directly
        # 'fee_from_conf'
        # 'fee_to_conf'
        "amt_from": ci_from.format_amount(offer.amount_from),
        "amt_bid_min": ci_from.format_amount(offer.min_bid_amount),
        "rate": ci_to.format_amount(offer.rate),
        "amt_to": ci_to.format_amount(amount_to),
        "validhrs": offer.time_valid // (60 * 60),
        "swap_type": strSwapType(offer.swap_type),
    }

    if offer.amount_negotiable:
        offer_data["amt_var"] = True
    if offer.rate_negotiable:
        offer_data["rate_var"] = True

    if (
        offer.lock_type == TxLockTypes.SEQUENCE_LOCK_TIME
        or offer.lock_type == TxLockTypes.ABS_LOCK_TIME
    ):
        if offer.lock_value > 60 * 60:
            offer_data["lockhrs"] = offer.lock_value // (60 * 60)
        else:
            offer_data["lockhrs"] = offer.lock_value // 60
    try:
        strategy = swap_client.getLinkedStrategy(Concepts.OFFER, offer.offer_id)
        offer_data["automation_strat_id"] = strategy[0]
    except Exception:
        pass  # None found

    try:
        tracking = swap_client.getOfferTrackingSummary(offer)
    except Exception:
        tracking = None
    if tracking is not None:
        mode = tracking["mode"]
        offer_data["offer_mode"] = offerTrackingModeToString(mode)
        if mode == OfferTrackingModes.FIXED_TOTAL and tracking["total_budget"] > 0:
            offer_data["total_to_sell"] = ci_from.format_amount(
                tracking["total_budget"]
            )
        elif mode == OfferTrackingModes.STANDING and tracking["min_wallet_reserve"] > 0:
            offer_data["min_wallet_reserve"] = ci_from.format_amount(
                tracking["min_wallet_reserve"]
            )

    return parse.urlencode(offer_data).encode()


def _fmt_float(value, places: int = 8) -> str:
    try:
        s = "{:.{}f}".format(float(value), places)
    except (TypeError, ValueError):
        return ""
    if "." in s:
        s = s.rstrip("0").rstrip(".")
    return s


def _add_review_insights(swap_client, page_data, parsed_data) -> None:
    coin_from = parsed_data.get("coin_from")
    coin_to = parsed_data.get("coin_to")
    if coin_from is None or coin_to is None:
        return

    user_rate = None
    try:
        if page_data.get("rate") not in (None, ""):
            user_rate = float(page_data["rate"])
    except (TypeError, ValueError):
        user_rate = None

    try:
        rates = swap_client.lookupRates(int(coin_from), int(coin_to))
        oracle = rates.get("oracle", {}) if isinstance(rates, dict) else {}
        inferred = oracle.get("rate_inferred")
        if inferred is not None:
            inferred_f = float(inferred)
            page_data["market_rate_inferred"] = _fmt_float(inferred_f)
            if user_rate and user_rate > 0 and inferred_f > 0:
                delta = (user_rate - inferred_f) / inferred_f * 100.0
                page_data["market_rate_delta_pct"] = round(delta, 1)
    except Exception as e:
        if swap_client.debug_logs:
            swap_client.log.warning(f"Review market rate lookup failed: {e}")

    try:
        ci_to = swap_client.ci(Coins(int(coin_to)))
        ci_from = swap_client.ci(Coins(int(coin_from)))
        competitors = swap_client.listOffers(
            False,
            {
                "coin_from": int(coin_from),
                "coin_to": int(coin_to),
                "active": "active",
                "limit": 100,
            },
        )
        comp_rows = []
        for o in competitors:
            try:
                rate_f = float(ci_to.format_amount(o.rate))
            except Exception:
                continue
            comp_rows.append(
                {
                    "offer_id": o.offer_id.hex(),
                    "rate": rate_f,
                    "rate_str": _fmt_float(rate_f),
                    "amount_from": ci_from.format_amount(o.amount_from),
                }
            )
        rates_list = [r["rate"] for r in comp_rows]
        page_data["competitor_count"] = len(rates_list)
        if rates_list:
            best = min(rates_list)
            page_data["competitor_best_rate"] = _fmt_float(best)
            if user_rate and user_rate > 0:
                cheaper = sum(1 for r in rates_list if r < user_rate)
                page_data["competitor_cheaper_count"] = cheaper
            comp_rows.sort(key=lambda r: r["rate"])
            for r in comp_rows:
                r["cheaper_than_yours"] = bool(
                    user_rate and user_rate > 0 and r["rate"] < user_rate
                )
            page_data["competitor_offers"] = comp_rows[:5]
            page_data["competitor_coin_from"] = int(coin_from)
            page_data["competitor_coin_to"] = int(coin_to)
    except Exception as e:
        if swap_client.debug_logs:
            swap_client.log.warning(f"Review competitor lookup failed: {e}")

    try:
        total = page_data.get("amt_from_lock_spend_tx_fee")
        if total is not None:
            page_data["est_network_fee_total"] = "{} {}".format(
                total, page_data.get("tla_from", "")
            ).strip()
    except Exception as e:
        if swap_client.debug_logs:
            swap_client.log.warning(f"Review fee total failed: {e}")


def _add_tracking_review(swap_client, page_data, parsed_data) -> None:
    mode_int = parsed_data.get("offer_mode", None)
    if mode_int is None:
        page_data["tracking_mode_label"] = strOfferTrackingMode(
            OfferTrackingModes.LEGACY
        )
        return
    try:
        mode = OfferTrackingModes(int(mode_int))
    except Exception:
        return

    page_data["tracking_mode_label"] = strOfferTrackingMode(mode)
    try:
        ci_from = swap_client.ci(parsed_data["coin_from"])
    except Exception:
        ci_from = None

    per_swap = parsed_data.get("amt_from")
    if ci_from is not None and per_swap is not None:
        page_data["tracking_per_swap"] = "{} {}".format(
            ci_from.format_amount(per_swap), ci_from.ticker()
        )

    if mode == OfferTrackingModes.ONE_TIME:
        page_data["tracking_fills"] = "1 swap"
        page_data["tracking_close_behavior"] = "Closes automatically after 1 swap."
    elif mode == OfferTrackingModes.FIXED_TOTAL:
        total = parsed_data.get("total_budget")
        if ci_from is not None and total is not None:
            page_data["tracking_total"] = "{} {}".format(
                ci_from.format_amount(total), ci_from.ticker()
            )
        page_data["tracking_fills"] = "Multiple swaps up to the total"
        page_data["tracking_close_behavior"] = (
            "Closes automatically once the total to sell is reached."
        )
    elif mode == OfferTrackingModes.STANDING:
        reserve = parsed_data.get("min_wallet_reserve")
        if ci_from is not None and reserve is not None:
            page_data["tracking_reserve"] = "{} {}".format(
                ci_from.format_amount(reserve), ci_from.ticker()
            )
        page_data["tracking_fills"] = "Repeats indefinitely"
        page_data["tracking_close_behavior"] = (
            "Stays open; revoked automatically if the wallet reaches its floor."
        )
    else:
        page_data["tracking_close_behavior"] = "No fill tracking (today's behaviour)."


def page_newoffer(self, url_split, post_string, get_string=""):
    server = self.server
    swap_client = self.server.swap_client
    swap_client.checkSystemStatus()
    summary = swap_client.getSummary()

    messages = []
    err_messages = []
    page_data = {
        # Set defaults
        "addr_to": -1,
        "fee_from_conf": 2,
        "fee_to_conf": 2,
        "validhrs": 1,
        "lockhrs": 24,
        "lockmins": 30,  # used in debug mode
        "min_lockhrs": -(-swap_client.min_sequence_lock_seconds // 3600),
        "debug_ui": swap_client.debug_ui,
        "automation_strat_id": -1,
        "amt_bid_min": format_amount(1, 3),
        "swap_type": strSwapType(SwapTypes.XMR_SWAP),
    }

    get_data = parse.parse_qs(get_string)
    if not post_string and "offer_from" in get_data:
        offer_from_id_hex = get_data["offer_from"][0]
        offer_from_id = decode_offer_id(offer_from_id_hex)
        post_string = offer_to_post_string(self, swap_client, offer_from_id)

    form_data = self.checkForm(post_string, "newoffer", err_messages)

    parsed_data = {}
    if form_data:
        try:
            parsed_data, errors = parseOfferFormData(swap_client, form_data, page_data)
            for e in errors:
                err_messages.append(str(e))
        except Exception as e:
            if swap_client.debug_logs:
                swap_client.log.error(traceback.format_exc())
            err_messages.append(str(e))

    offer_id = None
    wizard_step = "trade"

    if len(err_messages) == 0 and "submit_offer" in page_data:
        try:
            offer_id = postNewOfferFromParsed(swap_client, parsed_data)
            page_data["offer_id"] = offer_id.hex()
            wizard_step = "success"
        except Exception as e:
            if swap_client.debug_logs:
                swap_client.log.error(traceback.format_exc())
            page_data["publish_error"] = str(e)

    if wizard_step != "success":
        if "submit_offer" in page_data:
            wizard_step = "review"
        elif "check_offer" in page_data and len(err_messages) == 0:
            wizard_step = "review"
        elif "step2" in page_data:
            wizard_step = "terms"
        else:
            wizard_step = "trade"

    if (
        len(err_messages) == 0
        and "coin_from" in parsed_data
        and "coin_to" in parsed_data
        and "swap_type" in parsed_data
        and swap_type_from_string(parsed_data["swap_type"]) == SwapTypes.XMR_SWAP
    ):
        min_lock: int = swap_client.getAdaptorSigMinLock(
            parsed_data["coin_from"], parsed_data["coin_to"]
        )
        page_data["min_lockhrs"] = max(page_data["min_lockhrs"], -(-min_lock // 3600))

    if wizard_step == "review":
        try:
            _add_review_insights(swap_client, page_data, parsed_data)
        except Exception as e:
            if swap_client.debug_logs:
                swap_client.log.warning(f"Could not build review insights: {e}")
    if wizard_step in ("review", "success"):
        try:
            _add_tracking_review(swap_client, page_data, parsed_data)
        except Exception as e:
            if swap_client.debug_logs:
                swap_client.log.warning(f"Could not build tracking review: {e}")

    template_names = {
        "success": "offer_success.html",
        "review": "offer_confirm.html",
        "terms": "offer_new_2.html",
        "trade": "offer_new_1.html",
    }
    template = server.env.get_template(template_names[wizard_step])

    if swap_client.debug_ui:
        messages.append("Debug mode active.")

    coins_from, coins_to = listAvailableCoinsWithBalances(swap_client, split_from=True)

    addrs_from_raw = swap_client.listSMSGAddresses("offer_send_from")
    addrs_to_raw = swap_client.listSMSGAddresses("offer_send_to")

    all_addresses = swap_client.listAllSMSGAddresses({})
    addr_notes = {addr["addr"]: addr["note"] for addr in all_addresses}

    addrs_from_all = [(addr[0], addr_notes.get(addr[0], "")) for addr in addrs_from_raw]
    addrs_from = addrs_from_all[:MAX_SEND_FROM_ADDRS]
    selected_addr_from = page_data.get("addr_from")
    if selected_addr_from and selected_addr_from not in (a[0] for a in addrs_from):
        for a in addrs_from_all:
            if a[0] == selected_addr_from:
                addrs_from.append(a)
                break
    addrs_to = [(addr[0], addr_notes.get(addr[0], "")) for addr in addrs_to_raw]

    automation_filters = {"type_ind": Concepts.OFFER, "sort_by": "label"}
    automation_strategies = swap_client.listAutomationStrategies(automation_filters)

    return self.render_template(
        template,
        {
            "messages": messages,
            "err_messages": err_messages,
            "coins_from": coins_from,
            "coins": coins_to,
            "addrs": addrs_from,
            "addrs_to": addrs_to,
            "data": page_data,
            "automation_strategies": automation_strategies,
            "summary": summary,
            "swap_types": [
                (strSwapType(x), strSwapDesc(x)) for x in SwapTypes if strSwapType(x)
            ],
            "show_chart": swap_client.settings.get("show_chart", True),
        },
    )


def _earnestBurnHistory(swap_client, offer) -> tuple[dict, float | None]:
    """Per bid address, the USD values of its completed swaps (comma separated), its
    failed swaps and their weight, with offers from the offer's address; and coin A's
    cached USD price.
    """
    history: dict = swap_client.getSentSwapHistory(offer.addr_from)
    price_coin: int = priceCoin(offer.coin_from)
    coins = {price_coin} | {
        priceCoin(row[0]) for rows in history.values() for row in rows
    }
    prices: dict = swap_client.lookupFiatRates(sorted(coins), refresh=False)
    by_addr: dict = {}
    for bid_addr, rows in history.items():
        values: list = []
        failed: int = 0
        failed_weight: int = 0
        for coin, amount, state in rows:
            if state != BidStates.SWAP_COMPLETED:
                failed += 1
                failed_weight += earnest_burn.failureWeight(state)
                continue
            value = earnest_burn.usdValue(prices, coin, amount)
            if value is not None:
                values.append(f"{value:.2f}")
        by_addr[bid_addr] = (",".join(values), failed, failed_weight)
    return by_addr, prices.get(price_coin)


def page_offer(self, url_split: list[str], post_string: str) -> bytes:
    ensure(len(url_split) > 2, "Offer ID not specified")
    offer_id = decode_offer_id(url_split[2])
    server = self.server
    swap_client = server.swap_client
    swap_client.checkSystemStatus()
    summary = swap_client.getSummary()
    offer, xmr_offer = swap_client.getXmrOffer(offer_id)
    ensure(offer, "Unknown offer ID")

    extend_data = {
        "nb_validmins": 10,
    }
    messages = []
    err_messages = []
    if swap_client.debug_ui:
        messages.append("Debug mode active.")
    sent_bid_id = None
    show_bid_form = None
    show_edit_form = None
    form_data = self.checkForm(post_string, "offer", err_messages)

    ci_from = swap_client.ci(Coins(offer.coin_from))
    ci_to = swap_client.ci(Coins(offer.coin_to))

    reverse_bid: bool = True if offer.bid_reversed else False

    debugind = -1
    bid_amount = ci_from.format_amount(offer.amount_from)
    bid_rate = ci_to.format_amount(offer.rate)

    if form_data:
        if b"archive_offer" in form_data:
            try:
                swap_client.archiveOffer(offer_id)
                messages.append("Offer archived")
            except Exception as ex:
                err_messages.append("Archive offer failed: " + str(ex))
        if b"revoke_offer" in form_data:
            try:
                swap_client.revokeOffer(offer_id)
                messages.append("Offer revoked")
            except Exception as ex:
                err_messages.append("Revoke offer failed: " + str(ex))
        elif b"repeat_offer" in form_data:
            self.send_response(302)
            self.send_header("Location", "/newoffer?offer_from=" + offer_id.hex())
            self.end_headers()
            return bytes()
        elif b"edit_offer" in form_data:
            show_edit_form = True
            automation_filters = {"type_ind": Concepts.OFFER, "sort_by": "label"}
            extend_data["automation_strategies"] = swap_client.listAutomationStrategies(
                automation_filters
            )
        elif b"edit_offer_submit" in form_data:
            change_data = {}
            change_data["automation_strat_id"] = int(
                get_data_entry_or(form_data, "automation_strat_id", -1)
            )
            swap_client.editOffer(offer_id, change_data)
        elif b"newbid" in form_data:
            show_bid_form = True
        elif (
            b"sendbid" in form_data
            and b"confirm" in form_data
            and b"formid" in form_data
        ):
            try:
                addr_from = form_data[b"addr_from"][0].decode("utf-8")
                extend_data["nb_addr_from"] = addr_from
                if addr_from == "-1":
                    addr_from = None

                minutes_valid = int(form_data[b"validmins"][0].decode("utf-8"))
                extend_data["nb_validmins"] = minutes_valid

                extra_options = {
                    "valid_for_seconds": minutes_valid * 60,
                }
                if have_data_entry(form_data, "bid_rate"):
                    bid_rate = get_data_entry(form_data, "bid_rate")
                    extra_options["bid_rate"] = ci_to.make_int(bid_rate, r=1)

                if have_data_entry(form_data, "bid_amount"):
                    bid_amount = get_data_entry(form_data, "bid_amount")
                    amount_from = inputAmount(bid_amount, ci_from)
                else:
                    amount_from = offer.amount_from
                debugind = int(get_data_entry_or(form_data, "debugind", -1))

                if have_data_entry(form_data, "subfee_bid"):
                    prefunded_bid_tx: str = get_data_entry_or(
                        form_data, "prefunded_bid_tx", ""
                    )
                    ensure(
                        len(prefunded_bid_tx) > 0,
                        "Prefunded bid tx not found.",
                    )
                    extra_options["prefunded_tx"] = bytes.fromhex(prefunded_bid_tx)
                if have_data_entry(form_data, "bypass_fee_checks"):
                    extra_options["bypass_fee_validation"] = True

                sent_bid_id = swap_client.postBid(
                    offer_id,
                    amount_from,
                    addr_send_from=addr_from,
                    extra_options=extra_options,
                ).hex()

                if debugind > -1:
                    swap_client.setBidDebugInd(bytes.fromhex(sent_bid_id), debugind)

                self.send_response(302)
                self.send_header("Location", f"/bid/{sent_bid_id}")
                self.end_headers()
                return bytes()

            except Exception as ex:
                if self.server.swap_client.debug_logs:
                    self.server.swap_client.log.error(traceback.format_exc())
                err_messages.append("Send bid failed: " + str(ex))
                show_bid_form = True
        elif b"sendbid" in form_data:
            show_bid_form = True

    amount_to: int = offer.amount_to
    if amount_to is None:
        amount_to = (offer.amount_from * offer.rate) // ci_from.COIN()
    now: int = swap_client.getTime()
    data = {
        "tla_from": ci_from.ticker(),
        "tla_to": ci_to.ticker(),
        "state": strOfferState(offer.state),
        "coin_from": ci_from.coin_name(),
        "coin_to": ci_to.coin_name(),
        "coin_from_ind": int(ci_from.coin_type()),
        "coin_to_ind": int(ci_to.coin_type()),
        "coin_from_exp": ci_from.exp(),
        "coin_to_exp": ci_to.exp(),
        "amt_from": ci_from.format_amount(offer.amount_from),
        "amt_to": ci_to.format_amount(amount_to),
        "amt_bid_min": ci_from.format_amount(offer.min_bid_amount),
        "rate": ci_to.format_amount(offer.rate),
        "lock_type": getLockName(offer.lock_type),
        "lock_value": offer.lock_value,
        "addr_from": offer.addr_from,
        "addr_to": (
            "Public" if offer.addr_to == swap_client.network_addr else offer.addr_to
        ),
        "created_at": offer.created_at,
        "expired_at": offer.expire_at,
        "sent": offer.was_sent,
        "was_revoked": True if offer.active_ind == 2 else False,
        "show_bid_form": show_bid_form,
        "show_edit_form": show_edit_form,
        "amount_negotiable": offer.amount_negotiable,
        "rate_negotiable": offer.rate_negotiable,
        "earnest_burn": (
            swap_client.ci(Coins.PART).format_amount(offer.earnest_burn_amount)
            if offer.earnest_burn_amount
            else None
        ),
        "funds_proof": bool(offer.funds_proof),
        "bid_amount": bid_amount,
        "bid_rate": bid_rate,
        "debug_ui": swap_client.debug_ui,
        "automation_strat_id": -1,
        "is_expired": offer.expire_at <= now,
        "active_ind": offer.active_ind,
        "swap_type": strSwapDesc(offer.swap_type),
        "reverse": reverse_bid,
        "auto_accept_type": (
            offer.auto_accept_type if hasattr(offer, "auto_accept_type") else 0
        ),
    }
    data.update(extend_data)

    if (
        offer.lock_type == TxLockTypes.SEQUENCE_LOCK_TIME
        or offer.lock_type == TxLockTypes.ABS_LOCK_TIME
    ):
        if offer.lock_value > 60 * 60:
            data["lock_value_hr"] = " ({} hours)".format(offer.lock_value / (60 * 60))
        else:
            data["lock_value_hr"] = " ({} minutes)".format(offer.lock_value / 60)

    addr_from_label, addr_to_label = swap_client.getAddressLabel(
        [offer.addr_from, offer.addr_to]
    )
    if len(addr_from_label) > 0:
        data["addr_from_label"] = "(" + addr_from_label + ")"
    if len(addr_to_label) > 0:
        data["addr_to_label"] = "(" + addr_to_label + ")"

    if swap_client.debug_ui:
        data["debug_ind"] = debugind
        data["debug_options"] = [(int(t), t.name) for t in DebugTypes]

    ci_leader = ci_to if reverse_bid else ci_from

    if xmr_offer:
        chain_a_fee_rate: int = (
            xmr_offer.b_fee_rate if reverse_bid else xmr_offer.a_fee_rate
        )
        data["xmr_type"] = True
        data["a_fee_rate"] = ci_leader.format_amount(chain_a_fee_rate)

        try:
            a_fee_rate_now, fee_source = ci_leader.get_fee_rate()
            a_fee_rate_now = ci_leader.make_int(a_fee_rate_now)
            data["a_fee_rate_verify"] = ci_leader.format_amount(a_fee_rate_now)
            data["a_fee_rate_verify_src"] = fee_source

            warning_threshold: float = 1.2
            if chain_a_fee_rate * warning_threshold < a_fee_rate_now:
                data["a_fee_warn"] = "low"
            elif chain_a_fee_rate > a_fee_rate_now * warning_threshold:
                data["a_fee_warn"] = "high"
        except Exception as e:
            data["a_fee_rate_verify"] = "Unknown"
            data["a_fee_rate_verify_src"] = str(e)

        # Paid in coin_from, so sized by the offer's from rate, which is
        # a_fee_rate whichever chain coin_from is on, unless coin_from sets its
        # own redeem fee.
        redeem_fee_rate = ci_from.getRedeemFeeRate()
        if redeem_fee_rate is None:
            redeem_fee_rate = xmr_offer.a_fee_rate
        lock_spend_tx_fee: int = (
            ci_from.feeForVSize(
                redeem_fee_rate, ci_from.xmr_swap_b_lock_spend_tx_vsize()
            )
            if reverse_bid
            else ci_from.estLockSpendFee(redeem_fee_rate)
        )
        data["amt_from_lock_spend_tx_fee"] = ci_from.format_amount(lock_spend_tx_fee)

    if offer.was_sent:
        try:
            strategy = swap_client.getLinkedStrategy(Concepts.OFFER, offer_id)
            data["automation_strat_id"] = strategy[0]
            data["automation_strat_label"] = strategy[1]
        except Exception:
            pass  # None found

    bids = swap_client.listBids(offer_id=offer_id)
    formatted_bids = []
    amt_swapped = 0
    for b in bids:
        amount_from = b[4]
        rate = b[10]
        amt_swapped += amount_from
        formatted_bids.append(
            (
                b[2].hex(),
                ci_from.format_amount(amount_from),
                strBidState(b[5]),
                ci_to.format_amount(rate),
                b[11],
            )
        )
    data["amt_swapped"] = ci_from.format_amount(amt_swapped)

    try:
        tracking = swap_client.getOfferTrackingSummary(offer)
    except Exception as e:
        if swap_client.debug_logs:
            swap_client.log.warning(f"getOfferTrackingSummary failed: {e}")
        tracking = None
    if tracking is not None:
        data["tracking_mode"] = tracking["mode"]
        data["tracking_mode_str"] = tracking["mode_str"]
        data["tracking_exhausted"] = tracking["exhausted"]
        data["tracking_fills_completed"] = tracking["fills_completed"]
        data["tracking_max_fills"] = tracking["max_fills"]
        data["tracking_filled_amount"] = ci_from.format_amount(
            tracking["filled_amount"]
        )
        data["tracking_in_flight_amount"] = ci_from.format_amount(
            tracking["in_flight_amount"]
        )
        if tracking["total_budget"] > 0:
            data["tracking_total_budget"] = ci_from.format_amount(
                tracking["total_budget"]
            )
            filled = tracking["filled_amount"]
            total = tracking["total_budget"]
            data["tracking_progress_pct"] = (
                min(100, int(filled * 100 / total)) if total > 0 else 0
            )
        if tracking["remaining"] is not None:
            data["tracking_remaining"] = ci_from.format_amount(tracking["remaining"])
        if tracking["min_wallet_reserve"] > 0:
            data["tracking_min_wallet_reserve"] = ci_from.format_amount(
                tracking["min_wallet_reserve"]
            )
        data["tracking_ticker"] = ci_from.ticker()

    if show_bid_form:
        coin_to_variant = Coins(offer.coin_to)
        wallet_coin_to_id = int(ci_to.coin_type())

        swap_client.updateWalletsInfo(only_coin=wallet_coin_to_id)
        coin_to_wallet = swap_client.getCachedWalletsInfo(
            {"coin_id": wallet_coin_to_id}
        )[wallet_coin_to_id]
        if coin_to_variant == Coins.PART_ANON:
            balance_key = "anon_balance"
        elif coin_to_variant == Coins.PART_BLIND:
            balance_key = "blind_balance"
        else:
            balance_key = "balance"
        data["coin_to_balance"] = coin_to_wallet[balance_key]
        if coin_to_variant in swap_client.xmr_based_coins:
            data["coin_to_balance"] = coin_to_wallet.get(
                "max_lock_amount", data["coin_to_balance"]
            )
        elif coin_to_variant in swap_client.evm_contract_coins:
            data["coin_to_balance"] = ci_to.format_amount(
                max(0, evm_xmr_swap_1.evmSpendable(swap_client, coin_to_variant))
            )

        bid_can_subfee: bool = True
        if offer.swap_type != SwapTypes.XMR_SWAP:
            bid_can_subfee = False
        if coin_to_variant in swap_client.xmr_based_coins:
            bid_can_subfee = False
        if not reverse_bid and coin_to_variant in (Coins.PART_ANON, Coins.PART_BLIND):
            bid_can_subfee = False
        if offer.amount_negotiable is False:
            bid_can_subfee = False
        data["bid_can_subfee"] = bid_can_subfee

    addrs = None
    earnest_burn_history = None
    earnest_burn_price = None
    if show_bid_form is not None:
        addrs = swap_client.listSMSGAddresses("bid")
        if offer.earnest_burn_amount:
            earnest_burn_history, earnest_burn_price = _earnestBurnHistory(
                swap_client, offer
            )
        maker_bid_addr = swap_client.getBidAddressForMaker(offer.addr_from)
        if maker_bid_addr is not None:
            addrs = [a for a in addrs if a[0] != maker_bid_addr]
            addrs.insert(0, (maker_bid_addr, "(used with this maker)"))
            data.setdefault("nb_addr_from", maker_bid_addr)

    template = server.env.get_template("offer.html")
    return self.render_template(
        template,
        {
            "offer_id": offer_id.hex(),
            "sent_bid_id": sent_bid_id,
            "messages": messages,
            "err_messages": err_messages,
            "data": data,
            "bids": formatted_bids,
            "addrs": addrs,
            "earnest_burn_history": earnest_burn_history,
            "earnest_burn_price": earnest_burn_price,
            "earnest_burn_window": earnest_burn.VALUE_WINDOW,
            "summary": summary,
        },
    )


def format_timestamp(
    timestamp: int, with_ago: bool = True, is_expired: bool = False
) -> str:
    current_time = int(time.time())

    if is_expired:
        time_diff = timestamp - current_time
        if time_diff <= 0:
            return "Expired"
    else:
        time_diff = current_time - timestamp

    if time_diff <= 172800:
        hours_ago = time_diff // 3600
        minutes_ago = (time_diff % 3600) // 60

        if hours_ago == 0:
            if minutes_ago == 1:
                return "1 min ago" if with_ago else "1 min"
            else:
                return f"{minutes_ago} mins ago" if with_ago else f"{minutes_ago} mins"
        elif hours_ago == 1:
            if minutes_ago == 0:
                return "1h ago" if with_ago else "1h"
            else:
                return (
                    f"1h {minutes_ago}min ago" if with_ago else f"1h {minutes_ago}min"
                )
        else:
            if minutes_ago == 0:
                return f"{int(hours_ago)}h ago" if with_ago else f"{int(hours_ago)}h"
            else:
                return (
                    f"{int(hours_ago)}h {minutes_ago}min ago"
                    if with_ago
                    else f"{int(hours_ago)}h {minutes_ago}min"
                )
    else:
        return time.strftime("%Y-%m-%d", time.localtime(timestamp))


def page_offers(self, url_split, post_string, sent=False):
    server = self.server
    swap_client = server.swap_client
    swap_client.checkSystemStatus()
    summary = swap_client.getSummary()

    filters = {
        "coin_from": -1,
        "coin_to": -1,
        "page_no": 1,
        "limit": PAGE_LIMIT,
        "sort_by": "created_at",
        "sort_dir": "desc",
        "sent_from": "any" if sent is False else "only",
        "active": "any",
        "auto_accept_type": "any",
    }

    filter_prefix = "page_offers_sent" if sent else "page_offers"
    messages = []
    form_data = self.checkForm(post_string, "offers", messages)
    if form_data:
        if have_data_entry(form_data, "clearfilters"):
            swap_client.clearFilters(filter_prefix)
        else:
            filters["coin_from"] = setCoinFilter(form_data, "coin_from")
            filters["coin_to"] = setCoinFilter(form_data, "coin_to")

            if have_data_entry(form_data, "sort_by"):
                sort_by = get_data_entry(form_data, "sort_by")
                ensure(sort_by in ["created_at", "rate"], "Invalid sort by")
                filters["sort_by"] = sort_by
            if have_data_entry(form_data, "sort_dir"):
                sort_dir = get_data_entry(form_data, "sort_dir")
                ensure(sort_dir in ["asc", "desc"], "Invalid sort dir")
                filters["sort_dir"] = sort_dir
            if have_data_entry(form_data, "sent_from"):
                sent_from = get_data_entry(form_data, "sent_from")
                ensure(sent_from in ["any", "only"], "Invalid sent filter")
                filters["sent_from"] = sent_from
            if have_data_entry(form_data, "auto_accept_type"):
                auto_accept_type = get_data_entry(form_data, "auto_accept_type")
                ensure(
                    auto_accept_type in ["any", "0", "1", "2"],
                    "Invalid auto accept type filter",
                )
                if auto_accept_type == "any":
                    filters["auto_accept_type"] = "any"
                else:
                    filters["auto_accept_type"] = int(auto_accept_type)
            if have_data_entry(form_data, "active"):
                active_filter = get_data_entry(form_data, "active")
                ensure(
                    active_filter
                    in ["any", "active", "expired", "revoked", "archived"],
                    "Invalid active filter",
                )
                filters["active"] = active_filter

            set_pagination_filters(form_data, filters)
        if have_data_entry(form_data, "applyfilters"):
            swap_client.setFilters(filter_prefix, filters)
    else:
        saved_filters = swap_client.getFilters(filter_prefix)
        if saved_filters:
            filters.update(saved_filters)

    if filters["sent_from"] == "only":
        sent = True
    else:
        sent = False
    offers = swap_client.listOffers(sent, filters)

    now: int = swap_client.getTime()
    formatted_offers = []
    tla_from = ""
    tla_to = ""

    for row in offers:
        o = row
        ci_from = swap_client.ci(Coins(o.coin_from))
        ci_to = swap_client.ci(Coins(o.coin_to))
        is_expired = o.expire_at <= now
        amount_negotiable = "Yes" if o.amount_negotiable else "No"
        formatted_created_at = format_timestamp(o.created_at, with_ago=True)
        formatted_expired_at = format_timestamp(
            o.expire_at, with_ago=False, is_expired=True
        )
        tla_from = ci_from.ticker()
        tla_to = ci_to.ticker()
        amount_to: int = o.amount_to
        if amount_to is None:
            amount_to = (o.amount_from * o.rate) // ci_from.COIN()
        formatted_offers.append(
            (
                formatted_created_at,
                o.offer_id.hex(),
                ci_from.coin_name(),
                ci_to.coin_name(),
                ci_from.format_amount(o.amount_from),
                ci_to.format_amount(amount_to),
                ci_to.format_amount(o.rate),
                "Public" if o.addr_to == swap_client.network_addr else o.addr_to,
                o.addr_from,
                o.was_sent,
                None,  # placeholder, was completed_amount
                is_expired,
                o.active_ind,
                formatted_expired_at,
                strSwapDesc(o.swap_type),
                amount_negotiable,
                tla_from,
                tla_to,
            )
        )

    coins_from, coins_to = listAvailableCoins(swap_client, split_from=True)

    offers_count = len(formatted_offers)

    enabled_chart_coins = swap_client.getChartCoins()

    template = server.env.get_template("offers.html")
    return self.render_template(
        template,
        {
            "page_type": "Your Offers" if sent else "Order Book",
            "page_button": "hidden" if sent or offers_count <= 30 else "",
            "page_type_description": (
                "Your entire offer history."
                if sent
                else "Consult available offers in the order book and initiate a coin swap."
            ),
            "show_chart": (
                False if sent else swap_client.settings.get("show_chart", True)
            ),
            "coins_from": coins_from,
            "coins": coins_to,
            "messages": messages,
            "filters": filters,
            "offers": formatted_offers,
            "summary": summary,
            "sent_offers": sent,
            "offers_count": offers_count,
            "tla_from": tla_from,
            "tla_to": tla_to,
            "enabled_chart_coins": enabled_chart_coins,
        },
    )
