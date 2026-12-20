# -*- coding: utf-8 -*-

# Copyright (c) 2020-2024 tecnovert
# Copyright (c) 2024-2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import json
import struct
from basicswap.util import (
    hex_or_none,
    make_int,
    format_timestamp,
)
from basicswap.chainparams import (
    Coins,
    chainparams,
    evm_contract_coins,
    getCoinIdFromTicker,
)
from basicswap.basicswap_util import (
    ActionTypes,
    BidStates,
    DebugTypes,
    bidStatesForSwapType,
    canAcceptBidState,
    getLastBidState,
    inactive_states,
    isErrorBidState,
    isFailingBidState,
    strBidState,
    strTxState,
    strTxType,
    SwapTypes,
    TxLockTypes,
    TxStates,
    TxTypes,
)

from basicswap.protocols.xmr_swap_1 import getChainBSplitKey, getChainBRemoteSplitKey
import basicswap.protocols.evm_xmr_swap_1 as evm_xmr_swap_1
from basicswap.interface.base import Curves

PAGE_LIMIT = 1000


def getCoinType(coin_type_ind):
    # coin_type_ind can be int id or str ticker
    try:
        return int(coin_type_ind)
    except Exception:
        return getCoinIdFromTicker(coin_type_ind, inc_variant=True)


def validateAmountString(amount, ci):
    if not isinstance(amount, str):
        return
    ar = amount.split(".")
    if len(ar) > 1 and len(ar[1]) > ci.exp():
        raise ValueError("Too many decimal places in amount {}".format(amount))


def inputAmount(amount_str, ci):
    validateAmountString(amount_str, ci)
    return make_int(amount_str, ci.exp(), r=1)


def get_data_entry_or(post_data, name, default):
    if "is_json" in post_data:
        return post_data.get(name, default)
    key_bytes = name.encode("utf-8")
    if key_bytes in post_data:
        return post_data[key_bytes][0].decode("utf-8")
    return default


def get_data_entry(post_data, name):
    if "is_json" in post_data:
        return post_data[name]
    return post_data[name.encode("utf-8")][0].decode("utf-8")


def have_data_entry(post_data, name):
    if "is_json" in post_data:
        return name in post_data
    return name.encode("utf-8") in post_data


def setCoinFilter(form_data, field_name):
    try:
        coin_type = getCoinType(get_data_entry(form_data, field_name))
    except Exception:
        return -1
    if coin_type == -1:
        return -1
    try:
        return Coins(coin_type)
    except Exception:
        raise ValueError("Unknown Coin Type {}".format(str(field_name)))


def set_pagination_filters(form_data, filters):
    if form_data and have_data_entry(form_data, "pageback"):
        filters["page_no"] = int(form_data[b"pageno"][0]) - 1
        if filters["page_no"] < 1:
            filters["page_no"] = 1
    elif form_data and have_data_entry(form_data, "pageforwards"):
        filters["page_no"] = int(form_data[b"pageno"][0]) + 1

    no_limit = False
    if form_data:
        if "is_json" in form_data:
            no_limit = form_data.get("no_limit", False)
        else:
            no_limit = b"no_limit" in form_data

    if no_limit:
        filters["offset"] = 0
        filters["limit"] = None
    else:
        if filters["page_no"] > 1:
            filters["offset"] = (filters["page_no"] - 1) * PAGE_LIMIT
        filters["limit"] = PAGE_LIMIT


def get_data_with_pagination(data, filters):
    if filters.get("limit") is None:
        return data

    offset = filters.get("offset", 0)
    limit = filters.get("limit", PAGE_LIMIT)
    return data[offset : offset + limit]


def getTxIdHex(bid, tx_type, suffix):
    if tx_type == TxTypes.ITX:
        obj = bid.initiate_tx
    elif tx_type == TxTypes.PTX:
        obj = bid.participate_tx
    else:
        return "Unknown Type"

    if not obj:
        return "None"
    if not obj.txid:
        return "None"
    return obj.txid.hex() + suffix


def getTxSpendHex(bid, tx_type):
    if tx_type == TxTypes.ITX:
        obj = bid.initiate_tx
    elif tx_type == TxTypes.PTX:
        obj = bid.participate_tx
    else:
        return "Unknown Type"

    if not obj:
        return "None"
    if not obj.spend_txid:
        return "None"
    return obj.spend_txid.hex() + " {}".format(obj.spend_n)


def listBidStates(swap_type=None):
    states = (
        bidStatesForSwapType(swap_type) if swap_type is not None else list(BidStates)
    )
    return [(int(s), strBidState(s)) for s in states]


def listBidActions():
    rv = []
    for a in ActionTypes:
        rv.append((int(a), a.name))
    return rv


def describeEvmXmrState(bid, offer, evm_swap, ci_from, ci_to) -> str:
    evm_is_from: bool = Coins(offer.coin_from) in evm_contract_coins
    evm: str = (ci_from if evm_is_from else ci_to).ticker()
    xmr: str = (ci_to if evm_is_from else ci_from).ticker()
    state = bid.state
    if state == BidStates.BID_ACCEPTED:
        return f"Bid accepted, waiting for the {evm} lock"
    if state == BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED:
        if evm_swap is None or evm_swap.b_lock_tx_id is None:
            return f"{evm} lock sent, waiting for the {xmr} lock"
        return f"{xmr} lock sent, waiting for it to confirm and the {evm} lock to be released"
    if state == BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED:
        return f"Both locks confirmed, waiting for the {evm} side to release the {evm} lock"
    if state == BidStates.XMR_SWAP_LOCK_RELEASED:
        return f"{evm} lock released, waiting for the {xmr} side to claim it"
    if state == BidStates.XMR_SWAP_SCRIPT_TX_REDEEMED:
        return f"{evm} lock claimed, waiting for the {evm} side to spend the {xmr} lock"
    if state == BidStates.XMR_SWAP_NOSCRIPT_TX_REDEEMED:
        return f"{xmr} lock spend tx sent, waiting for it to confirm in chain"
    return ""


def txDepth(swap_client, ci, height, tip=None) -> int | None:
    """Confirmations of a tx mined at height, from tip or the cached chain height."""
    if tip is None:
        tip = swap_client.coin_clients[ci.coin_type()]["chain_height"]
    if not tip or not height:
        return None
    # XMR-based chain heights count blocks, so the difference is the depth
    return tip - height + (0 if ci.coin_type() in swap_client.xmr_based_coins else 1)


def addEvmXmrSwapData(
    swap_client, data, bid, offer, evm_swap, show_txns, show_lock_transfers
) -> None:
    evm_is_from: bool = Coins(offer.coin_from) in evm_contract_coins
    ci_evm = swap_client.ci(Coins(offer.coin_from if evm_is_from else offer.coin_to))
    ci_xmr = swap_client.ci(Coins(offer.coin_to if evm_is_from else offer.coin_from))
    evm: str = ci_evm.ticker()
    data["evm_xmr_swap"] = True
    data["coin_a_lock_refund_tx_est_final"] = "None"
    if evm_swap is None:
        return
    if evm_swap.timeout1:
        data["evm_timeouts"] = [
            (f"{evm} lock refundable until (unless released)", evm_swap.timeout1),
            (f"{evm} lock claimable until", evm_swap.timeout2),
            (f"{evm} lock late refund until", evm_swap.timeout3),
            (f"{evm} lock claimable again from", evm_swap.timeout3),
        ]
    if not show_txns:
        return

    txns = []
    # The cached height is polled every 20-30s, behind a receipt on a fast chain
    evm_tip = None
    # Each call can wait out the RPC timeout on every endpoint, so one failure ends them
    evm_reachable: bool = True
    for tx_type, txid in (
        (f"{evm} Lock", evm_swap.evm_lock_tx_id),
        (f"{evm} Lock Claim", evm_swap.evm_spend_tx_id),
        (f"{evm} Lock Refund", evm_swap.evm_refund_tx_id),
        (f"{evm} Gas Drip", evm_swap.gas_drip_txid),
    ):
        if txid is None:
            continue
        confirms = None
        if evm_reachable:
            try:
                receipt = ci_evm.rpc.get_receipt(txid)
                if receipt is not None:
                    if evm_tip is None:
                        evm_tip = ci_evm.getChainHeight()
                    confirms = txDepth(
                        swap_client, ci_evm, receipt["blockNumber"], evm_tip
                    )
            except Exception as e:
                evm_reachable = False
                swap_client.log.debug(f"{evm} tx {txid.hex()} lookup failed: {e}")
        txns.append({"type": tx_type, "txid": txid.hex(), "confirms": confirms})
    if evm_swap.b_lock_tx_id is not None:
        height = bid.xmr_b_lock_tx.chain_height if bid.xmr_b_lock_tx else None
        txns.append(
            {
                "type": "Chain B Lock",
                "txid": evm_swap.b_lock_tx_id.hex(),
                "confirms": txDepth(swap_client, ci_xmr, height),
            }
        )
    for tx_type, tx in bid.txns.items():
        if tx.txid is None:
            continue
        txns.append(
            {
                "type": strTxType(tx_type),
                "txid": tx.txid.hex(),
                "confirms": txDepth(swap_client, ci_xmr, tx.chain_height),
            }
        )
    data["txns"] = txns

    if (
        ci_xmr.curve_type() == Curves.ed25519
        and evm_swap.evm_kbv
        and evm_swap.xmr_kbv
        and evm_swap.evm_pkbs
        and evm_swap.xmr_pkbs
    ):
        kbv, Kbs = evm_xmr_swap_1.sharedKeys(swap_client, ci_xmr, evm_swap)
        data["xmr_b_shared_address"] = ci_xmr.encodeSharedAddress(
            ci_xmr.getPubkey(kbv), Kbs
        )
        data["xmr_b_shared_viewkey"] = ci_xmr.encodeKey(kbv)
        if show_lock_transfers:
            data["lock_transfers"] = json.dumps(
                ci_xmr.showLockTransfers(kbv, Kbs, bid.chain_b_height_start),
                indent=4,
            )
    elif show_lock_transfers:
        data["lock_transfers"] = "Shared address not yet known."


def describeBid(
    swap_client,
    bid,
    xmr_swap,
    offer,
    xmr_offer,
    bid_events,
    edit_bid,
    show_txns,
    view_tx_ind=None,
    for_api=False,
    show_lock_transfers=False,
):
    ci_from = swap_client.ci(Coins(offer.coin_from))
    ci_to = swap_client.ci(Coins(offer.coin_to))

    reverse_bid: bool = swap_client.is_reverse_ads_bid(offer.coin_from, offer.coin_to)
    ci_leader = ci_to if reverse_bid else ci_from
    ci_follower = ci_from if reverse_bid else ci_to
    if offer.swap_type == SwapTypes.EVM_XMR_SWAP and (
        Coins(offer.coin_to) in evm_contract_coins
    ):
        ci_leader, ci_follower = ci_to, ci_from

    bid_amount: int = bid.amount
    bid_amount_to: int = bid.amount_to
    bid_rate: int = offer.rate if bid.rate is None else bid.rate

    initiator_role: str = "offerer"  # Leader
    participant_role: str = "bidder"  # Follower
    if reverse_bid:
        bid_amount = bid.amount_to
        bid_amount_to = bid.amount
        bid_rate = ci_from.make_int(bid.amount / bid.amount_to, r=1)
        initiator_role = "bidder"
        participant_role = "offerer"

    state_description = ""
    if offer.swap_type == SwapTypes.SELLER_FIRST:
        if bid.state == BidStates.BID_SENT:
            state_description = "Waiting for seller to accept."
        elif bid.state == BidStates.BID_RECEIVED:
            state_description = "Waiting for seller to accept."
        elif bid.state == BidStates.BID_ACCEPTED:
            if not bid.initiate_tx:
                state_description = "Waiting for seller to send initiate tx."
            else:
                state_description = "Waiting for initiate tx to confirm."
        elif bid.state == BidStates.SWAP_INITIATED:
            state_description = (
                "Waiting for participate txn to be confirmed in {} chain".format(
                    ci_follower.ticker()
                )
            )
        elif bid.state == BidStates.SWAP_PARTICIPATING:
            if bid.was_sent:
                state_description = (
                    "Waiting for participate txn to be spent in {} chain".format(
                        ci_follower.ticker()
                    )
                )
            else:
                state_description = (
                    "Waiting for initiate txn to be spent in {} chain".format(
                        ci_leader.ticker()
                    )
                )
        elif bid.state == BidStates.SWAP_COMPLETED:
            state_description = "Swap completed"
            if (
                bid.getITxState() == TxStates.TX_REDEEMED
                and bid.getPTxState() == TxStates.TX_REDEEMED
            ):
                state_description += " successfully"
            else:
                state_description += (
                    ", ITX "
                    + strTxState(bid.getITxState())
                    + ", PTX "
                    + strTxState(bid.getPTxState())
                )
        elif bid.state == BidStates.SWAP_TIMEDOUT:
            state_description = "Timed out waiting for initiate txn"
        elif bid.state == BidStates.BID_ABANDONED:
            state_description = "Bid abandoned"
        elif bid.state == BidStates.BID_ERROR:
            state_description = "Bid error"
    elif offer.swap_type == SwapTypes.EVM_XMR_SWAP and (
        evm_description := describeEvmXmrState(bid, offer, xmr_swap, ci_from, ci_to)
    ):
        state_description = evm_description
    elif offer.swap_type in (SwapTypes.XMR_SWAP, SwapTypes.EVM_XMR_SWAP):
        if bid.state == BidStates.BID_SENT:
            state_description = "Bid sent, waiting for offerer to accept"
        elif bid.state == BidStates.BID_RECEIVING:
            # Offerer receiving bid from bidder
            state_description = "Receiving bid, waiting for it to be fully received"
        elif canAcceptBidState(bid.state):
            # Offerer received bid from bidder
            # TODO: Manual vs automatic
            state_description = "Bid received, waiting to be accepted"
        elif bid.state == BidStates.BID_RECEIVING_ACC:
            state_description = "Receiving accepted bid message"
        elif bid.state == BidStates.BID_ACCEPTED:
            state_description = "Bid accepted, waiting for bidder to respond"
        elif bid.state == BidStates.SWAP_DELAYING:
            last_state = getLastBidState(bid.states)
            if canAcceptBidState(last_state):
                state_description = "Pausing briefly before accepting bid"
            elif last_state == BidStates.BID_RECEIVING_ACC:
                state_description = "Pausing briefly before responding to accepted bid"
            elif last_state == BidStates.XMR_SWAP_SCRIPT_TX_REDEEMED:
                state_description = f"Pausing briefly before spending from {ci_follower.ticker()} lock tx"
            elif last_state == BidStates.BID_ACCEPTED:
                state_description = (
                    f"Pausing briefly before sending {ci_leader.ticker()} lock tx"
                )
            else:
                state_description = "Pausing briefly before next automated action"
        elif bid.state == BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_TX_SIGS:
            state_description = f"Exchanged lock tx signatures, waiting for {ci_leader.ticker()} lock tx"
        elif bid.state == BidStates.XMR_SWAP_EARNEST_BURN_WAIT:
            state_description = "Waiting for the bidder's earnest burn to confirm"
        elif bid.state == BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_SPEND_TX:
            state_description = f"Exchanged lock spend tx, waiting for {ci_leader.ticker()} lock tx to confirm"
        elif bid.state == BidStates.XMR_SWAP_HAVE_SCRIPT_COIN_SPEND_TX:
            state_description = f"{ci_leader.ticker()} lock tx sent, waiting for it to confirm in chain ({ci_leader.blocks_confirmed} blocks)"
        elif bid.state == BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED:
            if xmr_swap.b_lock_tx_id is None:
                state_description = f"{ci_leader.ticker()} lock tx confirmed, waiting for {ci_follower.ticker()} lock tx"
            else:
                state_description = f"{ci_follower.ticker()} lock tx sent, waiting for it to confirm in chain ({ci_follower.blocks_confirmed} blocks)"
        elif bid.state == BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED:
            state_description = f"Both lock txs confirmed, waiting for {initiator_role} to release the {ci_leader.ticker()} lock tx"
        elif bid.state == BidStates.XMR_SWAP_LOCK_RELEASED:
            state_description = f"Lock released, waiting for {participant_role} to spend from {ci_leader.ticker()} lock tx"
        elif bid.state == BidStates.XMR_SWAP_SCRIPT_TX_REDEEMED:
            state_description = f"{ci_leader.ticker()} lock tx spent, waiting for {initiator_role} to spend from {ci_follower.ticker()} lock tx"
        elif bid.state == BidStates.XMR_SWAP_NOSCRIPT_TX_REDEEMED:
            state_description = f"{ci_follower.ticker()} lock tx spend tx sent, waiting for it to confirm in chain"
        elif bid.state == BidStates.XMR_SWAP_SCRIPT_TX_PREREFUND:
            if bid.was_sent:
                state_description = f"Pre-refund tx in chain, waiting for {initiator_role} to redeem or locktime to expire"
            else:
                state_description = "Pre-refund tx in chain, redeeming output"
        elif bid.state == BidStates.SWAP_COMPLETED:
            state_description = "Swap completed successfully"
        elif bid.state == BidStates.XMR_SWAP_NOSCRIPT_TX_RECOVERED:
            state_description = (
                f"{ci_follower.ticker()} lock tx recovered after failed swap"
            )
        elif bid.state == BidStates.XMR_SWAP_FAILED_REFUNDED:
            state_description = "Swap failed, locked coins were refunded"
        elif bid.state == BidStates.XMR_SWAP_FAILED_SWIPED:
            state_description = "Swap failed, the other party claimed the refund"
        elif bid.state == BidStates.XMR_SWAP_FAILED:
            state_description = "Swap failed"
        elif bid.state == BidStates.XMR_SWAP_FAILED_NOTHING_TO_RECOVER:
            state_description = "Swap failed, nothing was locked to recover"
        elif bid.state == BidStates.XMR_SWAP_FAILED_EARNEST_BURN_UNPAID:
            state_description = "Swap failed, the bidder didn't pay the earnest burn"

    if state_description == "":
        if bid.state == BidStates.SWAP_TIMEDOUT:
            state_description = "Swap timed out"
        elif bid.state == BidStates.BID_ABANDONED:
            state_description = "Bid abandoned, no longer processed"
        elif bid.state == BidStates.BID_ERROR:
            state_description = "Bid error, check events for details"
        elif bid.state == BidStates.BID_REJECTED:
            state_description = "Bid rejected by offerer"
        elif bid.state == BidStates.BID_EXPIRED:
            state_description = "Bid expired before being accepted"
        elif bid.state == BidStates.BID_AACCEPT_DELAY:
            state_description = "Waiting for auto-accept delay"
        elif bid.state == BidStates.BID_AACCEPT_FAIL:
            state_description = "Auto-accept failed, bid can be accepted manually"
        elif bid.state == BidStates.BID_REQUEST_SENT:
            state_description = "Bid request sent, waiting for response"
        elif bid.state == BidStates.BID_REQUEST_ACCEPTED:
            state_description = "Bid request accepted"

    addr_label = swap_client.getAddressLabel(
        [
            bid.bid_addr,
        ]
    )[0]

    can_abandon: bool = bid.state not in (
        BidStates.BID_ABANDONED,
        BidStates.SWAP_COMPLETED,
    )

    data = {
        "coin_from": ci_from.coin_name(),
        "coin_to": ci_to.coin_name(),
        "amt_from": ci_from.format_amount(bid_amount),
        "amt_to": ci_to.format_amount(bid_amount_to),
        "bid_rate": ci_to.format_amount(bid_rate),
        "ticker_from": ci_from.ticker(),
        "ticker_to": ci_to.ticker(),
        "bid_state": strBidState(bid.state),
        "bid_state_ind": int(bid.state),
        "state_description": state_description,
        "itx_state": strTxState(bid.getITxState()),
        "ptx_state": strTxState(bid.getPTxState()),
        "offer_id": bid.offer_id.hex(),
        "addr_from": bid.bid_addr,
        "addr_from_label": addr_label,
        "addr_fund_proof": bid.proof_address,
        "created_at": (
            bid.created_at
            if for_api
            else format_timestamp(bid.created_at, with_seconds=True)
        ),
        "created_at_timestamp": bid.created_at,
        "state_time_timestamp": getLastStateTimestamp(bid),
        "expired_at": (
            bid.expire_at
            if for_api
            else format_timestamp(bid.expire_at, with_seconds=True)
        ),
        "was_sent": bid.was_sent,
        "was_received": bid.was_received,
        "initiate_tx": getTxIdHex(bid, TxTypes.ITX, " " + ci_leader.ticker()),
        "initiate_conf": (
            "None"
            if (not bid.initiate_tx or not bid.initiate_tx.conf)
            else bid.initiate_tx.conf
        ),
        "participate_tx": getTxIdHex(bid, TxTypes.PTX, " " + ci_follower.ticker()),
        "participate_conf": (
            "None"
            if (not bid.participate_tx or not bid.participate_tx.conf)
            else bid.participate_tx.conf
        ),
        "show_txns": show_txns,
        "can_abandon": can_abandon,
        "events": bid_events,
        "debug_ui": swap_client.debug_ui,
        "reverse_bid": reverse_bid,
        "message_nets": bid.message_nets,
    }

    if not for_api and offer.swap_type in (SwapTypes.XMR_SWAP, SwapTypes.EVM_XMR_SWAP):
        data["bid_rate_inverse"] = (
            ci_from.format_amount(ci_from.make_int(ci_to.COIN() / bid_rate, r=1))
            if bid_rate > 0
            else None
        )
        data["progress_steps"] = describeAdsProgress(
            bid, xmr_swap, ci_leader.ticker(), ci_follower.ticker()
        )

    if edit_bid:
        data["bid_state_ind"] = int(bid.state)
        data["bid_states"] = listBidStates(offer.swap_type)

        if swap_client.debug_ui:
            data["debug_ind"] = bid.debug_ind
            data["debug_options"] = [(int(t), t.name) for t in DebugTypes]

    if show_txns:
        if offer.swap_type == SwapTypes.XMR_SWAP:
            txns = []
            if bid.xmr_a_lock_tx:
                txns.append(
                    {
                        "type": "Chain A Lock",
                        "txid": hex_or_none(bid.xmr_a_lock_tx.txid),
                        "confirms": txDepth(
                            swap_client, ci_leader, bid.xmr_a_lock_tx.chain_height
                        ),
                    }
                )
            if bid.xmr_a_lock_spend_tx:
                txns.append(
                    {
                        "type": "Chain A Lock Spend",
                        "txid": bid.xmr_a_lock_spend_tx.txid.hex(),
                    }
                )
            if bid.xmr_b_lock_tx:
                txns.append(
                    {
                        "type": "Chain B Lock",
                        "txid": bid.xmr_b_lock_tx.txid.hex(),
                        "confirms": txDepth(
                            swap_client, ci_follower, bid.xmr_b_lock_tx.chain_height
                        ),
                    }
                )
            if bid.xmr_b_lock_tx and bid.xmr_b_lock_tx.spend_txid:
                spend_tx = bid.getTxnByTxid(bid.xmr_b_lock_tx.spend_txid)
                txns.append(
                    {
                        "type": "Chain B Lock Spend",
                        "txid": bid.xmr_b_lock_tx.spend_txid.hex(),
                        "confirms": txDepth(
                            swap_client,
                            ci_follower,
                            spend_tx.chain_height if spend_tx else None,
                        ),
                    }
                )
            if xmr_swap.a_lock_refund_tx:
                refund_tx = bid.txns.get(TxTypes.XMR_SWAP_A_LOCK_REFUND)
                txns.append(
                    {
                        "type": strTxType(TxTypes.XMR_SWAP_A_LOCK_REFUND),
                        "txid": xmr_swap.a_lock_refund_tx_id.hex(),
                        "confirms": txDepth(
                            swap_client,
                            ci_leader,
                            refund_tx.block_height if refund_tx else None,
                        ),
                    }
                )
            if xmr_swap.a_lock_refund_spend_tx:
                refund_spend_tx = bid.txns.get(TxTypes.XMR_SWAP_A_LOCK_REFUND_SPEND)
                txns.append(
                    {
                        "type": strTxType(TxTypes.XMR_SWAP_A_LOCK_REFUND_SPEND),
                        "txid": xmr_swap.a_lock_refund_spend_tx_id.hex(),
                        "confirms": txDepth(
                            swap_client,
                            ci_leader,
                            refund_spend_tx.chain_height if refund_spend_tx else None,
                        ),
                    }
                )
            for tx_type, tx in bid.txns.items():
                if tx.txid is None or tx_type in (
                    TxTypes.XMR_SWAP_A_LOCK_REFUND,
                    TxTypes.XMR_SWAP_A_LOCK_REFUND_SPEND,
                    TxTypes.XMR_SWAP_B_LOCK_SPEND,
                    TxTypes.XMR_SWAP_B_LOCK_REFUND,
                ):
                    continue
                txns.append({"type": strTxType(tx_type), "txid": tx.txid.hex()})
            data["txns"] = txns

            data["xmr_b_shared_address"] = (
                ci_to.encodeSharedAddress(xmr_swap.pkbv, xmr_swap.pkbs)
                if xmr_swap.pkbs
                else None
            )
            data["xmr_b_shared_viewkey"] = (
                ci_to.encodeKey(xmr_swap.vkbv) if xmr_swap.vkbv else None
            )

            if swap_client.debug_ui:
                try:
                    data["xmr_b_half_privatekey"] = getChainBSplitKey(
                        swap_client, bid, xmr_swap, offer
                    )
                except Exception as e:  # noqa: F841
                    swap_client.log.debug(
                        f"Unable to get xmr_b_half_privatekey for bid: {swap_client.log.id(bid.bid_id)}"
                    )
                try:
                    remote_split_key = getChainBRemoteSplitKey(
                        swap_client, bid, xmr_swap, offer
                    )
                    if remote_split_key:
                        data["xmr_b_half_privatekey_remote"] = remote_split_key
                except Exception as e:  # noqa: F841
                    # Reduce log clutter.  Log only when node is expected to have remote key.
                    if (
                        bid.was_sent
                        and bid.xmr_a_lock_tx
                        and bid.xmr_a_lock_tx.state == TxStates.TX_REFUNDED
                    ) or (
                        bid.was_received
                        and bid.xmr_a_lock_tx
                        and bid.xmr_a_lock_tx.state == TxStates.TX_REDEEMED
                    ):
                        swap_client.log.debug(
                            f"Unable to get xmr_b_half_privatekey_remote for bid: {swap_client.log.id(bid.bid_id)}"
                        )

            if show_lock_transfers:
                if xmr_swap.pkbs:
                    data["lock_transfers"] = json.dumps(
                        ci_to.showLockTransfers(
                            xmr_swap.vkbv, xmr_swap.pkbs, bid.chain_b_height_start
                        ),
                        indent=4,
                    )
                else:
                    data["lock_transfers"] = "Shared address not yet known."
        else:
            data["initiate_tx_refund"] = (
                "None" if not bid.initiate_txn_refund else bid.initiate_txn_refund.hex()
            )
            data["participate_tx_refund"] = (
                "None"
                if not bid.participate_txn_refund
                else bid.participate_txn_refund.hex()
            )
            data["initiate_tx_spend"] = getTxSpendHex(bid, TxTypes.ITX)
            data["participate_tx_spend"] = getTxSpendHex(bid, TxTypes.PTX)

            if bid.initiate_tx and bid.initiate_tx.tx_data is not None:
                data["initiate_tx_inputs"] = ci_from.listInputs(bid.initiate_tx.tx_data)
            if bid.participate_tx and bid.participate_tx.tx_data is not None:
                data["initiate_tx_inputs"] = ci_from.listInputs(
                    bid.participate_tx.tx_data
                )

    if offer.swap_type == SwapTypes.EVM_XMR_SWAP:
        addEvmXmrSwapData(
            swap_client, data, bid, offer, xmr_swap, show_txns, show_lock_transfers
        )

    if offer.swap_type == SwapTypes.XMR_SWAP:
        data["coin_a_ticker"] = ci_leader.ticker()
        data["coin_a_lock_refund_tx_est_final"] = "None"
        data["coin_a_lock_refund_swipe_tx_est_final"] = "None"

        if offer.lock_type == TxLockTypes.SEQUENCE_LOCK_TIME:
            if bid.xmr_a_lock_tx and bid.xmr_a_lock_tx.block_time:
                raw_sequence = ci_leader.getExpectedSequence(
                    offer.lock_type, offer.lock_value
                )
                seconds_locked = ci_leader.decodeSequence(raw_sequence)
                # Measured from the median time past of the block before the lock tx's,
                # as BIP68 does, not from the lock tx's block header time
                coin_mtp = ci_leader.getMedianTimePastAtHeight(
                    max(bid.xmr_a_lock_tx.block_height - 1, 0)
                )
                if coin_mtp is not None:
                    data["coin_a_lock_refund_tx_est_final"] = coin_mtp + seconds_locked
                data["coin_a_last_median_time"] = swap_client.coin_clients[
                    ci_leader.coin_type()
                ]["chain_median_time"]

            if TxTypes.XMR_SWAP_A_LOCK_REFUND in bid.txns:
                refund_tx = bid.txns[TxTypes.XMR_SWAP_A_LOCK_REFUND]
                if refund_tx.block_time is not None:
                    raw_sequence = ci_leader.getExpectedSequence(
                        offer.lock_type, offer.lock_value
                    )
                    seconds_locked = ci_leader.decodeSequence(raw_sequence)
                    refund_mtp = ci_leader.getMedianTimePastAtHeight(
                        max(refund_tx.block_height - 1, 0)
                    )
                    if refund_mtp is not None:
                        data["coin_a_lock_refund_swipe_tx_est_final"] = (
                            refund_mtp + seconds_locked
                        )

        if view_tx_ind:
            data["view_tx_ind"] = view_tx_ind
            view_tx_id = bytes.fromhex(view_tx_ind)

            if xmr_swap:
                if view_tx_id == xmr_swap.a_lock_tx_id and xmr_swap.a_lock_tx:
                    data["view_tx_hex"] = xmr_swap.a_lock_tx.hex()
                    data["chain_a_lock_tx_inputs"] = ci_leader.listInputs(
                        xmr_swap.a_lock_tx
                    )
                if (
                    view_tx_id == xmr_swap.a_lock_refund_tx_id
                    and xmr_swap.a_lock_refund_tx
                ):
                    data["view_tx_hex"] = xmr_swap.a_lock_refund_tx.hex()
                if (
                    view_tx_id == xmr_swap.a_lock_refund_spend_tx_id
                    and xmr_swap.a_lock_refund_spend_tx
                ):
                    data["view_tx_hex"] = xmr_swap.a_lock_refund_spend_tx.hex()
                if (
                    view_tx_id == xmr_swap.a_lock_spend_tx_id
                    and xmr_swap.a_lock_spend_tx
                ):
                    data["view_tx_hex"] = xmr_swap.a_lock_spend_tx.hex()

                if "view_tx_hex" in data:
                    data["view_tx_desc"] = json.dumps(
                        ci_leader.describeTx(data["view_tx_hex"]), indent=4
                    )
    else:
        if offer.lock_type == TxLockTypes.SEQUENCE_LOCK_TIME:
            if bid.initiate_tx and bid.initiate_tx.block_time is not None:
                raw_sequence = ci_leader.getExpectedSequence(
                    offer.lock_type, offer.lock_value
                )
                seconds_locked = ci_leader.decodeSequence(raw_sequence)
                data["itx_refund_tx_est_final"] = (
                    bid.initiate_tx.block_time + seconds_locked
                )
            if bid.participate_tx and bid.participate_tx.block_time is not None:
                raw_sequence = ci_follower.getExpectedSequence(
                    offer.lock_type, offer.lock_value // 2
                )
                seconds_locked = ci_follower.decodeSequence(raw_sequence)
                data["ptx_refund_tx_est_final"] = (
                    bid.participate_tx.block_time + seconds_locked
                )

    return data


ADS_PROGRESS_STEP = {
    BidStates.BID_ACCEPTED: 1,
    BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_TX_SIGS: 1,
    BidStates.XMR_SWAP_EARNEST_BURN_WAIT: 1,
    BidStates.XMR_SWAP_MSG_SCRIPT_LOCK_SPEND_TX: 1,
    BidStates.XMR_SWAP_HAVE_SCRIPT_COIN_SPEND_TX: 1,
    BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED: 2,
    BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED: 4,
    BidStates.XMR_SWAP_LOCK_RELEASED: 5,
    BidStates.XMR_SWAP_SCRIPT_TX_REDEEMED: 6,
    BidStates.XMR_SWAP_NOSCRIPT_TX_REDEEMED: 6,
    BidStates.SWAP_COMPLETED: 7,
}


def stateEntries(states: bytes):
    """(state, timestamp) for each 12-byte entry of a states log."""
    for i in range(len(states) // 12):
        yield struct.unpack_from("<iq", states, i * 12)


def describeAdsProgress(bid, swap, leader: str, follower: str):
    labels = (
        "Bid sent",
        "Accepted",
        f"{leader} locked",
        f"{follower} lock sent",
        f"{follower} lock confirmed",
        f"{leader} lock released",
        f"{leader} claimed",
        "Complete",
    )
    reached_at = {0: bid.created_at}
    for state, ts in stateEntries(bid.states):
        step = ADS_PROGRESS_STEP.get(state)
        if step is not None:
            reached_at.setdefault(step, ts)
    reached = max(reached_at)
    if swap is not None and swap.b_lock_tx_id is not None:
        reached = max(reached, 3)

    failed = bid.state != BidStates.SWAP_COMPLETED and (
        isFailingBidState(bid.state)
        or isErrorBidState(bid.state)
        or bid.state in inactive_states
    )
    steps = []
    for i, label in enumerate(labels):
        if i <= reached:
            status = "done"
        elif i == reached + 1 and not failed:
            status = "current"
        else:
            status = "todo"
        steps.append({"label": label, "status": status, "at": reached_at.get(i)})
    if failed:
        steps[-1] = {
            "label": strBidState(bid.state),
            "status": "fail",
            "at": getLastStateTimestamp(bid),
        }
    return steps


def listOldBidStates(bid):
    old_states = [
        (ts, "Bid " + strBidState(state)) for state, ts in stateEntries(bid.states)
    ]
    for prefix, tx in (("ITX", bid.initiate_tx), ("PTX", bid.participate_tx)):
        if tx and tx.states is not None:
            for state, ts in stateEntries(tx.states):
                if state != TxStates.TX_NONE:
                    old_states.append((ts, prefix + " " + strTxState(state)))
    if len(old_states) > 0:
        old_states.sort(key=lambda x: x[0])
    return old_states


def getLastStateTimestamp(bid):
    if not bid.states or len(bid.states) < 12:
        return None
    num_states = len(bid.states) // 12
    last_entry = struct.unpack_from("<iq", bid.states[(num_states - 1) * 12 :])
    return last_entry[1]


def getCoinName(c):
    if c == Coins.PART_ANON:
        return chainparams[Coins.PART]["name"].capitalize() + " Anon"
    if c == Coins.PART_BLIND:
        return chainparams[Coins.PART]["name"].capitalize() + " Blind"
    if c == Coins.LTC_MWEB:
        return chainparams[Coins.LTC]["name"].capitalize() + " MWEB"

    coin_chainparams = chainparams[c]
    if "display_name" in coin_chainparams:
        return coin_chainparams["display_name"]
    return coin_chainparams["name"].capitalize()


def listAvailableCoins(swap_client, with_variants=True, split_from=False):
    coins_from = []
    coins = []
    for k, v in swap_client.coin_clients.items():
        if k not in chainparams:
            continue
        if v["connection_type"] in ("rpc", "electrum", "web3"):
            coins.append((int(k), getCoinName(k)))
            if split_from:
                coins_from.append(coins[-1])
            if with_variants and k == Coins.PART:
                for v in (Coins.PART_ANON, Coins.PART_BLIND):
                    coins.append((int(v), getCoinName(v)))
                    if split_from:
                        coins_from.append(coins[-1])
            if with_variants and k == Coins.LTC:
                for v in (Coins.LTC_MWEB,):
                    pass  # Add when swappable
    if split_from:
        return coins_from, coins
    return coins


def listAvailableCoinsWithBalances(swap_client, with_variants=True, split_from=False):
    swap_client.updateWalletsInfo()
    wallets = swap_client.getCachedWalletsInfo()

    coins_from = []
    coins = []

    for k, v in swap_client.coin_clients.items():
        if k not in chainparams:
            continue
        if v["connection_type"] in ("rpc", "electrum", "web3"):

            balance = "0.0"
            if k in wallets:
                w = wallets[k]
                if "balance" in w and "error" not in w and "no_data" not in w:
                    balance = w["balance"]

            coin_entry = (int(k), getCoinName(k), balance)
            coins.append(coin_entry)
            if split_from:
                coins_from.append(coin_entry)

            if with_variants and k == Coins.PART:

                for variant in (Coins.PART_ANON, Coins.PART_BLIND):
                    variant_balance = "0.0"
                    if k in wallets:
                        w = wallets[k]
                        if "error" not in w and "no_data" not in w:
                            if variant == Coins.PART_ANON and "anon_balance" in w:
                                variant_balance = w["anon_balance"]
                            elif variant == Coins.PART_BLIND and "blind_balance" in w:
                                variant_balance = w["blind_balance"]

                    variant_entry = (
                        int(variant),
                        getCoinName(variant),
                        variant_balance,
                    )
                    coins.append(variant_entry)
                    if split_from:
                        coins_from.append(variant_entry)

            if with_variants and k == Coins.LTC:

                for variant in (Coins.LTC_MWEB,):
                    variant_balance = "0.0"
                    if k in wallets:
                        w = wallets[k]
                        if (
                            "error" not in w
                            and "no_data" not in w
                            and "mweb_balance" in w
                        ):
                            variant_balance = w["mweb_balance"]

                    variant_entry = (
                        int(variant),
                        getCoinName(variant),
                        variant_balance,
                    )

                    pass

    if split_from:
        return coins_from, coins
    return coins


def checkAddressesOwned(swap_client, ci, wallet_info):
    try:
        _, is_locked = swap_client.getLockedState()
        if is_locked:
            return
    except Exception:
        return

    if getattr(ci, "_connection_type", "rpc") == "electrum":
        wm = ci.getWalletManager() if hasattr(ci, "getWalletManager") else None
        if wm is None or not wm.isInitialized(ci.coin_type()):
            ci._log.debug(
                "Skipping address ownership check for {}: wallet manager not initialised".format(
                    ci.coin_name()
                )
            )
            return

    def addressUnowned(address: str) -> bool:
        try:
            if ci.isAddressMine(address):
                return False
        except Exception as e:
            ci._log.debug("isAddressMine failed: {}".format(e))
            return False
        try:
            ci.getWalletInfo()
        except Exception as e:
            ci._log.debug(
                "Skipping address regeneration for {}, wallet unresponsive: {}".format(
                    ci.coin_name(), e
                )
            )
            return False
        return True

    if "stealth_address" in wallet_info:

        if wallet_info["stealth_address"] != "?":
            if addressUnowned(wallet_info["stealth_address"]):
                ci._log.warning(
                    "Unowned stealth address: {} - clearing cache and regenerating".format(
                        wallet_info["stealth_address"]
                    )
                )
                key_str = "stealth_addr_" + ci.coin_name().lower()
                swap_client.clearStringKV(key_str)
                try:
                    new_addr = ci.getNewStealthAddress()
                    swap_client.setStringKV(key_str, new_addr)
                    wallet_info["stealth_address"] = new_addr
                    ci._log.info(
                        "Regenerated stealth address for {}".format(ci.coin_name())
                    )
                except Exception as e:
                    ci._log.error("Failed to regenerate stealth address: {}".format(e))
                    wallet_info["stealth_address"] = "Error: unowned address"
            elif (
                swap_client._restrict_unknown_seed_wallets and not ci.knownWalletSeed()
            ):
                wallet_info["stealth_address"] = "WARNING: Unknown wallet seed"

    if "deposit_address" in wallet_info:
        if wallet_info["deposit_address"] != "Refresh necessary":
            if addressUnowned(wallet_info["deposit_address"]):
                ci._log.warning(
                    "Unowned deposit address: {} - clearing cache and regenerating".format(
                        wallet_info["deposit_address"]
                    )
                )
                key_str = "receive_addr_" + ci.coin_name().lower()
                swap_client.clearStringKV(key_str)
                try:
                    coin_type = ci.coin_type()
                    new_addr = swap_client.getReceiveAddressForCoin(coin_type)
                    swap_client.setStringKV(key_str, new_addr)
                    wallet_info["deposit_address"] = new_addr
                    ci._log.info(
                        "Regenerated deposit address for {}".format(ci.coin_name())
                    )
                except Exception as e:
                    ci._log.error("Failed to regenerate deposit address: {}".format(e))
                    wallet_info["deposit_address"] = "Error: unowned address"
            elif (
                swap_client._restrict_unknown_seed_wallets and not ci.knownWalletSeed()
            ):
                wallet_info["deposit_address"] = "WARNING: Unknown wallet seed"


def validateTextInput(text, name, messages, max_length=None):
    if max_length is not None and len(text) > max_length:
        messages.append(f"Error: {name} is too long")
        return False
    if len(text) > 0 and all(c.isalnum() or c.isspace() for c in text) is False:
        messages.append(f"Error: {name} must consist of only letters and digits")
        return False
    return True
