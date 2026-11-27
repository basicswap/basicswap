# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

"""
Protocol interface and bid-state driver for EVM<->XMR swaps through the
SwapCreator contract, from the basicswap branch of our atomic-swap fork.

The EVM side (leader) escrows with newSwap, committing to both sides'
secp256k1 keys, and the XMR side (follower) locks XMR to the joint address.
Each side's spend half is valid on both curves, proven by the DLEAG sent with
the bid and the accept, so the secret claim() or refund() reveals is that
side's Monero spend half. View halves go over SMSG.

Windows: the EVM side refunds before timeout1 (unless ready) or from timeout2
to timeout3; the XMR side claims once ready or from timeout1 until timeout2,
and again from timeout3, which pays it and lets a stalled EVM side still take
the XMR, as adaptor-sig's mercy does. Refund and claim never overlap, but a tx
mined outside its window reverts and still reveals its key, so BasicSwap
sends each one well inside it: a window's start must be past in a confirmed
block, and its end a margin away.
"""

import json
import traceback

from basicswap.util import ensure, TemporaryError
from basicswap.chainparams import Coins
from basicswap.basicswap_util import (
    ActionTypes,
    AddressTypes,
    BidStates,
    DebugTypes,
    canAcceptBidState,
    EventLogTypes,
    getLastBidState,
    KeyTypes,
    MessageNetworkLinkTypes,
    MessageTypes,
    NotificationTypes as NT,
    SwapTypes,
    TxTypes,
    XmrSplitMsgTypes,
)
from basicswap.db import (
    Bid,
    Concepts,
    EvmXmrSwap,
    Offer,
)
from basicswap.messages_npb import (
    EvmXmrBidMessage,
    EvmXmrBidAcceptMessage,
    EvmXmrLockMessage,
)
from basicswap.interface.base import Curves
from basicswap.interface.evm import keys as evmkeys
from basicswap.interface.evm.swapfactory import SwapFactory
from basicswap.interface.evm.rpc import EthRpcError, ReceiptTimeout
from basicswap import multibid
from basicswap.network.bsx_network import networkTypeToID
from basicswap.network.util import getMsgPubkey
from . import ProtocolInterface

PROTOCOL_VERSION_EVM_XMR = 2
# Peers at this version or later read smsg 2.3
PROTOCOL_VERSION_EVM_XMR_HEADER_SIGNED = 2
MINPROTO_VERSION_EVM_XMR = 1
MIN_LOCK_SECONDS = 4 * 60 * 60


class EvmXmrSwapInterface(ProtocolInterface):
    swap_type = SwapTypes.EVM_XMR_SWAP


def weAreEvmSide(self, offer, bid) -> bool:
    """The maker sends coin_from, the bidder coin_to; the EVM-coin sender is the EVM side."""
    evm_is_from: bool = Coins(offer.coin_from) in self.evm_contract_coins
    return evm_is_from if bid.was_received else (not evm_is_from)


def evmAmountsForBid(self, offer, bid):
    """(EVM amount, XMR amount) for a bid, either direction, in each coin's units."""
    if Coins(offer.coin_from) in self.evm_contract_coins:
        return int(bid.amount), int(bid.amount_to)
    return int(bid.amount_to), int(bid.amount)


def evmCoin(self, coin_from, coin_to):
    return coin_from if Coins(coin_from) in self.evm_contract_coins else coin_to


def xmrCoin(self, coin_from, coin_to):
    return coin_to if Coins(coin_from) in self.evm_contract_coins else coin_from


def _xmrInterface(self, offer):
    return self.ci(xmrCoin(self, offer.coin_from, offer.coin_to))


def _lockFeeRate(self, ci_xmr) -> int:
    # Monero's wallet picks its own fee
    if ci_xmr.coin_type() in self.xmr_based_coins:
        return 0
    fee_rate, _ = ci_xmr.get_fee_rate(ci_xmr._conf_target)
    return ci_xmr.make_int(fee_rate)


def followerLockFee(self, ci_xmr) -> int:
    return ci_xmr.feeForVSize(_lockFeeRate(self, ci_xmr), ci_xmr.est_lock_tx_vsize())


def lockSweepFee(self, ci_xmr) -> int:
    fee_rate = ci_xmr.getRedeemFeeRate()
    if fee_rate is None:
        fee_rate = _lockFeeRate(self, ci_xmr)
    return ci_xmr.feeForVSize(fee_rate, ci_xmr.xmr_swap_b_lock_spend_tx_vsize())


def _debugTweak(self, bid, cursor) -> None:
    if self.countBidEvents(bid, EventLogTypes.DEBUG_TWEAK_APPLIED, cursor) < 1:
        self.logBidEvent(
            bid.bid_id,
            EventLogTypes.DEBUG_TWEAK_APPLIED,
            f"ind {bid.debug_ind}",
            cursor,
        )


def _keyProofMessage(evm_side: bool) -> str:
    return "proof kbsl owned for swap" if evm_side else "proof kbsf owned for swap"


def _contract(self, evm_swap):
    return self.ci(evm_swap.evm_coin).getContract(address=evm_swap.contract_address)


def _chainTime(self, evm_swap) -> int:
    return self.ci(evm_swap.evm_coin).rpc.get_block_time()


_EVM_XMR_TERMINAL_STATES = (
    BidStates.SWAP_COMPLETED,
    BidStates.XMR_SWAP_FAILED_REFUNDED,
    BidStates.XMR_SWAP_FAILED_NOTHING_TO_RECOVER,
    BidStates.BID_ERROR,
    BidStates.BID_ABANDONED,
    BidStates.BID_REJECTED,
    BidStates.BID_EXPIRED,
    # Nothing is locked: the EVM side can't time out once its lock is sent
    BidStates.SWAP_TIMEDOUT,
)


def evmAddressInOpenSwaps(self, evm_coin, address: str, cursor) -> bool:
    """True while an unfinished bid's escrow is tied to address."""
    terminal: str = ", ".join(str(int(s)) for s in _EVM_XMR_TERMINAL_STATES)
    return (
        cursor.execute(
            "SELECT 1 FROM evm_xmr_swaps s JOIN bids b ON b.bid_id = s.bid_id "
            "WHERE s.evm_coin = :evm_coin "
            "AND (LOWER(s.evm_addr) = :addr OR LOWER(s.xmr_side_addr) = :addr) "
            f"AND b.state NOT IN ({terminal}) LIMIT 1",
            {"evm_coin": int(evm_coin), "addr": address.lower()},
        ).fetchone()
        is not None
    )


# --- keys --------------------------------------------------------------------


def _sides(we_are_evm: bool):
    return ("evm", "xmr") if we_are_evm else ("xmr", "evm")


def _setOwnKeys(
    self, ci_xmr, evm_swap, created_at: int, we_are_evm: bool, offer_id: bytes, cursor
) -> bytes:
    """Derive our halves from the seed; returns the spend half's DLEAG, or its key
    proof where coin B is secp256k1."""
    for_ed25519: bool = ci_xmr.curve_type() == Curves.ed25519
    evm_swap.contract_count = self.getNewContractId(cursor)
    view_type, spend_type = (
        (KeyTypes.KBVL, KeyTypes.KBSL) if we_are_evm else (KeyTypes.KBVF, KeyTypes.KBSF)
    )

    def pathKey(key_type) -> bytes:
        return self.getPathKey(
            evm_swap.evm_coin,
            ci_xmr.interface_type(),
            created_at,
            evm_swap.contract_count,
            key_type,
            for_ed25519=for_ed25519,
        )

    kbv: bytes = pathKey(view_type)
    kbs: bytes = pathKey(spend_type)
    if for_ed25519:
        proof: bytes = ci_xmr.proveDLEAG(kbs)
        pkas: bytes = proof[0:33]
    else:
        proof = ci_xmr.signKeyProof(kbs, _keyProofMessage(we_are_evm), offer_id)
        pkas = ci_xmr.getPubkey(kbs)
    ours, _ = _sides(we_are_evm)
    setattr(evm_swap, f"{ours}_kbv", kbv)
    setattr(evm_swap, f"{ours}_kbs", kbs)
    setattr(evm_swap, f"{ours}_pkbs", ci_xmr.getPubkey(kbs))
    setattr(evm_swap, f"{ours}_pkas", pkas)
    return proof


def _storePeerMessage(self, evm_swap, msg_data, peer_is_evm: bool) -> None:
    """The peer's view half and first DLEAG part; checked once the DLEAG is complete."""
    peer, _ = _sides(peer_is_evm)
    setattr(evm_swap, f"{peer}_kbv", bytes(msg_data.kbv))
    evm_swap.peer_dleag = bytes(msg_data.kbs_dleag)
    if not peer_is_evm:
        ci_evm = self.ci(evm_swap.evm_coin)
        ensure(ci_evm.isValidAddress(msg_data.claimer_addr), "Invalid claimer address")
        evm_swap.xmr_side_addr = msg_data.claimer_addr
        evm_swap.gas_request = msg_data.gas_request


def _swapsInProgress(self, evm_coin, evm_side: bool):
    for bid_id, (bid, offer) in self.swaps_in_progress.items():
        if (
            offer.swap_type == SwapTypes.EVM_XMR_SWAP
            and Coins(evmCoin(self, offer.coin_from, offer.coin_to)) == Coins(evm_coin)
            and weAreEvmSide(self, offer, bid) == evm_side
        ):
            yield bid_id, bid, offer


def _gasRequest(self, evm_coin) -> int:
    """XMR side: wei to ask for so this claim and those in progress are covered."""
    ci_evm = self.ci(evm_coin)
    in_progress: int = sum(1 for _ in _swapsInProgress(self, evm_coin, False))
    needed: int = ci_evm.dripGasCost() * (in_progress + 1)
    return max(0, needed - ci_evm.rpc.get_balance(ci_evm.account.address))


def _assemblePeerDleag(
    self, ci_xmr, cursor, bid, evm_swap, msg_type, addr_from, addr_to, header_signed
) -> None:
    if ci_xmr.curve_type() != Curves.ed25519:
        return
    if len(evm_swap.peer_dleag) < ci_xmr.lengthDLEAG():
        evm_swap.peer_dleag += self.splitDleag(
            cursor, bid.bid_id, msg_type, addr_from, addr_to, evm_swap, header_signed
        )


def _checkPeerKeys(self, ci_xmr, evm_swap, peer_is_evm: bool, offer_id: bytes) -> None:
    peer, _ = _sides(peer_is_evm)
    ensure(ci_xmr.verifyKey(getattr(evm_swap, f"{peer}_kbv")), "Invalid peer view key")
    proof: bytes = evm_swap.peer_dleag
    if ci_xmr.curve_type() == Curves.ed25519:
        ensure(ci_xmr.verifyDLEAG(proof), "Invalid DLEAG proof")
        pkas: bytes = proof[0:33]
        pkbs: bytes = proof[33 : 33 + 32]
    else:
        pkbs = ci_xmr.verifyKeyProof(proof, _keyProofMessage(peer_is_evm), offer_id)
        pkas = pkbs
    ensure(ci_xmr.verifyPubkey(pkbs), "Invalid peer spend pubkey")
    setattr(evm_swap, f"{peer}_pkas", pkas)
    setattr(evm_swap, f"{peer}_pkbs", pkbs)


def _checkDistinctKeys(self, ci_xmr, evm_swap) -> None:
    ensure(evm_swap.evm_pkbs != evm_swap.xmr_pkbs, "Duplicate spend pubkey")
    ensure(
        ci_xmr.getPubkey(evm_swap.evm_kbv) != ci_xmr.getPubkey(evm_swap.xmr_kbv),
        "Duplicate view pubkey",
    )


def sharedKeys(self, ci_xmr, evm_swap):
    """(joint private view key, joint public spend key)"""
    return (
        ci_xmr.sumKeys(evm_swap.evm_kbv, evm_swap.xmr_kbv),
        ci_xmr.sumPubkeys(evm_swap.evm_pkbs, evm_swap.xmr_pkbs),
    )


def _revealedKey(self, ci_xmr, revealed: bytes, expect_pkbs: bytes) -> bytes:
    ensure(ci_xmr.getPubkey(revealed) == expect_pkbs, "Revealed key mismatch")
    return revealed


# --- the on-chain swap -------------------------------------------------------


def _nonce(bid_id: bytes) -> int:
    return int.from_bytes(bid_id, "big")


def _swap(self, offer, bid, evm_swap) -> tuple:
    evm_amount, _ = evmAmountsForBid(self, offer, bid)
    return _contract(self, evm_swap).make_swap(
        evm_swap.evm_addr,
        evm_swap.xmr_side_addr,
        evmkeys.commitment(evm_swap.xmr_pkas),
        evmkeys.commitment(evm_swap.evm_pkas),
        evm_swap.timeout1,
        evm_swap.timeout2,
        evm_swap.timeout3,
        self.ci(evm_swap.evm_coin).toWei(evm_amount),
        _nonce(bid.bid_id),
    )


def _lockReceipt(self, evm_swap):
    return self.ci(evm_swap.evm_coin).rpc.get_receipt(evm_swap.evm_lock_tx_id)


def _evmLock(self, offer, bid, evm_swap):
    """(swap, state, revealed key); state is INVALID, PENDING, READY, CLAIMED or REFUNDED."""
    swap = _swap(self, offer, bid, evm_swap)
    contract = _contract(self, evm_swap)
    stage: str = contract.stage(swap)
    if stage != "COMPLETED":
        return swap, stage, None
    kind, secret = contract.completion(swap)
    return swap, kind, evmkeys.revealed_key(secret)


def evmSwapNeeds(ci_evm) -> int:
    """Coin units an EVM-side swap needs beyond its escrow: its fees and refund reserve."""
    gas_price: int = ci_evm.rpc.gas_price()
    return ci_evm.estSwapFee(gas_price=gas_price) + ci_evm.refundReserve(gas_price)


def evmFree(self, evm_coin, exclude_bid: bytes = None) -> int:
    """Balance less what open EVM-side swaps may still spend: the escrow and lock
    gas until the lock is sent, setReady until it is, the drip until it's sent,
    and a refund reserve."""
    ci_evm = self.ci(evm_coin)
    free: int = ci_evm.getSpendableBalance()
    gas_price = None
    cursor = None
    try:
        for bid_id, bid, offer in _swapsInProgress(self, evm_coin, True):
            if bid_id == exclude_bid:
                continue
            if gas_price is None:
                gas_price = ci_evm.rpc.gas_price()
            free -= ci_evm.refundReserve(gas_price)
            if bid.state == BidStates.BID_ACCEPTED:
                free -= evmAmountsForBid(self, offer, bid)[0] + ci_evm.estSwapFee(
                    gas_price=gas_price
                )
                continue
            if cursor is None:
                cursor = self.openDB()
            evm_swap = self.queryOne(EvmXmrSwap, cursor, {"bid_id": bid_id})
            free -= ci_evm.estSwapFee(
                lock=False,
                ready=bid.state
                in (
                    BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED,
                    BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED,
                ),
                drip=evm_swap is not None and _dripDue(evm_swap),
                gas_price=gas_price,
            )
    finally:
        if cursor is not None:
            self.closeDB(cursor, commit=False)
    return free


def evmSpendable(self, evm_coin, exclude_bid: bytes = None) -> int:
    """Balance a new EVM-side swap can escrow, after open swaps and its own needs."""
    return evmFree(self, evm_coin, exclude_bid) - evmSwapNeeds(self.ci(evm_coin))


def ensureEvmFunds(self, evm_coin, amount: int, exclude_bid: bytes = None) -> None:
    ci_evm = self.ci(evm_coin)
    spendable: int = evmSpendable(self, evm_coin, exclude_bid)
    ensure(
        amount <= spendable,
        f"{ci_evm.coin_name()} balance too low: {ci_evm.format_amount(amount)} needed, "
        f"{ci_evm.format_amount(max(0, spendable))} free after fees, refund reserves "
        "and open swaps",
    )


def xmrLockMinMargin(self, ci_xmr) -> int:
    """Least time left before timeout1 to send the XMR lock with: the EVM side
    refunds once two release margins are left without a confirmed lock."""
    return self.getBLockMinMargin(ci_xmr, None) + self._sc_lock_release_min_margin


def _confirmedHeight(self, evm_swap) -> int:
    return self.ci(evm_swap.evm_coin).confirmedHeight()


def _confirmedChainTime(self, evm_swap) -> int:
    """Time of the block at blocks_confirmed depth; a timeout past it stays past."""
    rpc = self.ci(evm_swap.evm_coin).rpc
    return rpc.get_block(_confirmedHeight(self, evm_swap))["timestamp"]


def _evmClaimable(evm_swap, state_name, now, confirmed_now, margin: int) -> bool:
    if state_name not in ("PENDING", "READY"):
        return False
    if confirmed_now >= evm_swap.timeout3:
        return True
    if now >= evm_swap.timeout2 - margin:
        return False
    return state_name == "READY" or confirmed_now >= evm_swap.timeout1


def _evmRefundable(evm_swap, state_name, now, confirmed_now, margin: int) -> bool:
    if state_name not in ("PENDING", "READY"):
        return False
    if state_name == "PENDING" and now < evm_swap.timeout1 - margin:
        return True
    return confirmed_now >= evm_swap.timeout2 and now < evm_swap.timeout3 - margin


def _validateEvmLock(self, offer, evm_swap, swap, now: int) -> bool:
    """XMR side: False while the lock is too shallow; raises if it isn't the agreed swap."""
    ci_evm = self.ci(evm_swap.evm_coin)
    receipt = _lockReceipt(self, evm_swap)
    if receipt is None:
        raise TemporaryError("EVM lock receipt not available yet")
    ensure(receipt["status"] == 1, "EVM lock tx failed")
    contract = _contract(self, evm_swap)
    ensure(
        contract.lock_swap_id(receipt) == contract.swap_id(swap),
        "EVM lock tx created another swap",
    )
    duration: int = int(offer.lock_value)
    ensure(
        evm_swap.timeout2 - evm_swap.timeout1 == duration
        and evm_swap.timeout3 - evm_swap.timeout2 == duration
        and evm_swap.timeout1 <= now + duration,
        "EVM lock timeouts differ from the offer",
    )
    depth: int = ci_evm.rpc.get_block_number() - receipt["blockNumber"] + 1
    if depth < ci_evm.blocks_confirmed:
        return False
    return not _anyBlocked(
        self, ci_evm, (contract.escrow_address(swap), evm_swap.xmr_side_addr)
    )


def ensureContractUnblocked(ci_evm, address: str) -> None:
    """A blocklisted swap contract can't take new locks."""
    ensure(
        not ci_evm.isBlocked(address),
        f"{ci_evm.coin_name()} swap contract {address} is blocklisted",
    )


def _anyBlocked(self, ci_evm, addresses) -> bool:
    """Blocked addresses can't pay out, so the swap could only end in a revert."""
    for address in addresses:
        if ci_evm.isBlocked(address):
            self.log.warning(f"{address} is on the {ci_evm.coin_name()} blocklist.")
            return True
    return False


def _xmrRestoreHeight(self, ci_xmr, cursor=None) -> int:
    """The joint watch wallet scans from here: the XMR lock comes after the bid."""
    return max(ci_xmr.getChainHeight(), self.getWalletRestoreHeight(ci_xmr, cursor))


# --- bid handshake -----------------------------------------------------------


def postEvmXmrBid(
    self, offer_id: bytes, amount: int, addr_send_from: str = None, extra_options={}
) -> bytes:
    """Bidder: send an EvmXmrBidMessage for an EVM<->XMR offer."""
    self.log.debug(f"postEvmXmrBid {self.log.id(offer_id)}")
    try:
        cursor = self.openDB()
        offer = self.getOffer(offer_id, cursor=cursor)
        ensure(offer, f"Offer not found: {self.log.id(offer_id)}.")
        ensure(offer.swap_type == SwapTypes.EVM_XMR_SWAP, "Not an EVM<->XMR offer")
        ensure(
            offer.protocol_version >= MINPROTO_VERSION_EVM_XMR,
            "Incompatible offer protocol version",
        )
        ensure(offer.expire_at > self.getTime(), "Offer has expired")
        ensure(offer.active_ind == 1, "Offer not active")
        # One bid row can't play both sides of an EVM swap
        ensure(not offer.was_sent, "Can't bid on your own EVM<->XMR offer")

        coin_from = Coins(offer.coin_from)
        coin_to = Coins(offer.coin_to)
        ci_from = self.ci(coin_from)
        self.checkCoinsReady(coin_from, coin_to)

        bid_created_at: int = self.getTime()
        valid_for_seconds: int = extra_options.get("valid_for_seconds", 60 * 10)
        self.validateBidValidTime(
            offer.swap_type, offer.coin_from, offer.coin_to, valid_for_seconds
        )

        amount, amount_to, bid_rate = self.setBidAmounts(
            amount, offer, extra_options, ci_from
        )
        self.validateBidAmount(offer, amount, bid_rate)

        bid_addr: str = self.prepareSMSGAddress(
            addr_send_from, AddressTypes.BID, cursor
        )
        bid_message_nets = self.selectMessageNetStringForConcept(
            Concepts.OFFER, offer.offer_id, offer.message_nets, cursor
        )

        bid = Bid(
            protocol_version=self.bidProtocolVersion(PROTOCOL_VERSION_EVM_XMR),
            active_ind=1,
            offer_id=offer_id,
            amount=amount,
            amount_to=amount_to,
            rate=bid_rate,
            created_at=bid_created_at,
            expire_at=bid_created_at + valid_for_seconds,
            bid_addr=bid_addr,
            was_sent=True,
            was_received=False,
            message_nets=bid_message_nets,
        )

        evm_coin = evmCoin(self, coin_from, coin_to)
        we_are_evm: bool = weAreEvmSide(self, offer, bid)
        ci_evm = self.ci(evm_coin)
        ci_xmr = _xmrInterface(self, offer)
        ci_evm.rpc.base_and_tip()
        if we_are_evm:
            ensureEvmFunds(self, evm_coin, amount_to)
        else:
            self.ensureWalletCanSend(
                ci_xmr,
                offer.swap_type,
                amount_to,
                followerLockFee(self, ci_xmr),
                for_offer=False,
            )
        evm_swap = EvmXmrSwap(
            evm_coin=int(evm_coin),
            contract_address=ci_evm.getContractAddress(),
        )
        ensureContractUnblocked(ci_evm, evm_swap.contract_address)
        self.setMsgSplitInfo(evm_swap)
        bid.chain_b_height_start = _xmrRestoreHeight(self, ci_xmr, cursor)
        dleag: bytes = _setOwnKeys(
            self, ci_xmr, evm_swap, bid_created_at, we_are_evm, offer.offer_id, cursor
        )
        my_addr: str = ci_evm.getNewAddress()
        if we_are_evm:
            evm_swap.evm_addr = my_addr
        else:
            evm_swap.xmr_side_addr = my_addr

        split_size_init, _ = evm_swap.getMsgSplitInfo()
        msg_buf = EvmXmrBidMessage()
        msg_buf.protocol_version = bid.protocol_version
        msg_buf.offer_msg_id = offer_id
        msg_buf.time_valid = valid_for_seconds
        msg_buf.amount = amount
        msg_buf.amount_to = amount_to
        msg_buf.claimer_addr = "" if we_are_evm else my_addr
        msg_buf.kbv = evm_swap.evm_kbv if we_are_evm else evm_swap.xmr_kbv
        msg_buf.kbs_dleag = dleag[:split_size_init]
        msg_buf.gas_request = 0 if we_are_evm else _gasRequest(self, evm_coin)
        msg_buf.message_nets = self.getMessageNetsString()

        payload_hex = (
            str.format("{:02x}", MessageTypes.EVM_XMR_BID_FL) + msg_buf.to_bytes().hex()
        )
        msg_valid: int = max(self.SMSG_SECONDS_IN_HOUR, valid_for_seconds)
        bid_id = self.sendMessage(
            bid_addr,
            offer.addr_from,
            payload_hex,
            msg_valid,
            cursor,
            linked_type=Concepts.BID,
            timestamp=bid_created_at,
            message_nets=bid.message_nets,
            header_signed=self.headerSignedForPeers(offer, bid),
        )
        bid.bid_id = bid_id
        evm_swap.bid_id = bid_id
        self.sendXmrSplitMessages(
            XmrSplitMsgTypes.BID,
            bid_addr,
            offer.addr_from,
            evm_swap,
            dleag,
            msg_valid,
            {},
            cursor,
            message_nets=bid.message_nets,
            parent_msg_id=bid_id,
            header_signed=self.headerSignedForPeers(offer, bid),
        )
        bid.setState(BidStates.BID_SENT)
        self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap)
        self.commitDB()
        self.log.info(f"Sent EVM_XMR_BID_FL {self.log.id(bid_id)}")
        return bid_id
    finally:
        self.closeDB(cursor)


def processEvmXmrBid(self, msg) -> None:
    """Maker: receive an EvmXmrBidMessage; the bid is checked once its DLEAG is complete."""
    self.log.debug(f"Processing EVM<->XMR bid msg {self.log.id(msg['msgid'])}")
    now: int = self.getTime()
    bid_bytes = self.getSmsgMsgBytes(msg)
    bid_data = EvmXmrBidMessage(init_all=False)
    bid_data.from_bytes(bid_bytes)

    ensure(len(bid_data.offer_msg_id) == 28, "Bad offer_id length")
    offer_id = bid_data.offer_msg_id
    offer = self.getOffer(offer_id)
    ensure(offer and offer.was_sent, f"Offer not found: {self.log.id(offer_id)}")
    ensure(offer.swap_type == SwapTypes.EVM_XMR_SWAP, "Bid/offer swap type mismatch")
    self.ensureHeaderSigned(msg, offer, bid_data.protocol_version)
    bid_rate: int = self.validateIncomingBid(msg, offer, bid_data, now)
    ensure(
        bid_data.protocol_version >= MINPROTO_VERSION_EVM_XMR,
        "Unsupported protocol version",
    )
    ensure(len(bid_data.kbs_dleag) <= 16000, "Invalid kbs_dleag size")
    self.validateMessageNets(bid_data.message_nets)

    bid_id = bytes.fromhex(msg["msgid"])
    evm_coin = evmCoin(self, offer.coin_from, offer.coin_to)

    ensure(
        self.getBid(bid_id, with_txns=False) is None,
        f"Duplicate bid: {self.log.id(bid_id)}",
    )
    if self.receivingBidsFull(offer_id, msg["from"]):
        self.log.info(
            f"Ignoring EVM<->XMR bid {self.log.id(bid_id)}, offer {self.log.id(offer_id)} has too many bids still being received."
        )
        return
    bid = Bid(
        active_ind=1,
        bid_id=bid_id,
        offer_id=offer_id,
        protocol_version=bid_data.protocol_version,
        amount=bid_data.amount,
        amount_to=bid_data.amount_to,
        rate=bid_rate,
        created_at=msg["sent"],
        expire_at=msg["sent"] + bid_data.time_valid,
        bid_addr=msg["from"],
        pk_bid_addr=getMsgPubkey(self, msg),
        was_received=True,
        message_nets=self.selectMessageNetString(
            [networkTypeToID(msg.get("msg_net", "smsg"))], bid_data.message_nets
        ),
    )
    evm_swap = EvmXmrSwap(
        bid_id=bid_id,
        split_parent_msg_id=bid_id,
        evm_coin=int(evm_coin),
        contract_address=self.ci(evm_coin).getContractAddress(),
    )
    self.setMsgSplitInfo(evm_swap)
    bid.chain_b_height_start = _xmrRestoreHeight(self, _xmrInterface(self, offer))
    _storePeerMessage(self, evm_swap, bid_data, not weAreEvmSide(self, offer, bid))

    bid.setState(BidStates.BID_RECEIVING)
    self.log.info(
        f"Receiving EVM<->XMR bid {self.log.id(bid_id)} for offer {self.log.id(offer_id)}."
    )
    try:
        cursor = self.openDB()
        self.addRecvBidNetworkLink(msg, bid_id, cursor)
        self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap)
        self.addMessageNetworkLink(
            Concepts.BID,
            bid_id,
            MessageNetworkLinkTypes.RECEIVED_ON,
            networkTypeToID(msg.get("type", "smsg")),
            cursor,
        )
        if _xmrInterface(self, offer).curve_type() != Curves.ed25519:
            receiveEvmXmrBid(self, bid, cursor)
    finally:
        self.closeDB(cursor)


def receiveEvmXmrBid(self, bid, cursor) -> None:
    """Maker: the bid's DLEAG is complete; check it and queue auto-accept."""
    offer = self.queryOne(Offer, cursor, {"offer_id": bid.offer_id})
    ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
    evm_swap = self.queryOne(EvmXmrSwap, cursor, {"bid_id": bid.bid_id})
    ensure(evm_swap, f"EVM<->XMR swap not found: {self.log.id(bid.bid_id)}.")
    peer_is_evm: bool = not weAreEvmSide(self, offer, bid)

    ci_xmr = _xmrInterface(self, offer)
    _assemblePeerDleag(
        self,
        ci_xmr,
        cursor,
        bid,
        evm_swap,
        XmrSplitMsgTypes.BID,
        bid.bid_addr,
        offer.addr_from,
        self.headerSignedForPeers(offer, bid),
    )
    _checkPeerKeys(self, ci_xmr, evm_swap, peer_is_evm, offer.offer_id)

    bid.setState(BidStates.BID_RECEIVED)
    self.log.info(f"Received EVM<->XMR bid {self.log.id(bid.bid_id)}.")
    self.notify(
        NT.BID_RECEIVED,
        {"type": "evm_xmr", "bid_id": bid.bid_id.hex(), "offer_id": bid.offer_id.hex()},
        cursor,
    )
    if self.shouldAutoAcceptBid(offer, bid, cursor):
        delay = self.get_delay_event_seconds()
        self.log.info(
            f"Auto accepting EVM<->XMR bid {self.log.id(bid.bid_id)} in {delay} seconds."
        )
        self.createActionInSession(
            delay, ActionTypes.ACCEPT_EVM_XMR_BID, bid.bid_id, cursor
        )
        bid.setState(BidStates.SWAP_DELAYING)
    self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap)


def acceptEvmXmrBid(self, bid_id: bytes, cursor=None) -> None:
    """Maker: send the EvmXmrBidAcceptMessage and set BID_ACCEPTED."""
    self.log.info(f"Accepting EVM<->XMR bid {self.log.id(bid_id)}")
    now: int = self.getTime()
    try:
        use_cursor = self.openDB(cursor)
        bid, evm_swap = self.getXmrBidFromSession(use_cursor, bid_id, EvmXmrSwap)
        ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
        ensure(evm_swap, f"EVM<->XMR swap not found: {self.log.id(bid_id)}.")
        ensure(bid.expire_at > now + self._bid_accept_leeway, "Bid expired")
        last_bid_state = bid.state
        if last_bid_state == BidStates.SWAP_DELAYING:
            last_bid_state = getLastBidState(bid.states)
        ensure(
            canAcceptBidState(last_bid_state),
            f"Wrong bid state: {BidStates(last_bid_state).name}",
        )

        offer = self.queryOne(Offer, use_cursor, {"offer_id": bid.offer_id})
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
        ensure(offer.expire_at > now, "Offer has expired")
        ensure(offer.active_ind == 1, "Offer not active")
        self.checkCoinsReady(offer.coin_from, offer.coin_to)
        ensureContractUnblocked(self.ci(evm_swap.evm_coin), evm_swap.contract_address)

        we_are_evm: bool = weAreEvmSide(self, offer, bid)
        ci_xmr = _xmrInterface(self, offer)
        self.ci(evm_swap.evm_coin).rpc.base_and_tip()
        # Adaptor-sig funds its lock tx here; the escrow and the follower's lock
        # are sent after the accept
        if we_are_evm:
            ensureEvmFunds(
                self, evm_swap.evm_coin, evmAmountsForBid(self, offer, bid)[0], bid_id
            )
        else:
            self.ensureWalletCanSend(
                ci_xmr,
                offer.swap_type,
                evmAmountsForBid(self, offer, bid)[1],
                followerLockFee(self, ci_xmr),
                for_offer=False,
            )
        dleag: bytes = _setOwnKeys(
            self,
            ci_xmr,
            evm_swap,
            bid.created_at,
            we_are_evm,
            offer.offer_id,
            use_cursor,
        )
        _checkDistinctKeys(self, ci_xmr, evm_swap)
        my_addr: str = self.ci(evm_swap.evm_coin).getNewAddress()
        if we_are_evm:
            evm_swap.evm_addr = my_addr
        else:
            evm_swap.xmr_side_addr = my_addr

        split_size_init, _ = evm_swap.getMsgSplitInfo()
        msg_buf = EvmXmrBidAcceptMessage()
        msg_buf.bid_msg_id = bid_id
        msg_buf.claimer_addr = "" if we_are_evm else my_addr
        msg_buf.kbv = evm_swap.evm_kbv if we_are_evm else evm_swap.xmr_kbv
        msg_buf.kbs_dleag = dleag[:split_size_init]
        msg_buf.contract_address = evm_swap.contract_address
        msg_buf.gas_request = 0 if we_are_evm else _gasRequest(self, evm_swap.evm_coin)

        payload_hex = (
            str.format("{:02x}", MessageTypes.EVM_XMR_BID_ACCEPT_LF)
            + msg_buf.to_bytes().hex()
        )
        msg_valid: int = self.getAcceptBidMsgValidTime(bid)
        accept_msg_id = self.sendMessage(
            offer.addr_from,
            bid.bid_addr,
            payload_hex,
            msg_valid,
            use_cursor,
            linked_type=Concepts.BID,
            linked_id=bid_id,
            message_nets=bid.message_nets,
            header_signed=self.headerSignedForPeers(offer, bid),
        )
        self.addMessageLink(
            Concepts.BID,
            bid_id,
            MessageTypes.BID_ACCEPT,
            accept_msg_id,
            cursor=use_cursor,
        )
        self.sendXmrSplitMessages(
            XmrSplitMsgTypes.BID_ACCEPT,
            offer.addr_from,
            bid.bid_addr,
            evm_swap,
            dleag,
            msg_valid,
            {},
            use_cursor,
            message_nets=bid.message_nets,
            parent_msg_id=accept_msg_id,
            header_signed=self.headerSignedForPeers(offer, bid),
        )

        bid.setState(BidStates.BID_ACCEPTED)
        bid.in_progress = 1
        self.saveBidInSession(bid_id, bid, use_cursor, evm_swap, save_in_progress=offer)
        self.log.info(f"Sent EVM_XMR_BID_ACCEPT_LF {self.log.id(bid_id)}")
    finally:
        if cursor is None:
            self.closeDB(use_cursor)


def processEvmXmrBidAccept(self, msg) -> None:
    """Bidder: receive the accept; it is checked once its DLEAG is complete."""
    self.log.debug(f"Processing EVM<->XMR bid accept {self.log.id(msg['msgid'])}")
    msg_bytes = self.getSmsgMsgBytes(msg)
    msg_data = EvmXmrBidAcceptMessage(init_all=False)
    msg_data.from_bytes(msg_bytes)

    ensure(len(msg_data.bid_msg_id) == 28, "Bad bid_msg_id length")
    bid_id = msg_data.bid_msg_id
    try:
        cursor = self.openDB()
        bid, evm_swap = self.getXmrBidFromSession(cursor, bid_id, EvmXmrSwap)
        ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
        ensure(evm_swap, f"EVM<->XMR swap not found: {self.log.id(bid_id)}.")
        ensure(bid.state == BidStates.BID_SENT, f"Unexpected bid state {bid.state}")
        offer = self.queryOne(Offer, cursor, {"offer_id": bid.offer_id})
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
        self.ensureHeaderSigned(msg, offer, bid.protocol_version)
        ensure(msg["to"] == bid.bid_addr, "Received on incorrect address")
        ensure(msg["from"] == offer.addr_from, "Sent from incorrect address")
        ensure(len(msg_data.kbs_dleag) <= 16000, "Invalid kbs_dleag size")
        ensure(
            msg_data.contract_address.lower() == evm_swap.contract_address.lower(),
            "Accept names another swap contract",
        )

        _storePeerMessage(self, evm_swap, msg_data, not weAreEvmSide(self, offer, bid))
        evm_swap.split_parent_msg_id = bytes.fromhex(msg["msgid"])

        bid.setState(BidStates.BID_RECEIVING_ACC)
        self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap)
        self.log.info(f"Receiving EVM_XMR_BID_ACCEPT_LF {self.log.id(bid_id)}")
    finally:
        self.closeDB(cursor)
    if _xmrInterface(self, offer).curve_type() != Curves.ed25519:
        try:
            try:
                cursor = self.openDB()
                receiveEvmXmrBidAccept(self, bid, cursor)
            finally:
                self.closeDB(cursor)
        except Exception as ex:
            if self.debug_logs:
                self.log.error(traceback.format_exc())
            self.setBidError(bid, str(ex))


def receiveEvmXmrBidAccept(self, bid, cursor) -> None:
    """Bidder: the accept's DLEAG is complete; check it and start the swap."""
    offer = self.queryOne(Offer, cursor, {"offer_id": bid.offer_id})
    ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
    evm_swap = self.queryOne(EvmXmrSwap, cursor, {"bid_id": bid.bid_id})
    ensure(evm_swap, f"EVM<->XMR swap not found: {self.log.id(bid.bid_id)}.")
    peer_is_evm: bool = not weAreEvmSide(self, offer, bid)

    ci_xmr = _xmrInterface(self, offer)
    _assemblePeerDleag(
        self,
        ci_xmr,
        cursor,
        bid,
        evm_swap,
        XmrSplitMsgTypes.BID_ACCEPT,
        offer.addr_from,
        bid.bid_addr,
        self.headerSignedForPeers(offer, bid),
    )
    _checkPeerKeys(self, ci_xmr, evm_swap, peer_is_evm, offer.offer_id)
    _checkDistinctKeys(self, ci_xmr, evm_swap)

    if evm_swap.evm_lock_tx_id is None:
        bid.setState(BidStates.BID_ACCEPTED)
    else:
        _setEvmLockSeen(self, bid, cursor)
    bid.in_progress = 1
    self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap, save_in_progress=offer)
    self.log.info(f"Received EVM<->XMR bid accept {self.log.id(bid.bid_id)}")


def _setEvmLockSeen(self, bid, cursor) -> None:
    bid.setState(BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED)
    self.logBidEvent(bid.bid_id, EventLogTypes.EVM_LOCK_TX_SEEN, "", cursor)


def processEvmXmrLock(self, msg) -> None:
    """XMR side: receive the Swap fields; kept until the accept completes if it is still arriving."""
    self.log.debug(f"Processing EVM<->XMR lock msg {self.log.id(msg['msgid'])}")
    msg_bytes = self.getSmsgMsgBytes(msg)
    msg_data = EvmXmrLockMessage(init_all=False)
    msg_data.from_bytes(msg_bytes)
    ensure(len(msg_data.bid_msg_id) == 28, "Bad bid_msg_id length")
    bid_id = msg_data.bid_msg_id
    try:
        cursor = self.openDB()
        bid, evm_swap = self.getXmrBidFromSession(cursor, bid_id, EvmXmrSwap)
        ensure(bid, f"Bid not found: {self.log.id(bid_id)}.")
        ensure(evm_swap, f"EVM<->XMR swap not found: {self.log.id(bid_id)}.")
        offer = self.queryOne(Offer, cursor, {"offer_id": bid.offer_id})
        ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
        self.ensureHeaderSigned(msg, offer, bid.protocol_version)
        ensure(weAreEvmSide(self, offer, bid) is False, "Lock msg for EVM side")
        addr_from: str = offer.addr_from if bid.was_sent else bid.bid_addr
        addr_to: str = bid.bid_addr if bid.was_sent else offer.addr_from
        ensure(msg["to"] == addr_to, "Received on incorrect address")
        ensure(msg["from"] == addr_from, "Sent from incorrect address")
        # The EVM side escrows once it has sent its accept, which may still be arriving
        ensure(
            bid.state in (BidStates.BID_ACCEPTED, BidStates.BID_RECEIVING_ACC),
            f"Unexpected bid state {bid.state}",
        )
        ensure(evm_swap.evm_lock_tx_id is None, "EVM lock already received")
        ci_evm = self.ci(evm_swap.evm_coin)
        ensure(ci_evm.isValidAddress(msg_data.owner), "Invalid swap owner address")

        evm_swap.evm_addr = msg_data.owner
        evm_swap.timeout1 = msg_data.timeout1
        evm_swap.timeout2 = msg_data.timeout2
        evm_swap.timeout3 = msg_data.timeout3
        evm_swap.xmr_lock_deadline = msg_data.xmr_lock_deadline
        evm_swap.evm_lock_tx_id = bytes(msg_data.lock_tx_id)
        if bid.state == BidStates.BID_ACCEPTED:
            _setEvmLockSeen(self, bid, cursor)
            self.swaps_in_progress[bid_id] = (bid, offer)
        self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap)
        self.log.info(f"Received EVM_XMR_LOCK {self.log.id(bid_id)}")
    finally:
        self.closeDB(cursor)


# --- queued action helpers ---------------------------------------------------


def _fixTimeouts(self, ci_xmr, evm_swap, duration: int, now: int) -> None:
    evm_swap.timeout1 = now + duration
    evm_swap.timeout2 = evm_swap.timeout1 + duration
    evm_swap.timeout3 = evm_swap.timeout2 + duration
    # A lock mined at the deadline leaves the EVM side two margins to refund in
    evm_swap.xmr_lock_deadline = min(
        now + self._evm_xmr_lock_wait + self.getConfirmAllowance(ci_xmr),
        evm_swap.timeout1 - 2 * self._sc_lock_release_min_margin,
    )


def _evmLockMissedDeadline(self, bid, evm_swap, ci_evm, cursor) -> bool:
    """EVM side, per-swap: past its deadline lock() can only revert, so with no
    lock mined the bid ends; True if it did."""
    # One block for both reads, so a node switch can't pair a later time with
    # an older nonce
    block = ci_evm.rpc.get_block()
    if block["timestamp"] <= evm_swap.xmr_lock_deadline:
        return False
    lock = ci_evm.signedHandle(bid.bid_id, "lock")
    receipt = None if lock is None else ci_evm.receiptFor(lock)
    if receipt is not None and receipt["status"] == 1:
        return False
    if (
        receipt is None
        and lock is not None
        and ci_evm.nonceTaken(lock, block["number"])
        and not ci_evm.nonceSpentElsewhere(lock)
    ):
        raise TemporaryError("EVM lock nonce used, no receipt yet")
    bid.setState(BidStates.XMR_SWAP_FAILED_NOTHING_TO_RECOVER)
    self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap)
    self.log.warning(
        f"EVM lock for bid {self.log.id(bid.bid_id)} not mined by its deadline."
    )
    return True


def sendEvmLock(self, bid_id: bytes, cursor) -> None:
    """EVM side: escrow the EVM coin and tell the XMR side the struct."""
    bid, evm_swap = self.getXmrBidFromSession(cursor, bid_id, EvmXmrSwap)
    ensure(bid and evm_swap, f"Bid not found: {self.log.id(bid_id)}.")
    offer = self.queryOne(Offer, cursor, {"offer_id": bid.offer_id})
    ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")

    ci_evm = self.ci(evm_swap.evm_coin)
    contract = _contract(self, evm_swap)
    evm_amount, _ = evmAmountsForBid(self, offer, bid)
    duration: int = int(offer.lock_value)
    # The swap address hashes the timeouts, so they're fixed before signing
    per_swap: bool = isinstance(contract, SwapFactory)
    if per_swap and evm_swap.timeout1 is None:
        _fixTimeouts(
            self,
            _xmrInterface(self, offer),
            evm_swap,
            duration,
            ci_evm.rpc.get_block_time(),
        )
        self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap)
        self.commitDB()

    sent: bool = self.countBidEvents(bid, EventLogTypes.EVM_LOCK_TX_SENT, cursor) > 0

    def sign(tx_nonce):
        # Checked when a lock is signed: one already mined has left the balance
        if not sent:
            if _anyBlocked(self, ci_evm, (contract.address, evm_swap.evm_addr)):
                raise TemporaryError("EVM lock not sent, an address is blocked")
            # Its reserve was checked on accept; a gas price rise since mustn't fail the swap
            free: int = evmFree(self, evm_swap.evm_coin, bid_id)
            if evm_amount + ci_evm.estSwapFee(ready=False, drip=False) > free:
                raise TemporaryError(
                    f"EVM lock not sent: {ci_evm.format_amount(max(0, free))} "
                    f"{ci_evm.coin_name()} free after open swaps"
                )
        if per_swap:
            return contract.sign_lock(
                ci_evm.account,
                _swap(self, offer, bid, evm_swap),
                evm_swap.xmr_lock_deadline,
                tx_nonce,
            )
        return contract.sign_new_swap(
            ci_evm.account,
            claim_commitment=evmkeys.commitment(evm_swap.xmr_pkas),
            refund_commitment=evmkeys.commitment(evm_swap.evm_pkas),
            claimer=evm_swap.xmr_side_addr,
            duration1=duration,
            duration2=duration,
            duration3=duration,
            value=ci_evm.toWei(evm_amount),
            nonce=_nonce(bid_id),
            tx_nonce=tx_nonce,
        )

    if per_swap and _evmLockMissedDeadline(self, bid, evm_swap, ci_evm, cursor):
        return
    try:
        # Signed once: a retry rebroadcasts it, and its nonce stops a second escrow
        bump_at: int = evm_swap.xmr_lock_deadline if per_swap else None
        ci_evm.sendTx(
            sign,
            "lock",
            bid_id,
            bump_at=bump_at,
            wait=False,
            error_decoder=contract.decode_error,
        )
        # Once sent the bid can't time out, or nothing would refund the escrow
        if not sent:
            self.logBidEvent(bid_id, EventLogTypes.EVM_LOCK_TX_SENT, "", cursor)
            self.commitDB()
        receipt = ci_evm.sendTx(
            sign, "lock", bid_id, bump_at=bump_at, error_decoder=contract.decode_error
        )
    except ReceiptTimeout:
        raise TemporaryError("EVM lock tx not mined yet")
    except EthRpcError as e:
        raise TemporaryError(f"EVM lock tx failed: {e}")
    # newSwap's timeouts come from its block; a reorg can move it
    if (
        ci_evm.rpc.get_block_number() - receipt["blockNumber"] + 1
        < ci_evm.blocks_confirmed
    ):
        raise TemporaryError("EVM lock tx not confirmed yet")
    evm_swap.evm_lock_tx_id = bytes(receipt["transactionHash"])
    if not per_swap:
        _, t1, _, _ = contract.new_swap_event(receipt)
        # newSwap sets timeout1 to its block time plus the first duration
        _fixTimeouts(
            self, _xmrInterface(self, offer), evm_swap, duration, t1 - duration
        )
    swap: tuple = _swap(self, offer, bid, evm_swap)
    sid: bytes = contract.swap_id(swap)
    ensure(contract.lock_swap_id(receipt) == sid, "Swap id mismatch")
    ci_evm.recordTx(
        receipt["transactionHash"],
        "lock",
        -evm_amount,
        receipt,
        to_addr=contract.escrow_address(swap),
        bid_id=bid_id,
        cursor=cursor,
    )
    self.logBidEvent(bid_id, EventLogTypes.EVM_LOCK_TX_PUBLISHED, "", cursor)

    msg_buf = EvmXmrLockMessage()
    msg_buf.bid_msg_id = bid_id
    msg_buf.owner = evm_swap.evm_addr
    msg_buf.timeout1 = evm_swap.timeout1
    msg_buf.timeout2 = evm_swap.timeout2
    msg_buf.timeout3 = evm_swap.timeout3
    msg_buf.lock_tx_id = evm_swap.evm_lock_tx_id
    msg_buf.xmr_lock_deadline = evm_swap.xmr_lock_deadline
    payload_hex = (
        str.format("{:02x}", MessageTypes.EVM_XMR_LOCK) + msg_buf.to_bytes().hex()
    )
    addr_from = offer.addr_from if bid.was_received else bid.bid_addr
    addr_to = bid.bid_addr if bid.was_received else offer.addr_from
    msg_valid: int = self.getAcceptBidMsgValidTime(bid)
    self.sendMessage(
        addr_from,
        addr_to,
        payload_hex,
        msg_valid,
        cursor,
        linked_type=Concepts.BID,
        linked_id=bid_id,
        message_nets=bid.message_nets,
        header_signed=self.headerSignedForPeers(offer, bid),
    )

    bid.setState(BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED)
    self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap, save_in_progress=offer)
    self.log.info(
        f"Sent EVM lock for bid {self.log.id(bid_id)} tx {evm_swap.evm_lock_tx_id.hex()}"
    )


def _watchXmrLock(self, ci_xmr, bid, Kbs, cursor) -> bool | None:
    """Coins that watch scripts: processFoundScript records the lock once a scanned
    block pays it; None until the rescan from the bid's height has passed the
    height the watch began at."""
    coin = ci_xmr.coin_type()
    cc = self.coin_clients[coin]
    watch = next(
        (
            ws
            for ws in cc["watched_scripts"]
            if ws.bid_id == bid.bid_id and ws.tx_type == TxTypes.XMR_SWAP_B_LOCK
        ),
        None,
    )
    if watch is None:
        self.setLastHeightCheckedStart(coin, bid.chain_b_height_start, cursor)
        self.addWatchedScript(
            coin,
            bid.bid_id,
            ci_xmr.getPkDest(Kbs),
            TxTypes.XMR_SWAP_B_LOCK,
            scan_to=ci_xmr.getChainHeight(),
        )
        return None
    if cc["last_height_checked"] < watch.scan_to:
        return None
    return False


def _findXmrLock(self, offer, bid, evm_swap, cursor) -> bool | None:
    """Record the XMR lock at the joint address; False if there is none, None while
    the block scan watching for it is behind."""
    ci_xmr = _xmrInterface(self, offer)
    kbv, Kbs = sharedKeys(self, ci_xmr, evm_swap)
    _, xmr_pico = evmAmountsForBid(self, offer, bid)
    if not ci_xmr.watch_blocks_for_scripts():
        found = ci_xmr.findTxB(
            kbv,
            Kbs,
            xmr_pico,
            ci_xmr.blocks_confirmed,
            bid.chain_b_height_start or 0,
            bid_sender=False,
        )
    elif bid.xmr_b_lock_tx is None or bid.xmr_b_lock_tx.txid is None:
        return _watchXmrLock(self, ci_xmr, bid, Kbs, cursor)
    else:
        found = ci_xmr.getLockTxHeight(
            bid.xmr_b_lock_tx.txid,
            ci_xmr.pkh_to_address(ci_xmr.pkh(Kbs)),
            xmr_pico,
            bid.chain_b_height_start,
            find_index=True,
            vout=bid.xmr_b_lock_tx.vout,
        )
    changed, valid = self.recordTxB(
        ci_xmr, evm_swap, bid, found, xmr_pico, True, cursor
    )
    if changed:
        self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap)
    return valid


def _xmrSideLockEnded(self, bid_id, bid, offer, evm_swap, cursor) -> None:
    """XMR side, no XMR lock recorded: the EVM side refunded."""
    # A lock sent just before a restart may not have been recorded, or mined
    found: bool | None = _findXmrLock(self, offer, bid, evm_swap, cursor)
    ci_xmr = _xmrInterface(self, offer)
    if not found and ci_xmr.coin_type() in self.xmr_based_coins:
        sent = ci_xmr.findPendingBLockTx(*sharedKeys(self, ci_xmr, evm_swap))
        if sent is not None:
            self.setBidBLockTx(bid, evm_swap, sent, cursor)
            found = True
    recorded = self.getStringKV(f"b_lock_tx:{bid_id.hex()}", cursor)
    if recorded is not None and found:
        self.clearStringKV(f"b_lock_tx:{bid_id.hex()}", cursor)
    elif recorded is not None:
        # The wallet knows it only if it reached the node
        recorded = json.loads(recorded)
        tx = bytes.fromhex(recorded["tx"])
        if ci_xmr.isWalletTransaction(tx):
            self.setBidBLockTx(
                bid, evm_swap, ci_xmr.getTxid(tx), cursor, vout=recorded["vout"]
            )
            found = True
        else:
            self.dropRecordedBLockTx(ci_xmr, bid_id, cursor)
    if found:
        self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap)
        _queueAction(
            self,
            bid_id,
            ActionTypes.RECOVER_XMR_FROM_EVM_REFUND,
            f"Recovering unrecorded {ci_xmr.ticker_mainnet()} lock after EVM refund",
            cursor,
        )
        return
    self.log.info(
        f"EVM lock refunded before {ci_xmr.ticker_mainnet()} lock for bid {self.log.id(bid_id)}; abandoning."
    )
    bid.setState(BidStates.XMR_SWAP_FAILED_REFUNDED)
    self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap)
    self.commitDB()


def xmrLockRemaining(self, ci_xmr, evm_swap):
    """Seconds left to send the XMR lock before the EVM side's lock deadline."""
    if not evm_swap.xmr_lock_deadline:
        return None
    return (
        evm_swap.xmr_lock_deadline
        - self.getConfirmAllowance(ci_xmr)
        - _chainTime(self, evm_swap)
    )


def _xmrLockBatch(self, ci_xmr, bid, evm_swap, now: int, cursor):
    """Plan siblings to lock with bid in one XMR tx, or None to hold the lock."""
    ready_timeout: int = self.getPlanReadyTimeout(bid.plan_id, cursor)
    plan = multibid.plan_batch_decision(
        self.getPlanLegs(bid.plan_id, cursor),
        bid.bid_id,
        cap=ci_xmr.max_batched_lock_outputs(),
        now=now,
        ready_timeout=ready_timeout,
        confirm_timeout=self.getPlanConfirmTimeout(
            self.ci(evm_swap.evm_coin), ready_timeout
        ),
    )
    for leg in plan.drop:
        self.log.info(
            f"Abandoning plan leg {self.log.id(leg.bid_id)}, no EVM lock while a ready leg waited {ready_timeout} seconds."
        )
        self.deactivateBidForReason(leg.bid_id, BidStates.BID_ABANDONED, cursor=cursor)
    if plan.wait:
        self.log.info(
            f"Holding the {ci_xmr.ticker_mainnet()} lock for bid {self.log.id(bid.bid_id)}, the rest of its plan is not locked yet."
        )
        self.createActionInSession(
            self.get_delay_event_seconds(),
            ActionTypes.SEND_XMR_LOCK_FOR_EVM,
            bid.bid_id,
            cursor,
        )
        return None
    batch = []
    for leg in plan.batch:
        try:
            swap, state_name, _ = _evmLock(self, leg.offer, leg, leg.evm_swap)
            valid: bool = state_name == "PENDING" and _validateEvmLock(
                self, leg.offer, leg.evm_swap, swap, now
            )
        except Exception as e:
            if leg.bid_id == bid.bid_id:
                raise
            # One counterparty's bad or unseen lock mustn't stop the others
            self.log.warning(
                f"Leaving plan leg {self.log.id(leg.bid_id)} out of the {ci_xmr.ticker_mainnet()} lock: {e}"
            )
            continue
        if not valid:
            continue
        if leg.evm_swap.timeout1 - now < xmrLockMinMargin(self, ci_xmr) or (
            leg.lock_remaining_seconds is not None and leg.lock_remaining_seconds < 0
        ):
            continue
        # A leg whose lock is already on chain must not be paid a second time
        if _findXmrLock(self, leg.offer, leg, leg.evm_swap, cursor):
            self.saveBidInSession(
                leg.bid_id,
                leg,
                cursor,
                leg.evm_swap,
                save_in_progress=leg.offer,
            )
            continue
        batch.append(leg)
    return batch


def _setXmrLockSent(
    self, bid, offer, evm_swap, b_lock_txid: bytes, cursor, vout=None
) -> None:
    self.setBidBLockTx(bid, evm_swap, b_lock_txid, cursor, vout=vout)
    # The in-progress copy must be replaced or the leg re-queues its lock
    self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap, save_in_progress=offer)
    self.log.info(
        f"Published {_xmrInterface(self, offer).ticker_mainnet()} lock for EVM bid {self.log.id(bid.bid_id)}"
    )


def sendXmrLockForEvm(self, bid_id: bytes, cursor) -> None:
    """XMR side: check the EVM lock, publish Monero to the joint address."""
    bid, evm_swap = self.getXmrBidFromSession(cursor, bid_id, EvmXmrSwap)
    ensure(bid and evm_swap, f"Bid not found: {self.log.id(bid_id)}.")
    if evm_swap.b_lock_tx_id is not None:
        # Locked in a plan sibling's tx
        return
    offer = self.queryOne(Offer, cursor, {"offer_id": bid.offer_id})
    ensure(offer, f"Offer not found: {self.log.id(bid.offer_id)}.")
    ci_xmr = _xmrInterface(self, offer)
    if bid.state != BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED:
        self.log.warning(
            f"Not sending the {ci_xmr.ticker_mainnet()} lock for EVM bid {self.log.id(bid_id)} in state {BidStates(bid.state).name}."
        )
        return

    swap, state_name, _ = _evmLock(self, offer, bid, evm_swap)
    if state_name == "REFUNDED":
        _xmrSideLockEnded(self, bid_id, bid, offer, evm_swap, cursor)
        return
    now: int = _chainTime(self, evm_swap)
    if not _validateEvmLock(self, offer, evm_swap, swap, now):
        self.log.debug(f"EVM lock for bid {self.log.id(bid_id)} not yet confirmed.")
        return
    # READY when the EVM side saw a lock sent before a restart; with the lock
    # mined, any other stage is a node behind the one that gave the receipt
    if state_name not in ("PENDING", "READY"):
        raise TemporaryError(f"EVM lock {state_name}")

    # Recorded before its first publish, which may have reached the node
    recorded = self.getStringKV(f"b_lock_tx:{bid_id.hex()}", cursor)
    if recorded is not None:
        recorded = json.loads(recorded)
    lock_margin: int = xmrLockMinMargin(self, ci_xmr)
    lock_remaining: int = evm_swap.timeout1 - now
    send_by: int = evm_swap.xmr_lock_deadline - self.getConfirmAllowance(ci_xmr)
    b_lock_txid = None
    b_lock_vout = None
    if lock_remaining < lock_margin or now > send_by:
        # Too late to send it, it only counts if it was sent in time
        if _findXmrLock(self, offer, bid, evm_swap, cursor):
            b_lock_txid = evm_swap.b_lock_tx_id
            b_lock_vout = bid.getLockTXBVout()
        elif recorded is not None and ci_xmr.isWalletTransaction(
            bytes.fromhex(recorded["tx"])
        ):
            b_lock_txid = ci_xmr.getTxid(bytes.fromhex(recorded["tx"]))
            b_lock_vout = recorded["vout"]
        else:
            if recorded is not None:
                self.dropRecordedBLockTx(ci_xmr, bid_id, cursor)
            self.log.error(
                f"Not sending {ci_xmr.ticker_mainnet()} lock for EVM bid {self.log.id(bid_id)}, too late: "
                f"{lock_remaining}s to timeout1 (needs {lock_margin}), "
                f"{send_by - now}s to the EVM side's lock deadline."
            )
            self.logBidEvent(
                bid_id, EventLogTypes.LOCK_TX_B_ABANDONED_LOCK_CLOSE, "", cursor
            )
            self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap)
            return

    # A lock sent before a restart, with no record or none to keep
    if b_lock_txid is None and _findXmrLock(self, offer, bid, evm_swap, cursor):
        b_lock_txid = evm_swap.b_lock_tx_id
        b_lock_vout = bid.getLockTXBVout()
    batch = []
    covered = [0]
    if b_lock_txid is None:
        if bid.plan_id and ci_xmr.coin_type() in self.xmr_based_coins:
            batch = _xmrLockBatch(self, ci_xmr, bid, evm_swap, now, cursor)
            if batch is None:
                return
        if (
            bid.debug_ind
            in (DebugTypes.CREATE_INVALID_COIN_B_LOCK, DebugTypes.B_LOCK_TX_MISSED_SEND)
            and self.countBidEvents(bid, EventLogTypes.DEBUG_TWEAK_APPLIED, cursor) < 1
        ):
            # Saved before publishing, so a retry looks for the amount sent
            if Coins(offer.coin_from) in self.evm_contract_coins:
                bid.amount_to -= int(bid.amount_to * 0.1)
            else:
                bid.amount -= int(bid.amount * 0.1)
            self.log.debug(
                f"EVM bid {self.log.id(bid_id)}: Debug {bid.debug_ind} - Reducing lock b txn amount by 10% to {ci_xmr.format_amount(evmAmountsForBid(self, offer, bid)[1])}."
            )
            _debugTweak(self, bid, cursor)
            self.saveBidInSession(bid_id, bid, cursor, evm_swap, save_in_progress=offer)
            self.commitDB()
        _, xmr_pico = evmAmountsForBid(self, offer, bid)
        kbv, Kbs = sharedKeys(self, ci_xmr, evm_swap)
        fee_rate: int = _lockFeeRate(self, ci_xmr)
        b_lock_tx = None
        try:
            if recorded is not None:
                b_lock_tx = bytes.fromhex(recorded["tx"])
                b_lock_vout = recorded["vout"]
            elif batch:
                locks = [(kbv, Kbs, xmr_pico)]
                for leg in batch:
                    leg_kbv, leg_Kbs = sharedKeys(self, ci_xmr, leg.evm_swap)
                    locks.append(
                        (
                            leg_kbv,
                            leg_Kbs,
                            evmAmountsForBid(self, leg.offer, leg)[1],
                        )
                    )
                b_lock_txid, covered = ci_xmr.publishBLockTxs(locks, 0)
            elif (
                funded := ci_xmr.fundBLockTx(
                    Kbs, xmr_pico, fee_rate, bid_id=bid_id, cursor=cursor
                )
            ) is not None:
                b_lock_tx, b_lock_vout = funded
                self.recordSignedBLockTx(b_lock_tx, b_lock_vout, [bid_id], cursor)
            else:
                b_lock_txid, b_lock_vout = ci_xmr.publishBLockTx(
                    kbv, Kbs, xmr_pico, fee_rate
                )
            if b_lock_tx is not None:
                try:
                    published = ci_xmr.publishTx(b_lock_tx)
                except Exception as e:
                    if not ci_xmr.isTxExistsError(str(e)):
                        raise
                    published = ci_xmr.getTxid(b_lock_tx).hex()
                if published is None:
                    # No answer isn't a refusal, the tx may be out
                    raise TemporaryError(
                        f"No answer publishing the {ci_xmr.ticker_mainnet()} lock for bid {self.log.id(bid_id)}."
                    )
                b_lock_txid = bytes.fromhex(published)
            if (
                bid.debug_ind == DebugTypes.B_LOCK_TX_MISSED_SEND
                and self.countBidEvents(
                    bid, EventLogTypes.FAILED_TX_B_LOCK_PUBLISH, cursor
                )
                < 1
            ):
                self.log.debug(
                    f"EVM bid {self.log.id(bid_id)}: Debug {bid.debug_ind} - Losing {ci_xmr.ticker_mainnet()} lock tx {self.log.id(b_lock_txid)}."
                )
                raise TemporaryError("Fail for debug event")
        except Exception as ex:
            self.logBidEvent(
                bid_id, EventLogTypes.FAILED_TX_B_LOCK_PUBLISH, str(ex), cursor
            )
            if ci_xmr.is_transient_error(ex) or self.is_transient_error(ex):
                delay = self.get_delay_retry_seconds()
                self.log.info(
                    f"Retrying {ci_xmr.ticker_mainnet()} lock for bid {self.log.id(bid_id)} in {delay} seconds: {ex}"
                )
                self.createActionInSession(
                    delay, ActionTypes.SEND_XMR_LOCK_FOR_EVM, bid_id, cursor
                )
                self.commitDB()
                return
            if b_lock_tx is not None and ci_xmr.isWalletTransaction(b_lock_tx):
                # It reached the node despite the error
                b_lock_txid = ci_xmr.getTxid(b_lock_tx)
            else:
                if b_lock_tx is not None:
                    self.dropRecordedBLockTx(ci_xmr, bid_id, cursor)
                self.setBidError(
                    bid, f"publishBLockTx failed: {ex}", save_bid=False, cursor=cursor
                )
                self.saveBidInSession(
                    bid_id, bid, cursor, evm_swap, save_in_progress=offer
                )
                return
    for n, leg in enumerate(batch, start=1):
        if n in covered:
            _setXmrLockSent(self, leg, leg.offer, leg.evm_swap, b_lock_txid, cursor)
    if 0 not in covered:
        delay = self.get_delay_retry_seconds()
        self.log.info(
            f"Retrying the {ci_xmr.ticker_mainnet()} lock for bid {self.log.id(bid_id)} in {delay} seconds, tx {self.log.id(b_lock_txid)} does not pay it."
        )
        self.createActionInSession(
            delay, ActionTypes.SEND_XMR_LOCK_FOR_EVM, bid_id, cursor
        )
        return
    _setXmrLockSent(self, bid, offer, evm_swap, b_lock_txid, cursor, vout=b_lock_vout)


def _dripDue(evm_swap) -> bool:
    return bool(evm_swap.gas_request) and evm_swap.gas_drip_txid is None


def sendGasDrip(self, bid_id: bytes, cursor) -> None:
    """EVM side: send the XMR side its claim gas once the XMR lock is confirmed."""
    bid, evm_swap = self.getXmrBidFromSession(cursor, bid_id, EvmXmrSwap)
    ensure(bid and evm_swap, f"Bid not found: {self.log.id(bid_id)}.")
    if not _dripDue(evm_swap):
        return
    ci_evm = self.ci(evm_swap.evm_coin)
    rpc = ci_evm.rpc
    shortfall: int = ci_evm.dripGasCost() - rpc.get_balance(evm_swap.xmr_side_addr)
    # A drip already signed may be what covers it
    if shortfall <= 0 and ci_evm.signedHandle(bid_id, "gas_drip") is None:
        evm_swap.gas_request = 0
        self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap)
        self.log.info(f"XMR side holds its claim gas for bid {self.log.id(bid_id)}")
        return
    try:
        # Signed once, so a retry can't pay twice
        receipt = ci_evm.sendTx(
            lambda tx_nonce: rpc.sign_transfer(
                ci_evm.account.address,
                ci_evm.account.key,
                evm_swap.xmr_side_addr,
                max(0, shortfall),
                tx_nonce,
            ),
            "gas_drip",
            bid_id,
        )
    except ReceiptTimeout:
        raise TemporaryError("EVM gas drip not mined yet")
    except EthRpcError as e:
        raise TemporaryError(f"EVM gas drip failed: {e}")
    evm_swap.gas_drip_txid = bytes(receipt["transactionHash"])
    ci_evm.recordTx(
        evm_swap.gas_drip_txid,
        "gas_drip",
        -ci_evm.fromWei(rpc.get_transaction(evm_swap.gas_drip_txid)["value"]),
        receipt,
        to_addr=evm_swap.xmr_side_addr,
        bid_id=bid_id,
        cursor=cursor,
    )
    self.logBidEvent(bid_id, EventLogTypes.EVM_GAS_DRIP_TX_PUBLISHED, "", cursor)
    self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap)
    self.log.info(f"Sent EVM claim gas for bid {self.log.id(bid_id)}")


def markEvmReady(self, bid_id: bytes, cursor) -> None:
    """EVM side: call setReady() once the Monero lock is confirmed."""
    bid, evm_swap = self.getXmrBidFromSession(cursor, bid_id, EvmXmrSwap)
    ensure(bid and evm_swap, f"Bid not found: {self.log.id(bid_id)}.")
    offer = self.queryOne(Offer, cursor, {"offer_id": bid.offer_id})
    swap, state_name, _ = _evmLock(self, offer, bid, evm_swap)
    if state_name == "PENDING" and bid.debug_ind == DebugTypes.DONT_RELEASE_COIN_A_LOCK:
        _debugTweak(self, bid, cursor)
    elif state_name == "PENDING":
        margin: int = self._sc_lock_release_min_margin
        lock_remaining: int = evm_swap.timeout1 - _chainTime(self, evm_swap)
        if lock_remaining > margin:
            hold_ended: bool = lock_remaining <= 2 * margin
            if self.holdLateCompletion(
                offer,
                bid,
                None if hold_ended else ActionTypes.SEND_EVM_LOCK_READY,
                cursor,
            ):
                if hold_ended:
                    # From timeout1 the XMR side can claim without setReady
                    refundEvmLock(self, bid_id, cursor)
                return
            ci_evm = self.ci(evm_swap.evm_coin)
            contract = _contract(self, evm_swap)
            try:
                receipt = ci_evm.sendTx(
                    lambda tx_nonce: contract.sign_set_ready(
                        ci_evm.account, swap, tx_nonce
                    ),
                    "ready",
                    bid_id,
                    error_decoder=contract.decode_error,
                )
            except ReceiptTimeout:
                self.log.info(
                    f"EVM setReady for bid {self.log.id(bid_id)} not mined yet."
                )
                return
            except Exception as e:
                self.log.error(
                    f"Marking EVM lock ready for bid {self.log.id(bid_id)} failed: {e}"
                )
                return
            ci_evm.recordTx(
                receipt["transactionHash"],
                "ready",
                0,
                receipt,
                bid_id=bid_id,
                cursor=cursor,
            )
            self.logBidEvent(bid_id, EventLogTypes.EVM_LOCK_TX_READY, "", cursor)
            self.log.info(f"Marked EVM lock ready for bid {self.log.id(bid_id)}")
        else:
            # The XMR side can claim once timeout1 passes
            self.log.warning(
                f"Not marking EVM lock ready for bid {self.log.id(bid_id)}, "
                f"timeout1 too close: {lock_remaining} <= {margin}."
            )
    bid.setState(BidStates.XMR_SWAP_LOCK_RELEASED)
    self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap, save_in_progress=offer)


def claimEvmLock(self, bid_id: bytes, cursor) -> None:
    """XMR side: claim() the escrowed EVM coin, revealing its spend half."""
    bid, evm_swap = self.getXmrBidFromSession(cursor, bid_id, EvmXmrSwap)
    ensure(bid and evm_swap, f"Bid not found: {self.log.id(bid_id)}.")
    offer = self.queryOne(Offer, cursor, {"offer_id": bid.offer_id})
    swap, state_name, _ = _evmLock(self, offer, bid, evm_swap)
    now: int = _chainTime(self, evm_swap)
    if not _evmClaimable(
        evm_swap,
        state_name,
        now,
        _confirmedChainTime(self, evm_swap),
        self._sc_lock_release_min_margin,
    ):
        self.log.warning(
            f"EVM lock for bid {self.log.id(bid_id)} is not claimable ({state_name})."
        )
        return
    if now < evm_swap.timeout3 and self.holdLateCompletion(
        offer, bid, ActionTypes.CLAIM_EVM_LOCK, cursor
    ):
        return
    ci_evm = self.ci(evm_swap.evm_coin)
    contract = _contract(self, evm_swap)
    # The late claim from timeout3 has no deadline
    bump_at = None
    if now < evm_swap.timeout3:
        bump_at = evm_swap.timeout2 - self._sc_lock_release_min_margin
    try:
        receipt = ci_evm.sendTx(
            lambda tx_nonce: contract.sign_claim(
                ci_evm.account, swap, evm_swap.xmr_kbs, tx_nonce
            ),
            "claim",
            bid_id,
            bump_at=bump_at,
            error_decoder=contract.decode_error,
        )
    except ReceiptTimeout:
        self.log.info(f"EVM claim for bid {self.log.id(bid_id)} not mined yet.")
        return
    except Exception as e:
        self.log.error(f"Claiming EVM lock for bid {self.log.id(bid_id)} failed: {e}")
        return
    evm_swap.evm_spend_tx_id = bytes(receipt["transactionHash"])
    ci_evm.recordTx(
        evm_swap.evm_spend_tx_id,
        "claim",
        evmAmountsForBid(self, offer, bid)[0],
        receipt,
        bid_id=bid_id,
        cursor=cursor,
    )
    self.logBidEvent(bid_id, EventLogTypes.EVM_LOCK_SPEND_TX_PUBLISHED, "", cursor)
    bid.setState(BidStates.XMR_SWAP_SCRIPT_TX_REDEEMED)
    self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap, save_in_progress=offer)
    self.log.info(f"Claimed EVM lock for bid {self.log.id(bid_id)}")


def _xmrLockSpendable(self, offer, bid, evm_swap, action_type, cursor) -> bool:
    """Requeue action_type until the XMR lock has unlocked, as adaptor-sig does."""
    ci_xmr = _xmrInterface(self, offer)
    if (
        _findXmrLock(self, offer, bid, evm_swap, cursor)
        and bid.xmr_b_lock_tx.chain_height
    ):
        depth: int = ci_xmr.getChainHeight() - bid.xmr_b_lock_tx.chain_height
        if depth >= ci_xmr.depth_spendable():
            return True
        status = f"still confirming {depth} / {ci_xmr.depth_spendable()}"
    else:
        status = "height not known"
    delay = self.get_delay_retry_seconds()
    self.log.info(
        f"{ci_xmr.ticker_mainnet()} lock for bid {self.log.id(bid.bid_id)} {status}, sweeping in {delay} seconds."
    )
    self.logBidEvent(
        bid.bid_id,
        EventLogTypes.FAILED_TX_B_SPEND,
        f"Chain B lock tx {status}.",
        cursor,
    )
    self.createActionInSession(delay, action_type, bid.bid_id, cursor)
    return False


def _sweepAddress(self, ci_xmr, bid, tx_type, cursor) -> str:
    """Where our lock spend pays, chosen as the adaptor-sig lock B spend does."""
    coin = Coins(ci_xmr.interface_type())
    if coin in self.xmr_based_coins:
        return self.getCachedMainWalletAddress(ci_xmr, cursor)
    if coin in (Coins.PART_BLIND, Coins.PART_ANON):
        return self.getCachedStealthAddressForCoin(coin, cursor)
    return self.getReceiveAddressFromPool(coin, bid.bid_id, tx_type, cursor)


def _sweepJointAddress(
    self, ci_xmr, bid, evm_swap, xmr_pico: int, tx_type, cursor
) -> bytes:
    """Spend the XMR lock to our wallet once both spend halves are known."""
    kbv, _ = sharedKeys(self, ci_xmr, evm_swap)
    txid, published = self.sendBLockSpendTx(
        ci_xmr,
        bid,
        tx_type,
        cursor,
        evm_swap.b_lock_tx_id,
        _sweepAddress(self, ci_xmr, bid, tx_type, cursor),
        kbv,
        ci_xmr.sumKeys(evm_swap.evm_kbs, evm_swap.xmr_kbs),
        xmr_pico,
        _lockFeeRate(self, ci_xmr),
        bid.chain_b_height_start or 0,
        lock_tx_vout=bid.getLockTXBVout(),
    )
    if published:
        self.logBidEvent(
            bid.bid_id, EventLogTypes.LOCK_TX_B_SPEND_TX_PUBLISHED, "", cursor
        )
    return txid


def redeemXmrForEvm(self, bid_id: bytes, cursor) -> None:
    """EVM side: rebuild the joint spend key from the claim, sweep the joint address."""
    bid, evm_swap = self.getXmrBidFromSession(cursor, bid_id, EvmXmrSwap)
    ensure(bid and evm_swap, f"Bid not found: {self.log.id(bid_id)}.")
    offer = self.queryOne(Offer, cursor, {"offer_id": bid.offer_id})

    _, state_name, revealed = _evmLock(self, offer, bid, evm_swap)
    if state_name != "CLAIMED":
        # Queued once a claim was seen, a node behind it shows the stage before
        raise TemporaryError(f"EVM lock {state_name}, not claimed")
    ci_xmr = _xmrInterface(self, offer)
    evm_swap.xmr_kbs = _revealedKey(self, ci_xmr, revealed, evm_swap.xmr_pkbs)

    _, xmr_pico = evmAmountsForBid(self, offer, bid)
    if evm_swap.b_lock_tx_id is None:
        # Claimed past timeout1 before we saw the lock
        found: bool | None = _findXmrLock(self, offer, bid, evm_swap, cursor)
        if found is None:
            raise TemporaryError(f"{ci_xmr.ticker_mainnet()} lock not scanned for yet")
        ensure(found, f"{ci_xmr.ticker_mainnet()} lock not found")
    if not _xmrLockSpendable(
        self, offer, bid, evm_swap, ActionTypes.REDEEM_XMR_FOR_EVM, cursor
    ):
        self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap)
        return
    spend_txid = _sweepJointAddress(
        self, ci_xmr, bid, evm_swap, xmr_pico, TxTypes.XMR_SWAP_B_LOCK_SPEND, cursor
    )
    bid.setState(BidStates.XMR_SWAP_NOSCRIPT_TX_REDEEMED)
    self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap, save_in_progress=offer)
    self.log.info(
        f"Swept {ci_xmr.ticker_mainnet()} for EVM bid {self.log.id(bid_id)} tx {spend_txid.hex()}"
    )


def refundEvmLock(self, bid_id: bytes, cursor) -> None:
    """EVM side: refund() the escrow, revealing the EVM side's spend half."""
    bid, evm_swap = self.getXmrBidFromSession(cursor, bid_id, EvmXmrSwap)
    ensure(bid and evm_swap, f"Bid not found: {self.log.id(bid_id)}.")
    offer = self.queryOne(Offer, cursor, {"offer_id": bid.offer_id})
    swap, state_name, _ = _evmLock(self, offer, bid, evm_swap)
    now: int = _chainTime(self, evm_swap)
    if not _evmRefundable(
        evm_swap,
        state_name,
        now,
        _confirmedChainTime(self, evm_swap),
        self._sc_lock_release_min_margin,
    ):
        self.log.warning(
            f"EVM lock for bid {self.log.id(bid_id)} is not refundable ({state_name})."
        )
        return
    ci_evm = self.ci(evm_swap.evm_coin)
    contract = _contract(self, evm_swap)
    early: bool = now < evm_swap.timeout1
    ready = ci_evm.signedHandle(bid_id, "ready")
    if early and ready is not None and not ci_evm.nonceSpentElsewhere(ready):
        self.log.warning(
            f"Not refunding EVM lock for bid {self.log.id(bid_id)} early, its setReady may be mined."
        )
        return
    deadline: int = evm_swap.timeout1 if early else evm_swap.timeout3
    margin: int = self._sc_lock_release_min_margin
    # Each refund window closes a margin before its deadline, so from a margin
    # before that a price above the cap must not keep the refund unsigned or unbumped
    uncapped_from: int = deadline - 2 * margin
    capped: bool = now < uncapped_from
    try:
        # Unsent by timeout1, the XMR side can claim without having locked
        receipt = ci_evm.sendTx(
            lambda tx_nonce: contract.sign_refund(
                ci_evm.account, swap, evm_swap.evm_kbs, tx_nonce, capped=capped
            ),
            "refund",
            bid_id,
            bump_at=uncapped_from,
            error_decoder=contract.decode_error,
        )
    except ReceiptTimeout:
        self.log.info(f"EVM refund for bid {self.log.id(bid_id)} not mined yet.")
        return
    except Exception as e:
        self.log.error(f"Refunding EVM lock for bid {self.log.id(bid_id)} failed: {e}")
        return
    evm_swap.evm_refund_tx_id = bytes(receipt["transactionHash"])
    ci_evm.recordTx(
        evm_swap.evm_refund_tx_id,
        "refund",
        evmAmountsForBid(self, offer, bid)[0],
        receipt,
        bid_id=bid_id,
        cursor=cursor,
    )
    self.logBidEvent(bid_id, EventLogTypes.EVM_LOCK_REFUND_TX_PUBLISHED, "", cursor)
    bid.setState(BidStates.XMR_SWAP_FAILED_REFUNDED)
    self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap)
    self.log.info(f"Refunded EVM lock for bid {self.log.id(bid_id)}")


def recoverXmrFromEvmRefund(self, bid_id: bytes, cursor) -> None:
    """XMR side: rebuild the joint spend key from the refund, sweep our XMR back."""
    bid, evm_swap = self.getXmrBidFromSession(cursor, bid_id, EvmXmrSwap)
    ensure(bid and evm_swap, f"Bid not found: {self.log.id(bid_id)}.")
    offer = self.queryOne(Offer, cursor, {"offer_id": bid.offer_id})
    ci_xmr = _xmrInterface(self, offer)
    ensure(
        evm_swap.b_lock_tx_id is not None,
        f"No {ci_xmr.ticker_mainnet()} lock to recover",
    )

    _, state_name, revealed = _evmLock(self, offer, bid, evm_swap)
    if state_name != "REFUNDED":
        # Queued once a refund was seen, a node behind it shows the stage before
        raise TemporaryError(f"EVM lock {state_name}, not refunded")
    evm_swap.evm_kbs = _revealedKey(self, ci_xmr, revealed, evm_swap.evm_pkbs)

    if not _xmrLockSpendable(
        self, offer, bid, evm_swap, ActionTypes.RECOVER_XMR_FROM_EVM_REFUND, cursor
    ):
        self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap)
        return
    _, xmr_pico = evmAmountsForBid(self, offer, bid)
    spend_txid = _sweepJointAddress(
        self, ci_xmr, bid, evm_swap, xmr_pico, TxTypes.XMR_SWAP_B_LOCK_REFUND, cursor
    )
    bid.setState(BidStates.XMR_SWAP_FAILED_REFUNDED)
    self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap, save_in_progress=offer)
    self.log.info(
        f"Recovered {ci_xmr.ticker_mainnet()} after EVM refund for bid {self.log.id(bid_id)} tx {spend_txid.hex()}"
    )


# --- bid-state driver --------------------------------------------------------


def checkEvmXmrBidState(self, bid_id: bytes, bid, offer):
    """Poll and advance an in-progress EVM<->XMR bid; True removes it from swaps_in_progress."""
    rv = False
    cursor = None
    try:
        cursor = self.openDB()
        evm_swap = self.queryOne(EvmXmrSwap, cursor, {"bid_id": bid.bid_id})
        ensure(evm_swap, f"EVM<->XMR swap not found: {self.log.id(bid.bid_id)}.")

        we_are_evm: bool = weAreEvmSide(self, offer, bid)
        state = BidStates(bid.state)

        if state in _EVM_XMR_TERMINAL_STATES:
            return True

        elif state == BidStates.BID_ACCEPTED:
            if we_are_evm:
                _queueAction(
                    self, bid_id, ActionTypes.SEND_EVM_LOCK, "Sending EVM lock", cursor
                )

        elif state == BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED:
            if we_are_evm:
                _evmCheckMoneroLock(self, bid_id, bid, offer, evm_swap, cursor)
            else:
                _xmrCheckEvmLock(self, bid_id, bid, offer, evm_swap, cursor)

        elif state == BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED:
            if not we_are_evm:
                _xmrCheckEvmLock(self, bid_id, bid, offer, evm_swap, cursor)
            else:
                _queueDrip(self, bid_id, evm_swap, cursor)
                _queueAction(
                    self,
                    bid_id,
                    ActionTypes.SEND_EVM_LOCK_READY,
                    "Marking EVM lock ready",
                    cursor,
                )

        elif state == BidStates.XMR_SWAP_LOCK_RELEASED:
            _, state_name, _ = _evmLock(self, offer, bid, evm_swap)
            now: int = _chainTime(self, evm_swap)
            if _lockEnded(
                self, bid_id, bid, offer, evm_swap, state_name, we_are_evm, cursor
            ):
                pass
            elif we_are_evm:
                _queueDrip(self, bid_id, evm_swap, cursor)
                confirmed_now: int = _confirmedChainTime(self, evm_swap)
                if confirmed_now >= evm_swap.timeout2 and _evmRefundable(
                    evm_swap,
                    state_name,
                    now,
                    confirmed_now,
                    self._sc_lock_release_min_margin,
                ):
                    _queueAction(
                        self,
                        bid_id,
                        ActionTypes.REFUND_EVM_LOCK,
                        "Refunding EVM lock",
                        cursor,
                    )
            else:
                if _evmClaimable(
                    evm_swap,
                    state_name,
                    now,
                    _confirmedChainTime(self, evm_swap),
                    self._sc_lock_release_min_margin,
                ):
                    if bid.debug_ind == DebugTypes.BID_DONT_SPEND_COIN_A_LOCK:
                        _debugTweak(self, bid, cursor)
                    else:
                        _queueAction(
                            self,
                            bid_id,
                            ActionTypes.CLAIM_EVM_LOCK,
                            "Claiming EVM lock",
                            cursor,
                        )

        elif state == BidStates.XMR_SWAP_SCRIPT_TX_REDEEMED:
            if we_are_evm:
                _queueAction(
                    self,
                    bid_id,
                    ActionTypes.REDEEM_XMR_FOR_EVM,
                    f"Redeeming {_xmrInterface(self, offer).ticker_mainnet()}",
                    cursor,
                )
            else:
                bid.setState(BidStates.SWAP_COMPLETED)
                self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap)
                self.commitDB()
                self.notify(NT.SWAP_COMPLETED, {"bid_id": bid_id.hex()})
                rv = True

        elif state == BidStates.XMR_SWAP_NOSCRIPT_TX_REDEEMED:
            bid.setState(BidStates.SWAP_COMPLETED)
            self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap)
            self.commitDB()
            self.notify(NT.SWAP_COMPLETED, {"bid_id": bid_id.hex()})
            rv = True

    finally:
        self.closeDB(cursor)
    return rv


def _lockEnded(
    self, bid_id, bid, offer, evm_swap, state_name, we_are_evm, cursor
) -> bool:
    """Move on from a completed EVM lock; False while it is still open."""
    if state_name == "CLAIMED":
        if we_are_evm:
            self.logBidEvent(
                bid_id, EventLogTypes.EVM_LOCK_SPEND_TX_PUBLISHED, "", cursor
            )
        bid.setState(BidStates.XMR_SWAP_SCRIPT_TX_REDEEMED)
    elif state_name == "REFUNDED":
        if not we_are_evm:
            _queueAction(
                self,
                bid_id,
                ActionTypes.RECOVER_XMR_FROM_EVM_REFUND,
                f"Recovering {_xmrInterface(self, offer).ticker_mainnet()} after EVM refund",
                cursor,
            )
            return True
        bid.setState(BidStates.XMR_SWAP_FAILED_REFUNDED)
    else:
        return False
    self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap)
    self.commitDB()
    return True


def _xmrCheckEvmLock(self, bid_id, bid, offer, evm_swap, cursor) -> None:
    """XMR side: lock XMR, then wait for setReady or timeout1."""
    swap, state_name, _ = _evmLock(self, offer, bid, evm_swap)
    if evm_swap.b_lock_tx_id is None:
        if state_name == "REFUNDED":
            _xmrSideLockEnded(self, bid_id, bid, offer, evm_swap, cursor)
        elif bid.debug_ind == DebugTypes.BID_STOP_AFTER_COIN_A_LOCK:
            self.log.debug(
                f"EVM bid {self.log.id(bid_id)}: Stalling bid for testing: {bid.debug_ind}."
            )
            bid.setState(BidStates.BID_STALLED_FOR_TEST)
            _debugTweak(self, bid, cursor)
            self.saveBidInSession(bid_id, bid, cursor, evm_swap)
        elif (
            self.countBidEvents(
                bid, EventLogTypes.LOCK_TX_B_ABANDONED_LOCK_CLOSE, cursor
            )
            < 1
        ):
            _queueAction(
                self,
                bid_id,
                ActionTypes.SEND_XMR_LOCK_FOR_EVM,
                f"Sending {_xmrInterface(self, offer).ticker_mainnet()} lock",
                cursor,
            )
        elif state_name in ("PENDING", "READY"):
            # Too late to send one, but one sent before a restart may still be mined
            found: bool | None = _findXmrLock(self, offer, bid, evm_swap, cursor)
            if found is None:
                return
            if not found:
                if _chainTime(self, evm_swap) >= evm_swap.timeout1:
                    bid.setState(BidStates.XMR_SWAP_FAILED_NOTHING_TO_RECOVER)
                    self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap)
                    self.commitDB()
                return
            self.logBidEvent(bid_id, EventLogTypes.LOCK_TX_B_PUBLISHED, "", cursor)
            self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap)
            self.commitDB()
        return
    if _lockEnded(self, bid_id, bid, offer, evm_swap, state_name, False, cursor):
        return
    if bid.state == BidStates.XMR_SWAP_SCRIPT_COIN_LOCKED:
        try:
            _trackXmrLock(self, offer, bid, evm_swap, cursor)
        except Exception as e:
            # setReady and timeout1 don't depend on it
            self.log.warning(
                f"Looking up our {_xmrInterface(self, offer).ticker_mainnet()} lock for bid {self.log.id(bid_id)} failed: {e}"
            )
    if state_name == "READY":
        # A reorg could swap setReady for a refund, reverting our claim and leaking its secret
        state_name = _contract(self, evm_swap).stage(
            swap, _confirmedHeight(self, evm_swap)
        )
    if state_name == "READY" or (
        state_name == "PENDING"
        and _confirmedChainTime(self, evm_swap) >= evm_swap.timeout1
    ):
        if state_name == "READY":
            self.logBidEvent(bid_id, EventLogTypes.EVM_LOCK_TX_READY, "", cursor)
        bid.setState(BidStates.XMR_SWAP_LOCK_RELEASED)
        self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap)
        self.commitDB()
    elif bid.state == BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED:
        self.noteLateRelease(offer, bid, _xmrInterface(self, offer), cursor)


def _trackXmrLock(self, offer, bid, evm_swap, cursor) -> bool | None:
    """Record the XMR lock, moving to NOSCRIPT_COIN_LOCKED once it's confirmed; _findXmrLock's result."""
    found: bool | None = _findXmrLock(self, offer, bid, evm_swap, cursor)
    if found:
        ci_xmr = _xmrInterface(self, offer)
        lock_height = bid.xmr_b_lock_tx.chain_height
        if lock_height > 0 and (
            ci_xmr.getChainHeight() - lock_height >= ci_xmr.blocks_confirmed
        ):
            self.logBidEvent(bid.bid_id, EventLogTypes.LOCK_TX_B_CONFIRMED, "", cursor)
            bid.setState(BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED)
        self.saveBidInSession(bid.bid_id, bid, cursor, evm_swap)
        self.commitDB()
    return found


def _evmCheckMoneroLock(self, bid_id, bid, offer, evm_swap, cursor) -> None:
    """EVM side: wait for the XMR lock, refund before timeout1 if it doesn't confirm."""
    _, state_name, _ = _evmLock(self, offer, bid, evm_swap)
    if _lockEnded(self, bid_id, bid, offer, evm_swap, state_name, True, cursor):
        return
    if state_name != "PENDING":
        return

    ci_xmr = _xmrInterface(self, offer)
    try:
        found: bool | None = _trackXmrLock(self, offer, bid, evm_swap, cursor)
    except Exception as e:
        # Unknown: past timeout1 the peer can claim without a lock, so the
        # refunds that don't depend on it must still fire
        self.log.warning(
            f"Looking up the {ci_xmr.ticker_mainnet()} lock for bid {self.log.id(bid_id)} failed: {e}"
        )
        found = None
    in_pool: bool = _checkLateXmrLock(self, offer, bid, evm_swap, ci_xmr, found, cursor)
    if bid.state == BidStates.XMR_SWAP_NOSCRIPT_COIN_LOCKED:
        return

    # With no XMR lock mined, refund soon after the EVM lock, while it can't be
    # late; timeout1 - 2 margins is the fallback if this node was down
    margin: int = self._sc_lock_release_min_margin
    now: int = _chainTime(self, evm_swap)
    confirmed_now: int = _confirmedChainTime(self, evm_swap)
    if _evmRefundable(evm_swap, state_name, now, confirmed_now, margin) and (
        (found is False and not in_pool and now >= evm_swap.xmr_lock_deadline)
        or now >= evm_swap.timeout1 - 2 * margin
        or confirmed_now >= evm_swap.timeout2
    ):
        _queueAction(
            self, bid_id, ActionTypes.REFUND_EVM_LOCK, "Refunding EVM lock", cursor
        )


def _checkLateXmrLock(self, offer, bid, evm_swap, ci_xmr, found, cursor) -> bool:
    """EVM side: True while the XMR lock is unmined in the pool."""
    in_pool: bool = False
    try:
        if found is False:
            kbv, Kbs = sharedKeys(self, ci_xmr, evm_swap)
            in_pool = self.seenLockB(
                ci_xmr, bid, kbv, Kbs, evmAmountsForBid(self, offer, bid)[1], cursor
            )
        if self.rateCheckLink(offer, cursor)[0] is None:
            return in_pool
        self.noteLateLock(
            offer,
            bid,
            self.ci(evm_swap.evm_coin),
            _lockReceipt(self, evm_swap)["blockNumber"],
            ci_xmr,
            lambda: bool(found) or in_pool,
            cursor,
        )
    except Exception as e:
        self.log.warning(
            f"Checking the {ci_xmr.ticker_mainnet()} lock pool for bid {self.log.id(bid.bid_id)} failed: {e}"
        )
    return in_pool


def _queueDrip(self, bid_id, evm_swap, cursor) -> None:
    if _dripDue(evm_swap):
        _queueAction(
            self, bid_id, ActionTypes.SEND_EVM_GAS_DRIP, "Sending claim gas", cursor
        )


def _queueAction(self, bid_id, action_type, what: str, cursor) -> None:
    if self.countQueuedActions(cursor, bid_id, action_type) < 1:
        delay = self.get_delay_event_seconds()
        self.log.info(f"{what} for bid {self.log.id(bid_id)} in {delay} seconds.")
        self.createActionInSession(delay, action_type, bid_id, cursor)
        self.commitDB()
