#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import unittest

from coincurve import PublicKey

import basicswap.util.smsg as smsg_util

from basicswap.util.smsg import (
    SMSG_MIN_TTL,
    SMSG_VERSION_BOUND,
    SMSG_VERSION_LEGACY,
    smsgDecrypt,
    smsgEncrypt,
    smsgGetID,
)
from basicswap.glue.messages_npb import (
    BridgeAccept,
    BridgedOffer,
    FeeLock,
    FeeOutput,
    FeeParty,
    FeeRule,
    FeeSpec,
    CoreTokens,
    Handshake,
    MessageTypes,
    OffersEstimate,
    OffersEstimateRequest,
    SETTINGS_VERSION_FEE_TX,
    PrivateAccept,
    PrivateOffer,
    ServerSettings,
    SwapLockSigs,
    SwapRecovery,
    SwapRecoveryRequest,
    SwapRequest,
    SwapSign,
    SwapSetup,
    packFeeOutputs,
    payloadId,
    providerOfferContext,
    providerSetupContext,
    unpackFeeOutputs,
)
from basicswap.glue.server import MBSX_PROTOCOL_VERSION

# Shared with test_npb.cpp: the same bytes must hash the same on both sides.
EMPTY_HEX = "08031800"
FEE_RULES = [
    FeeRule(
        2,
        1,
        (FeeParty.APP,),
        True,
        100,
        (
            FeeSpec(2, 15, "Platform fee", (), "bc1qplatform"),
            FeeSpec(
                1, 20, "Partner fee", (FeeParty.APP, FeeParty.PROVIDER), "Ppartner"
            ),
        ),
        1,
    ),
    FeeRule(
        3,
        0,
        (FeeParty.APP, FeeParty.PROVIDER),
        False,
        0,
        (
            FeeSpec(3, 15, "first", (), "ltc1qfirst"),
            FeeSpec(3, 15, "second", (), "ltc1qsecond"),
        ),
        300,
    ),
    FeeRule(3, 1, (), False, 0, ()),
]
FEE_RULES_HEX = (
    "380003ac02020102000002030f056669727374000a6c7463317166697273740000030f067365636f"
    "6e64000b6c746331717365636f6e640000430102010101016402020f0c506c6174666f726d206665"
    "65000c62633171706c6174666f726d000001140b506172746e657220666565020102085070617274"
    "6e657200000701030000000000"
)
SETTINGS_HEX = "08031800228501" + FEE_RULES_HEX
SETTINGS_HASH = "8c4aa4e1ad7cc66680f1aa3893037b3a960e8615"
MARGIN_SETTINGS_HASH = "75278b1bfa6e733691d24667cb3f078df14dbe2c"
FEE_OUTPUTS = [
    FeeOutput(FeeParty.APP, FeeLock.LOCK_A, 3, "ltc1qfirst", 150000, "first"),
    FeeOutput(FeeParty.PROVIDER, FeeLock.LOCK_B, 2, "bc1qsecond", 1500, ""),
]
FEE_OUTPUTS_HEX = (
    "0101030a6c746331716669727374f093090566697273740202020a626331717365636f6e64dc0b00"
)
EMPTY_HASH = "f107c32ba99460eade05fc9c6ba768d4ee96a6a5"

REQUEST_ID = "00000000697528480000000000000000000000000000000000000001"
BRIDGED_OFFER_ID = "000000006a9b2d09d8835415a0bcef98e58b4ca44024a4a8933300e2"
BSX_OFFER_ID = "000000006b4c1188f2a730e3d1e0c5b7ad9a2f4e8c6d0b1a3f5e7c92"
OFFERER_ADDRESS = "PfHdLHqRjJ7Rc7qfkq8rQ4FYSgbLLd6kMv"
BRIDGED_OFFER_HEX = (
    "0801121c000000006975284800000000000000000000000000000000000000011a1c0000"
    "00006b4c1188f2a730e3d1e0c5b7ad9a2f4e8c6d0b1a3f5e7c922222506648644c487152"
    "6a4a3752633771666b713872513446595367624c4c64366b4d762841300338014080a3c3"
    "474880f28ba80950025880c60a6080c60a68e80770e80778c0bdefd406"
)
BRIDGE_ACCEPT_HEX = "0801121c000000006a9b2d09d8835415a0bcef98e58b4ca44024a4a8933300e2"
PAYLOAD_ID_HEX = "000000006ab8bf539d8817d9379c589e082d46466a57dfb20b172af1"
PRIVATE_OFFER_HEX = (
    "0802121c00000000697528480000000000000000000000000000000000000001180320012880"
    "a3c3473080f28ba80938024080c60a4880c60a50e80758e80760c0bdefd406"
)
ACCEPT_HEX = (
    "0802121c000000006a9b2d09d8835415a0bcef98e58b4ca44024a4a8933300e21a2102aaaaaa"
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa222103bbbbbbbbbbbb"
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb2a41cccccccccccccccccccc"
    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
    "cccccccccccccccccccccccccccccccccc3220dddddddddddddddddddddddddddddddddddddd"
    "dddddddddddddddddddddddddd3a241111111111111111111111111111111111111111111111"
    "1111111111111111110100000042160014eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee4a"
    "160014ffffffffffffffffffffffffffffffffffffffff"
)
BSX_BID_ID = "000000006a9b2d0d" + "44" * 20
SWAP_SETUP_HEX = (
    "0802121c00000000697528480000000000000000000000000000000000000001ba011c000000"
    "006a9b2d09d8835415a0bcef98e58b4ca44024a4a8933300e2"
    "ca011c" + BSX_BID_ID
)
SWAP_ID = "000000006a9b2d0c" + "33" * 20
SWAP_LOCK_SIGS_HEX = "0a1c" + SWAP_ID + "1247" + "aa" * 71 + "1ac401" + "bb" * 196
OFFERS_ESTIMATE_REQUEST_HEX = "080210031887ad4b20c090b82a2801308407"
OFFERS_ESTIMATE_HEX = (
    "0a1c000102030405060708090a0b0c0d0e0f101112131415161718191a1b1001180220022801"
)
SWAP_SIGN_HEX = (
    "0a1c" + SWAP_ID + "1a47" + "aa" * 71 + "3261" + "cc" * 97 + "3a61" + "dd" * 97
)

# Values either side of the int32 boundary: an int64 field read or written 32
# bits wide truncates above it, and the module sends SwapRequest amounts as int64
INT64_REQUEST_HEX = "08011003180120ffffffff072880808080083880808080802048005000"

# Shared with test_npb.cpp: the ownership proof commits to the module's encoding
SERVER_PUBKEY = "02" + "11" * 32
PROOF_REQUEST_HEX = (
    "0801100318022080c2d72f28c096b102322421212121212121212121212121212121"
    "21212121212121212121212121212121212121213890c0a7da06480150b960"
)
PROOF_COMMITMENT = "ca1d9a4a8d4de1adacba9acb602b6bd09e2cbd48ef4edd26439c3295829e94c7"
ZERO_INTS_REQUEST_HEX = "08001003180220002800380048005000"


class Test(unittest.TestCase):
    def test_server_settings(self):
        settings = ServerSettings(init_all=False)
        settings.version = SETTINGS_VERSION_FEE_TX
        settings.fee_rules = ServerSettings.packFeeRules(FEE_RULES)
        self.assertEqual(settings.to_bytes().hex(), SETTINGS_HEX)
        self.assertEqual(settings.hash().hex(), SETTINGS_HASH)

        margin = ServerSettings(init_all=False)
        margin.version = SETTINGS_VERSION_FEE_TX
        margin.fee_rules = settings.fee_rules
        margin.max_margin_bps = 150
        self.assertEqual(
            margin.to_bytes().hex(), "0803189601" + SETTINGS_HEX[len("08031800") :]
        )
        self.assertEqual(margin.hash().hex(), MARGIN_SETTINGS_HASH)
        decoded = ServerSettings(init_all=False)
        decoded.from_bytes(margin.to_bytes())
        self.assertEqual(decoded.max_margin_bps, 150)

        # No rules must still reach the node, or a server that removed its fees
        # could never say so
        empty = ServerSettings(init_all=False)
        empty.version = SETTINGS_VERSION_FEE_TX
        empty.fee_rules = bytes()
        self.assertEqual(empty.to_bytes().hex(), EMPTY_HEX)
        self.assertEqual(empty.hash().hex(), EMPTY_HASH)

        with self.assertRaises(KeyError):
            ServerSettings(init_all=False).from_bytes(bytes.fromhex("08021200"))

    def test_fee_rules(self):
        packed = ServerSettings.packFeeRules(FEE_RULES)
        self.assertEqual(packed.hex(), FEE_RULES_HEX)
        self.assertEqual(ServerSettings.packFeeRules(reversed(FEE_RULES)), packed)
        settings = ServerSettings(init_all=False)
        settings.version = SETTINGS_VERSION_FEE_TX
        settings.fee_rules = packed
        self.assertEqual(settings.hash().hex(), SETTINGS_HASH)
        decoded = ServerSettings(init_all=False)
        decoded.from_bytes(settings.to_bytes())
        self.assertEqual(decoded.fee_rules, packed)

        # Unpacked in canonical order: a pair's coins sorted
        rules = ServerSettings.unpackFeeRules(packed)
        self.assertEqual(
            [(rule.coin_a, rule.coin_b) for rule in rules], [(0, 3), (1, 2), (1, 3)]
        )
        self.assertEqual(rules[0].payer, (1, 2))
        self.assertEqual(rules[0].fees[1], FeeSpec(3, 15, "second", (), "ltc1qsecond"))
        self.assertTrue(rules[1].collapse)
        self.assertEqual(rules[1].raise_max_bps, 100)
        self.assertEqual(rules[1].fees[1].payer, (1, 2))
        self.assertEqual(rules[2].fees, ())
        self.assertEqual(ServerSettings.packFeeRules(rules), packed)

        def refused(rule):
            with self.assertRaises(ValueError):
                ServerSettings.unpackFeeRules(ServerSettings.packFeeRules([rule]))

        fee = FEE_RULES[0].fees[0]
        refused(FEE_RULES[0]._replace(payer=(3,)))
        refused(FEE_RULES[0]._replace(raise_max_bps=10001))
        refused(FEE_RULES[0]._replace(fees=(fee._replace(coin=0),)))
        refused(FEE_RULES[0]._replace(fees=(fee._replace(coin=3),)))
        refused(FEE_RULES[1]._replace(fees=(fee._replace(coin=0),)))
        refused(FEE_RULES[0]._replace(fees=(fee._replace(bps=0),)))
        refused(FEE_RULES[0]._replace(fees=(fee._replace(payer=(0,)),)))
        refused(FEE_RULES[0]._replace(fees=(fee._replace(address=""),)))
        refused(FEE_RULES[0]._replace(fees=(fee._replace(view_key="a" * 63),)))
        refused(FEE_RULES[0]._replace(fees=(fee._replace(view_key="g" * 64),)))
        view_key = "0123456789abcdef0123456789ABCDEF" + "0123456789abcdef" * 2
        keyed = FEE_RULES[0]._replace(fees=(fee._replace(view_key=view_key),))
        unpacked = ServerSettings.unpackFeeRules(ServerSettings.packFeeRules([keyed]))
        self.assertEqual(unpacked[0].fees[0].view_key, view_key)
        self.assertEqual(rules[0].fees[0].view_key, "")

        named = FEE_RULES[0]._replace(
            fees=(
                fee._replace(tx=FeeLock.LOCK_A_SPEND),
                FEE_RULES[0].fees[1]._replace(tx=FeeLock.LOCK_B),
            )
        )
        with_tx = ServerSettings.packFeeRules([named], SETTINGS_VERSION_FEE_TX)
        (unpacked_named,) = ServerSettings.unpackFeeRules(
            with_tx, SETTINGS_VERSION_FEE_TX
        )
        self.assertEqual(
            [f.tx for f in unpacked_named.fees], [FeeLock.LOCK_A_SPEND, FeeLock.LOCK_B]
        )
        unknown_tx = FEE_RULES[0]._replace(fees=(fee._replace(tx=5),))
        with self.assertRaises(ValueError):
            ServerSettings.unpackFeeRules(
                ServerSettings.packFeeRules([unknown_tx], SETTINGS_VERSION_FEE_TX),
                SETTINGS_VERSION_FEE_TX,
            )
        for version in (1, 2, SETTINGS_VERSION_FEE_TX + 1):
            with self.assertRaises(ValueError):
                ServerSettings.packFeeRules(FEE_RULES, version)
            with self.assertRaises(ValueError):
                ServerSettings.unpackFeeRules(packed, version)

        with self.assertRaises(ValueError):
            ServerSettings.unpackFeeRules(packed[:-3])
        body = bytes.fromhex("0103000000000000")
        with self.assertRaises(ValueError):
            ServerSettings.unpackFeeRules(bytes((len(body),)) + body)

    def test_fee_outputs(self):
        packed = packFeeOutputs(FEE_OUTPUTS)
        self.assertEqual(packed.hex(), FEE_OUTPUTS_HEX)
        self.assertEqual(unpackFeeOutputs(packed), FEE_OUTPUTS)
        self.assertEqual(unpackFeeOutputs(bytes()), [])
        output = FEE_OUTPUTS[0]
        spends = [
            output._replace(lock=FeeLock.LOCK_A_SPEND),
            output._replace(lock=FeeLock.LOCK_B_SPEND),
        ]
        self.assertEqual(unpackFeeOutputs(packFeeOutputs(spends)), spends)
        for bad in (
            output._replace(payer=3),
            output._replace(lock=5),
            output._replace(amount=0),
            output._replace(address=""),
        ):
            with self.assertRaises(ValueError):
                unpackFeeOutputs(packFeeOutputs([bad]))
        with self.assertRaises(ValueError):
            unpackFeeOutputs(packed[:-2])

        for offer in (PrivateOffer(init_all=False), BridgedOffer(init_all=False)):
            offer.protocol_version = 2
            offer.fee_outputs = packed
            received = type(offer)(init_all=False)
            received.from_bytes(offer.to_bytes())
            self.assertEqual(unpackFeeOutputs(received.fee_outputs), FEE_OUTPUTS)

    def test_bridged_offer(self):
        offer = BridgedOffer(init_all=False)
        offer.protocol_version = 1
        offer.swap_request_id = bytes.fromhex(REQUEST_ID)
        offer.bsx_offer_id = bytes.fromhex(BSX_OFFER_ID)
        offer.offerer_address = OFFERER_ADDRESS.encode("utf-8")
        offer.offerer_reliability = 65
        offer.coin_type_from = 3
        offer.coin_type_to = 1
        offer.amount_from = 150000000
        offer.amount_to = 2500000000
        offer.lock_type = 2
        offer.lock_time_1 = 172800
        offer.lock_time_2 = 172800
        offer.fee_rate_from = 1000
        offer.fee_rate_to = 1000
        offer.expire_at = 1788600000
        self.assertEqual(offer.to_bytes().hex(), BRIDGED_OFFER_HEX)

        received = BridgedOffer(init_all=False)
        received.from_bytes(offer.to_bytes())
        self.assertEqual(received.bsx_offer_id.hex(), BSX_OFFER_ID)
        self.assertEqual(received.offerer_address.decode("utf-8"), OFFERER_ADDRESS)
        self.assertEqual(received.offerer_reliability, 65)
        self.assertEqual(received.amount_to, 2500000000)
        self.assertEqual(received.expire_at, 1788600000)

    def test_bridge_accept(self):
        accept = BridgeAccept(init_all=False)
        accept.protocol_version = 1
        accept.bridged_offer_id = bytes.fromhex(BRIDGED_OFFER_ID)
        self.assertEqual(accept.to_bytes().hex(), BRIDGE_ACCEPT_HEX)

        received = BridgeAccept(init_all=False)
        received.from_bytes(accept.to_bytes())
        self.assertEqual(received.bridged_offer_id.hex(), BRIDGED_OFFER_ID)

    def test_private_offer(self):
        offer = PrivateOffer(init_all=False)
        offer.protocol_version = 2
        offer.swap_request_id = bytes.fromhex(REQUEST_ID)
        offer.coin_type_from = 3
        offer.coin_type_to = 1
        offer.amount_from = 150000000
        offer.amount_to = 2500000000
        offer.lock_type = 2
        offer.lock_time_1 = 172800
        offer.lock_time_2 = 172800
        offer.fee_rate_from = 1000
        offer.fee_rate_to = 1000
        offer.expire_at = 1788600000
        self.assertEqual(offer.to_bytes().hex(), PRIVATE_OFFER_HEX)

        received = PrivateOffer(init_all=False)
        received.from_bytes(offer.to_bytes())
        self.assertEqual(received.amount_to, 2500000000)
        self.assertEqual(received.expire_at, 1788600000)

        offer.provider_reliability = 87
        received = PrivateOffer(init_all=False)
        received.from_bytes(offer.to_bytes())
        self.assertEqual(received.provider_reliability, 87)

    def test_accepts_share_a_layout(self):
        def fill(accept):
            accept.protocol_version = 2
            accept.pubkey_a = bytes.fromhex("02" + "aa" * 32)
            accept.pubkey_b = bytes.fromhex("03" + "bb" * 32)
            accept.kbs_dleag = bytes.fromhex("cc" * 65)
            accept.kbv = bytes.fromhex("dd" * 32)
            accept.utxos = bytes.fromhex("11" * 32) + (1).to_bytes(4, "little")
            accept.change_script = bytes.fromhex("0014" + "ee" * 20)
            accept.coin_to_dest = bytes.fromhex("0014" + "ff" * 20)

        private = PrivateAccept(init_all=False)
        fill(private)
        private.private_offer_id = bytes.fromhex(BRIDGED_OFFER_ID)
        self.assertEqual(private.to_bytes().hex(), ACCEPT_HEX)

        bridged = BridgeAccept(init_all=False)
        fill(bridged)
        bridged.bridged_offer_id = bytes.fromhex(BRIDGED_OFFER_ID)
        self.assertEqual(bridged.to_bytes().hex(), ACCEPT_HEX)

        received = PrivateAccept(init_all=False)
        received.from_bytes(bytes.fromhex(ACCEPT_HEX))
        self.assertEqual(received.private_offer_id.hex(), BRIDGED_OFFER_ID)
        self.assertEqual(received.kbv, bytes.fromhex("dd" * 32))
        self.assertEqual(received.coin_to_dest, bytes.fromhex("0014" + "ff" * 20))

    def test_swap_setup_names_its_offer(self):
        setup = SwapSetup(init_all=False)
        setup.protocol_version = 2
        setup.swap_request_id = bytes.fromhex(REQUEST_ID)
        setup.offer_id = bytes.fromhex(BRIDGED_OFFER_ID)
        setup.bsx_bid_id = bytes.fromhex(BSX_BID_ID)
        self.assertEqual(setup.to_bytes().hex(), SWAP_SETUP_HEX)

        received = SwapSetup(init_all=False)
        received.from_bytes(bytes.fromhex(SWAP_SETUP_HEX))
        self.assertEqual(received.offer_id.hex(), BRIDGED_OFFER_ID)
        self.assertEqual(received.bsx_bid_id.hex(), BSX_BID_ID)
        self.assertEqual(received.kbv, b"")

        setup.kbv = bytes.fromhex("dd" * 32)
        with_kbv = SwapSetup(init_all=False)
        with_kbv.from_bytes(setup.to_bytes())
        self.assertEqual(with_kbv.kbv, setup.kbv)
        self.assertEqual(with_kbv.offer_id.hex(), BRIDGED_OFFER_ID)
        self.assertEqual(with_kbv.bsx_bid_id.hex(), BSX_BID_ID)

    def test_swap_lock_sigs(self):
        sigs = SwapLockSigs(init_all=False)
        sigs.swap_id = bytes.fromhex(SWAP_ID)
        sigs.lock_tx_a_refund_sig_f = bytes.fromhex("aa" * 71)
        sigs.lock_tx_a_refund_spend_otves_f = bytes.fromhex("bb" * 196)
        self.assertEqual(sigs.to_bytes().hex(), SWAP_LOCK_SIGS_HEX)

        received = SwapLockSigs(init_all=False)
        received.from_bytes(bytes.fromhex(SWAP_LOCK_SIGS_HEX))
        self.assertEqual(received.swap_id.hex(), SWAP_ID)
        self.assertEqual(len(received.lock_tx_a_refund_sig_f), 71)
        self.assertEqual(len(received.lock_tx_a_refund_spend_otves_f), 196)

    def test_swap_recovery(self):
        recovery = SwapRecovery(init_all=False)
        recovery.protocol_version = MBSX_PROTOCOL_VERSION
        recovery.index = 1
        recovery.count = 3
        recovery.request = bytes((MessageTypes.GLUE_SWAP_REQUEST, 1, 2, 3))
        recovery.offer = bytes((MessageTypes.GLUE_PRIVATE_OFFER, 4, 5))
        recovery.accept = bytes((MessageTypes.GLUE_PRIVATE_ACCEPT, 6))
        recovery.sign = bytes((MessageTypes.GLUE_SWAP_SIGN, 7, 8))
        recovery.release = bytes((MessageTypes.GLUE_SWAP_RELEASE, 9))
        recovery.smsgs = bytes((3, 10, 11, 12, 1, 13))
        decoded = SwapRecovery(init_all=False)
        decoded.from_bytes(recovery.to_bytes())
        for name in (
            "protocol_version",
            "index",
            "count",
            "request",
            "offer",
            "accept",
            "sign",
            "release",
            "smsgs",
        ):
            self.assertEqual(getattr(decoded, name), getattr(recovery, name), name)

        none = SwapRecovery(init_all=False)
        none.protocol_version = MBSX_PROTOCOL_VERSION
        decoded = SwapRecovery()
        decoded.from_bytes(none.to_bytes())
        self.assertEqual((decoded.count, decoded.request), (0, b""))

        request = SwapRecoveryRequest(init_all=False)
        request.protocol_version = MBSX_PROTOCOL_VERSION
        decoded = SwapRecoveryRequest(init_all=False)
        decoded.from_bytes(request.to_bytes())
        self.assertEqual(decoded.protocol_version, MBSX_PROTOCOL_VERSION)

    def test_offers_estimate(self):
        request = OffersEstimateRequest(init_all=False)
        request.coin_type_from = 2
        request.coin_type_to = 3
        request.amount_from = 1234567
        request.min_amount_to = 89000000
        request.spend_all = 1
        request.wait_seconds = 900
        self.assertEqual(request.to_bytes().hex(), OFFERS_ESTIMATE_REQUEST_HEX)

        estimate = OffersEstimate(init_all=False)
        estimate.message_id = bytes(range(28))
        estimate.num_private = 1
        estimate.num_providers = 2
        estimate.num_bridged = 2
        estimate.num_below_minimum = 1
        self.assertEqual(estimate.to_bytes().hex(), OFFERS_ESTIMATE_HEX)

        empty = OffersEstimate()
        empty.from_bytes(bytes.fromhex(OFFERS_ESTIMATE_HEX[:60]))
        self.assertEqual(empty.message_id, bytes(range(28)))
        self.assertEqual((empty.num_private, empty.num_bridged), (0, 0))

    def test_swap_sign_kal_sig(self):
        sign = SwapSign(init_all=False)
        sign.swap_id = bytes.fromhex(SWAP_ID)
        sign.lock_tx_a_refund_sig_l = bytes.fromhex("aa" * 71)
        sign.kal_sig = bytes.fromhex("cc" * 97)
        sign.kbsl_dleag = bytes.fromhex("dd" * 97)
        self.assertEqual(sign.to_bytes().hex(), SWAP_SIGN_HEX)

        received = SwapSign(init_all=False)
        received.from_bytes(bytes.fromhex(SWAP_SIGN_HEX))
        self.assertEqual(received.kal_sig.hex(), "cc" * 97)
        self.assertEqual(received.kbsl_dleag.hex(), "dd" * 97)

    def test_int64_fields(self):
        request = SwapRequest(init_all=False)
        request.protocol_version = 1
        request.coin_type_from = 3
        request.coin_type_to = 1
        request.amount_from = 2147483647
        request.min_amount_to = 2147483648
        request.expire_at = 1099511627776
        self.assertEqual(request.to_bytes().hex(), INT64_REQUEST_HEX)

        received = SwapRequest(init_all=False)
        received.from_bytes(bytes.fromhex(INT64_REQUEST_HEX))
        self.assertEqual(received.amount_from, 2147483647)
        self.assertEqual(received.min_amount_to, 2147483648)
        self.assertEqual(received.expire_at, 1099511627776)

    def test_ownership_commitment(self):
        server_pubkey = bytes.fromhex(SERVER_PUBKEY)
        request = SwapRequest(
            protocol_version=1,
            coin_type_from=3,
            coin_type_to=2,
            amount_from=100000000,
            min_amount_to=5000000,
            utxos=bytes([0x21]) * 36,
            expire_at=1800003600,
            spend_all=1,
            fee_rate_from=12345,
        )
        self.assertEqual(request.to_bytes().hex(), PROOF_REQUEST_HEX)
        self.assertEqual(
            request.ownershipCommitment(server_pubkey).hex(), PROOF_COMMITMENT
        )

        received = SwapRequest()
        received.from_bytes(bytes.fromhex(PROOF_REQUEST_HEX))
        received.ownership_proof = bytes.fromhex("02000000")
        self.assertEqual(
            received.ownershipCommitment(server_pubkey).hex(), PROOF_COMMITMENT
        )
        self.assertEqual(received.ownership_proof.hex(), "02000000")
        self.assertEqual(received.address_from, b"")

        received.address_from = bytes([0x34]) * 95
        self.assertNotEqual(
            received.ownershipCommitment(server_pubkey).hex(), PROOF_COMMITMENT
        )
        with_address = SwapRequest(init_all=False)
        with_address.from_bytes(received.to_bytes())
        self.assertEqual(with_address.address_from, received.address_from)
        self.assertEqual(with_address.ownership_proof.hex(), "02000000")

        zero_ints = SwapRequest(coin_type_from=3, coin_type_to=2)
        self.assertEqual(zero_ints.to_bytes().hex(), ZERO_INTS_REQUEST_HEX)
        received = SwapRequest(init_all=False)
        received.from_bytes(bytes.fromhex(ZERO_INTS_REQUEST_HEX))
        self.assertEqual(received.to_bytes().hex(), ZERO_INTS_REQUEST_HEX)

    def test_handshake_fields(self):
        settings = ServerSettings(init_all=False)
        settings.version = SETTINGS_VERSION_FEE_TX
        settings.fee_rules = ServerSettings.packFeeRules(FEE_RULES)
        sent = Handshake(init_all=False)
        sent.version = 1
        sent.chain = 3
        sent.server_settings_hash = settings.hash()
        sent.server_settings = settings.to_bytes()
        sent.core_tokens = 123456789

        received = Handshake(init_all=False)
        received.from_bytes(sent.to_bytes())
        self.assertEqual(received.core_tokens, 123456789)
        self.assertEqual(received.chain, 3)
        self.assertEqual(received.server_settings_hash.hex(), SETTINGS_HASH)
        self.assertEqual(received.server_settings.hex(), SETTINGS_HEX)

    def test_core_tokens(self):
        self.assertEqual(int(MessageTypes.GLUE_CORE_TOKENS), 124)
        sent = CoreTokens(init_all=False)
        sent.balance = 2500000000
        received = CoreTokens(init_all=False)
        received.from_bytes(sent.to_bytes())
        self.assertEqual(received.balance, 2500000000)

        for offer in (PrivateOffer(init_all=False), BridgedOffer(init_all=False)):
            offer.protocol_version = 9
            offer.core_token_fees = bytes.fromhex("01" * 12)
            received = type(offer)(init_all=False)
            received.from_bytes(offer.to_bytes())
            self.assertEqual(received.core_token_fees, offer.core_token_fees)

    def test_provider_contexts(self):
        # Mirrors test_provider_contexts in test_npb.cpp
        offer = PrivateOffer(init_all=False)
        self.assertEqual(len(providerOfferContext(offer)), 104)
        offer.swap_request_id = bytes([0xAB]) * 28
        offer.coin_type_from = 3
        offer.provider_label = "P1"
        context = providerOfferContext(offer)
        self.assertEqual(len(context), 104 + 28 + 2)
        self.assertEqual(context[:5], bytes([0x1C, 0, 0, 0, 0xAB]))
        self.assertEqual(context[4 + 28 : 4 + 28 + 8], bytes([3, 0, 0, 0, 0, 0, 0, 0]))
        self.assertEqual(context[-6:], bytes([2, 0, 0, 0]) + b"P1")

        offer.provider_key = bytes([0x02]) * 33
        offer.provider_sig = bytes([0x5C]) * 64
        offer.core_token_fees = bytes([0x01]) * 12
        context = providerOfferContext(offer)
        received = PrivateOffer(init_all=False)
        received.from_bytes(offer.to_bytes())
        self.assertEqual(received.provider_key, offer.provider_key)
        self.assertEqual(received.provider_label, "P1")
        self.assertEqual(received.provider_sig, offer.provider_sig)
        self.assertEqual(providerOfferContext(received), context)

        received.protocol_version = 10
        received.provider_reliability = 87
        received.provider_sig = bytes([0x6D]) * 64
        self.assertEqual(providerOfferContext(received), context)
        received.nonce = bytes([0x5A]) * 16
        self.assertNotEqual(providerOfferContext(received), context)

        setup = SwapSetup(init_all=False)
        self.assertEqual(len(providerSetupContext(setup)), 136)
        setup.offer_id = bytes([0xCD]) * 28
        setup.provider_sig = bytes([0x5C]) * 64
        context = providerSetupContext(setup)
        received = SwapSetup(init_all=False)
        received.from_bytes(setup.to_bytes())
        self.assertEqual(received.provider_sig, setup.provider_sig)
        received.protocol_version = 10
        received.provider_sig = b""
        self.assertEqual(providerSetupContext(received), context)
        received.pubkey_a = bytes([0x03]) * 33
        self.assertNotEqual(providerSetupContext(received), context)

    def test_payload_id(self):
        smsg_id = bytes.fromhex("000000006ab8bf53" + "ab" * 20)
        body = bytes.fromhex(PRIVATE_OFFER_HEX)
        self.assertEqual(
            payloadId(MessageTypes.GLUE_PRIVATE_OFFER, smsg_id, body).hex(),
            PAYLOAD_ID_HEX,
        )
        self.assertNotEqual(
            payloadId(MessageTypes.GLUE_BRIDGED_OFFER, smsg_id, body).hex(),
            PAYLOAD_ID_HEX,
        )

        offer = PrivateOffer(init_all=False)
        offer.from_bytes(body)
        offer.provider_reliability = 87
        self.assertEqual(
            payloadId(MessageTypes.GLUE_PRIVATE_OFFER, smsg_id, offer.to_bytes()).hex(),
            PAYLOAD_ID_HEX,
        )
        offer.nonce = bytes(16)
        self.assertNotEqual(
            payloadId(MessageTypes.GLUE_PRIVATE_OFFER, smsg_id, offer.to_bytes()).hex(),
            PAYLOAD_ID_HEX,
        )


if __name__ == "__main__":
    unittest.main()


class SmsgVersionTest(unittest.TestCase):
    # The module's smsg test vector: both sides encrypt deterministically alike
    key_from = bytes.fromhex(
        "002a54c05d802210d63d0a1f9fd04eb9520e65d5db4eaabd8fcb47ddd144afe7"
    )
    key_to = bytes.fromhex(
        "06198da09ca0a6fc822800d94a537a52e6c09e7e0ce772aac848405ebb4d9da1"
    )
    message = b"A message to test smsg"

    def encrypt(self, key_to: bytes, **kwargs) -> bytes:
        return smsgEncrypt(
            self.key_from,
            PublicKey.from_secret(key_to).format(),
            self.message,
            smsg_timestamp=1500296400,
            deterministic=True,
            **kwargs,
        )

    def test_the_bound_version_matches_the_module(self):
        bound = self.encrypt(self.key_to, smsg_version=SMSG_VERSION_BOUND)
        self.assertEqual(
            smsgGetID(bound).hex(),
            "00000000596cb4d081f672a77cb17d06ded863091242086d28e4d631",
        )
        decoded = smsgDecrypt(self.key_to, bound, True)
        self.assertEqual(bytes.fromhex(decoded["hex"]), self.message)
        self.assertEqual(decoded["smsg_version"], SMSG_VERSION_BOUND)
        self.assertEqual(decoded["ttl"], SMSG_MIN_TTL)

    def test_the_legacy_version_round_trips(self):
        legacy = self.encrypt(self.key_to)
        self.assertEqual(
            smsgGetID(legacy).hex(),
            "00000000596cb4d0ea6931f6a3b15cf805604775bace87db41717b00",
        )
        decoded = smsgDecrypt(self.key_to, legacy, True)
        self.assertEqual(bytes.fromhex(decoded["hex"]), self.message)
        self.assertEqual(decoded["smsg_version"], SMSG_VERSION_LEGACY)
        self.assertEqual(decoded["ttl"], SMSG_MIN_TTL)

    def test_the_bound_mac_covers_the_ttl(self):
        for version, refused in (
            (SMSG_VERSION_LEGACY, False),
            (SMSG_VERSION_BOUND, True),
        ):
            data = self.encrypt(self.key_to, smsg_version=version)
            longer = data[:19] + bytes((data[19] ^ 1,)) + data[20:]
            if refused:
                with self.assertRaises(ValueError):
                    smsgDecrypt(self.key_to, longer, True)
            else:
                self.assertNotEqual(
                    smsgDecrypt(self.key_to, longer, True)["msgid"],
                    smsgDecrypt(self.key_to, data, True)["msgid"],
                )

    def test_a_bound_payload_cannot_be_rewrapped(self):
        other = bytes((0x22,)) * 32
        real = smsg_util.boundHash
        smsg_util.boundHash = lambda timestamp, pubkey_to, payload: real(
            timestamp, PublicKey.from_secret(self.key_to).format(), payload
        )
        try:
            rewrapped = self.encrypt(other, smsg_version=SMSG_VERSION_BOUND)
        finally:
            smsg_util.boundHash = real
        with self.assertRaises(ValueError):
            smsgDecrypt(other, rewrapped, True)
