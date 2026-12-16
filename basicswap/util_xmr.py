# -*- coding: utf-8 -*-

from coincurve.ed25519 import GROUP_ORDER_INT, ed25519_add, ffi, lib

import basicswap.contrib.Keccak as Keccak
from basicswap.util.integer import decode_varint, encode_varint
from .contrib.MoneroPy.base58 import (
    decode as xmr_b58decode,
    encode as xmr_b58encode,
)

RCT_H = bytes.fromhex(
    "8b655970153799af2aeadc9ff1add0ea6c7251d54154cfa92c173a0dd39c1f94"
)
RCT_TYPE_BULLETPROOF_PLUS = 6
TX_EXTRA_TAG_PUBKEY = 0x01
TX_EXTRA_NONCE = 0x02
TX_EXTRA_MERGE_MINING_TAG = 0x03
TX_EXTRA_TAG_ADDITIONAL_PUBKEYS = 0x04
TX_EXTRA_MYSTERIOUS_MINERGATE_TAG = 0xDE
TX_EXTRA_NONCE_MAX_COUNT = 255


def cn_fast_hash(s):
    k = Keccak.Keccak()
    return k.Keccak(
        (len(s) * 8, s.hex()), 1088, 512, 32 * 8, False
    ).lower()  # r = bitrate = 1088, c = capacity, n = output length in bits


def encode_address(view_point: bytes, spend_point: bytes, version=18) -> str:
    prefix_bytes = version if isinstance(version, bytes) else encode_varint(version)
    buf = prefix_bytes + spend_point + view_point
    h = cn_fast_hash(buf)
    buf = buf + bytes.fromhex(h[0:8])

    return xmr_b58encode(buf.hex())


def decode_address(address: str, version=18) -> (bytes, bytes):
    prefix_bytes = version if isinstance(version, bytes) else encode_varint(version)
    data: bytes = bytes.fromhex(xmr_b58decode(address))
    data_hash: bytes = data[-4:]
    data = data[:-4]

    data_prefix = data[: len(prefix_bytes)]
    if prefix_bytes != data_prefix:
        raise ValueError("Prefix mismatch")

    h = cn_fast_hash(data)
    check_hash: bytes = bytes.fromhex(h[0:8])
    if check_hash != data_hash:
        raise ValueError("Checksum mismatch")

    Ks = data[len(prefix_bytes) : len(prefix_bytes) + 32]
    Kv = data[len(prefix_bytes) + 32 : len(prefix_bytes) + 64]
    return Ks, Kv


def hash_to_scalar(data: bytes) -> bytes:
    h = int.from_bytes(bytes.fromhex(cn_fast_hash(data)), "little")
    return (h % GROUP_ORDER_INT).to_bytes(32, "little")


def scalarmult(scalar: bytes, point: bytes) -> bytes | None:
    """scalar, little endian, times point; None for a point outside the prime
    order group, as libsodium refuses one."""
    out = ffi.new("unsigned char[32]")
    if lib.crypto_scalarmult_ed25519_noclamp(out, scalar, point) != 0:
        return None
    return bytes(ffi.buffer(out, 32))


def scalarmult_base(scalar: bytes) -> bytes | None:
    out = ffi.new("unsigned char[32]")
    if lib.crypto_scalarmult_ed25519_base_noclamp(out, scalar) != 0:
        return None
    return bytes(ffi.buffer(out, 32))


def parse_tx_extra(extra: bytes) -> tuple[list, list]:
    """The tx pubkeys and additional pubkeys of a tx's extra, stopping at a
    field it can't read as Monero's parse_tx_extra does."""
    pubkeys, additional_pubkeys = [], []
    pos: int = 0
    try:
        while pos < len(extra):
            tag = extra[pos]
            pos += 1
            if tag == TX_EXTRA_TAG_PUBKEY:
                if len(extra) - pos < 32:
                    break
                pubkeys.append(extra[pos : pos + 32])
                pos += 32
            elif tag in (
                TX_EXTRA_NONCE,
                TX_EXTRA_MERGE_MINING_TAG,
                TX_EXTRA_MYSTERIOUS_MINERGATE_TAG,
            ):
                length, nb = decode_varint(extra, pos)
                pos += nb
                if len(extra) - pos < length or (
                    tag == TX_EXTRA_NONCE and length > TX_EXTRA_NONCE_MAX_COUNT
                ):
                    break
                pos += length
            elif tag == TX_EXTRA_TAG_ADDITIONAL_PUBKEYS:
                count, nb = decode_varint(extra, pos)
                pos += nb
                if (len(extra) - pos) // 32 < count:
                    break
                for _ in range(count):
                    additional_pubkeys.append(extra[pos : pos + 32])
                    pos += 32
            else:
                break
    except (IndexError, ValueError):
        pass
    return pubkeys, additional_pubkeys


def reserve_proof_outputs(proof: str) -> list:
    """The (txid, output index, key image) of each entry of a wallet2 ReserveProofV2."""
    header: str = "ReserveProofV2"
    if not proof.startswith(header):
        raise ValueError("Not a ReserveProofV2")
    data: bytes = bytes.fromhex(xmr_b58decode(proof[len(header) :]))
    count, pos = decode_varint(data)
    outputs = []
    for _ in range(count):
        version, nb = decode_varint(data, pos)
        if version != 0:
            raise ValueError(f"Unknown reserve proof entry version {version}")
        pos += nb
        txid: bytes = data[pos : pos + 32]
        index, nb = decode_varint(data, pos + 32)
        # shared secret, key image and their two signatures
        key_image: bytes = data[pos + 32 + nb + 32 : pos + 32 + nb + 64]
        pos += 32 + nb + 32 + 32 + 64 + 64
        if pos > len(data):
            raise ValueError("Reserve proof too short")
        outputs.append((txid, index, key_image))
    return outputs


def owned_outputs(tx: dict, view_key: bytes, spend_pubkey: bytes) -> list:
    """(index, amount) of each output of tx, as monerod decodes it to json,
    paying spend_pubkey under view_key, little endian; wallet2's scan."""
    rct = tx.get("rct_signatures", {})
    vin = tx.get("vin", [])
    if (
        len(vin) < 1
        or "key" not in vin[0]
        or rct.get("type") != RCT_TYPE_BULLETPROOF_PLUS
    ):
        return []
    outputs = tx.get("vout", [])
    ecdh_info = rct.get("ecdhInfo", [])
    out_pk = rct.get("outPk", [])
    if len(ecdh_info) != len(outputs) or len(out_pk) != len(outputs):
        return []
    a8: bytes = (8 * int.from_bytes(view_key, "little") % GROUP_ORDER_INT).to_bytes(
        32, "little"
    )
    pubkeys, additional_pubkeys = parse_tx_extra(bytes(tx.get("extra", [])))
    derivations = [d for d in (scalarmult(a8, R) for R in pubkeys) if d is not None]
    additional_derivations = [scalarmult(a8, R) for R in additional_pubkeys]

    owned = []
    for i, out in enumerate(outputs):
        target = out.get("target", {})
        tagged = target.get("tagged_key")
        out_key = bytes.fromhex(tagged["key"] if tagged else target["key"])
        candidates = list(derivations)
        if i < len(additional_derivations) and additional_derivations[i] is not None:
            candidates.append(additional_derivations[i])
        for derivation in candidates:
            index = encode_varint(i)
            if tagged:
                view_tag = bytes.fromhex(
                    cn_fast_hash(b"view_tag" + derivation + index)
                )[0]
                if view_tag != int(tagged["view_tag"], 16):
                    continue
            shared = hash_to_scalar(derivation + index)
            shared_point = scalarmult_base(shared)
            if (
                shared_point is None
                or ed25519_add(shared_point, spend_pubkey) != out_key
            ):
                continue
            if out.get("amount", 0) != 0:
                break
            mask_key = bytes.fromhex(cn_fast_hash(b"amount" + shared))[:8]
            masked = bytes.fromhex(ecdh_info[i]["amount"])
            amount = int.from_bytes(
                bytes(x ^ y for x, y in zip(masked, mask_key)), "little"
            )
            mask_point = scalarmult_base(hash_to_scalar(b"commitment_mask" + shared))
            amount_point = scalarmult(amount.to_bytes(32, "little"), RCT_H)
            if (
                mask_point is None
                or amount_point is None
                or ed25519_add(mask_point, amount_point) != bytes.fromhex(out_pk[i])
            ):
                break
            owned.append((i, amount))
            break
    return owned
