#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2025-2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import functools
import hashlib
import hmac
import secrets
import time

from collections.abc import Callable

from coincurve.keys import (
    PublicKey,
    PrivateKey,
)
from Crypto.Cipher import AES

from basicswap.util import ensure
from basicswap.util.crypto import hash160, sha256, ripemd160
from basicswap.util.ecc import getSecretInt
from basicswap.contrib.test_framework.messages import uint256_from_str

AES_BLOCK_SIZE = 16


def aes_pad(s: bytes):
    c = AES_BLOCK_SIZE - len(s) % AES_BLOCK_SIZE
    return s + (bytes((c,)) * c)


def aes_unpad(s: bytes):
    return s[: -(s[len(s) - 1])]


def aes_encrypt(raw: bytes, pass_data: bytes, iv: bytes):
    ensure(len(pass_data) == 32, "Invalid pass_data size")
    ensure(len(iv) == 16, "Invalid iv size")
    raw = aes_pad(raw)
    cipher = AES.new(pass_data, AES.MODE_CBC, iv)
    return cipher.encrypt(raw)


def aes_decrypt(enc, pass_data: bytes, iv: bytes):
    ensure(len(pass_data) == 32, "Invalid pass_data size")
    ensure(len(iv) == 16, "Invalid iv size")
    cipher = AES.new(pass_data, AES.MODE_CBC, iv)
    return aes_unpad(cipher.decrypt(enc))


SMSG_MIN_TTL = 60 * 60
SMSG_VERSION_LEGACY = bytes((2, 1))
# 2.2: the signature also covers the version, timestamp and recipient, and the mac
# every header field but the pow hash and nonce, which are set after it.
SMSG_VERSION_BOUND = bytes((2, 2))
# 2.3: the signature covers the header from the version to R, the recipient and the payload, under a tagged hash.
SMSG_VERSION_HEADER_SIGNED = bytes((2, 3))
SMSG_HEADER_SIGNED_TAG = b"Particl SMSG 2.3"
SECP256K1_ORDER_HALF = (
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141 // 2
)
SMSG_BUCKET_LEN = 60 * 60
SMSG_DIFFICULTY_MAX_DELTA = 0xFFFF
SMSG_HDR_LEN = (
    108  # Length of unencrypted header, 4 + 4 + 2 + 1 + 8 + 4 + 16 + 33 + 32 + 4
)
SMSG_PL_HDR_LEN = 1 + 20 + 65 + 4  # Length of encrypted header in payload


def smsgGetTimestamp(smsg_message: bytes) -> int:
    ensure(len(smsg_message) > SMSG_HDR_LEN, "smsg_message shorter than header")
    return int.from_bytes(smsg_message[11 : 11 + 8], byteorder="little")


def smsgGetTTL(smsg_message: bytes) -> int:
    ensure(len(smsg_message) > SMSG_HDR_LEN, "smsg_message shorter than header")
    return int.from_bytes(smsg_message[19 : 19 + 4], byteorder="little")


def boundHash(smsg_timestamp: int, pubkey_to: bytes, payload: bytes) -> bytes:
    return sha256(
        sha256(
            SMSG_VERSION_BOUND
            + smsg_timestamp.to_bytes(8, byteorder="little")
            + pubkey_to
            + payload
        )
    )


def smsgTargetFromCompact(compact: int) -> int:
    # As Particl's arith_uint256::SetCompact: 23 bit mantissa, the sign bit dropped, 256 bits kept
    compact &= 0xFFFFFFFF
    size: int = compact >> 24
    word: int = compact & 0x007FFFFF
    if size <= 3:
        return word >> (8 * (3 - size))
    return (word << (8 * (size - 3))) & ((1 << 256) - 1)


def headerSignedHash(header: bytes, pubkey_to: bytes, payload: bytes) -> bytes:
    tag_hash: bytes = sha256(SMSG_HEADER_SIGNED_TAG)
    return sha256(tag_hash + tag_hash + header + pubkey_to + payload)


def smsgGetPOWHash(smsg_message: bytes) -> bytes:
    ensure(len(smsg_message) > SMSG_HDR_LEN, "smsg_message shorter than header")
    ofs: int = 4
    nonce: bytes = smsg_message[ofs : ofs + 4]
    iv: bytes = nonce * 8

    m = hmac.new(iv, digestmod="SHA256")
    m.update(smsg_message[4:])
    return m.digest()


def smsgGetID(smsg_message: bytes) -> bytes:
    ensure(len(smsg_message) > SMSG_HDR_LEN, "smsg_message shorter than header")
    smsg_timestamp = smsgGetTimestamp(smsg_message)
    return smsg_timestamp.to_bytes(8, byteorder="big") + ripemd160(smsg_message[8:])


def smsgEncrypt(
    privkey_from: bytes,
    pubkey_to: bytes,
    payload: bytes,
    smsg_timestamp: int = None,
    deterministic: bool = False,
    smsg_ttl: int = SMSG_MIN_TTL,
    difficulty_target: int | None = 0x1EFFFFFF,
    smsg_version: bytes = SMSG_VERSION_LEGACY,
) -> bytes:
    # assert len(payload) < 128  # Requires lz4 if payload > 128 bytes
    # TODO: Add lz4 to match core smsg
    if deterministic:
        ensure(smsg_timestamp is not None, "Missing smsg_timestamp")
        h = hashlib.sha256(b"smsg")
        h.update(privkey_from)
        h.update(pubkey_to)
        h.update(payload)
        h.update(smsg_timestamp.to_bytes(8, byteorder="big"))
        r = h.digest()
        smsg_iv: bytes = hashlib.sha256(b"smsg_iv" + r).digest()[:16]
    else:
        r = getSecretInt().to_bytes(32, byteorder="big")
        smsg_iv: bytes = secrets.token_bytes(16)
    if smsg_timestamp is None:
        smsg_timestamp = int(time.time())
    R = PublicKey.from_secret(r).format()
    p = PrivateKey(r).ecdh(pubkey_to)
    H = hashlib.sha512(p).digest()
    key_e: bytes = H[:32]
    key_m: bytes = H[32:]

    smsg_flags = bytes((0,))
    if smsg_version == SMSG_VERSION_HEADER_SIGNED:
        header: bytes = (
            smsg_version
            + smsg_flags
            + smsg_timestamp.to_bytes(8, byteorder="little")
            + smsg_ttl.to_bytes(4, byteorder="little")
            + smsg_iv
            + R
        )
        payload_hash: bytes = headerSignedHash(
            header, PublicKey(pubkey_to).format(), payload
        )
    elif smsg_version == SMSG_VERSION_BOUND:
        payload_hash: bytes = boundHash(
            smsg_timestamp, PublicKey(pubkey_to).format(), payload
        )
    else:
        payload_hash: bytes = sha256(sha256(payload))
    signature: bytes = PrivateKey(privkey_from).sign_recoverable(
        payload_hash, hasher=None
    )

    # Convert format to BTC, add 4 to mark as compressed key
    recid = signature[64]
    signature = bytes((27 + recid + 4,)) + signature[:64]

    pubkey_from: bytes = PublicKey.from_secret(privkey_from).format()
    pkh_from: bytes = hash160(pubkey_from)

    len_payload = len(payload)

    address_version = 249  # Marker for format 2
    compressed = 0
    plaintext_data: bytes = bytes((address_version, compressed))
    plaintext_data += bytes(
        pkh_from + signature + len_payload.to_bytes(4, byteorder="little") + payload
    )

    ciphertext: bytes = aes_encrypt(plaintext_data, key_e, smsg_iv)

    smsg_hash = bytes((0,)) * 4
    smsg_nonce = bytes((0,)) * 4

    m = hmac.new(key_m, digestmod="SHA256")
    if smsg_version in (SMSG_VERSION_BOUND, SMSG_VERSION_HEADER_SIGNED):
        m.update(
            smsg_version
            + smsg_flags
            + smsg_timestamp.to_bytes(8, byteorder="little")
            + smsg_ttl.to_bytes(4, byteorder="little")
            + smsg_iv
            + R
            + len(ciphertext).to_bytes(4, byteorder="little")
        )
    else:
        m.update(smsg_timestamp.to_bytes(8, byteorder="little"))
        m.update(smsg_iv)
    m.update(ciphertext)
    mac: bytes = m.digest()

    ensure(len(R) == 33, "Invalid R length")
    ensure(len(mac) == 32, "Invalid MAC length")

    smsg_message: bytes = (
        smsg_hash
        + smsg_nonce
        + smsg_version
        + smsg_flags
        + smsg_timestamp.to_bytes(8, byteorder="little")
        + smsg_ttl.to_bytes(4, byteorder="little")
        + smsg_iv
        + R
        + mac
        + len(ciphertext).to_bytes(4, byteorder="little")
        + ciphertext
    )

    if difficulty_target is None:
        return smsg_message
    return smsgSetPOW(smsg_message, difficulty_target)


@functools.cache
def mbsxEngineSetPow() -> Callable[..., bytes] | None:
    """The mbsx engine's smsgSetPOW on all cores but one, None when the engine doesn't load."""
    try:
        from mbsx_engine import EngineError
        from mbsx_engine.engine import loadLibrary, smsgSetPow

        lib = loadLibrary()
    except (ImportError, OSError, AttributeError):
        return None

    def setPow(smsg_message: bytes, difficulty_target: int, abort) -> bytes:
        try:
            return smsgSetPow(lib, smsg_message, difficulty_target, abort)
        except EngineError as e:
            raise ValueError(f"Proof of work: {e}") from e

    return setPow


def smsgSetPOW(smsg_message: bytes, difficulty_target: int, abort=None) -> bytes:
    ensure(len(smsg_message) > SMSG_HDR_LEN, "smsg_message shorter than header")
    engine_set_pow = mbsxEngineSetPow()
    if engine_set_pow is not None:
        return engine_set_pow(smsg_message, difficulty_target, abort)
    target: int = smsgTargetFromCompact(difficulty_target)
    rest = memoryview(smsg_message)[8:]
    for nonce in range(1 << 32):
        if abort is not None and nonce & 0xFFFF == 0 and abort.is_set():
            raise ValueError("Proof of work stopped.")
        nonce_bytes: bytes = nonce.to_bytes(4, byteorder="little")
        m = hmac.new(nonce_bytes * 8, nonce_bytes, "SHA256")
        m.update(rest)
        pow_hash: bytes = m.digest()
        if uint256_from_str(pow_hash) <= target:
            return pow_hash[:4] + nonce_bytes + smsg_message[8:]
    raise ValueError("Failed to set POW hash.")


def smsgSendWorkAboveLimit(
    max_send_work: int, difficulty_target: int, min_difficulty: int
) -> bool:
    # As Particl's SendWorkAboveLimit: max_send_work is a multiple of the work at the floor, 0 for no limit
    if max_send_work == 0:
        return False
    floor_target: int = smsgTargetFromCompact(
        min_difficulty - SMSG_DIFFICULTY_MAX_DELTA
    )
    return smsgTargetFromCompact(difficulty_target) < floor_target // max_send_work


def smsgDecrypt(
    privkey_to: bytes, encrypted_message: bytes, output_dict: bool = False
) -> bytes | dict:
    # Without lz4

    ensure(len(encrypted_message) > SMSG_HDR_LEN, "smsg_message shorter than header")
    smsg_timestamp = int.from_bytes(encrypted_message[11 : 11 + 8], byteorder="little")
    ofs: int = 23
    smsg_iv = encrypted_message[ofs : ofs + 16]

    ofs += 16
    R = encrypted_message[ofs : ofs + 33]
    ofs += 33
    mac = encrypted_message[ofs : ofs + 32]
    ofs += 32
    ciphertextlen = int.from_bytes(encrypted_message[ofs : ofs + 4], byteorder="little")
    ofs += 4
    ciphertext = encrypted_message[ofs:]
    ensure(len(ciphertext) == ciphertextlen, "Mismatched ciphertext length")

    p = PrivateKey(privkey_to).ecdh(R)
    H = hashlib.sha512(p).digest()
    key_e: bytes = H[:32]
    key_m: bytes = H[32:]

    smsg_version: bytes = bytes(encrypted_message[8:10])
    m = hmac.new(key_m, digestmod="SHA256")
    if smsg_version in (SMSG_VERSION_BOUND, SMSG_VERSION_HEADER_SIGNED):
        m.update(encrypted_message[8:72])
        m.update(encrypted_message[104:])
    else:
        m.update(smsg_timestamp.to_bytes(8, byteorder="little"))
        m.update(smsg_iv)
        m.update(ciphertext)
    mac_calculated: bytes = m.digest()

    ensure(mac == mac_calculated, "Mismatched MAC")

    plaintext = aes_decrypt(ciphertext, key_e, smsg_iv)
    if smsg_version == SMSG_VERSION_HEADER_SIGNED:
        # A field the signature leaves out may not vary, or one signature would make many messages
        padded = AES.new(key_e, AES.MODE_CBC, smsg_iv).decrypt(ciphertext)
        ensure(aes_pad(plaintext) == padded, "Non-canonical 2.3 padding")
        ensure(plaintext[:2] == bytes((249, 0)), "2.3 needs payload format 2")
        ensure(
            int.from_bytes(plaintext[87:91], "little") == len(plaintext) - 91,
            "Non-canonical 2.3 length",
        )
        signature_2_3 = plaintext[22:87]
        ensure(31 <= signature_2_3[0] <= 34, "Non-canonical 2.3 recovery byte")
        ensure(
            int.from_bytes(signature_2_3[33:65], "big") <= SECP256K1_ORDER_HALF,
            "Non-canonical 2.3 signature s",
        )

    ensure(plaintext[0] == 249, "Unknown payload format")
    ensure(plaintext[1] == 0, "Compressed flag is set with version 249")
    ofs: int = 2
    pkh_from = plaintext[ofs : ofs + 20]
    ofs += 20
    signature = plaintext[ofs : ofs + 65]
    ofs += 65
    ofs += 4
    payload = plaintext[ofs:]
    if smsg_version == SMSG_VERSION_HEADER_SIGNED:
        payload_hash: bytes = headerSignedHash(
            encrypted_message[8:72], PublicKey.from_secret(privkey_to).format(), payload
        )
    elif smsg_version == SMSG_VERSION_BOUND:
        payload_hash: bytes = boundHash(
            smsg_timestamp, PublicKey.from_secret(privkey_to).format(), payload
        )
    else:
        payload_hash: bytes = sha256(sha256(payload))

    # Convert format from BTC
    recid = (signature[0] - 27) & 3
    signature_recid = signature[1:] + bytes((recid,))

    pubkey_signer = PublicKey.from_signature_and_message(
        signature_recid, payload_hash, hasher=None
    ).format()

    pkh_from_recovered: bytes = hash160(pubkey_signer)
    ensure(pkh_from == pkh_from_recovered, "Mismatched pubkeyhash from")

    if output_dict:
        return {
            "msgid": smsgGetID(encrypted_message).hex(),
            "mac": mac.hex(),
            "sent": smsg_timestamp,
            "ttl": smsgGetTTL(encrypted_message),
            "smsg_version": smsg_version,
            "hex": payload.hex(),
            "pubkey_from": pubkey_signer.hex(),
            "signature": signature,
        }
    return payload
