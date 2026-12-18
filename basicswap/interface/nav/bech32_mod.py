# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

# Navio double-public-key (view, spend) addresses, as navio-core
# src/blsct/bech32_mod.cpp and src/blsct/key_io.cpp: bech32m with an
# 8-character checksum and a different generator.

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32M_CONST = 0x2BC830A3
GEN = (0xF0732DC147, 0xA8B6DFA68E, 0x193FABC83C, 0x322FD3B451, 0x640F37688B)
CHECKSUM_LEN = 8
PUBKEY_LEN = 48
DPK_DATA_LEN = 154  # 96 bytes in 5-bit groups


def polymod(values) -> int:
    c = 1
    for v in values:
        c0 = c >> 35
        c = ((c & 0x07FFFFFFFF) << 5) ^ v
        for i in range(5):
            if (c0 >> i) & 1:
                c ^= GEN[i]
    return c


def expand_hrp(hrp: str) -> list:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def convertbits(data, frombits: int, tobits: int, pad: bool) -> list:
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    for b in data:
        acc = (acc << frombits) | b
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise ValueError("Invalid padding")
    return ret


def encode_dpk(hrp: str, vk: bytes, sk: bytes) -> str:
    if len(vk) != PUBKEY_LEN or len(sk) != PUBKEY_LEN:
        raise ValueError("Invalid public key length")
    data = convertbits(vk + sk, 8, 5, True)
    mod = polymod(expand_hrp(hrp) + data + [0] * CHECKSUM_LEN) ^ BECH32M_CONST
    checksum = [(mod >> (5 * (CHECKSUM_LEN - 1 - i))) & 31 for i in range(8)]
    return hrp + "1" + "".join(CHARSET[d] for d in data + checksum)


def decode_dpk(addr: str) -> tuple[str, bytes, bytes]:
    addr = addr.lower()
    pos = addr.rfind("1")
    if pos < 1:
        raise ValueError("Invalid address separator")
    hrp = addr[:pos]
    values = [CHARSET.find(c) for c in addr[pos + 1 :]]
    if -1 in values:
        raise ValueError("Invalid address character")
    if len(values) != DPK_DATA_LEN + CHECKSUM_LEN:
        raise ValueError("Invalid address length")
    if polymod(expand_hrp(hrp) + values) != BECH32M_CONST:
        raise ValueError("Invalid address checksum")
    raw = bytes(convertbits(values[:-CHECKSUM_LEN], 5, 8, False))
    return hrp, raw[:PUBKEY_LEN], raw[PUBKEY_LEN:]
