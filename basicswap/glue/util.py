# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import ipaddress

from enum import IntEnum


def lockoutKey(remote_addr: str, ipv6_prefix: int) -> str:
    """An IPv6 client has a whole prefix to rotate through, so it is limited
    as one."""
    try:
        ip = ipaddress.ip_address(remote_addr)
    except ValueError:
        return remote_addr
    if ip.version == 6:
        return str(ipaddress.ip_network((ip, ipv6_prefix), strict=False))
    return remote_addr


class AckCodes(IntEnum):
    RECEIVED = 1
    ERROR = 2
    REJECTED = 3
    DUPLICATE = 4


# Carried in a REJECTED Ack's error_code; the module shows it and acts on the code alone
class RejectCodes(IntEnum):
    OFFER_EXPIRED = 1
    REQUEST_ENDED = 2
    REQUEST_ACCEPTED = 3
    ACCEPT_INVALID = 4
    INPUTS_SPENT = 5
    SETUP_FAILED = 6
    SERVER_STOPPED = 7
    INPUTS_IN_USE = 8
    PROVIDER_SETUP_REFUSED = 9
    NO_PROVIDER_SETUP = 10
    PROVIDER_FUNDS_IN_USE = 11
    BRIDGED_BID_FAILED = 12
    REGION_RESTRICTED = 13
    ADDRESS_RESTRICTED = 14


def rejectName(error_code: int) -> str:
    try:
        return RejectCodes(error_code).name
    except ValueError:
        return f"code {error_code}"


class AcceptRefused(ValueError):
    def __init__(self, message: str, reject_code: int):
        super().__init__(message)
        self.reject_code = reject_code
