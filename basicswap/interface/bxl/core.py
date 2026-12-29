# -*- coding: utf-8 -*-

# Copyright (c) 2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

from basicswap.interface.bxl.chainparams import params
from basicswap.interface.prepare_util import (
    CoinPrepareModule,
    PrepareContext,
)


class BXLPrepare(CoinPrepareModule):
    """No core to manage: the BXL node has no wallet, an Electrum server is used."""

    def getConfigSegment(self, ctx: PrepareContext) -> dict:
        return {
            "connection_type": "electrum",
            "manage_daemon": False,
            "use_segwit": True,
            "use_csv": False,
            "blocks_confirmed": 30,
            "conf_target": 2,
            "core_version_no": "",
            "core_version_group": 0,
        }


prepare_module = BXLPrepare(
    name=params["name"],
    ticker=params["ticker"],
    version="",
    version_tag="",
    signers={},
    creates_wallet=True,
    has_core=False,
)
