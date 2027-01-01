# -*- coding: utf-8 -*-

# Copyright (c) 2020-2023 tecnovert
# Copyright (c) 2024-2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import os

from basicswap.contrib.test_framework.messages import (
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    deser_vector,
    StrictBytesIO,
)
from basicswap.interface.btc.btc import BTCInterface
from basicswap.interface.electrum_blockchain import (
    HeaderNet,
    hash_encode,
    serialize_header,
)
from basicswap.rpc import make_rpc_func
from basicswap.chainparams import Coins, chainparams
from basicswap.interface.ltc.util import scrypt_hash


def pow_hash_header(header: dict) -> str:
    return hash_encode(scrypt_hash(serialize_header(header)))


MWEB_FLAG = 0x08
MWEB_ADDRESS_PREFIXES = ("ltcmweb1", "tmweb1")


class LTCInterface(BTCInterface):
    @staticmethod
    def coin_type():
        return Coins.LTC

    @staticmethod
    def dustRelayFee() -> int:
        return 30000

    def max_money(self) -> int:
        return 84000000 * self.COIN()

    def loadTx(self, tx_bytes: bytes, allow_witness: bool = True) -> CTransaction:
        if not (
            allow_witness
            and len(tx_bytes) > 5
            and tx_bytes[4] == 0
            and tx_bytes[5] & MWEB_FLAG
        ):
            return super().loadTx(tx_bytes, allow_witness)
        # The integrating (HogEx) tx that pays MWEB peg-outs: its MWEB body is
        # empty, and a tx with a body is refused rather than misread
        flags: int = tx_bytes[5]
        if flags & ~(MWEB_FLAG | 1):
            raise ValueError("Unknown transaction optional data")
        f = StrictBytesIO(tx_bytes[6:])
        tx = CTransaction()
        tx.nVersion = int.from_bytes(tx_bytes[:4], "little")
        tx.vin = deser_vector(f, CTxIn)
        tx.vout = deser_vector(f, CTxOut)
        if flags & 1:
            tx.wit.vtxinwit = [CTxInWitness() for _ in range(len(tx.vin))]
            tx.wit.deserialize(f)
        if f.read(1) != b"\x00":
            raise ValueError("MWEB transaction body not supported")
        locktime = f.read(4)
        if len(locktime) != 4:
            raise ValueError("Transaction too short")
        tx.nLockTime = int.from_bytes(locktime, "little")
        return tx

    def __init__(self, coin_settings, network, swap_client=None, **kwargs):
        super().__init__(
            coin_settings=coin_settings,
            network=network,
            swap_client=swap_client,
            **kwargs,
        )
        self._rpc_wallet_mweb = coin_settings.get("mweb_wallet_name", "mweb")
        self.rpc_wallet_mweb = make_rpc_func(
            self._rpcport,
            self._rpcauth,
            host=self._rpc_host,
            wallet=self._rpc_wallet_mweb,
        )

    def _electrumCheckpointsDir(self) -> str:
        return os.path.join(os.path.dirname(__file__), "checkpoints")

    def _electrumHeaderNet(self) -> HeaderNet:
        return HeaderNet(
            genesis=self.chainparams_network()["genesis_hash"],
            checkpoints=self._electrumCheckpoints(),
            testnet=self._network != "mainnet",
            max_target=0x00000FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF,
            first_target=0x00000FFFF0000000000000000000000000000000000000000000000000000000,
            target_timespan=84 * 60 * 60,
            pow_hash_header=pow_hash_header,
            timestamp_before_chunk=True,
        )

    def getNewMwebAddress(self, use_segwit=False, label="swap_receive") -> str:
        if self.useBackend():
            raise ValueError("MWEB addresses not supported in electrum mode")
        return self.rpc_wallet_mweb("getnewaddress", [label, "mweb"])

    def getNewStealthAddress(self, label=""):
        if self.useBackend():
            raise ValueError("MWEB addresses not supported in electrum mode")
        return self.getNewMwebAddress(False, label)

    def withdrawCoin(self, value, type_from: str, addr_to: str, subfee: bool) -> str:
        if self.useBackend():
            if type_from == "mweb":
                raise ValueError("MWEB withdrawals not supported in electrum mode")
            return self._withdrawCoinElectrum(value, addr_to, subfee)

        params = [addr_to, value, "", "", subfee, True, self._conf_target]
        if type_from == "mweb":
            return self.rpc_wallet_mweb("sendtoaddress", params)
        return self.rpc_wallet("sendtoaddress", params)

    def createUTXO(self, value_sats: int):
        # Create a new address and send value_sats to it

        spendable_balance = self.getSpendableBalance()
        if spendable_balance < value_sats:
            raise ValueError("Balance too low")

        address = self.getNewAddress(self._use_segwit, "create_utxo")
        return (
            self.withdrawCoin(self.format_amount(value_sats), "plain", address, False),
            address,
        )

    def getWalletInfo(self):
        rv = super(LTCInterface, self).getWalletInfo()
        if not self.useBackend():
            mweb_in_plain: int = self.getMWEBBalance()
            mweb_in_plain_confirmed: int = self.getMWEBBalance(min_conf=1)
            rv["balance"] = (self.make_int(rv["balance"]) - mweb_in_plain) / self.COIN()
            if mweb_in_plain_confirmed > 0:
                rv["mweb_in_plain"] = self.format_amount(mweb_in_plain_confirmed)
            if mweb_in_plain > mweb_in_plain_confirmed:
                rv["mweb_in_plain_pending"] = self.format_amount(
                    mweb_in_plain - mweb_in_plain_confirmed
                )
            try:
                mweb_info = self.rpc_wallet_mweb("getwalletinfo")
                rv["mweb_balance"] = mweb_info["balance"]
                rv["mweb_unconfirmed"] = mweb_info["unconfirmed_balance"]
                rv["mweb_immature"] = mweb_info["immature_balance"]
            except Exception:
                pass
        return rv

    def _annotateWalletTransactions(self, transactions, count, skip, include_watchonly):
        try:
            mweb_txns = self.rpc_wallet_mweb(
                "listtransactions", ["*", count, skip, include_watchonly]
            )
        except Exception as e:
            self._log.error(f"listWalletTransactions mweb failed: {e}")
            return transactions

        seen = {
            (tx.get("txid"), tx.get("category"), tx.get("address"), tx.get("vout"))
            for tx in transactions
        }
        for tx in mweb_txns:
            key = (
                tx.get("txid"),
                tx.get("category"),
                tx.get("address"),
                tx.get("vout"),
            )
            if key in seen:
                continue
            tx["tx_class"] = "mweb"
            transactions.append(tx)
            seen.add(key)

        transactions.sort(key=lambda t: t.get("time", t.get("timereceived", 0)) or 0)
        return transactions

    def getUnspentsByAddr(self):
        unspent_addr = dict()

        if self.useBackend():
            wm = self.getWalletManager()
            if wm:
                addresses = wm.getAllAddresses(self.coin_type())
                if addresses:
                    return self._backend.getBalance(addresses)
            return unspent_addr

        unspent = self.rpc_wallet("listunspent")
        for u in unspent:
            if u.get("spendable", False) is False:
                continue
            if u.get("solvable", False) is False:  # Filter out mweb outputs
                continue
            if "address" not in u:
                continue
            utxo_address: str = u["address"]
            if utxo_address.startswith(MWEB_ADDRESS_PREFIXES):
                continue
            if "desc" in u:
                desc = u["desc"]
                if self.using_segwit():
                    if self.use_p2shp2wsh():
                        if not desc.startswith("sh(wpkh"):
                            continue
                    else:
                        if not desc.startswith("wpkh"):
                            continue
                else:
                    if not desc.startswith("pkh"):
                        continue
            unspent_addr[utxo_address] = unspent_addr.get(
                utxo_address, 0
            ) + self.make_int(u["amount"], r=1)
        return unspent_addr

    def getSpendableBalance(self) -> int:
        if self.useBackend():
            return super().getSpendableBalance()
        return super().getSpendableBalance() - self.getMWEBBalance()

    def listUtxos(self, min_conf: int = 1):
        # listunspent names an MWEB output by its mweb address, with no scriptPubKey
        return [
            u
            for u in super().listUtxos(min_conf)
            if not u.get("address", "").startswith(MWEB_ADDRESS_PREFIXES)
        ]

    def getBalances(self) -> tuple[int, int]:
        spendable, total = super().getBalances()
        if self.useBackend():
            return spendable, total
        mweb_in_plain: int = self.getMWEBBalance()
        return spendable - mweb_in_plain, total - mweb_in_plain

    def getSpendableOutputs(self):
        if self._connection_type == "electrum":
            return super().getSpendableOutputs()

        return [
            {
                "txid": u["txid"],
                "vout": u["vout"],
                "value": self.make_int(u["amount"]),
            }
            for u in self.rpc_wallet("listunspent", [0])
            if "vout" in u and u.get("spendable", False) and u.get("safe", True)
        ]

    def getMWEBBalance(self, min_conf: int = 0) -> int:
        if self.useBackend():
            raise ValueError("MWEB not supported in electrum mode")

        value: int = 0
        unspent = self.rpc_wallet(
            "listunspent",
            [
                min_conf,
            ],
        )
        for u in unspent:
            if "address" not in u:
                continue
            utxo_address: str = u["address"]
            if any(
                utxo_address.startswith(prefix) for prefix in ("ltcmweb1", "tmweb1")
            ):
                value += self.make_int(u["amount"], r=1)
        return value

    def convertMWEBBalance(self):
        if self.useBackend():
            raise ValueError("MWEB not supported in electrum mode")

        self._log.info(f"convertMWEBBalance - {self.ticker()}")
        locked_before = self.rpc_wallet("listlockunspent")
        lock_utxos = []
        try:
            # Hack: mark all the other utxos as unspendable, alternative is to use a mweb_transfer wallet
            utxos = self.rpc_wallet("listunspent", [0])
            mweb_amount: int = 0
            for utxo in utxos:
                utxo_address: str = utxo.get("address", "")
                if any(
                    utxo_address.startswith(prefix) for prefix in ("ltcmweb1", "tmweb1")
                ):
                    if utxo["confirmations"] > 0:
                        mweb_amount += self.make_int(utxo["amount"], r=1)
                    continue
                utxo_op = {"txid": utxo["txid"], "vout": utxo["vout"]}
                if utxo_op in locked_before:
                    continue
                lock_utxos.append(utxo_op)

            if mweb_amount == 0:
                raise ValueError("No MWEB outputs to convert")
            self.rpc_wallet("lockunspent", [False, lock_utxos])
            subfee_to_mweb: bool = True
            convert_value = self.format_amount(mweb_amount)
            plain_addr: str = self.rpc_wallet("getnewaddress", ["transfer", "bech32"])

            # Double check generated address is owned by this wallet
            if not self.isAddressMine(plain_addr):
                raise ValueError("Generated address not owned by wallet!")
            params = [
                plain_addr,
                convert_value,
                "",
                "",
                subfee_to_mweb,
                True,
                self._conf_target,
            ]
            txid = self.rpc_wallet("sendtoaddress", params)

            self._log.info(f"MWEB in plain converted in txid: {self._log.id(txid)}")
            return txid
        finally:
            self.rpc_wallet("lockunspent", [True, lock_utxos])


class LTCInterfaceMWEB(LTCInterface):

    def interface_type(self) -> int:
        return Coins.LTC_MWEB

    def __init__(self, coin_settings, network, swap_client=None, **kwargs):
        super().__init__(
            coin_settings=coin_settings,
            network=network,
            swap_client=swap_client,
            **kwargs,
        )
        self._rpc_wallet = coin_settings.get("mweb_wallet_name", "mweb")
        self.rpc_wallet = make_rpc_func(
            self._rpcport, self._rpcauth, host=self._rpc_host, wallet=self._rpc_wallet
        )
        self.rpc_wallet_watch = self.rpc_wallet

    def chainparams(self):
        return chainparams[Coins.LTC]

    def chainparams_network(self):
        return chainparams[Coins.LTC][self._network]

    def coin_name(self) -> str:
        coin_chainparams = chainparams[Coins.LTC]
        return coin_chainparams["name"].capitalize() + " MWEB"

    def ticker(self) -> str:
        ticker = chainparams[Coins.LTC]["ticker"]
        if self._network == "testnet":
            ticker = "t" + ticker
        elif self._network == "regtest":
            ticker = "rt" + ticker
        return ticker + "_MWEB"

    def getNewAddress(self, use_segwit=False, label="swap_receive") -> str:
        return self.getNewMwebAddress()

    def getMWEBBalance(self, min_conf: int = 0) -> int:
        # Counts MWEB outputs held in the plain wallet, to leave them out of its balances
        return 0

    def getSpendableOutputs(self):
        # MWEB outputs have no txid and vout to preselect
        return None

    def has_mweb_wallet(self) -> bool:
        return "mweb" in self.rpc("listwallets")

    def init_wallet(self, password=None, encrypt_if_unencrypted: bool = False):
        # If system is encrypted mweb wallet will be created at first unlock

        wallet_name: str = self._rpc_wallet
        self._log.info(f"init_wallet - {self.ticker()}")

        wallets = self.rpc("listwallets")
        if wallet_name not in wallets:
            try:
                self.rpc("loadwallet", [wallet_name])
                self._log.debug(f'Loaded existing wallet "{wallet_name}".')
            except Exception as e:
                if "does not exist" in str(e) or "Path does not exist" in str(e):
                    self._log.info(
                        f'Creating wallet "{wallet_name}" for {self.coin_name()}.'
                    )
                    # wallet_name, disable_private_keys, blank, passphrase, avoid_reuse, descriptors
                    self.rpc(
                        "createwallet",
                        [
                            wallet_name,
                            False,
                            True,
                            password,
                            False,
                            self._use_descriptors,
                        ],
                    )
                else:
                    raise

        if password is not None:
            if encrypt_if_unencrypted:
                self.encryptIfUnencrypted(password)
            # Max timeout value, ~3 years
            self.rpc_wallet("walletpassphrase", [password, 100000000], timeout=120)

        if self.getWalletSeedIDRetry() == "Not found":
            self._sc.initialiseWallet(self.interface_type())

            # Workaround to trigger mweb_spk_man->LoadMWEBKeychain()
            self.rpc("unloadwallet", [wallet_name])
            self.rpc("loadwallet", [wallet_name])
            if password is not None:
                self.rpc_wallet("walletpassphrase", [password, 100000000], timeout=120)
            self.rpc_wallet("keypoolrefill")

    def unlockWallet(
        self,
        password: str,
        check_seed: bool = True,
        encrypt_if_unencrypted: bool = False,
    ) -> None:
        if password == "":
            return
        self._log.info("unlockWallet - {}".format(self.ticker()))

        if self.useBackend():
            return

        if not self.has_mweb_wallet():
            self.init_wallet(password, encrypt_if_unencrypted)
        else:
            if encrypt_if_unencrypted:
                self.encryptIfUnencrypted(password)
            self.rpc_wallet("walletpassphrase", [password, 100000000], timeout=120)
            if self.getWalletSeedIDRetry() == "Not found":
                self._log.info(f"Initializing HD seed for {self.coin_name()}.")
                self._sc.initialiseWallet(self.interface_type())

        if check_seed:
            self._sc.checkWalletSeed(self.interface_type())
