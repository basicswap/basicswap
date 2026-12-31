# -*- coding: utf-8 -*-

# Copyright (c) 2022-2024 tecnovert
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import html

from decimal import Decimal, InvalidOperation

from .util import (
    getCoinName,
    get_data_entry,
    have_data_entry,
    get_data_entry_or,
)
from basicswap.util import (
    ensure,
    toBool,
    InactiveCoin,
)
from basicswap.basicswap_util import (
    get_api_key_setting,
)
from basicswap.chainparams import (
    xmr_based_coins,
    electrum_coins,
    chainparams,
    Coins,
)
from basicswap.interface.base import getElectrumInterface
from basicswap.interface.evm.base import nodesWithSelected
from basicswap.util.rfc2440 import rfc2440_hash_password

ELECTRUM_COIN_NAMES = {chainparams[c]["name"] for c in electrum_coins}
XMR_COIN_NAMES = {chainparams[c]["name"] for c in xmr_based_coins}


def _gweiToWei(value: str):
    """None for a blank field, which restores the chain's default cap."""
    value = value.strip()
    if value == "":
        return None
    try:
        wei = int(Decimal(value) * 10**9)
    except InvalidOperation:
        raise ValueError(f"Invalid max fee per gas: {value}")
    ensure(wei > 0, "Max fee per gas must be above 0")
    return wei


def page_settings(self, url_split, post_string):
    server = self.server
    swap_client = server.swap_client
    swap_client.checkSystemStatus()

    messages = []
    err_messages = []
    extra_headers = []
    active_tab = "coins"
    swap_wallets_prune = None
    form_data = self.checkForm(post_string, "settings", err_messages)
    if form_data:
        try:
            if have_data_entry(form_data, "apply_general"):
                active_tab = "general"
                data = {
                    "debug": toBool(get_data_entry(form_data, "debugmode")),
                    "debug_ui": toBool(get_data_entry(form_data, "debugui")),
                    "log_level": get_data_entry(form_data, "loglevel"),
                    "expire_unused_offers": toBool(
                        get_data_entry(form_data, "expire_unused_offers")
                    ),
                    "expire_db_records": toBool(
                        get_data_entry(form_data, "expire_db_records")
                    ),
                }
                swap_client.editGeneralSettings(data)
            elif have_data_entry(form_data, "apply_swaps"):
                active_tab = "swaps"
                data = {
                    "newcomer_slots_per_coin": int(
                        get_data_entry_or(form_data, "newcomer_slots_per_coin", "3")
                    ),
                    "newcomer_slots_total": int(
                        get_data_entry_or(form_data, "newcomer_slots_total", "5")
                    ),
                }
                swap_client.editGeneralSettings(data)
            elif have_data_entry(
                form_data, "preview_swap_wallets_prune"
            ) or have_data_entry(form_data, "prune_swap_wallets"):
                active_tab = "general"
                max_age_days = int(
                    get_data_entry_or(form_data, "prune_swap_wallets_days", "90")
                )
                ensure(max_age_days >= 14, "Age must be at least 14 days")
                is_preview = have_data_entry(form_data, "preview_swap_wallets_prune")
                if is_preview:
                    swap_wallets_prune = {"days": max_age_days, "coins": []}
                for coin in swap_client.activeCoins():
                    if coin not in swap_client.xmr_based_coins:
                        continue
                    if not swap_client.getChainClientSettings(coin).get(
                        "manage_wallet_daemon", False
                    ):
                        continue
                    ci = swap_client.ci(coin)
                    if is_preview:
                        caches = ci.findUnusedSwapWalletCaches(max_age_days)
                        swap_wallets_prune["coins"].append(
                            {
                                "name": getCoinName(coin),
                                "count": len(caches),
                                "mb": sum(size for _, size in caches) / 1048576,
                            }
                        )
                        continue
                    num_removed, bytes_removed = ci.pruneSwapWalletCaches(max_age_days)
                    messages.append(
                        f"{getCoinName(coin)}: removed {num_removed} swap wallet caches ({bytes_removed / 1048576:.1f} MB)."
                    )
            elif have_data_entry(form_data, "apply_security"):
                active_tab = "security"
                data = {
                    "session_timeout_minutes": int(
                        get_data_entry_or(form_data, "session_timeout_minutes", "15")
                    ),
                }
                swap_client.editGeneralSettings(data)
                session_id = self._get_session_cookie()
                if session_id:
                    extra_headers.append(self._set_session_cookie(session_id))
                messages.append("Security settings applied.")
            elif have_data_entry(form_data, "apply_client_auth"):
                active_tab = "security"
                action = get_data_entry(form_data, "apply_client_auth")
                auth_enabled = bool(swap_client.settings.get("client_auth_hash"))
                if action == "disable":
                    allowed_hosts = swap_client.settings.get("allowed_hosts", []) or []
                    if "*" in allowed_hosts and not swap_client.settings.get(
                        "unsafe_allow_any_host_without_auth"
                    ):
                        err_messages.append(
                            "Cannot disable the password while 'allowed_hosts' contains '*' (DNS-rebinding protection)."
                        )
                    else:
                        swap_client.setClientAuthHash("")
                        messages.append("Client Authentication disabled.")
                else:
                    new_password = get_data_entry_or(form_data, "new_password", "")
                    confirm_password = get_data_entry_or(
                        form_data, "confirm_password", ""
                    )
                    if new_password == "":
                        err_messages.append("Password must not be empty.")
                    elif new_password != confirm_password:
                        err_messages.append("Passwords do not match.")
                    else:
                        swap_client.setClientAuthHash(
                            rfc2440_hash_password(new_password)
                        )
                        if auth_enabled:
                            self._drop_other_sessions(self._get_session_cookie())
                            messages.append("Client Authentication password changed.")
                        else:
                            _, cookie_header = self._create_session()
                            extra_headers.append(cookie_header)
                            messages.append("Client Authentication enabled.")
            elif have_data_entry(form_data, "apply_chart"):
                active_tab = "general"
                data = {
                    "show_chart": toBool(get_data_entry(form_data, "showchart")),
                    "coingecko_api_key": html.unescape(
                        get_data_entry_or(form_data, "coingeckoapikey", "")
                    ),
                    "coingecko_api_plan": get_data_entry_or(
                        form_data, "coingeckoapiplan", "demo"
                    ),
                    "enabled_chart_coins": get_data_entry_or(
                        form_data, "enabledchartcoins", ""
                    ),
                    "rate_sources": {
                        rate_source: have_data_entry(
                            form_data, f"ratesource_{rate_source}"
                        )
                        for rate_source, _, _ in swap_client.getRateSources()
                    },
                }
                swap_client.editGeneralSettings(data)
            elif have_data_entry(form_data, "apply_notifications"):
                active_tab = "notifications"
                data = {
                    "notifications_new_offers": toBool(
                        get_data_entry_or(
                            form_data, "notifications_new_offers", "false"
                        )
                    ),
                    "notifications_new_bids": toBool(
                        get_data_entry_or(form_data, "notifications_new_bids", "false")
                    ),
                    "notifications_bid_accepted": toBool(
                        get_data_entry_or(
                            form_data, "notifications_bid_accepted", "false"
                        )
                    ),
                    "notifications_balance_changes": toBool(
                        get_data_entry_or(
                            form_data, "notifications_balance_changes", "false"
                        )
                    ),
                    "notifications_outgoing_transactions": toBool(
                        get_data_entry_or(
                            form_data, "notifications_outgoing_transactions", "false"
                        )
                    ),
                    "notifications_swap_completed": toBool(
                        get_data_entry_or(
                            form_data, "notifications_swap_completed", "false"
                        )
                    ),
                    "notifications_duration": int(
                        get_data_entry_or(form_data, "notifications_duration", "20")
                    ),
                    "check_updates": toBool(
                        get_data_entry_or(form_data, "check_updates", "false")
                    ),
                    "check_updates_seconds": int(
                        get_data_entry_or(
                            form_data, "check_updates_seconds", str(4 * 60 * 60)
                        )
                    ),
                }
                swap_client.editGeneralSettings(data)
                messages.append("Notification settings applied.")
            elif have_data_entry(form_data, "apply_tor"):
                active_tab = "tor"
                # TODO: Detect if running in docker
                raise ValueError(
                    "TODO: If running in docker see doc/tor.md to enable/disable tor."
                )
            elif have_data_entry(form_data, "apply_network_nostr"):
                active_tab = "networks"
                relays_text = get_data_entry_or(form_data, "nostr_relays", "")
                relays = [
                    line.strip()
                    for line in html.unescape(relays_text).splitlines()
                    if line.strip()
                ]
                data = {
                    "relays": relays,
                    "pow_target": int(
                        get_data_entry_or(form_data, "nostr_pow_target", "0")
                    ),
                    "min_incoming_pow": int(
                        get_data_entry_or(form_data, "nostr_min_incoming_pow", "0")
                    ),
                }
                settings_changed, suggest_reboot = swap_client.editNetworkSettings(
                    "nostr", data
                )
                if settings_changed:
                    messages.append("Nostr settings applied.")
                if suggest_reboot:
                    messages.append("Please restart BasicSwap.")
            elif have_data_entry(form_data, "regenerate_key_nostr"):
                active_tab = "networks"
                settings_changed, suggest_reboot = swap_client.editNetworkSettings(
                    "nostr", {"regenerate_key": True}
                )
                if settings_changed:
                    messages.append("Nostr key regenerated.")
                if suggest_reboot:
                    messages.append("Please restart BasicSwap.")
            elif have_data_entry(form_data, "add_network_nostr"):
                active_tab = "networks"
                settings_changed, suggest_reboot = swap_client.editNetworkSettings(
                    "nostr", {"add": True}
                )
                if settings_changed:
                    messages.append("Nostr network added.")
                if suggest_reboot:
                    messages.append("Please restart BasicSwap.")
            elif have_data_entry(form_data, "apply_network_simplex"):
                active_tab = "networks"
                data = {
                    "server_address": html.unescape(
                        get_data_entry_or(form_data, "simplex_server_address", "")
                    ).strip(),
                    "ws_port": int(
                        get_data_entry_or(form_data, "simplex_ws_port", "5225")
                    ),
                    "group_link": html.unescape(
                        get_data_entry_or(form_data, "simplex_group_link", "")
                    ).strip(),
                }
                settings_changed, suggest_reboot = swap_client.editNetworkSettings(
                    "simplex", data
                )
                if settings_changed:
                    messages.append("SimpleX settings applied.")
                if suggest_reboot:
                    messages.append("Please restart BasicSwap.")
            elif have_data_entry(form_data, "apply_networks_bridge"):
                active_tab = "networks"
                enable_bridge: bool = toBool(
                    get_data_entry_or(form_data, "bridge_networks", "false")
                )
                settings_changed, suggest_reboot = (
                    swap_client.editBridgeNetworksSetting(enable_bridge)
                )
                if settings_changed:
                    messages.append(
                        "Network bridging {}.".format(
                            "enabled" if enable_bridge else "disabled"
                        )
                    )
                if suggest_reboot:
                    messages.append("Please restart BasicSwap.")

            for network_type in ("smsg", "simplex", "nostr"):
                if have_data_entry(form_data, "enable_network_" + network_type):
                    active_tab = "networks"
                    settings_changed, _ = swap_client.editNetworkSettings(
                        network_type, {"enabled": True}
                    )
                    if settings_changed:
                        messages.append(
                            f"Network {network_type} enabled, please restart BasicSwap."
                        )
                elif have_data_entry(form_data, "disable_network_" + network_type):
                    active_tab = "networks"
                    settings_changed, _ = swap_client.editNetworkSettings(
                        network_type, {"enabled": False}
                    )
                    if settings_changed:
                        messages.append(
                            f"Network {network_type} disabled, please restart BasicSwap."
                        )

            for name, c in swap_client.settings["chainclients"].items():
                if have_data_entry(form_data, "apply_" + name):
                    active_tab = "coins"
                    data = {"lookups": get_data_entry(form_data, "lookups_" + name)}
                    if name in XMR_COIN_NAMES:
                        data["fee_priority"] = int(
                            get_data_entry(form_data, "fee_priority_" + name)
                        )
                        data["manage_daemon"] = (
                            True
                            if get_data_entry(form_data, "managedaemon_" + name)
                            == "true"
                            else False
                        )
                        data["rpchost"] = get_data_entry(form_data, "rpchost_" + name)
                        data["rpcport"] = int(
                            get_data_entry(form_data, "rpcport_" + name)
                        )
                        data["remotedaemonurls"] = get_data_entry_or(
                            form_data, "remotedaemonurls_" + name, ""
                        )
                        data["automatically_select_daemon"] = (
                            True
                            if get_data_entry(form_data, "autosetdaemon_" + name)
                            == "true"
                            else False
                        )
                    elif (
                        swap_client.getCoinIdFromName(name)
                        in swap_client.evm_contract_coins
                    ):
                        data["rpc_url"] = get_data_entry_or(
                            form_data, "rpc_url_" + name, ""
                        )
                        data["automatically_select_daemon"] = (
                            get_data_entry_or(
                                form_data, "autosetdaemon_" + name, "true"
                            )
                            == "true"
                        )
                        data["max_fee_per_gas"] = _gweiToWei(
                            get_data_entry_or(form_data, "max_fee_gwei_" + name, "")
                        )
                    else:
                        data["conf_target"] = int(
                            get_data_entry(form_data, "conf_target_" + name)
                        )
                        data["fee_extra_percent"] = int(
                            get_data_entry_or(form_data, "fee_extra_percent_" + name, 0)
                        )
                        if name == "particl":
                            data["anon_tx_ring_size"] = int(
                                get_data_entry(form_data, "rct_ring_size_" + name)
                            )
                        if name in ELECTRUM_COIN_NAMES:
                            new_connection_type = get_data_entry_or(
                                form_data, "connection_type_" + name, None
                            )
                            if new_connection_type and new_connection_type != c.get(
                                "connection_type"
                            ):
                                coin_id = swap_client.getCoinIdFromName(name)
                                if swap_client.walletHasActiveSwap(coin_id):
                                    display_name = getCoinName(coin_id)
                                    err_messages.append(
                                        f"Cannot change {display_name} connection mode while swaps are in progress. "
                                        f"Please wait for all {display_name} swaps to complete."
                                    )
                                else:
                                    data["connection_type"] = new_connection_type
                                    if new_connection_type == "electrum":
                                        data["manage_daemon"] = False
                                    elif new_connection_type == "rpc":
                                        data["manage_daemon"] = True
                            clearnet_servers = get_data_entry_or(
                                form_data, "electrum_clearnet_" + name, ""
                            ).strip()
                            data["electrum_clearnet_servers"] = clearnet_servers
                            onion_servers = get_data_entry_or(
                                form_data, "electrum_onion_" + name, ""
                            ).strip()
                            data["electrum_onion_servers"] = onion_servers
                            max_servers_str = get_data_entry_or(
                                form_data, "max_electrum_servers_" + name, ""
                            ).strip()
                            if max_servers_str == "":
                                data["max_electrum_servers"] = None
                            elif (
                                max_servers_str.isdecimal()
                                and int(max_servers_str) >= 1
                            ):
                                data["max_electrum_servers"] = int(max_servers_str)
                            else:
                                display_name = getCoinName(
                                    swap_client.getCoinIdFromName(name)
                                )
                                err_messages.append(
                                    f"Servers kept connected for {display_name} must be a whole number, at least 1."
                                )
                            auto_transfer_now = have_data_entry(
                                form_data, "auto_transfer_now_" + name
                            )
                            if auto_transfer_now:
                                transfer_value = get_data_entry_or(
                                    form_data, "auto_transfer_now_" + name, "false"
                                )
                                data["auto_transfer_now"] = transfer_value == "true"
                            gap_limit_str = get_data_entry_or(
                                form_data, "gap_limit_" + name, "50"
                            ).strip()
                            try:
                                gap_limit = int(gap_limit_str)
                                if gap_limit < 5:
                                    gap_limit = 5
                                elif gap_limit > 100:
                                    gap_limit = 100
                                data["address_gap_limit"] = gap_limit
                            except ValueError:
                                pass

                    settings_changed, suggest_reboot, migration_message = (
                        swap_client.editSettings(name, data)
                    )
                    if migration_message:
                        messages.append(migration_message)
                    if settings_changed is True:
                        messages.append("Settings applied.")
                    if suggest_reboot is True:
                        messages.append("Please restart BasicSwap.")
                elif have_data_entry(form_data, "enable_" + name):
                    active_tab = "coins"
                    swap_client.enableCoin(name)
                    display_name = getCoinName(swap_client.getCoinIdFromName(name))
                    messages.append(display_name + " enabled, shutting down.")
                    swap_client.stopRunning()
                elif have_data_entry(form_data, "disable_" + name):
                    active_tab = "coins"
                    swap_client.disableCoin(name)
                    display_name = getCoinName(swap_client.getCoinIdFromName(name))
                    messages.append(display_name + " disabled, shutting down.")
                    swap_client.stopRunning()
                elif have_data_entry(form_data, "force_sweep_" + name):
                    active_tab = "coins"
                    coin_id = swap_client.getCoinIdFromName(name)
                    display_name = getCoinName(coin_id)
                    try:
                        result = swap_client.sweepLiteWalletFunds(coin_id)
                        if result.get("success"):
                            amount = result.get("amount", 0)
                            fee = result.get("fee", 0)
                            txid = result.get("txid", "")
                            messages.append(
                                f"Successfully swept {amount:.8f} {display_name} to RPC wallet. "
                                f"Fee: {fee:.8f}. TXID: {txid} (1 confirmation required)"
                            )
                        elif result.get("skipped"):
                            messages.append(
                                f"{display_name}: {result.get('reason', 'Sweep skipped')}"
                            )
                        else:
                            err_messages.append(
                                f"{display_name}: Sweep failed - {result.get('error', 'Unknown error')}"
                            )
                    except Exception as e:
                        err_messages.append(f"{display_name}: Sweep failed - {str(e)}")
        except InactiveCoin as ex:
            err_messages.append("InactiveCoin {}".format(Coins(ex.coinid).name))
        except Exception as e:
            err_messages.append(str(e))
    chains_formatted = []

    display_names = {}
    for name in swap_client.settings["chainclients"]:
        try:
            display_names[name] = getCoinName(swap_client.getCoinIdFromName(name))
        except Exception:
            display_names[name] = name
    sorted_names = sorted(display_names, key=lambda name: display_names[name].lower())
    from basicswap.interface.electrumx import (
        DEFAULT_ELECTRUM_SERVERS,
        DEFAULT_MAX_ELECTRUM_SERVERS,
        DEFAULT_ONION_SERVERS,
    )

    for name in sorted_names:
        c = swap_client.settings["chainclients"][name]
        display_name = display_names[name]

        clearnet_servers = c.get("electrum_clearnet_servers", None)
        onion_servers = c.get("electrum_onion_servers", None)

        if not clearnet_servers and swap_client.chain == "mainnet":
            default_clearnet = DEFAULT_ELECTRUM_SERVERS.get(name, [])
            clearnet_servers = [
                f"{s['host']}:{s['port']}:{str(s.get('ssl', True)).lower()}"
                for s in default_clearnet
            ]
        if not onion_servers and swap_client.chain == "mainnet":
            default_onion = DEFAULT_ONION_SERVERS.get(name, [])
            onion_servers = [
                f"{s['host']}:{s['port']}:{str(s.get('ssl', False)).lower()}"
                for s in default_onion
            ]

        clearnet_text = "\n".join(clearnet_servers) if clearnet_servers else ""
        onion_text = "\n".join(onion_servers) if onion_servers else ""

        chains_formatted.append(
            {
                "name": name,
                "display_name": display_name,
                "lookups": c.get("chain_lookups", "local"),
                "manage_daemon": c.get("manage_daemon", "Unknown"),
                "connection_type": c.get("connection_type", "Unknown"),
                "supports_electrum": name in ELECTRUM_COIN_NAMES
                and getElectrumInterface(
                    swap_client.getCoinIdFromName(name)
                ).supportsElectrum(swap_client.chain),
                "clearnet_servers_text": clearnet_text,
                "onion_servers_text": onion_text,
                "address_gap_limit": c.get("address_gap_limit", 50),
                "max_electrum_servers": c.get("max_electrum_servers", ""),
                "max_electrum_servers_default": swap_client.settings.get(
                    "max_electrum_servers", DEFAULT_MAX_ELECTRUM_SERVERS
                ),
            }
        )
        if name in XMR_COIN_NAMES:
            chains_formatted[-1]["fee_priority"] = c.get("fee_priority", 0)
            chains_formatted[-1]["manage_wallet_daemon"] = c.get(
                "manage_wallet_daemon", "Unknown"
            )
            chains_formatted[-1]["rpchost"] = c.get("rpchost", "localhost")
            chains_formatted[-1]["rpcport"] = int(c.get("rpcport", 18081))
            chains_formatted[-1]["remotedaemonurls"] = "\n".join(
                c.get("remote_daemon_urls", [])
            )
            chains_formatted[-1]["autosetdaemon"] = c.get(
                "automatically_select_daemon", False
            )
        else:
            chains_formatted[-1]["conf_target"] = c.get("conf_target", 2)
            chains_formatted[-1]["fee_extra_percent"] = c.get("fee_extra_percent", 0)

        try:
            chains_formatted[-1]["altruistic"] = swap_client.ci(
                swap_client.getCoinIdFromName(name)
            ).altruistic()
        except Exception:
            # Disabled coins have no interface to read the resolved setting from
            chains_formatted[-1]["altruistic"] = c.get(
                "altruistic", swap_client.getBaseAltruistic()
            )
        if swap_client.getCoinIdFromName(name) in swap_client.evm_contract_coins:
            chains_formatted[-1]["is_evm"] = True
            rpc_url = c.get("rpc_url", "")
            if not rpc_url:
                rpchost = c.get("rpchost", "127.0.0.1")
                rpcport = c.get("rpcport", "")
                if rpcport:
                    rpc_url = f"http://{rpchost}:{rpcport}"
            chains_formatted[-1]["rpc_url"] = rpc_url
            chains_formatted[-1]["rpc_nodes"] = nodesWithSelected(
                c.get("remote_daemon_urls", []), rpc_url
            )
            chains_formatted[-1]["autosetdaemon"] = c.get(
                "automatically_select_daemon", True
            )
            max_fee = c.get("max_fee_per_gas")
            coin_id = swap_client.getCoinIdFromName(name)
            if max_fee is None and swap_client.isCoinActive(coin_id):
                max_fee = swap_client.ci(coin_id).getMaxFeePerGas()
            chains_formatted[-1]["max_fee_gwei"] = (
                "" if max_fee is None else f"{Decimal(max_fee) / 10**9:f}"
            )

        if name == "particl":
            chains_formatted[-1]["anon_tx_ring_size"] = c.get("anon_tx_ring_size", 12)
        else:
            if c.get("connection_type", "Unknown") == "none":
                if "connection_type_prev" in c:
                    chains_formatted[-1]["can_reenable"] = True
            else:
                chains_formatted[-1]["can_disable"] = True

        try:
            coin_id = swap_client.getCoinIdFromName(name)
            lite_balance_info = swap_client.getLiteWalletBalanceInfo(coin_id)
            if lite_balance_info:
                chains_formatted[-1]["lite_wallet_balance"] = lite_balance_info
        except Exception:
            pass

    general_settings = {
        "debug": swap_client.debug,
        "debug_ui": swap_client.debug_ui,
        "log_level": "debug" if swap_client.debug_logs else "info",
        "expire_unused_offers": swap_client._expire_unused_offers,
        "expire_db_records": swap_client._expire_db_records,
        "newcomer_slots_per_coin": swap_client._newcomer_slots_per_coin,
        "newcomer_slots_total": swap_client._newcomer_slots_total,
        "check_updates": swap_client.settings.get("check_updates", True),
    }

    coingecko_api_key = get_api_key_setting(
        swap_client.settings, "coingecko_api_key", default_value="", escape=True
    )

    chart_settings = {
        "show_chart": swap_client.settings.get("show_chart", True),
        "coingecko_api_key": coingecko_api_key,
        "coingecko_api_plan": swap_client.settings.get("coingecko_api_plan", "demo"),
        "enabled_chart_coins": swap_client.settings.get("enabled_chart_coins", ""),
        "rate_sources": swap_client.getRateSources(),
    }

    security_settings = {
        "session_timeout_minutes": swap_client.settings.get(
            "session_timeout_minutes", 15
        ),
        "client_auth_enabled": bool(swap_client.settings.get("client_auth_hash")),
    }

    notification_settings = {
        "notifications_new_offers": swap_client.settings.get(
            "notifications_new_offers", False
        ),
        "notifications_new_bids": swap_client.settings.get(
            "notifications_new_bids", True
        ),
        "notifications_bid_accepted": swap_client.settings.get(
            "notifications_bid_accepted", True
        ),
        "notifications_balance_changes": swap_client.settings.get(
            "notifications_balance_changes", True
        ),
        "notifications_outgoing_transactions": swap_client.settings.get(
            "notifications_outgoing_transactions", True
        ),
        "notifications_swap_completed": swap_client.settings.get(
            "notifications_swap_completed", True
        ),
        "notifications_duration": swap_client.settings.get(
            "notifications_duration", 20
        ),
        "check_updates": swap_client.settings.get("check_updates", True),
        "check_updates_seconds": swap_client.check_updates_seconds,
    }

    tor_control_password = (
        ""
        if swap_client.tor_control_password is None
        else swap_client.tor_control_password
    )
    tor_settings = {
        "use_tor": swap_client.use_tor_proxy,
        "proxy_host": swap_client.tor_proxy_host,
        "proxy_port": swap_client.tor_proxy_port,
        "control_password": html.escape(tor_control_password),
        "control_port": swap_client.tor_control_port,
    }

    networks_formatted = []
    network_display_names = {
        "smsg": "SMSG",
        "simplex": "SimpleX",
        "nostr": "Nostr",
    }
    for network in swap_client.getNetworksInfo():
        network["display_name"] = network_display_names.get(
            network["type"], network["type"]
        )
        if network["type"] == "nostr":
            network["relays_text"] = "\n".join(network.get("relays", []))
            network["plaintext_relays"] = (
                [r for r in network.get("relays", []) if r.startswith("ws://")]
                if not swap_client.use_tor_proxy
                else []
            )
            network["uses_tor"] = bool(swap_client.use_tor_proxy)
        networks_formatted.append(network)

    num_enabled_networks: int = sum(1 for n in networks_formatted if n["enabled"])
    configured_types = {n["type"] for n in networks_formatted}
    for network in networks_formatted:
        network["can_disable"] = network["enabled"] and num_enabled_networks > 1
    networks_global = {
        "bridge_networks": swap_client.settings.get("bridge_networks", False),
        "can_bridge": num_enabled_networks >= 2,
        "addable": [
            network_type
            for network_type in ("nostr", "simplex")
            if network_type not in configured_types
        ],
    }

    template = server.env.get_template("settings.html")
    return self.render_template(
        template,
        {
            "messages": messages,
            "err_messages": err_messages,
            "summary": swap_client.getSummary(),
            "chains": chains_formatted,
            "general_settings": general_settings,
            "chart_settings": chart_settings,
            "security_settings": security_settings,
            "notification_settings": notification_settings,
            "tor_settings": tor_settings,
            "networks": networks_formatted,
            "networks_global": networks_global,
            "active_tab": active_tab,
            "swap_wallets_prune": swap_wallets_prune,
        },
        extra_headers=extra_headers,
    )
