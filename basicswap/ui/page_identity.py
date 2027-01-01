# -*- coding: utf-8 -*-

# Copyright (c) 2023 tecnovert
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

from basicswap.basicswap_util import (
    AutomationOverrideOptions,
    VisibilityOverrideOptions,
    strAutomationOverrideOption,
    strVisibilityOverrideOption,
)
from basicswap.util import (
    ensure,
    zeroIfNone,
)
from .util import (
    PAGE_LIMIT,
    get_data_entry,
    get_data_entry_or,
    have_data_entry,
    set_pagination_filters,
)


def page_identity(self, url_split, post_string):
    server = self.server
    swap_client = server.swap_client
    swap_client.checkSystemStatus()
    summary = swap_client.getSummary()

    ensure(len(url_split) > 2, "Address not specified")
    identity_address = url_split[2]

    page_data = {"identity_address": identity_address}
    messages = []
    err_messages = []
    form_data = self.checkForm(post_string, "identity", err_messages)
    if form_data:
        if have_data_entry(form_data, "edit"):
            page_data["show_edit_form"] = True
        if have_data_entry(form_data, "apply"):
            try:
                data = {
                    "label": get_data_entry_or(form_data, "label", ""),
                    "note": get_data_entry_or(form_data, "note", ""),
                    "automation_override": get_data_entry(
                        form_data, "automation_override"
                    ),
                }
                swap_client.setIdentityData({"address": identity_address}, data)
                messages.append("Updated")
            except Exception as e:
                err_messages.append(str(e))

    try:
        identity = swap_client.getIdentity(identity_address)
        if identity is None:
            raise ValueError("Unknown address")

        automation_override = zeroIfNone(identity.automation_override)
        page_data.update(
            {
                "label": "" if identity.label is None else identity.label,
                "num_sent_bids_successful": zeroIfNone(
                    identity.num_sent_bids_successful
                ),
                "num_recv_bids_successful": zeroIfNone(
                    identity.num_recv_bids_successful
                ),
                "num_sent_bids_rejected": zeroIfNone(identity.num_sent_bids_rejected),
                "num_recv_bids_rejected": zeroIfNone(identity.num_recv_bids_rejected),
                "num_sent_bids_failed": zeroIfNone(identity.num_sent_bids_failed),
                "num_recv_bids_failed": zeroIfNone(identity.num_recv_bids_failed),
                "automation_override": automation_override,
                "str_automation_override": strAutomationOverrideOption(
                    automation_override
                ),
                "note": "" if identity.note is None else identity.note,
            }
        )
    except Exception as e:
        err_messages.append(e)

    standing = swap_client.getIdentityStanding(identity_address)
    their: float = max(standing["their_completed"] - standing["their_failed"], 0.0)
    page_data.update(
        {
            "their_standing": their,
            "their_completed": standing["their_completed"],
            "their_failed": standing["their_failed"],
            "your_standing": standing["your"],
        }
    )
    interactions = swap_client.listIdentityInteractions(identity_address)
    for i in interactions:
        i["their_standing"] = standing["their_by_addr"].get(i["address"])
        i["your_standing"] = standing["your_by_addr"].get(i["address"])

    template = server.env.get_template("identity.html")
    return self.render_template(
        template,
        {
            "messages": messages,
            "err_messages": err_messages,
            "data": page_data,
            "interactions": interactions,
            "automation_override_options": [
                (int(opt), strAutomationOverrideOption(opt))
                for opt in AutomationOverrideOptions
                if opt > 0
            ],
            "summary": summary,
        },
    )


def page_identities(self, url_split, post_string):
    swap_client = self.server.swap_client
    swap_client.checkSystemStatus()
    summary = swap_client.getSummary()
    tab: str = url_split[2] if len(url_split) > 2 else "makers"
    ensure(tab in ("makers", "takers", "mine"), "Unknown identities tab")
    show_own: bool = tab == "mine"
    role = {"makers": "maker", "takers": "taker"}.get(tab)

    filters = {
        "page_no": 1,
        "limit": PAGE_LIMIT,
        "sort_by": "num_successful",
        "own": show_own,
        "role": role,
    }
    err_messages = []
    form_data = self.checkForm(post_string, "identities", err_messages)
    set_pagination_filters(form_data, filters)

    identities = swap_client.listIdentities(filters)
    if role == "taker":
        standings = swap_client.getBidderStandings([i["address"] for i in identities])
        for identity in identities:
            identity["standing"] = standings.get(identity["address"], 0.0)
    elif role == "maker":
        with swap_client.readDB():
            for identity in identities:
                identity["standing"] = swap_client.getOwnStanding(identity["address"])
    sides = {"maker": ("recv",), "taker": ("sent",)}.get(role, ("sent", "recv"))
    for rank, identity in enumerate(identities, start=filters.get("offset", 0) + 1):
        identity["rank"] = rank
        identity["num_successful"] = sum(
            identity[f"num_{side}_bids_successful"] for side in sides
        )
        identity["num_failed"] = sum(
            identity[f"num_{side}_bids_failed"] for side in sides
        )
        num_ended: int = identity["num_successful"] + identity["num_failed"]
        identity["success_percent"] = (
            None if num_ended == 0 else identity["num_successful"] * 100 // num_ended
        )
        if identity["automation_override"] != AutomationOverrideOptions.DEFAULT:
            identity["str_automation_override"] = strAutomationOverrideOption(
                identity["automation_override"]
            )
        if identity["visibility_override"] != VisibilityOverrideOptions.DEFAULT:
            identity["str_visibility_override"] = strVisibilityOverrideOption(
                identity["visibility_override"]
            )

    template = self.server.env.get_template("identities.html")
    return self.render_template(
        template,
        {
            "messages": [],
            "err_messages": err_messages,
            "filters": filters,
            "tab": tab,
            "identities": identities,
            "identities_summary": swap_client.getIdentitiesSummary(),
            "summary": summary,
        },
    )
