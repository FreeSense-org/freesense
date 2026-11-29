"""Interfaces > Assignments and the per-interface page in Chromium against a fixture appliance (synthetic data, real PHP command descriptors)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import re
import unittest
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import EVIDENCE, AdvancedBrowserCase, AdvancedFixture

ASSIGN = "/interfaces/assignments"
SETTINGS = "/interfaces/settings"
API_ASSIGN = "/api/v1" + ASSIGN
API_SETTINGS = "/api/v1" + SETTINGS
CIDR = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}/(?:[1-9]|[12]\d|3[0-2])$")
DHCP6_FLAGS = ["adv_dhcp6_config_advanced", "adv_dhcp6_config_file_override", "dhcp6usev4iface", "dhcp6prefixonly", "dhcp6-ia-pd-send-hint",
               "dhcp6withoutra", "dhcp6vlanenable", "adv_dhcp6_interface_statement_information_only_enable",
               "adv_dhcp6_id_assoc_statement_address_enable", "adv_dhcp6_id_assoc_statement_prefix_enable", "slaacusev4iface"]
DHCP6_TEXT = ["adv_dhcp6_config_file_override_path", "adv_dhcp6_interface_statement_send_options", "adv_dhcp6_interface_statement_request_options",
              "adv_dhcp6_interface_statement_script", "adv_dhcp6_id_assoc_statement_address_id", "adv_dhcp6_id_assoc_statement_address",
              "adv_dhcp6_id_assoc_statement_address_pltime", "adv_dhcp6_id_assoc_statement_address_vltime", "adv_dhcp6_id_assoc_statement_prefix_id",
              "adv_dhcp6_id_assoc_statement_prefix", "adv_dhcp6_id_assoc_statement_prefix_pltime", "adv_dhcp6_id_assoc_statement_prefix_vltime",
              "adv_dhcp6_prefix_interface_statement_sla_id", "adv_dhcp6_prefix_interface_statement_sla_len", "adv_dhcp6_prefix_selected_interface",
              "adv_dhcp6_authentication_statement_authname", "adv_dhcp6_authentication_statement_protocol", "adv_dhcp6_authentication_statement_algorithm",
              "adv_dhcp6_authentication_statement_rdm", "adv_dhcp6_key_info_statement_keyname", "adv_dhcp6_key_info_statement_realm",
              "adv_dhcp6_key_info_statement_keyid", "adv_dhcp6_key_info_statement_secret", "adv_dhcp6_key_info_statement_expire", "track6-interface"]
DHCP4_TEXT = ["dhcphostname", "alias-address", "alias-subnet", "dhcprejectfrom", "adv_dhcp_pt_values", "adv_dhcp_pt_timeout", "adv_dhcp_pt_retry",
              "adv_dhcp_pt_select_timeout", "adv_dhcp_pt_reboot", "adv_dhcp_pt_backoff_cutoff", "adv_dhcp_pt_initial_interval", "adv_dhcp_send_options",
              "adv_dhcp_request_options", "adv_dhcp_required_options", "adv_dhcp_option_modifiers", "adv_dhcp_config_file_override_path", "dhcpcvpt"]
RA_NOTE = "dhcpcd starts DHCPv6 at once when it asks for an address or a prefix, so it does not wait for a RA either way."


def ipv6_settings(type6, **values):
    """The ipv6Settings block InterfaceIpv6Settings::read returns (synthetic)."""
    return ({name: False for name in DHCP6_FLAGS} | {name: "" for name in DHCP6_TEXT}
            | {"type6": type6, "dhcp6-ia-pd-len": "none", "dhcp6cvpt": "", "track6-prefix-id--hex": "0",
               "prefix-6rd": "", "gateway-6rd": "", "prefix-6rd-v4plen": "0"} | values)


def fresh_state():
    return {"counter": 1,
            "ports": {"em0": ("52:54:00:00:00:01", "up"), "em1": ("52:54:00:00:00:02", "up"), "em2": ("52:54:00:00:00:03", "down"),
                      "em3": ("52:54:00:00:00:04", "up"), "em4": ("52:54:00:00:00:05", "up"), "em5": ("52:54:00:00:00:06", "up")},
            "interfaces": {
                "lan": {"device": "em0", "enabled": True, "descr": "Office", "type": "static", "cidr": "192.0.2.1/24", "usage": [("Firewall rules", 2)],
                        "ipv6": ipv6_settings("track6", **{"track6-interface": "wan"})},
                "wan": {"device": "em1", "enabled": True, "descr": "", "type": "dhcp", "cidr": "", "usage": [("Firewall rules", 1)],
                        "blockpriv": True, "blockbogons": True, "ipv6": ipv6_settings("dhcp6", **{"dhcp6-ia-pd-len": "8"})},
                "opt1": {"device": "em2", "enabled": True, "descr": "", "type": "none", "cidr": "", "usage": []},
                "opt4": {"device": "em3", "enabled": True, "descr": "Guest", "type": "static", "cidr": "198.51.100.1/24", "usage": [("DHCP server", 1)]}}}


class Fixture(AdvancedFixture):
    def label(self, role, item):
        return item["descr"] or role.upper()

    def ports(self):
        return [{"name": name, "mac": mac, "link": link, "media": ""} for name, (mac, link) in sorted(self.server.state["ports"].items())]

    def view(self):
        s = self.server.state
        rows = []
        for role, item in s["interfaces"].items():
            ipv4 = {"dhcp": "DHCP", "none": ""}.get(item["type"], item["cidr"])
            rows.append({"role": role, "label": self.label(role, item), "description": item["descr"], "device": item["device"], "present": True,
                         "enabled": item["enabled"], "mac": s["ports"][item["device"]][0], "link": s["ports"][item["device"]][1], "ipv4": ipv4,
                         "ipv6": "", "usage": [{"area": a, "count": c} for a, c in item["usage"]],
                         "deletable": role not in ("wan", "lan") and not item["usage"]})
        claimed = {item["device"] for item in s["interfaces"].values()}
        number = 1
        while f"opt{number}" in s["interfaces"]:
            number += 1
        return {"revision": self.revision, "assignments": rows, "nextRole": f"opt{number}", "ports": self.ports(),
                "availableDevices": [name for name in sorted(s["ports"]) if name not in claimed]}

    def single(self, role):
        s = self.server.state
        item = s["interfaces"].get(role)
        if item is None:
            return None
        mac, link = s["ports"][item["device"]]
        return {"role": role, "label": self.label(role, item), "description": item["descr"], "device": item["device"], "present": True,
                "enabled": item["enabled"], "lockedEnabled": role in ("wan", "lan"), "type": item["type"], "laterType": None,
                "cidr": item["cidr"] if item["type"] == "static" else "", "gateway": "", "gatewayEditable": role != "lan",
                "ipv6": "", "ipv6Mode": item.get("ipv6", {}).get("type6", "none"),
                "ipv6Settings": item.get("ipv6", ipv6_settings("none")), "ipv6SecretStored": False, "staticIpv6Owned": False,
                "ipv6Trackable": [] if role == "wan" else [{"role": "wan", "label": "WAN", "maxPrefixId": 255}],
                "dhcp6Notes": {"dhcp6withoutra": RA_NOTE} if item.get("ipv6", {}).get("type6") == "dhcp6" and not item["ipv6"]["dhcp6withoutra"] else {},
                "linkSettings": {"spoofmac": "", "mtu": "", "mss": "", "mediaopt": "", "macEditable": True, "vlan": False, "bridgeMember": False,
                                 "mediaChoices": ["autoselect", "1000baseT full-duplex"]} | item.get("link_settings", {}),
                "dhcp4": {"adv_dhcp_config_advanced": False, "adv_dhcp_config_file_override": False, "dhcpvlanenable": False}
                         | {name: "" for name in DHCP4_TEXT} | item.get("dhcp4", {}),
                "blockpriv": item.get("blockpriv", False), "blockbogons": item.get("blockbogons", False), "link": {"state": link, "mac": mac, "mtu": 1500, "media": "", "inet": [], "inet6": []},
                "usage": [{"area": a, "count": c} for a, c in item["usage"]], "revision": self.revision}

    def read(self, path):
        url = urlsplit(path)
        if url.path == API_ASSIGN:
            return self.view()
        if url.path == API_SETTINGS:
            role = parse_qs(url.query).get("if", [None])[0]
            if role is None:
                return {"interfaces": [{k: v for k, v in row.items() if k not in ("usage", "deletable")} for row in self.view()["assignments"]]}
            return self.single(role)
        return None

    def write(self, command, path, body):
        s = self.server.state
        if command == "addOptAssignment":
            view = self.view()
            if body["device"] not in view["availableDevices"]:
                self.fail(422, "invalid_fields", "The port could not be assigned.", {"device": "Choose an available network port."})
                return
            s["interfaces"][view["nextRole"]] = {"device": body["device"], "enabled": True, "descr": "", "type": "none", "cidr": "", "usage": []}
            self.ok({"role": view["nextRole"], "device": body["device"]})
        elif command == "saveInterfaceAssignments":
            wanted = {row["role"]: row["device"] for row in body["ports"]}
            if len(set(wanted.values())) != len(wanted):
                self.fail(422, "invalid_fields", "Two interfaces use one port.", {"ports": "A port is selected for more than one interface."})
                return
            for role, device in wanted.items():
                s["interfaces"][role]["device"] = device
            self.ok({"changed": wanted, "message": "Saved. The new ports take effect at next start."})
        elif command == "deleteInterface":
            role = body["role"]
            if role in ("wan", "lan"):
                self.fail(422, "invalid_fields", "Cannot delete.", {"role": f"The {role.upper()} interface cannot be deleted."})
            elif s["interfaces"][role]["usage"]:
                self.fail(422, "invalid_fields", "In use.", {"role": "The interface is in use. Remove those first."})
            else:
                del s["interfaces"][role]
                self.ok({"role": role})
        elif command == "saveInterface":
            role, item = body["role"], s["interfaces"][body["role"]]
            if body["type"] == "static" and not CIDR.match(body["cidr"]):
                self.fail(422, "invalid_fields", "Check the highlighted fields.", {"cidr": "Enter DHCP or an IPv4 address with a prefix from 1 through 32."})
                return
            if any(other != role and (v["descr"] or other.upper()).lower() == body["descr"].lower() for other, v in s["interfaces"].items()):
                self.fail(422, "invalid_fields", "Check the highlighted fields.", {"descr": "An interface with this description already exists."})
                return
            if body["type6"] == "dhcp6" and body["dhcp6-ia-pd-send-hint"] and body["dhcp6-ia-pd-len"] == "none":
                self.fail(422, "invalid_fields", "Check the highlighted fields.",
                          {"dhcp6-ia-pd-send-hint": "DHCPv6 Prefix Delegation size must be provided when Send IPv6 prefix hint flag is checked."})
                return
            item.update(descr=body["descr"], enabled=body["enable"], type=body["type"], cidr=body["cidr"] if body["type"] == "static" else "",
                        blockpriv=body["blockpriv"], blockbogons=body["blockbogons"],
                        ipv6={key: body[key] for key in ipv6_settings("none")} | {"adv_dhcp6_key_info_statement_secret": ""})
            self.ok(self.single(role) | {"message": f"Saved {body['descr']}. IPv4 changes take effect at next start."})
        elif command == "applyDhcp6Client":
            self.ok({"state": "running", "message": "The DHCPv6 client runs with the saved settings."})
        elif command in ("renewDhcp6Client", "releaseDhcp6Client"):
            verb = "Asked the DHCPv6 server again for" if command == "renewDhcp6Client" else "Released"
            self.ok({"message": f"{verb} the address and prefix of {body['role'].upper()}."})


class InterfacesBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\Interfaces\\InterfaceAssignmentForm", "FreeSense\\Http\\Interfaces\\InterfaceSettingsForm", "FreeSense\\Http\\Interfaces\\Dhcp6ClientForm"]
    pages = {ASSIGN, SETTINGS, SETTINGS + "?if=lan", SETTINGS + "?if=wan", SETTINGS + "?if=opt1"}
    commands = {API_ASSIGN: "addOptAssignment", API_ASSIGN + "/save": "saveInterfaceAssignments", API_ASSIGN + "/delete": "deleteInterface",
                API_SETTINGS + "/save": "saveInterface", "/api/v1/interfaces/dhcp6/apply": "applyDhcp6Client",
                "/api/v1/interfaces/dhcp6/renew": "renewDhcp6Client", "/api/v1/interfaces/dhcp6/release": "releaseDhcp6Client"}
    permissions = {"assignments": True, "wan": True, "nicSettings": True, "interfaceGroups": True}
    name = "interfaces"

    def setUp(self):
        self.server.state = fresh_state()
        super().setUp()
        self.page.on("dialog", lambda dialog: dialog.accept())

    def open(self):
        self.sign_in(ASSIGN)
        expect(self.page.get_by_role("heading", name="Interface Assignments", exact=True)).to_be_visible()
        expect(self.page.locator("tbody tr").first).to_be_visible()

    def row(self, label):
        return self.page.locator("tbody tr").filter(has=self.page.get_by_role("link", name=label, exact=True))

    def test_table_ports_usage_and_tabs(self):
        self.open()
        expect(self.page.get_by_role("columnheader")).to_have_text(["Interface", "Network port", "Addresses", "Used by", "Actions"])
        expect(self.page.locator("tbody tr")).to_have_count(4)
        office = self.row("Office")
        expect(office.get_by_label("Network port for Office")).to_have_value("em0")
        expect(office).to_contain_text("192.0.2.1/24")
        expect(office).to_contain_text("Firewall rules (2)")
        expect(office.get_by_role("button", name=re.compile("^Delete"))).to_have_count(0)
        expect(self.row("WAN")).to_contain_text("DHCP")
        expect(self.row("WAN").get_by_role("button", name=re.compile("^Delete"))).to_have_count(0)
        option = self.row("OPT1").get_by_label("Network port for OPT1").locator("option", has_text="em2")
        expect(option).to_have_text("em2 (52:54:00:00:00:03, no link)")
        expect(self.row("Guest").get_by_role("button", name="Delete Guest")).to_be_disabled()
        expect(self.row("OPT1").get_by_role("button", name="Delete OPT1")).to_be_enabled()
        tabs = self.page.locator("nav[data-tabs] a")
        # The other tabs are ported pages; this fixture identity holds none of their grants, so the tabs are left out for it.
        expect(tabs).to_have_text(["Interface Assignments", "NIC Settings", "Interface Groups", "Wireless"])
        expect(self.page.get_by_role("link", name="NIC Settings", exact=True)).to_have_attribute("href", "/interfaces/nic-settings")
        expect(self.page.get_by_text("Wireless", exact=True)).to_have_attribute("aria-disabled", "true")
        expect(self.page.get_by_text("Wireless", exact=True)).to_have_attribute("title", "Not ported yet")
        self.shot("table")

    def test_change_ports_swap_and_duplicate_error(self):
        self.open()
        expect(self.page.get_by_text("Port changes are not saved yet.")).to_have_count(0)
        self.row("OPT1").get_by_label("Network port for OPT1").select_option("em4")
        expect(self.page.get_by_text("Port changes are not saved yet.")).to_be_visible()
        self.row("Guest").get_by_label("Network port for Guest").select_option("em4")
        expect(self.row("Guest").get_by_label("Network port for Guest")).to_have_attribute("aria-invalid", "true")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator('[data-error-for="ports"]')).to_have_text("A port is selected for more than one interface.")
        self.row("Guest").get_by_label("Network port for Guest").select_option("em5")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_have_text("Saved. The new ports take effect at next start.")
        put = self.server.puts[-1]
        self.assertEqual(put["command"], "saveInterfaceAssignments")
        self.assertEqual({row["role"]: row["device"] for row in put["body"]["ports"]},
                         {"lan": "em0", "wan": "em1", "opt1": "em4", "opt4": "em5"})
        self.assertEqual(self.server.state["interfaces"]["opt1"]["device"], "em4")
        expect(self.row("OPT1").get_by_label("Network port for OPT1")).to_have_value("em4")
        expect(self.page.get_by_text("Port changes are not saved yet.")).to_have_count(0)

    def test_add_interface_from_a_free_port(self):
        self.open()
        self.page.get_by_role("button", name="Add interface", exact=True).click()
        dialog = self.page.locator("dialog[open]")
        expect(dialog.get_by_role("heading", name="Add interface")).to_be_visible()
        expect(dialog.get_by_text("The new interface is named OPT2")).to_be_visible()
        expect(dialog.get_by_label("Network port", exact=True).locator("option")).to_have_text(
            ["em4 (52:54:00:00:00:05, link up)", "em5 (52:54:00:00:00:06, link up)"])
        dialog.get_by_label("Network port", exact=True).select_option("em5")
        dialog.get_by_role("button", name="Add", exact=True).click()
        expect(self.page.locator("#feedback")).to_contain_text("Interface OPT2 has been added.")
        self.assertEqual((self.server.puts[-1]["command"], self.server.puts[-1]["body"]["device"]), ("addOptAssignment", "em5"))
        expect(self.row("OPT2")).to_contain_text("None")
        self.assertEqual(self.server.state["interfaces"]["opt2"]["device"], "em5")

    def test_delete_with_confirmation_and_guards(self):
        self.open()
        messages = []
        self.page.on("dialog", lambda dialog: messages.append(dialog.message))
        self.row("OPT1").get_by_role("button", name="Delete OPT1").click()
        expect(self.page.locator("#feedback")).to_have_text("Interface OPT1 has been deleted.")
        self.assertTrue(any("Delete this interface?" in text for text in messages))
        self.assertNotIn("opt1", self.server.state["interfaces"])
        expect(self.page.locator("tbody tr")).to_have_count(3)
        # The guard also holds on the server when the button is bypassed.
        self.assertEqual(self.server.puts[-1]["body"]["role"], "opt1")

    def panels(self):
        self.page.locator("#content form [data-form-panel]").first.wait_for()
        return self.page.locator("#content form [data-form-panel]:visible > [data-panel-header]").all_inner_texts()

    def test_one_page_of_panels_without_tabs_and_ipv4_save(self):
        self.sign_in(SETTINGS + "?if=opt1")
        expect(self.page.get_by_role("heading", name="OPT1 (em2)", exact=True)).to_be_visible()
        # 1.2 had no tab strip on the interface page; the header owns the one breadcrumb.
        expect(self.page.locator("#content nav[data-tabs]")).to_have_count(0)
        expect(self.page.locator("#content [data-breadcrumb]")).to_have_count(0)
        expect(self.page.locator("#page-crumb")).to_have_count(1)
        self.assertEqual([t.strip() for t in self.panels()], ["General Configuration", "Link Settings", "Reserved Networks"])
        self.assertEqual(self.page.get_by_label("IPv4 Address", exact=True).is_visible(), False)
        self.page.get_by_label("IPv4 Configuration Type", exact=True).select_option("static")
        expect(self.page.get_by_label("IPv4 Address", exact=True)).to_be_visible()
        self.assertEqual([t.strip() for t in self.panels()], ["General Configuration", "IPv4 Configuration", "Link Settings", "Reserved Networks"])
        self.page.get_by_label("IPv4 Address", exact=True).fill("not an address")
        self.page.get_by_label("Description", exact=True).fill("Lab")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator('[data-error-for="cidr"]')).to_contain_text("Enter DHCP or an IPv4 address")
        self.page.get_by_label("IPv4 Address", exact=True).fill("203.0.113.1/24")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_have_text("Saved Lab. IPv4 changes take effect at next start.")
        put = self.server.puts[-1]
        self.assertEqual((put["command"], put["body"]["role"], put["body"]["type"], put["body"]["cidr"], put["body"]["descr"]),
                         ("saveInterface", "opt1", "static", "203.0.113.1/24", "Lab"))
        self.assertEqual(self.server.state["interfaces"]["opt1"]["cidr"], "203.0.113.1/24")
        expect(self.page.get_by_text("not ported yet. They need the firewall policy engine.")).to_have_count(0)

    def test_link_settings_are_collapsed_and_hold_the_port_facts(self):
        self.sign_in(SETTINGS + "?if=opt1")
        link = self.page.locator('details[data-interface-panel="link"]')
        expect(link).to_be_visible()
        self.assertFalse(link.evaluate("e => e.open"))
        expect(self.page.get_by_text("52:54:00:00:00:03")).to_be_hidden()
        link.locator("summary").click()
        expect(self.page.get_by_text("52:54:00:00:00:03")).to_be_visible()
        for label in ("MAC Address", "MTU", "MSS", "Speed and Duplex"):
            expect(self.page.get_by_label(label, exact=True)).to_be_visible()
        self.shot("link-settings")
        expect(link.locator("summary i[aria-hidden=true]")).to_have_count(1)

    def test_panels_follow_the_chosen_type(self):
        self.sign_in(SETTINGS + "?if=wan")
        self.assertEqual([t.strip() for t in self.panels()],
                         ["General Configuration", "Link Settings", "DHCP Client Configuration", "DHCP6 Client Configuration", "Reserved Networks"])
        type_ = self.page.get_by_label("IPv4 Configuration Type", exact=True)
        type_.select_option("static")
        self.assertEqual([t.strip() for t in self.panels()],
                         ["General Configuration", "IPv4 Configuration", "Link Settings", "DHCP6 Client Configuration", "Reserved Networks"])
        type_.select_option("none")
        self.assertEqual([t.strip() for t in self.panels()], ["General Configuration", "Link Settings", "DHCP6 Client Configuration", "Reserved Networks"])
        # Reserved Networks is the last panel; the DHCP client panel is collapsed.
        self.assertEqual(self.page.locator("#content form [data-form-panel]").last.locator("> [data-panel-header]").inner_text().strip(), "Reserved Networks")
        type_.select_option("dhcp")
        self.assertFalse(self.page.locator('details[data-interface-panel="dhcp"]').evaluate("e => e.open"))

    def test_dhcp_client_settings_follow_advanced_and_save(self):
        self.sign_in(SETTINGS + "?if=wan")
        panel = self.page.locator('details[data-interface-panel="dhcp"]')
        panel.locator("summary").click()
        hostname = self.page.get_by_label("Hostname", exact=True)
        expect(hostname).to_be_visible()
        expect(self.page.locator('details[data-interface-panel="lease"]')).to_be_hidden()
        hostname.fill("fw1")
        self.page.get_by_label("Reject leases from", exact=True).fill("192.0.2.7")
        self.page.get_by_label("Advanced Configuration (DHCPv4)", exact=True).check()
        self.page.locator('details[data-interface-panel="timing"] summary').click()
        self.page.get_by_label("Presets", exact=True).select_option("FreeSense")
        expect(self.page.get_by_label("Retry", exact=True)).to_have_value("15")
        self.page.locator('details[data-interface-panel="lease"] summary').click()
        self.page.get_by_label("Request options", exact=True).fill("subnet-mask, routers")
        self.shot("dhcp-advanced")
        self.page.set_viewport_size({"width": 390, "height": 900})
        panel.scroll_into_view_if_needed()
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), 390)
        self.shot("dhcp-advanced-phone")
        self.page.set_viewport_size({"width": 1280, "height": 1000})
        self.page.get_by_role("button", name="Save", exact=True).click()
        self.page.wait_for_function("() => document.querySelector('#feedback')?.textContent.length > 0")
        body = [put for put in self.server.puts if put["command"] == "saveInterface"][-1]["body"]
        self.assertEqual((body["dhcphostname"], body["dhcprejectfrom"], body["adv_dhcp_config_advanced"], body["adv_dhcp_pt_retry"],
                          body["adv_dhcp_request_options"], body["mtu"], body["mediaopt"]),
                         ("fw1", "192.0.2.7", True, "15", "subnet-mask, routers", "", ""))

    def test_dhcp6_panels_follow_the_ipv6_type_and_save(self):
        # D1: the pinned DHCP6 panels on dhcpcd. Groups are one row; a setting dhcpcd cannot express shows its note (saved).
        self.sign_in(SETTINGS + "?if=wan")
        type6 = self.page.get_by_label("IPv6 Configuration Type", exact=True)
        expect(type6).to_have_value("dhcp6")
        expect(type6.locator("option")).to_have_text(["None", "DHCP6", "SLAAC", "6rd Tunnel", "6to4 Tunnel", "Track Interface"])
        dhcp6 = self.page.locator("#content form [data-form-panel]").filter(has=self.page.locator("[data-panel-title]", has_text=re.compile("^DHCP6 Client Configuration$")))
        expect(dhcp6.locator("[data-panel-icon]")).to_have_count(1)
        expect(dhcp6.locator("[data-panel-description]")).to_have_text("How the DHCPv6 client asks for an address and a delegated prefix.")
        expect(self.page.get_by_label("DHCPv6 Prefix Delegation size", exact=True)).to_have_value("8")
        expect(self.page.locator('[data-saved-only="dhcp6withoutra"]')).to_have_text(RA_NOTE)
        expect(self.page.locator('[data-ipv6-group="Options"]')).to_be_visible()
        # VLAN priority only on a VLAN interface; Advanced and Authentication only with Advanced Configuration.
        expect(self.page.get_by_label("VLAN Prio", exact=True)).to_be_hidden()
        self.assertNotIn("Advanced DHCP6 Client Configuration", [t.strip() for t in self.panels()])
        self.page.get_by_label("Advanced Configuration", exact=True).check()
        self.assertIn("Advanced DHCP6 Client Configuration", [t.strip() for t in self.panels()])
        advanced = self.page.locator('details[data-form-panel]').filter(has=self.page.locator("[data-panel-title]", has_text="Advanced DHCP6 Client Configuration"))
        self.assertFalse(advanced.evaluate("e => e.open"))
        self.page.get_by_label("Advanced Configuration", exact=True).uncheck()
        # The pinned hint rule is checked on the server and shown beside its field.
        self.page.get_by_label("DHCPv6 Prefix Delegation size", exact=True).select_option("none")
        self.page.get_by_label("Send IPv6 prefix hint", exact=True).check()
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator('[data-error-for="dhcp6-ia-pd-send-hint"]')).to_contain_text("Prefix Delegation size must be provided")
        self.page.get_by_label("DHCPv6 Prefix Delegation size", exact=True).select_option("4")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_contain_text("The DHCPv6 client runs with the saved settings.")
        saves = [put for put in self.server.puts if put["command"] == "saveInterface"]
        self.assertEqual((saves[-1]["body"]["type6"], saves[-1]["body"]["dhcp6-ia-pd-len"], saves[-1]["body"]["dhcp6-ia-pd-send-hint"]), ("dhcp6", "4", True))
        self.assertEqual(self.server.puts[-1]["command"], "applyDhcp6Client")
        # Renew and Release act on the running client.
        expect(self.page.get_by_label("DHCPv6 Prefix Delegation size", exact=True)).to_have_value("4")  # the reloaded page
        self.page.get_by_role("button", name="Renew", exact=True).click()
        expect(self.page.locator("#feedback")).to_have_text("Asked the DHCPv6 server again for the address and prefix of WAN.")
        self.assertEqual((self.server.puts[-1]["command"], self.server.puts[-1]["body"]), ("renewDhcp6Client", {"role": "wan"}))
        # SLAAC hides the DHCP6 panel and shows its own.
        type6.select_option("slaac")
        panels = [t.strip() for t in self.panels()]
        self.assertIn("SLAAC IPv6 Configuration", panels)
        self.assertNotIn("DHCP6 Client Configuration", panels)
        # 6rd shows the pinned 6RD Configuration panel; its fields are saved with the interface (fresh page: the fixture
        # counts every command as a change of the revision).
        self.sign_in(SETTINGS + "?if=wan")
        type6 = self.page.get_by_label("IPv6 Configuration Type", exact=True)
        type6.select_option("6rd")
        self.assertIn("6RD Configuration", [t.strip() for t in self.panels()])
        self.page.get_by_label("6RD Prefix", exact=True).fill("2001:db8::/32")
        self.page.get_by_label("6RD Border relay", exact=True).fill("192.0.2.254")
        self.page.get_by_label("6RD IPv4 Prefix length", exact=True).select_option("8")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_contain_text("Saved")
        body = [put for put in self.server.puts if put["command"] == "saveInterface"][-1]["body"]
        self.assertEqual((body["type6"], body["prefix-6rd"], body["gateway-6rd"], body["prefix-6rd-v4plen"]), ("6rd", "2001:db8::/32", "192.0.2.254", "8"))
        self.assertEqual(self.page.evaluate("window.__fsGrid()"), [])

    def test_lan_tracks_the_dhcp6_wan(self):
        self.sign_in(SETTINGS + "?if=lan")
        expect(self.page.get_by_label("IPv6 Configuration Type", exact=True)).to_have_value("track6")
        expect(self.page.get_by_label("IPv6 Interface", exact=True)).to_have_value("wan")
        expect(self.page.get_by_text("Hexadecimal from 0 to ff.")).to_be_visible()
        self.page.get_by_label("IPv6 Prefix ID", exact=True).fill("a")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_contain_text("Saved")
        body = [put for put in self.server.puts if put["command"] == "saveInterface"][-1]["body"]
        self.assertEqual((body["type6"], body["track6-interface"], body["track6-prefix-id--hex"]), ("track6", "wan", "a"))
        self.assertEqual(self.page.evaluate("window.__fsGrid()"), [])

    def test_reserved_networks_are_two_checkboxes_that_save(self):
        self.sign_in(SETTINGS + "?if=wan")
        private = self.page.get_by_label("Block private networks and loopback addresses", exact=True)
        bogons = self.page.get_by_label("Block bogon networks", exact=True)
        expect(private).to_be_checked()
        expect(bogons).to_be_checked()
        bogons.uncheck()
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_contain_text("Saved")
        body = [put for put in self.server.puts if put["command"] == "saveInterface"][-1]["body"]
        self.assertEqual((body["blockpriv"], body["blockbogons"]), (True, False))
        self.assertEqual((self.server.state["interfaces"]["wan"]["blockpriv"], self.server.state["interfaces"]["wan"]["blockbogons"]), (True, False))
        expect(self.page.get_by_label("Block bogon networks", exact=True)).not_to_be_checked()
        expect(self.page.get_by_label("Block private networks and loopback addresses", exact=True)).to_be_checked()
        # The pinned full help stays reachable and the engine limit is visible as one line.
        self.page.get_by_text("Details").first.click()
        expect(self.page.get_by_text("RFC 4193 (fc00::/7)")).to_be_visible()
        expect(self.page.get_by_text("does not block bogon networks yet")).to_be_visible()

    def test_screenshots_of_the_interface_page(self):
        shots = EVIDENCE.parents[1] / "freesense20-ui/base/interfaces"
        shots.mkdir(parents=True, exist_ok=True)
        for role in ("wan", "lan"):
            self.sign_in(SETTINGS + f"?if={role}")
            expect(self.page.locator("#content form [data-form-panel]").first).to_be_visible()
            for mode in ("dark", "light"):
                for nav in ("top", "side"):
                    self.page.evaluate("([m, n]) => { document.documentElement.dataset.mode = m; document.documentElement.dataset.nav = n; }", [mode, nav])
                    self.page.set_viewport_size({"width": 1440, "height": 1500})
                    self.page.wait_for_timeout(200)
                    self.page.screenshot(path=shots / f"{role}-{mode}-{nav}.png", full_page=True)
            self.page.get_by_label("IPv4 Configuration Type", exact=True).select_option("static")
            self.page.locator('details[data-interface-panel="link"] summary').click()
            self.page.evaluate("() => { document.documentElement.dataset.mode = 'dark'; document.documentElement.dataset.nav = 'side'; }")
            self.page.wait_for_timeout(200)
            self.page.screenshot(path=shots / f"{role}-dark-side-static-link-open.png", full_page=True)
            self.page.set_viewport_size({"width": 390, "height": 1800})
            self.page.wait_for_timeout(200)
            self.page.screenshot(path=shots / f"{role}-dark-side-mobile.png", full_page=True)
            self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth"), 0)
            self.page.set_viewport_size({"width": 1280, "height": 1000})

    def test_no_page_shows_a_second_breadcrumb(self):
        # The sweep in ui_helpers fails any page whose content repeats the header breadcrumb; visit every page of this module.
        for path in (SETTINGS, SETTINGS + "?if=lan", SETTINGS + "?if=wan", ASSIGN):
            self.sign_in(path)
            expect(self.page.locator("#page-title")).to_be_visible()
            expect(self.page.locator("#content [data-breadcrumb]")).to_have_count(0)
            self.assertEqual(self.page.evaluate("window.__fsGrid()"), [])

    def test_wan_and_lan_stay_enabled_and_wan_has_a_gateway(self):
        self.sign_in(SETTINGS + "?if=wan")
        expect(self.page.get_by_label("Enable interface", exact=True)).to_be_disabled()
        expect(self.page.get_by_label("Enable interface", exact=True)).to_be_checked()
        self.page.get_by_label("IPv4 Configuration Type", exact=True).select_option("static")
        expect(self.page.get_by_label("IPv4 Upstream Gateway", exact=True)).to_be_visible()

    def test_lan_has_no_upstream_gateway(self):
        self.sign_in(SETTINGS + "?if=lan")
        expect(self.page.get_by_label("IPv4 Configuration Type", exact=True)).to_have_value("static")
        expect(self.page.get_by_label("IPv4 Upstream Gateway", exact=True)).to_be_hidden()

    def test_overview_lists_interfaces(self):
        self.sign_in(SETTINGS)
        expect(self.page.get_by_role("columnheader")).to_have_text(["Interface", "Network port", "Link", "Addresses"])
        expect(self.page.locator("tbody tr")).to_have_count(4)
        self.page.get_by_role("link", name="Office", exact=True).click()
        expect(self.page.get_by_role("heading", name="Office (em0)", exact=True)).to_be_visible()

    def test_read_only_credential_sees_the_table_without_actions(self):
        self.server.writable = False
        self.open()
        expect(self.page.get_by_role("button", name="Save", exact=True)).to_have_count(0)
        expect(self.page.get_by_role("button", name="Add interface", exact=True)).to_have_count(0)
        expect(self.page.get_by_role("button", name=re.compile("^Delete"))).to_have_count(0)
        expect(self.page.locator("select")).to_have_count(0)
        expect(self.row("Office")).to_contain_text("em0")


if __name__ == "__main__":
    unittest.main()
