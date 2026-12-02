"""Services > DHCPv6 Server, its Settings tab, DHCP/DHCPv6 Relay and Status > DHCPv6 Leases in Chromium against a fixture appliance
(synthetic data, real PHP command descriptors)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import re
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

PAGE = "/services/dhcpv6"
SETTINGS = PAGE + "/settings"
RELAY4 = "/services/dhcp-relay"
RELAY6 = "/services/dhcpv6-relay"
LEASES = "/status/dhcpv6-leases"
API = "/api/v1"
INTERFACES = [{"interface": "lan", "label": "LAN", "mode": "static"}, {"interface": "opt1", "label": "GUEST", "mode": "track6"}]


def values(**over):
    base = {"enabled": True, "denyUnknown": "disabled", "dnsRegistration": "default", "earlyDnsRegistration": "default",
            "rangeFrom": "2001:db8:1::1000", "rangeTo": "2001:db8:1::1fff", "pdPrefix": "", "pdPrefixLength": None, "pdDelegatedLength": None,
            "dnsEnabled": True, "dns": [], "domain": "", "domainSearchList": "", "defaultLease": None, "maxLease": None, "ntp": [],
            "netboot": False, "bootfileUrl": "", "customKeaConfig": ""}
    return base | over


def fresh_state():
    leases = [{"address": f"2001:db8:1::{n:x}", "type": "na", "iaid": n, "duid": f"00:01:00:01:00:00:00:{n % 256:02x}", "hostname": f"host{n}",
               "interface": "lan", "starts": 1800000000, "expires": 1800003600, "state": "active" if n % 7 else "expired", "reserved": n == 3}
              for n in range(1, 61)]
    leases.append({"address": "2001:db8:100:ff00::/56", "type": "pd", "iaid": 1, "duid": "00:01:02:03", "hostname": "", "interface": "lan",
                   "starts": 1800000000, "expires": 1800003600, "state": "active", "reserved": False})
    return {"counter": 1, "values": values(), "pools": [], "mappings": [
        {"id": 0, "duid": "00:01:00:01:2a:3b:4c:5d", "address": "2001:db8:1::50", "pdPrefix": "", "hostname": "nas", "description": "NAS",
         "earlyDnsRegistration": "enable", "customKeaConfig": ""}],
        "relay": {4: {"enabled": False, "interfaces": [], "agentOption": False, "servers": [], "carpStatusVip": "none"},
                  6: {"enabled": False, "interfaces": [], "agentOption": False, "servers": [], "carpStatusVip": "none"}},
        "settings": {"dnsRegistration": False, "earlyDnsRegistration": False, "logLevel": "WARN", "customKeaConfig": "", "highAvailability": False},
        "leases": leases, "applied": False}


class Fixture(AdvancedFixture):
    def read(self, path):
        s = self.server.state
        if path.startswith(API + PAGE + "?") or path == API + PAGE:
            role = re.search(r"if=(\w+)", path)
            role = role.group(1) if role else "lan"
            selected = {"interface": role, "label": "LAN" if role == "lan" else "GUEST", "device": "em0" if role == "lan" else "em2",
                        "mode": "static" if role == "lan" else "track6", "prefix": "2001:db8:1::/64" if role == "lan" else None,
                        "tracks": None if role == "lan" else "wan", "values": s["values"], "pools": s["pools"], "mappings": s["mappings"],
                        "relayEnabled": s["relay"][6]["enabled"], "revision": self.revision}
            return {"interfaces": INTERFACES, "service": "running" if s["applied"] else "stopped", "selected": selected}
        if path == API + SETTINGS:
            return s["settings"] | {"relayEnabled": False, "interfaces": s.get("interfaces", INTERFACES), "revision": self.revision}
        for family, page in ((4, RELAY4), (6, RELAY6)):
            if path == API + page:
                return s["relay"][family] | {"serverEnabled": family == 6 and s["values"]["enabled"], "family": family, "service": "stopped",
                                             "availableInterfaces": {"lan": "LAN (em0)", "opt1": "GUEST (em2)"}, "carpChoices": ["none"],
                                             "revision": self.revision}
        if path.startswith(API + LEASES):
            query = dict(re.findall(r"(\w+)=([^&]*)", path.split("?", 1)[1])) if "?" in path else {}
            rows = [row for row in s["leases"] if query.get("state", "all") in ("all", row["state"]) and query.get("type", "all") in ("all", row["type"])
                    and (not query.get("q") or query["q"] in row["hostname"] + row["address"])]
            page = int(query.get("page", 1))
            pages = max(1, -(-len(rows) // 50))
            return {"service": "running", "leases": rows[(page - 1) * 50:page * 50], "total": len(rows), "page": page, "pages": pages}
        return None

    def write(self, command, path, body):
        s = self.server.state
        if command == "saveDhcp6Interface":
            if body["rangeFrom"] and not body["rangeFrom"].startswith("2001:db8:1:"):
                self.fail(422, "invalid_fields", "Check the DHCPv6 settings.", {"rangeFrom": "The specified range lies outside of the current subnet."})
                return
            s["values"] = values(**{k: body[k] for k in values() if k in body})
            self.ok({})
        elif command == "createDhcp6Mapping":
            if not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2})+", body["duid"]):
                self.fail(422, "invalid_fields", "Check the DHCPv6 settings.", {"duid": "A valid DUID must be specified."})
                return
            s["mappings"].append({"id": len(s["mappings"])} | {k: body[k] for k in ("duid", "address", "pdPrefix", "hostname", "description",
                                                                                    "earlyDnsRegistration", "customKeaConfig")})
            self.ok({"id": len(s["mappings"]) - 1})
        elif command == "removeDhcp6Mapping":
            s["mappings"] = [row for row in s["mappings"] if row["id"] != body["id"]]
            self.ok({})
        elif command == "createDhcp6Pool":
            s["pools"].append({"id": len(s["pools"])} | {k: body[k] for k in body if k not in ("interface", "revision")})
            self.ok({})
        elif command == "applyDhcp6":
            s["applied"] = True
            self.ok({"state": "running", "waiting": [], "message": "The changes have been applied successfully."})
        elif command == "saveDhcp6Settings":
            s["settings"] |= {k: body[k] for k in ("dnsRegistration", "earlyDnsRegistration", "logLevel", "customKeaConfig")}
            self.ok({})
        elif command in ("saveDhcpRelay", "saveDhcp6Relay"):
            family = 6 if command == "saveDhcp6Relay" else 4
            if body["enabled"] and not body["servers"]:
                self.fail(422, "invalid_fields", "Check the relay settings.", {"servers": "At least one Upstream Server must be specified."})
                return
            s["relay"][family] = {k: body[k] for k in ("enabled", "interfaces", "agentOption", "servers", "carpStatusVip")}
            self.ok({"state": "running", "message": "Settings saved. The DHCP relay is running."})
        elif command == "deleteDhcp6Lease":
            s["leases"] = [row for row in s["leases"] if row["address"].split("/")[0] != body["address"]]
            self.ok({"message": "Lease deleted."})


def page_record(page_id, path, title, module, read, edit=None):
    return {"id": page_id, "path": path, "title": title, "module": module, "subPaths": [], "menuSection": "Services", "menuParent": None,
            "tabGroup": None, "allowed": {"read": True, "edit": edit is not None}}


class Dhcp6BrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\Dhcp\\Dhcp6Form", "FreeSense\\Http\\Dhcp\\Dhcp6SettingsForm", "FreeSense\\Http\\Dhcp\\Dhcp6LeaseForm", "FreeSense\\Http\\Dhcp\\RelayForm",
             "FreeSense\\Http\\Dhcp\\Relay6Form"]
    pages = {PAGE, PAGE + "?if=lan", PAGE + "?if=opt1", SETTINGS, RELAY4, RELAY6, LEASES, LEASES + "?state=active", LEASES + "?page=2",
             LEASES + "?q=host1"}
    commands = {API + PAGE + "/interface": "saveDhcp6Interface", API + PAGE + "/mappings": "createDhcp6Mapping",
                API + PAGE + "/mappings/remove": "removeDhcp6Mapping", API + PAGE + "/pools": "createDhcp6Pool", API + PAGE + "/apply": "applyDhcp6",
                API + SETTINGS: "saveDhcp6Settings", API + RELAY4: "saveDhcpRelay", API + RELAY6: "saveDhcp6Relay", API + LEASES + "/delete": "deleteDhcp6Lease"}
    permissions = {"dhcpv6": True}
    name = "dhcpv6"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.server.session_extra = {"pages": [
            page_record("dhcpv6-server", PAGE, "DHCPv6 Server", "/assets/services/dhcpv6.js", "dhcpv6", "mapping"),
            page_record("dhcpv6-settings", SETTINGS, "Settings", "/assets/services/dhcpv6-settings.js", "dhcpv6"),
            page_record("dhcp-relay", RELAY4, "DHCP Relay", "/assets/services/dhcp-relay.js", "dhcpv6"),
            page_record("dhcpv6-relay", RELAY6, "DHCPv6 Relay", "/assets/services/dhcpv6-relay.js", "dhcpv6"),
            page_record("status-dhcpv6-leases", LEASES, "DHCPv6 Leases", "/assets/status/dhcpv6-leases.js", "dhcpv6")]}

    def setUp(self):
        self.server.state = fresh_state()
        super().setUp()
        self.page.on("dialog", lambda dialog: dialog.accept())

    def reopen(self, path):
        # A full page load signs out (the key lives in memory only), so open a fresh tab and sign in again.
        self.page.close()
        self.page = self.browser.new_page(viewport={"width": 1280, "height": 1000})
        self.page.set_default_timeout(6000)
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.on("dialog", lambda dialog: dialog.accept())
        self.sign_in(path)

    def test_many_interfaces_fit_one_row_and_remain_reachable(self):
        self.server.state["interfaces"] = [
            {"interface": f"opt{i}", "label": f"Production VLAN {100 + i}"} for i in range(18)
        ]
        self.sign_in(SETTINGS)
        strip = self.page.locator('[data-page-tabs="services-dhcpv6"]')
        for width in (360, 1280):
            self.page.set_viewport_size({"width": width, "height": 900})
            more = strip.get_by_role("button", name="More")
            expect(more).to_be_visible()
            self.assertLessEqual(strip.bounding_box()["height"], 48)
            more.click()
            last = strip.get_by_role("link", name="Production VLAN 117")
            expect(last).to_be_visible()
            expect(last).to_have_attribute("href", PAGE + "?if=opt17")
            more.click()

    def test_interface_tab_save_error_then_save_and_apply(self):
        self.sign_in(PAGE)
        expect(self.page.get_by_role("heading", name="DHCPv6 Server on LAN")).to_be_visible()
        tabs = self.page.locator("[data-tabs] a")
        expect(tabs).to_have_text(["Settings", "LAN", "GUEST"])
        expect(tabs.nth(1)).to_have_attribute("aria-current", "page")
        expect(self.page.locator("[data-tabs] a .fs-tab-icon")).to_have_count(3)
        for line in ("Turn the server on for this interface and choose who it serves.", "The main range of addresses leased on this interface."):
            expect(self.page.locator("[data-panel-description]", has_text=line)).to_be_visible()
        for title in ("General Settings", "Primary Address Pool", "Prefix Delegation Pool", "Server Options", "Other DHCPv6 Options", "Custom Configuration"):
            expect(self.page.locator("[data-panel-title]", has_text=title).first).to_be_visible()
        self.page.get_by_label("Range from", exact=True).fill("2001:db8:9::1")
        self.page.get_by_role("button", name="Save", exact=True).first.click()
        expect(self.page.locator('[data-error-for="rangeFrom"]').first).to_have_text("The specified range lies outside of the current subnet.")
        expect(self.page.locator('.fs-toast[data-kind="error"]')).to_have_count(1)
        self.page.get_by_label("Range from", exact=True).fill("2001:db8:1::2000")
        self.page.get_by_label("Range to", exact=True).fill("2001:db8:1::2fff")
        self.page.get_by_role("button", name="Save", exact=True).first.click()
        expect(self.page.locator("#feedback")).to_have_text("DHCPv6 settings saved. Apply the changes for them to take effect.")
        # The failed attempt's toast is retracted: a saved form never shows "needs attention" beside "saved".
        expect(self.page.locator('.fs-toast[data-kind="error"]')).to_have_count(0)
        put = self.server.puts[-1]
        self.assertEqual((put["command"], put["body"]["interface"], put["body"]["rangeFrom"]), ("saveDhcp6Interface", "lan", "2001:db8:1::2000"))
        self.assertEqual(put["body"]["defaultLease"], "")
        self.shot("interface")
        self.page.get_by_role("button", name="Apply Changes").click()
        expect(self.page.locator("#feedback")).to_have_text("The changes have been applied successfully.")
        self.assertTrue(self.server.state["applied"])

    def test_static_mapping_modal_and_delete(self):
        self.sign_in(PAGE + "?if=lan")
        expect(self.page.get_by_role("columnheader", name="DUID")).to_be_visible()
        expect(self.page.locator("tbody tr", has_text="nas")).to_be_visible()
        self.page.get_by_role("button", name="Add static mapping", exact=True).click()
        dialog = self.page.locator("dialog[open]")
        expect(dialog.get_by_role("heading", name="Add Static DHCPv6 Mapping")).to_be_visible()
        dialog.get_by_label("DHCP Unique Identifier", exact=True).fill("zz")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(dialog.locator('[data-error-for="duid"]')).to_have_text("A valid DUID must be specified.")
        dialog.get_by_label("DHCP Unique Identifier", exact=True).fill("00:01:00:01:aa:bb:cc:dd")
        dialog.get_by_label("IPv6 Address", exact=True).fill("2001:db8:1::77")
        dialog.get_by_label("Hostname", exact=True).fill("printer")
        self.shot("mapping-modal")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_have_text("Static mapping saved. Apply the changes to serve it.")
        expect(self.page.locator("tbody tr", has_text="printer")).to_be_visible()
        self.page.get_by_label("Search static mappings", exact=True).fill("printer")
        expect(self.page.locator("tbody tr", has_text="nas")).to_have_count(0)
        self.page.get_by_role("button", name="Delete the static mapping printer", exact=True).click()
        expect(self.page.locator("#feedback")).to_have_text("Static mapping deleted. Apply the changes to stop serving it.")
        self.assertEqual([row["hostname"] for row in self.server.state["mappings"]], ["nas"])

    def test_tracked_interface_and_pool_modal(self):
        self.sign_in(PAGE + "?if=opt1")
        expect(self.page.get_by_text("tracks wan; ranges use the interface identifier only")).to_be_visible()
        self.page.get_by_role("button", name="Add Address Pool", exact=True).click()
        dialog = self.page.locator("dialog[open]")
        dialog.get_by_label("Range from", exact=True).fill("::300")
        dialog.get_by_label("Range to", exact=True).fill("::3ff")
        dialog.get_by_label("Description", exact=True).fill("Printers")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("tbody tr", has_text="Printers")).to_be_visible()
        self.assertEqual(self.server.puts[-1]["body"]["interface"], "opt1")

    def test_settings_tab(self):
        self.sign_in(SETTINGS)
        expect(self.page.get_by_role("heading", name="DHCPv6 Server Settings")).to_be_visible()
        expect(self.page.locator("[data-tabs] a").first).to_have_attribute("aria-current", "page")
        self.page.get_by_label("Enable DNS registration", exact=True).check()
        self.page.get_by_label("Log Level", exact=True).select_option("INFO")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_have_text("DHCPv6 settings saved. Apply the changes on an interface tab for them to take effect.")
        self.assertEqual((self.server.state["settings"]["dnsRegistration"], self.server.state["settings"]["logLevel"]), (True, "INFO"))
        self.shot("settings")

    def test_relay_pages(self):
        self.sign_in(RELAY4)
        expect(self.page.get_by_role("heading", name="DHCP Relay Configuration").first).to_be_visible()
        self.page.get_by_label("Enable DHCP Relay", exact=True).check()
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator('[data-error-for="servers"]')).to_have_text("At least one Upstream Server must be specified.")
        self.shot("relay4")
        self.reopen(RELAY6)
        expect(self.page.get_by_text("DHCPv6 Relay cannot be enabled while the DHCPv6 Server is enabled on any interface.")).to_be_visible()
        expect(self.page.get_by_label("Enable DHCPv6 Relay", exact=True)).to_be_disabled()
        self.shot("relay6")

    def test_leases_filters_paging_and_delete(self):
        self.sign_in(LEASES)
        expect(self.page.get_by_role("columnheader")).to_have_text(["IPv6 address", "Type", "Interface", "DUID", "Hostname", "Expires", "State", "Actions"])
        expect(self.page.locator("tbody tr")).to_have_count(50)
        self.page.get_by_role("button", name="Next page").click()
        expect(self.page).to_have_url(re.compile(r"\?page=2$"))
        expect(self.page.locator("tbody tr")).to_have_count(11)
        self.page.get_by_label("Lease state", exact=True).select_option("active")
        expect(self.page).to_have_url(re.compile(r"\?state=active$"))
        self.page.get_by_label("Search leases", exact=True).fill("host1")
        self.page.get_by_role("button", name="Search", exact=True).click()
        expect(self.page).to_have_url(re.compile(r"state=active&q=host1|q=host1&state=active"))
        expect(self.page.locator("tbody tr").first).to_contain_text("host1")
        self.shot("leases")
        self.reopen(LEASES)
        expect(self.page.locator("tbody tr")).to_have_count(50)
        self.page.get_by_role("button", name="Delete lease 2001:db8:1::1", exact=True).click()
        expect(self.page.locator("#feedback")).to_have_text("Lease deleted.")
        self.assertEqual(self.server.puts[-1]["body"], {"address": "2001:db8:1::1", "type": "na"})


if __name__ == "__main__":
    unittest.main()
