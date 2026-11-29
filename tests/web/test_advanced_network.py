"""System > Advanced > Networking in Chromium against a fixture appliance (synthetic data, real PHP command descriptors)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import re
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)
from ui_helpers import OPEN_PANELS

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

PAGE = "/system/advanced/network"
API = "/api/v1" + PAGE
FLAGS = ["radvddebug", "dhcp6debug", "dhcp6norelease", "ipv6allow", "prefer_ipv4", "ipv6dontcreatelocaldns", "sharednet", "ip_change_kill_states"]
DETECTED = "0e:00:00:01:00:01:3b:9a:ca:00:00:11:22:33:44:55"
DEFERRED = {
    "radvddebug": "Saved. Used when the router advertisement service reads it.",
    "dhcp6debug": "Saved. Used when the DHCPv6 client is added.",
    "ipv6allow": "Saved. The firewall engine does not read this switch yet; IPv6 traffic follows your IPv6 rules.",
}
MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", re.I)


def fresh_state():
    return {"counter": 1, "flags": {name: False for name in FLAGS}, "parts": {"ipv6duidtype": "0"}, "raw": ""}


class Fixture(AdvancedFixture):
    def read(self, path):
        if path != API:
            return None
        s = self.server.state
        data = dict(s["flags"]) | {"revision": self.revision, "ipv6duidtype": "0", "global-v6duid": s["raw"], "ipv6duidllt_time": "", "ipv6duidllt_ll": "",
                                   "ipv6duiden_en": "", "ipv6duiden_id": "", "ipv6duidll": "", "ipv6duiduuid": ""}
        data.update(s["parts"])
        return data | {"detectedDuid": DETECTED, "deferred": DEFERRED, "kept": {"ipv6nat": True, "use_if_pppoe": False}}

    def write(self, command, path, body):
        errors = {}
        kind = body["ipv6duidtype"]
        if kind == "1" and not MAC.match(body["ipv6duidllt_ll"]):
            errors["ipv6duidllt_ll"] = "Enter a link-layer address such as 00:11:22:33:44:55."
        if kind == "3" and not MAC.match(body["ipv6duidll"]):
            errors["ipv6duidll"] = "Enter a link-layer address such as 00:11:22:33:44:55."
        if errors:
            self.fail(422, "invalid_fields", "Check the highlighted fields.", errors)
            return
        s = self.server.state
        s["flags"] = {name: body[name] for name in FLAGS}
        s["parts"] = {"ipv6duidtype": kind} | ({"ipv6duidll": body["ipv6duidll"]} if kind == "3" else {})
        self.ok({"changed": [], "message": "The networking settings were saved."})


class AdvancedNetworkBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\System\\AdvancedNetworkForm"]
    pages = {PAGE}
    commands = {API: "saveAdvancedNetwork"}
    permissions = {"advancedNetwork": True}
    name = "networking"

    def setUp(self):
        self.server.state = fresh_state()
        super().setUp()
        self.page.add_init_script(OPEN_PANELS)

    def open(self):
        self.sign_in(PAGE)
        expect(self.page.get_by_role("heading", name="Networking", exact=True)).to_be_visible()

    def test_fields_order_help_and_conditional_duid(self):
        self.open()
        expect(self.page.get_by_text("System / Advanced / Networking")).to_be_visible()
        expect(self.page.get_by_text("Imported settings kept unchanged and no longer editable here: IPv6 over IPv4 tunneling.")).to_be_visible()
        legends = self.page.locator("[data-panel-title]")
        expect(legends).to_have_text(["DHCP Options", "IPv6 Options", "Network Interfaces"])
        for label in ["RADVD Debug", "DHCP6 Debug", "Do not allow PD/Address release", "Allow IPv6", "Prefer IPv4 over IPv6", "IPv6 DNS entry",
                      "ARP Handling", "Reset All States"]:
            expect(self.page.get_by_label(label, exact=True)).to_be_visible()
            expect(self.page.get_by_label(label, exact=True)).not_to_be_checked()
        expect(self.page.get_by_label("DHCP6 DUID", exact=True)).to_have_value("0")
        expect(self.page.get_by_text("Saved. The firewall engine does not read this switch yet")).to_be_visible()
        expect(self.page.get_by_text("Saved. Used when the DHCPv6 client is added.").first).to_be_visible()
        # The raw DUID shows the detected one as placeholder; the other types are hidden until chosen.
        raw = self.page.get_by_label("Raw DUID", exact=True)
        expect(raw).to_be_visible()
        expect(raw).to_have_attribute("placeholder", DETECTED)
        expect(self.page.get_by_label("DUID-LLT: time", exact=True)).to_be_hidden()
        expect(self.page.get_by_label("DUID-LL", exact=True)).to_be_hidden()
        self.page.get_by_role("button", name="Copy the detected DUID into the Raw DUID field").click()
        expect(raw).to_have_value(DETECTED)
        select = self.page.get_by_label("DHCP6 DUID", exact=True)
        select.select_option("1")
        expect(raw).to_be_hidden()
        expect(self.page.get_by_label("DUID-LLT: time", exact=True)).to_have_value(re.compile(r"^\d{8,10}$"))
        expect(self.page.get_by_label("DUID-LLT: link-layer address", exact=True)).to_be_visible()
        select.select_option("2")
        expect(self.page.get_by_label("DUID-EN: enterprise number", exact=True)).to_be_visible()
        expect(self.page.get_by_label("DUID-EN: identifier", exact=True)).to_be_visible()
        select.select_option("4")
        expect(self.page.get_by_label("DUID-UUID", exact=True)).to_have_attribute("placeholder", "00000000-0000-0000-0000-000000000000")
        expect(self.page.get_by_role("link", name="Open NIC Settings")).to_have_attribute("href", "/interfaces/nic-settings")
        self.shot("form")

    def test_field_error_is_shown_at_the_field_and_nothing_is_saved(self):
        self.open()
        self.page.get_by_label("DHCP6 DUID", exact=True).select_option("1")
        self.page.get_by_label("DUID-LLT: link-layer address", exact=True).fill("not a mac")
        self.page.get_by_label("Allow IPv6", exact=True).check()
        self.page.get_by_role("button", name="Save", exact=True).click()
        error = self.page.locator('[data-error-for="ipv6duidllt_ll"]')
        expect(error).to_have_text("Enter a link-layer address such as 00:11:22:33:44:55.")
        expect(self.page.get_by_label("DUID-LLT: link-layer address", exact=True)).to_have_attribute("aria-invalid", "true")
        expect(self.page.get_by_label("Allow IPv6", exact=True)).to_be_checked()
        self.assertEqual(len(self.server.puts), 1)
        self.assertEqual(self.server.puts[0]["command"], "saveAdvancedNetwork")
        self.assertEqual(self.server.state["flags"]["ipv6allow"], False)
        self.shot("error")

    def test_successful_save_sends_the_form_and_shows_the_stored_values(self):
        self.open()
        self.page.get_by_label("ARP Handling", exact=True).check()
        self.page.get_by_label("Prefer IPv4 over IPv6", exact=True).check()
        self.page.get_by_label("DHCP6 DUID", exact=True).select_option("3")
        self.page.get_by_label("DUID-LL", exact=True).fill("00:11:22:33:44:55")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_have_text("The networking settings were saved.")
        put = self.server.puts[-1]
        self.assertEqual(put["csrf"], "fixture-form-token")
        body = put["body"]
        self.assertTrue(body["sharednet"] and body["prefer_ipv4"])
        self.assertFalse(body["ipv6allow"])
        self.assertEqual((body["ipv6duidtype"], body["ipv6duidll"]), ("3", "00:11:22:33:44:55"))
        self.assertRegex(body["revision"], r"^[0-9a-f]{64}$")
        # The page comes back with the saved values.
        expect(self.page.get_by_label("ARP Handling", exact=True)).to_be_checked()
        expect(self.page.get_by_label("DHCP6 DUID", exact=True)).to_have_value("3")
        expect(self.page.get_by_label("DUID-LL", exact=True)).to_have_value("00:11:22:33:44:55")
        self.shot("saved")

    def test_menu_entry_under_system_advanced(self):
        self.sign_in("/overview")
        self.page.locator('.shell-group > summary[title="System"]').click()
        self.page.get_by_role("link", name="Advanced", exact=True).click()
        expect(self.page.get_by_role("heading", name="Networking", exact=True)).to_be_visible()
        self.assertEqual(self.page.url, self.url + PAGE)

    def test_read_only_credential_shows_facts_without_a_form(self):
        self.server.writable = False
        self.open()
        expect(self.page.get_by_role("button", name="Save", exact=True)).to_have_count(0)
        expect(self.page.get_by_text("ipv6allow")).to_be_visible()


if __name__ == "__main__":
    unittest.main()
