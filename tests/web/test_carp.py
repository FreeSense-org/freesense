"""Firewall > Virtual IPs (CARP fields) and Status > CARP in Chromium against a fixture appliance (synthetic data)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

CARP_ID = "5f0000000000a"
PAGES = [{"id": "virtual-ips", "path": "/firewall/virtual-ips", "title": "Virtual IPs", "module": "/assets/firewall/virtual-ips.js",
          "subPaths": ["/edit", "/edit/{id}"], "menuSection": "Firewall", "menuParent": None, "tabGroup": None, "allowed": {"read": True, "edit": True}},
         {"id": "status-carp", "path": "/status/carp", "title": "CARP", "module": "/assets/status/carp.js", "subPaths": [],
          "menuSection": "Status", "menuParent": None, "tabGroup": None, "allowed": {"read": True, "edit": False}}]


class Fixture(AdvancedFixture):
    def read(self, path):
        interfaces = {"lan": "LAN", "wan": "WAN", "_vip" + CARP_ID: "192.0.2.1 (Gateway)", "lo0": "Localhost"}
        if path == "/api/v1/firewall/virtual-ips":
            return {"revision": self.revision, "interfaces": interfaces, "confirmed": {"active": "a" * 64, "addresses": [], "can_rollback": False},
                    "missingPrograms": [], "addresses": [{"id": CARP_ID, "role": "lan", "address": "192.0.2.1", "mode": "carp", "vhid": "7",
                                                          "advbase": "1", "advskew": "0", "subnet_bits": "24", "description": "Gateway"}]}
        if path.startswith("/api/v1/firewall/virtual-ips/edit"):
            return {"revision": self.revision, "row": None, "defaults": {"vhid": "8", "advbase": "1", "advskew": "0"}}
        if path == "/api/v1/status/carp":
            return {"revision": self.revision, "enabled": True, "maintenance": self.server.state["maintenance"], "demotion": 0,
                    "vips": [{"status": "BACKUP" if self.server.state["maintenance"] else "MASTER", "interface": "LAN", "vhid": "7",
                              "address": "192.0.2.1/24", "aliases": ["192.0.2.10"], "description": "Gateway"}], "hostIds": ["1a2b3c4d"]}
        return None

    def write(self, command, path, body):
        if command == "setCarpMaintenance":
            self.server.state["maintenance"] = body["enabled"]
        self.ok({"id": "b" * 32})


class CarpBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\Firewall\\VirtualIpForm", "FreeSense\\Http\\Firewall\\CarpStatusForm"]
    pages = {"/firewall/virtual-ips", "/firewall/virtual-ips/edit", "/status/carp"}
    commands = {"/api/v1/firewall/virtual-ips": "createVirtualIp", "/api/v1/status/carp/maintenance": "setCarpMaintenance",
                "/api/v1/status/carp/enable": "setCarpEnabled"}
    name = "carp"
    permissions = {"virtualIps": True, "virtualIpEditor": True}

    def setUp(self):
        self.server.state = {"counter": 1, "maintenance": False}
        self.server.session_extra = {"pages": PAGES}
        super().setUp()
        self.page.on("dialog", lambda dialog: dialog.accept())

    def test_carp_fields_follow_the_type(self):
        self.sign_in("/firewall/virtual-ips")
        expect(self.page.get_by_role("cell", name="CARP (VHID 7, 1/0)", exact=True)).to_be_visible()
        self.page.get_by_role("link", name="Add virtual IP", exact=True).click()
        password = self.page.get_by_label("Virtual IP Password", exact=True)
        expect(password).to_be_hidden()
        self.page.get_by_role("combobox", name="Type", exact=True).select_option("carp")
        expect(password).to_be_visible()
        expect(self.page.get_by_label("VHID Group", exact=True)).to_have_value("8")
        expect(self.page.get_by_label("Advertising base", exact=True)).to_have_value("1")
        self.page.get_by_label("Virtual IP address", exact=True).fill("192.0.2.2")
        self.page.get_by_label("Prefix length", exact=True).fill("24")
        password.fill("fixture-secret")
        self.page.get_by_label("Confirm password", exact=True).fill("fixture-secret")
        self.shot("edit")
        self.page.get_by_role("button", name="Save virtual IP", exact=True).click()
        expect(self.page.get_by_role("cell", name="CARP (VHID 7, 1/0)", exact=True)).to_be_visible()
        body = self.server.puts[-1]["body"]
        self.assertEqual((body["mode"], body["vhid"], body["password"], body["password_confirm"], body["subnet_bits"]),
                         ("carp", "8", "fixture-secret", "fixture-secret", "24"))

    def test_status_page_and_maintenance_mode(self):
        self.sign_in("/status/carp")
        expect(self.page.get_by_text("Master", exact=True)).to_be_visible()
        expect(self.page.get_by_role("cell", name="192.0.2.1/24, 192.0.2.10", exact=True)).to_be_visible()
        self.shot("status")
        self.page.get_by_role("button", name="Enter maintenance mode", exact=True).click()
        confirm = self.page.get_by_role("dialog").get_by_role("button").last
        if self.page.get_by_role("dialog").count():
            confirm.click()
        expect(self.page.get_by_role("button", name="Leave maintenance mode", exact=True)).to_be_visible()
        self.assertEqual(self.server.puts[-1]["body"]["enabled"], True)
        expect(self.page.get_by_text("Backup", exact=True)).to_be_visible()


if __name__ == "__main__":
    unittest.main()
