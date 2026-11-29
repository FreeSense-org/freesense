"""Services > DHCP Server (interface tabs, settings, static mappings) and the DNS Resolver interface selections in Chromium
against a fixture appliance. Page data and command descriptors come from the real PHP classes on a synthetic configuration."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import json
import subprocess
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)
from ui_helpers import workspace_mount

from advanced_fixture import STAGE, AdvancedBrowserCase, AdvancedFixture
from menu_fixture import with_menu

CONFIG = ('<freesense format="2.0"><interfaces><wan><enable/><if>em0</if><ipaddr>203.0.113.2</ipaddr><subnet>24</subnet>'
          '<upstream4>203.0.113.1</upstream4></wan><lan><enable/><if>em1</if><descr>LAN</descr><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
          '<opt1><enable/><if>em1.10</if><descr>GUEST</descr><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></opt1></interfaces>'
          '<unbound><enable/><active_interface>lan,opt1</active_interface></unbound>'
          '<dhcpd><lan><enable/><range><from>192.0.2.100</from><to>192.0.2.199</to></range></lan>'
          '<opt1><enable/><range><from>198.51.100.100</from><to>198.51.100.150</to></range>'
          '<pool><range><from>198.51.100.200</from><to>198.51.100.220</to></range><descr>Visitors</descr></pool>'
          '<staticmap><id>' + "b" * 32 + '</id><mac>02:00:00:00:00:02</mac><address>198.51.100.5</address><hostname>printer</hostname>'
          '<description>Front desk printer</description></staticmap></opt1></dhcpd></freesense>')
INTERFACES = [{"id": "wan", "label": "WAN", "ipv4": "static", "prefix4": 24}, {"id": "lan", "label": "LAN", "ipv4": "static", "prefix4": 24},
              {"id": "opt1", "label": "GUEST", "ipv4": "static", "prefix4": 24}]
PAGE = "/services/dhcp/opt1"
API = "/api/v1/services/dhcp"


def appliance() -> dict:
    code = r'''require "/check/freesense/src/usr/local/FreeSense/autoload.php";
use FreeSense\Config\ConfigurationDocument; use FreeSense\Http\Dhcp\{DhcpServerForm,DhcpApplyForm,DhcpServerPage,StaticMappingForm,DhcpPoolForm};
use FreeSense\Http\Dns\{ResolverServiceForm,ResolverCustomForm}; use FreeSense\Dns\ResolverSettings; use FreeSense\Dhcp\StaticMappings;
$doc = ConfigurationDocument::parse($argv[1]); $api = "/api/v1/services/dhcp"; $reads = [];
foreach (["lan", "opt1"] as $role) {
	$reads["$api/$role"] = DhcpServerPage::read($doc, "$api/$role")->packet()["body"]["data"];
	$reads["$api/$role/mappings"] = DhcpServerPage::tabs($doc, $role) + StaticMappings::snapshot($doc, $role);
	$reads["$api/$role/mappings/edit"] = StaticMappingForm::editor($doc, "$api/$role/mappings/edit")->packet()["body"]["data"];
}
$resolver = ResolverSettings::fromDocument($doc);
$reads["/api/v1/services/dns/forwarders"] = $resolver->forwarding() + ["service" => $resolver->serviceSettings(), "custom" => ResolverCustomForm::draft($doc)];
$reads["$api/registration"] = \FreeSense\Dns\DhcpRegistration::global($doc) + ["server" => \FreeSense\Dhcp\GlobalSettings::read($doc)];
$reads["/api/v1/services/dns/advanced"] = \FreeSense\Dns\ResolverOptions::snapshot($doc);
$operations = [];
foreach (["saveDhcpServer" => new DhcpServerForm(), "applyDhcp" => new DhcpApplyForm(), "createDhcpMapping" => StaticMappingForm::Create,
	"editDhcpMapping" => StaticMappingForm::Edit, "removeDhcpMapping" => StaticMappingForm::Remove, "saveResolverService" => new ResolverServiceForm(), "createDhcpPool" => DhcpPoolForm::Create,
	"editDhcpPool" => DhcpPoolForm::Edit, "removeDhcpPool" => DhcpPoolForm::Remove, "saveResolverCustom" => new ResolverCustomForm(),
	"saveDhcpSettings" => new \FreeSense\Http\Dhcp\DhcpSettingsForm(), "saveDhcpRegistration" => new \FreeSense\Http\Dhcp\DhcpRegistrationForm(),
	"saveResolverOptions" => new \FreeSense\Http\Dns\ResolverOptionsForm()] as $name => $form) {
	$operations[$name] = $form->schema($doc);
}
echo json_encode(["reads" => $reads, "operations" => $operations]);'''
    out = subprocess.run(["docker", "run", "--rm", "--pull=never", "--network", "none", "-v", f"{workspace_mount(STAGE.parent)}:/check:ro",
                          "-w", "/check", "php:8.6.0-cli", "php", "-r", code, "--", CONFIG], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


class Fixture(AdvancedFixture):
    def do_GET(self):
        if self.path == "/api/v1/session" and self.headers.get("Authorization") == "Bearer fixture-key":
            self.reply(200, with_menu({"data": {"authenticated": True, "csrf": "fixture-form-token", "liveStatistics": False,
                                                "permissions": {"interfaces": False, "firewall": False} | self.server.permissions}},
                                      interfaces=INTERFACES))
            return
        super().do_GET()

    def read(self, path):
        data = self.server.data["reads"].get(path.split("?")[0])
        if data is None:
            return None
        if path.endswith("/forwarders"):
            return data | {"service": data["service"] | {"revision": self.revision}}
        return data | {"revision": self.revision}

    def write(self, command, path, body):
        self.ok({"id": "c" * 32, "message": "The changes have been applied successfully."})


class DhcpServerBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    pages = {"/services/dhcp/lan", PAGE, PAGE + "/mappings", PAGE + "/mappings/edit", "/services/dns", "/services/dhcp/settings", "/services/dns/advanced"}
    permissions = {"dhcp": True, "dhcpSettings": True, "dhcpMappingEditor": True, "resolver": True, "dnsAdvanced": True}
    commands = {API + "/interface": "saveDhcpServer", API + "/apply": "applyDhcp", API + "/mappings": "createDhcpMapping",
                API + "/mappings/remove": "removeDhcpMapping", "/api/v1/services/dns/settings": "saveResolverService",
                API + "/pools": "createDhcpPool"}
    name = "dhcp-server"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.server.data = appliance()
        cls.server.descriptors = cls.server.data["operations"]

    def setUp(self):
        self.server.state = {"counter": 1}
        super().setUp()

    def tab_strip(self):
        return self.page.locator("[data-page-tabs]")

    def no_overflow(self):
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth"), 0)

    def test_interface_tabs_settings_and_save_name_their_interface(self):
        self.sign_in(PAGE)
        expect(self.tab_strip()).to_have_count(1)
        strip = self.tab_strip()
        for label in ["Settings", "LAN", "GUEST"]:
            expect(strip.get_by_role("link", name=label, exact=True)).to_be_visible()
        expect(strip.get_by_role("link", name="WAN", exact=True)).to_have_count(0)
        expect(strip.locator("[aria-current]")).to_have_text("GUEST")
        expect(self.page.get_by_label("First pool address", exact=True)).to_have_value("198.51.100.100")
        expect(self.page.locator("form [name=interface]").first).to_be_hidden()
        self.no_overflow()
        self.shot("settings-desktop")
        self.page.get_by_label("Last pool address", exact=True).fill("198.51.100.160")
        with self.page.expect_response(lambda r: r.request.method == "PUT"):
            self.page.get_by_role("button", name="Save DHCP settings").click()
        sent = self.server.puts[-1]
        self.assertEqual((sent["command"], sent["body"]["interface"], sent["body"]["to"]), ("saveDhcpServer", "opt1", "198.51.100.160"))
        self.page.set_viewport_size({"width": 360, "height": 800})
        self.no_overflow()
        self.shot("settings-mobile")

    def test_pool_outside_the_interface_subnet_is_refused_in_the_browser(self):
        self.sign_in(PAGE)
        self.page.get_by_label("Last pool address", exact=True).fill("192.0.2.150")
        self.page.get_by_role("button", name="Save DHCP settings").click()
        expect(self.page.get_by_label("Last pool address", exact=True)).to_have_attribute("aria-invalid", "true")
        self.assertEqual(self.server.puts, [])

    def test_static_mappings_belong_to_their_interface(self):
        self.sign_in(PAGE + "/mappings")
        expect(self.tab_strip().locator("[aria-current]")).to_have_text("GUEST")
        expect(self.page.get_by_role("cell", name="printer", exact=True)).to_be_visible()
        self.no_overflow()
        self.shot("mappings-desktop")
        self.page.get_by_role("link", name="Add static mapping").first.click()
        expect(self.page.get_by_role("button", name="Save mapping", exact=True)).to_be_visible()
        self.assertTrue(self.page.url.endswith(PAGE + "/mappings/edit"))
        self.page.get_by_label("Include MAC address", exact=True).check()
        self.page.get_by_label("MAC address", exact=True).fill("02:00:00:00:00:07")
        self.page.get_by_label("Include IP address", exact=True).check()
        self.page.get_by_label("IP address", exact=True).fill("198.51.100.120")
        self.page.get_by_role("button", name="Save mapping", exact=True).click()
        expect(self.page.get_by_text("Choose an address outside the dynamic DHCP pool.")).to_be_visible()
        self.page.get_by_label("IP address", exact=True).fill("198.51.100.20")
        with self.page.expect_response(lambda r: r.request.method == "PUT"):
            self.page.get_by_role("button", name="Save mapping", exact=True).click()
        self.assertEqual(self.server.puts[-1]["body"]["interface"], "opt1")

    def test_option_panels_and_additional_pools(self):
        self.sign_in(PAGE)
        for title in ["Access Control", "NTP, TFTP and LDAP", "Network Booting", "Custom Configuration"]:
            self.page.locator("summary").filter(has_text=title).click()
        expect(self.page.get_by_label("Static ARP", exact=True)).to_be_visible()
        expect(self.page.get_by_label("UEFI 64 bit File Name", exact=True)).to_be_visible()
        self.no_overflow()
        self.shot("options-desktop")
        expect(self.page.get_by_role("cell", name="Visitors", exact=True)).to_be_visible()
        self.page.get_by_role("button", name="Add Address Pool", exact=True).click()
        dialog = self.page.locator("dialog[open]")
        expect(dialog).to_be_visible()
        self.shot("pool-dialog-desktop")
        dialog.get_by_label("First pool address", exact=True).fill("198.51.100.230")
        dialog.get_by_label("Last pool address", exact=True).fill("198.51.100.240")
        with self.page.expect_response(lambda r: r.request.method == "PUT"):
            dialog.get_by_role("button", name="Save", exact=True).click()
        sent = self.server.puts[-1]
        self.assertEqual((sent["command"], sent["body"]["from"], sent["body"]["denyUnknown"]), ("createDhcpPool", "198.51.100.230", "disabled"))
        self.page.set_viewport_size({"width": 360, "height": 800})
        self.no_overflow()
        self.shot("options-mobile")

    def test_server_settings_and_advanced_resolver_panels(self):
        self.sign_in("/services/dhcp/settings")
        expect(self.page.get_by_role("button", name="Save", exact=True)).to_have_count(1)
        expect(self.page.locator("#content form button[type=submit]")).to_have_count(1)
        expect(self.page.get_by_label("Enable early DNS registration", exact=True)).to_be_visible()
        self.page.locator("summary").filter(has_text="Custom Configuration").click()
        self.no_overflow()
        self.shot("server-settings-desktop")
        self.sign_in("/services/dns/advanced")
        expect(self.page.get_by_label("Query Name Minimization", exact=True)).to_be_visible()
        self.page.locator("summary").filter(has_text="DNS64").click()
        expect(self.page.get_by_label("DNS64 Support", exact=True)).to_be_visible()
        self.no_overflow()
        self.shot("advanced-desktop")

    def test_resolver_interface_selections(self):
        self.sign_in("/services/dns")
        form = self.page.locator("form").filter(has=self.page.get_by_role("button", name="Save service settings"))
        expect(form.get_by_text("Network Interfaces", exact=True).first).to_be_visible()
        expect(form.get_by_text("Outgoing Network Interfaces", exact=True).first).to_be_visible()
        expect(form.get_by_label("Strict Outgoing Network Interface Binding", exact=True)).to_be_visible()
        self.no_overflow()
        for title in ["Listening and SSL/TLS", "Custom options"]:
            self.page.locator("summary").filter(has_text=title).click()
        expect(self.page.get_by_label("Listen Port", exact=True)).to_be_visible()
        self.no_overflow()
        self.shot("resolver-desktop")
        with self.page.expect_response(lambda r: r.request.method == "PUT"):
            form.get_by_role("button", name="Save service settings").click()
        body = self.server.puts[-1]["body"]
        self.assertEqual((body["interfaces"], body["outgoing"], body["strictout"]), (["lan", "opt1"], ["all"], False))
        self.page.set_viewport_size({"width": 360, "height": 800})
        self.no_overflow()
        self.shot("resolver-mobile")


if __name__ == "__main__":
    unittest.main()
