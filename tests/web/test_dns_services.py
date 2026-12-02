"""Services > Dynamic DNS, DNS Forwarder and Wake-on-LAN in Chromium against a fixture appliance (synthetic data)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import copy
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture


def page(identifier, path, title, module, group):
    return {"id": identifier, "path": path, "title": title, "module": module, "subPaths": [], "menuSection": "Services",
            "menuParent": None, "tabGroup": group, "allowed": {"read": True, "edit": False}}


PAGES = [
    page("services-dynamic-dns", "/services/dynamic-dns", "Dynamic DNS Clients", "/assets/services/dynamic-dns.js", "services-dyndns"),
    page("services-rfc2136", "/services/dynamic-dns/rfc2136", "RFC 2136 Clients", "/assets/services/rfc2136.js", "services-dyndns"),
    page("services-check-ip", "/services/dynamic-dns/check-ip", "Check IP Services", "/assets/services/check-ip.js", "services-dyndns"),
    page("services-dns-forwarder", "/services/dns-forwarder", "General Settings", "/assets/services/dns-forwarder.js", "services-dnsforwarder"),
    page("dns-forwarder-hosts", "/services/dns-forwarder/host-overrides", "Host Overrides", "/assets/services/dns-forwarder-hosts.js", "services-dnsforwarder"),
    page("dns-forwarder-domains", "/services/dns-forwarder/domain-overrides", "Domain Overrides", "/assets/services/dns-forwarder-domains.js", "services-dnsforwarder"),
    page("services-wake-on-lan", "/services/wake-on-lan", "Wake-on-LAN", "/assets/services/wake-on-lan.js", None),
]
INTERFACES = {"wan": "WAN", "lan": "LAN", "FAILOVER": "GW Group FAILOVER"}
PROVIDERS = {"dyndns": ["username", "host", "mx", "wildcard"], "cloudflare": ["username", "host", "domainname", "proxied", "ttl"],
             "custom": ["username", "resultmatch", "updateurl", "requestif", "curl_ipresolve_v4", "curl_ssl_verifypeer", "maxcacheage"]}
CLIENT = {"disable": False, "type": "dyndns", "interface": "wan", "requestif": "wan", "check_ip_mode": "default", "host": "home.example.org",
          "domainname": "", "mx": "", "username": "joe", "zoneid": "", "updateurl": "", "resultmatch": "", "ttl": "", "maxcacheage": "",
          "descr": "Home", "wildcard": False, "proxied": False, "verboselog": False, "curl_ipresolve_v4": False, "curl_ssl_verifypeer": True,
          "curl_proxy": False, "hasPassword": True}
ROWS = [{"index": 0, "enabled": True, "interface": "WAN", "service": "DynDNS (dynamic)", "hostname": "home.example.org", "description": "Home",
         "cached": "203.0.113.20", "state": "updated", "message": "", "updated": 1},
        {"index": 1, "enabled": False, "interface": "GW Group FAILOVER", "service": "Cloudflare", "hostname": "vpn.example.org",
         "description": "VPN", "cached": None, "state": "pending", "message": "", "updated": None}]
FORWARDER = {"enable": True, "regdhcp": False, "regdhcpstatic": True, "dhcpfirst": False, "no_system_dns": False, "strict_order": False,
             "domain_needed": True, "no_private_reverse": False, "strictbind": False, "port": "", "interface": ["lan"], "custom_options": "",
             "running": True, "installed": True,
             "hosts": [{"index": 0, "host": "nas", "domain": "home.arpa", "ip": "192.168.1.20", "descr": "Storage",
                        "aliases": [{"host": "files", "domain": "home.arpa", "description": ""}]}],
             "domains": [{"index": 0, "domain": "corp.example", "ip": "10.9.9.9", "source": "192.168.1.1", "descr": "Head office"}]}
DEVICES = [{"index": 0, "interface": "lan", "mac": "00:11:22:33:44:55", "descr": "Office PC"},
           {"index": 1, "interface": "lan", "mac": "66:77:88:99:aa:bb", "descr": ""}]


class Fixture(AdvancedFixture):
    def read(self, path):
        base = path.split("?")[0]
        if base == "/api/v1/services/dynamic-dns":
            return {"revision": self.revision, "rows": self.server.state.get("dnsRows", ROWS), "clients": [CLIENT, CLIENT | {"type": "cloudflare", "disable": True}],
                    "providers": PROVIDERS, "proxy": False}
        if base == "/api/v1/services/dynamic-dns/rfc2136":
            return {"revision": self.revision, "rows": [{"index": 0, "enabled": True, "interface": "WAN", "server": "ns1.example.org",
                    "hostname": "fw.example.org", "description": "Own zone", "cached": "203.0.113.20", "cached6": None, "state": "failed",
                    "message": "nsupdate failed. Check the server, key name and key.", "updated": None}],
                    "clients": [{"enable": True, "interface": "wan", "recordtype": "both", "keyalgorithm": "hmac-sha256", "ttl": "60",
                                 "host": "fw.example.org", "zone": "example.org", "keyname": "tsig", "server": "ns1.example.org",
                                 "updatesource": "", "updatesourcefamily": "", "descr": "Own zone", "usetcp": False, "usepublicip": False,
                                 "hasKey": True}]}
        if base == "/api/v1/services/dynamic-dns/check-ip":
            return {"revision": self.revision, "services": [{"index": 0, "enable": True, "name": "office", "url": "https://ip.example.org/",
                    "username": "", "verifysslpeer": True, "curl_proxy": False, "descr": "Our own", "hasPassword": False}],
                    "factory": {"name": "Default", "url": "http://checkip.dyndns.org", "descr": "Default Check IP Service", "enable": True},
                    "samplePhp": "Current IP Address: sample", "proxy": False}
        if base == "/api/v1/services/dns-forwarder":
            return FORWARDER | {"revision": self.revision}
        if base == "/api/v1/services/wake-on-lan":
            return {"revision": self.revision, "devices": DEVICES, "interfaces": {"lan": "LAN", "opt1": "Guest"}}
        return None

    def write(self, command, path, body):
        if command == "applyDnsForwarder":
            self.reply(200, {"data": {"changed": True, "error": None, "sha": ""} if body["action"] == "status"
                             else {"state": "running", "message": "The changes have been applied successfully."}})
        elif command == "saveDynamicDnsClient" and body["host"] == "bad host":
            self.fail(422, "invalid_fields", "Check the highlighted fields.", {"host": "The hostname contains invalid characters."})
        else:
            self.ok({"message": "Saved."})


class DnsServicesBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\DynamicDns\\DynamicDnsForm", "FreeSense\\Http\\DynamicDns\\Rfc2136Form",
             "FreeSense\\Http\\DynamicDns\\CheckIpForm", "FreeSense\\Http\\Dns\\ForwarderForm", "FreeSense\\Http\\WakeOnLan\\WakeOnLanForm"]
    pages = {entry["path"] for entry in PAGES}
    commands = {"/api/v1/services/dynamic-dns": "saveDynamicDnsClient", "/api/v1/services/dynamic-dns/toggle": "toggleDynamicDnsClient",
                "/api/v1/services/dns-forwarder": "saveForwarderSettings", "/api/v1/services/dns-forwarder/apply": "applyDnsForwarder",
                "/api/v1/services/dns-forwarder/host-overrides": "saveForwarderHost",
                "/api/v1/services/wake-on-lan": "saveWakeDevice", "/api/v1/services/wake-on-lan/wake": "wakeDevice"}
    name = "dns-services"

    def setUp(self):
        self.server.state = {"counter": 1}
        self.server.session_extra = {"pages": PAGES}
        descriptors = self.server.descriptors
        choice = {"type": "enum", "required": True, "choices": list(INTERFACES), "label": "Interface"}
        for name, label in (("interface", "Interface to monitor"), ("requestif", "Interface to send update from")):
            descriptors["saveDynamicDnsClient"]["fields"][name] = choice | {"label": label}
        descriptors["saveDynamicDnsClient"].setdefault("choiceLabels", {}).update({"interface": INTERFACES, "requestif": INTERFACES})
        descriptors["saveForwarderSettings"]["fields"]["interface"]["items"] = {"type": "enum", "choices": ["lan", "opt1", "lo0"]}
        descriptors["saveForwarderSettings"]["choiceLabels"] = {"interface": {"lan": "LAN", "opt1": "Guest", "lo0": "Localhost"}}
        for operation in ("saveWakeDevice", "wakeDevice"):
            descriptors[operation]["fields"]["interface"] = {"type": "enum", "required": True, "choices": ["lan", "opt1"], "label": "Interface"}
            descriptors[operation]["choiceLabels"] = {"interface": {"lan": "LAN", "opt1": "Guest"}}
        super().setUp()
        self.page.on("dialog", lambda dialog: dialog.accept())

    def sent(self, command):
        return [put["body"] for put in self.server.puts if put["command"] == command]

    def overflows(self):
        return self.page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")

    def test_empty_dynamic_dns_create_action(self):
        self.server.state["dnsRows"] = []
        self.sign_in("/services/dynamic-dns")
        header_add = self.page.locator("[data-fs-record-panel] .fs-toolbar").get_by_role("button", name="Add client")
        empty_add = self.page.locator("[data-fs-record-panel] [data-empty]").get_by_role("button", name="Add client")
        expect(header_add).to_be_visible()
        expect(empty_add).to_be_visible()
        empty_add.click()
        dialog = self.page.get_by_role("dialog")
        expect(dialog.get_by_role("button", name="Save", exact=True)).to_be_visible()
        dialog.get_by_role("button", name="Cancel", exact=True).click()
        expect(empty_add).to_be_focused()

    def test_dynamic_dns_list_and_editor(self):
        self.sign_in("/services/dynamic-dns")
        expect(self.page.get_by_role("cell", name="home.example.org", exact=True)).to_be_visible()
        expect(self.page.get_by_text("Updated", exact=True)).to_be_visible()
        expect(self.page.get_by_text("Not updated yet", exact=True)).to_be_visible()
        self.shot("dyndns-list")
        self.page.get_by_role("button", name="Add client", exact=True).click()
        dialog = self.page.get_by_role("dialog")
        expect(dialog.get_by_label("MX", exact=True)).to_be_visible()
        expect(dialog.get_by_label("Domain name", exact=True)).to_be_hidden()
        dialog.get_by_label("Service Type", exact=True).select_option("custom")
        expect(dialog.get_by_label("Update URL", exact=True)).to_be_visible()
        expect(dialog.get_by_label("Hostname", exact=True)).to_be_hidden()
        dialog.get_by_label("Service Type", exact=True).select_option("cloudflare")
        expect(dialog.get_by_label("Domain name", exact=True)).to_be_visible()
        dialog.get_by_label("Hostname", exact=True).fill("bad host")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(dialog.get_by_text("The hostname contains invalid characters.")).to_be_visible()
        dialog.get_by_label("Hostname", exact=True).fill("www")
        dialog.get_by_label("Domain name", exact=True).fill("example.org")
        dialog.get_by_label("Password", exact=True).fill("synthetic-token")
        dialog.get_by_label("Confirm password", exact=True).fill("synthetic-token")
        self.shot("dyndns-editor")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.get_by_role("dialog")).to_have_count(0)
        body = self.sent("saveDynamicDnsClient")[-1]
        self.assertEqual((body["type"], body["host"], body["domainname"], body["force"]), ("cloudflare", "www", "example.org", False))
        self.assertNotIn("id", body)

        self.page.get_by_role("button", name="Edit client home.example.org", exact=True).click()
        dialog = self.page.get_by_role("dialog")
        expect(dialog.get_by_label("Password", exact=True)).to_have_value("")
        dialog.get_by_role("button", name="Save & Force Update", exact=True).click()
        expect(self.page.get_by_role("dialog")).to_have_count(0)
        body = self.sent("saveDynamicDnsClient")[-1]
        self.assertEqual((body["id"], body["force"], body["passwordfld"]), (0, True, ""))

        self.page.get_by_role("button", name="Disable client home.example.org", exact=True).click()
        ui_helpers.until(self.page, lambda: self.sent("toggleDynamicDnsClient"))
        self.assertEqual(self.sent("toggleDynamicDnsClient")[-1]["id"], 0)

    def test_other_dynamic_dns_tabs(self):
        self.sign_in("/services/dynamic-dns/rfc2136")
        expect(self.page.get_by_text("IPv4: 203.0.113.20")).to_be_visible()
        self.shot("rfc2136-list")
        self.page.get_by_role("button", name="Edit client fw.example.org", exact=True).click()
        expect(self.page.get_by_role("dialog").get_by_label("Key", exact=True)).to_have_value("")
        self.shot("rfc2136-editor")
        self.page.get_by_role("dialog").get_by_role("button", name="Cancel", exact=True).click()
        self.page.get_by_role("link", name="Check IP Services").click()
        expect(self.page.get_by_role("cell", name="Default", exact=True)).to_be_visible()
        expect(self.page.get_by_role("button", name="Delete service Default", exact=True)).to_have_count(0)
        self.shot("check-ip")

    def test_dns_forwarder(self):
        self.sign_in("/services/dns-forwarder")
        expect(self.page.get_by_role("button", name="Apply Changes", exact=True)).to_be_visible()
        expect(self.page.get_by_label("Enable DNS forwarder", exact=True)).to_be_checked()
        self.shot("forwarder-general")
        self.page.get_by_label("Listen Port", exact=True).fill("5353")
        self.page.get_by_role("button", name="Save", exact=True).click()
        ui_helpers.until(self.page, lambda: self.sent("saveForwarderSettings"))
        body = self.sent("saveForwarderSettings")[-1]
        self.assertEqual((body["port"], body["interface"], body["domain_needed"]), ("5353", ["lan"], True))

        self.page.get_by_role("link", name="Host Overrides").click()
        expect(self.page.get_by_text("Aliases: files.home.arpa")).to_be_visible()
        self.shot("forwarder-hosts")
        self.page.get_by_role("button", name="Add host override", exact=True).click()
        dialog = self.page.get_by_role("dialog")
        dialog.get_by_label("Host", exact=True).fill("web")
        dialog.get_by_label("Domain", exact=True).fill("home.arpa")
        dialog.get_by_label("IP Address", exact=True).fill("192.168.1.30")
        dialog.get_by_role("button", name="Add item", exact=True).click()
        dialog.get_by_label("Host name", exact=False).last.fill("www")
        self.shot("forwarder-host-editor")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.get_by_role("dialog")).to_have_count(0)
        self.assertEqual(self.sent("saveForwarderHost")[-1]["aliases"], [{"host": "www", "domain": "", "description": ""}])
        self.page.get_by_role("link", name="Domain Overrides").click()
        expect(self.page.get_by_role("cell", name="10.9.9.9@192.168.1.1", exact=True)).to_be_visible()
        self.shot("forwarder-domains")

    def test_wake_on_lan(self):
        self.sign_in("/services/wake-on-lan")
        expect(self.page.get_by_role("cell", name="Office PC", exact=True)).to_be_visible()
        expect(self.page.get_by_text("(no description)")).to_be_visible()
        self.shot("wol-list")
        self.page.get_by_role("button", name="Wake Office PC", exact=True).click()
        ui_helpers.until(self.page, lambda: self.sent("wakeDevice"))
        self.assertEqual(self.sent("wakeDevice")[-1], {"interface": "lan", "mac": "00:11:22:33:44:55"})
        self.page.get_by_role("button", name="Add device", exact=True).click()
        dialog = self.page.get_by_role("dialog")
        dialog.get_by_label("MAC address", exact=True).fill("aa:bb:cc:dd:ee:ff")
        dialog.get_by_label("Description", exact=True).fill("Lab")
        self.shot("wol-editor")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.get_by_role("dialog")).to_have_count(0)
        body = self.sent("saveWakeDevice")[-1]
        self.assertEqual((body["mac"], body["descr"]), ("aa:bb:cc:dd:ee:ff", "Lab"))
        self.assertNotIn("index", body)

    def test_lease_shortcut_and_narrow_dark(self):
        self.page.set_viewport_size({"width": 360, "height": 800})
        self.page.emulate_media(color_scheme="dark")
        self.sign_in("/services/wake-on-lan")
        self.page.evaluate("() => { history.pushState({}, '', '/services/wake-on-lan?add=1&interface=opt1&mac=02%3A00%3A00%3A00%3A00%3A01&descr=printer'); dispatchEvent(new PopStateEvent('popstate')); }")
        dialog = self.page.get_by_role("dialog")
        expect(dialog.get_by_label("MAC address", exact=True)).to_have_value("02:00:00:00:00:01")
        expect(dialog.get_by_label("Description", exact=True)).to_have_value("printer")
        self.assertLessEqual(dialog.evaluate("node => node.scrollWidth - node.clientWidth"), 1)
        self.shot("mobile-wol-shortcut")
        dialog.get_by_role("button", name="Cancel", exact=True).click()
        self.assertLessEqual(self.overflows(), 0)
        for path, name in (("/services/dynamic-dns", "mobile-dyndns"), ("/services/dns-forwarder", "mobile-forwarder"),
                           ("/services/dynamic-dns/check-ip", "mobile-check-ip")):
            self.page.evaluate("path => { history.pushState({}, '', path); dispatchEvent(new PopStateEvent('popstate')); }", path)
            expect(self.page.locator("#content table, #content form[class], #content form").first).to_be_visible()
            self.assertLessEqual(self.overflows(), 0, path)
            self.shot(name)


if __name__ == "__main__":
    unittest.main()
