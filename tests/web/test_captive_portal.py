"""Services and Status > Captive Portal in Chromium against a fixture appliance (synthetic data, real PHP command
descriptors)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import os
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

EVIDENCE = Path(os.environ.get("FREESENSE_SHOTS") or Path(__file__).resolve().parents[5] / "test-lab/freesense20-captive-portal/web")
SERVICE = "/services/captive-portal"
STATUS = "/status/captive-portal"
TABS = [("services-captive-portal-" + slug, SERVICE + "/" + slug, title, "/assets/services/captive-portal-" + slug + ".js") for slug, title in (
    ("configuration", "Configuration"), ("macs", "MACs"), ("allowed-ips", "Allowed IP Addresses"), ("allowed-hostnames", "Allowed Hostnames"),
    ("vouchers", "Vouchers"), ("high-availability", "High Availability"), ("files", "File Manager"))]
STATUSES = [("status-captive-portal" + (("-" + slug) if slug else ""), STATUS + (("/" + slug) if slug else ""), title,
             "/assets/status/captive-portal" + (("-" + slug) if slug else "") + ".js") for slug, title in (
    ("", "Active Users"), ("vouchers", "Active Vouchers"), ("voucher-rolls", "Voucher Rolls"), ("test", "Test Vouchers"), ("expire", "Expire Vouchers"))]
PAGES = [("services-captive-portal", SERVICE, "Captive Portal", "/assets/services/captive-portal.js")] + TABS + STATUSES

VALUES = {"enable": True, "descr": "Guest network", "interface": ["opt1"], "maxprocperip": "", "idletimeout": "30", "timeout": "480",
          "trafficquota": "", "noconcurrentlogins": "last", "logoutwin_enable": True, "preservedb": False, "preauthurl": "", "redirurl": "",
          "blockedmacsurl": "", "nomacfilter": False, "passthrumacadd": False, "freelogins_count": "", "freelogins_resettimeout": "",
          "freelogins_updatetimeouts": False, "peruserbw": True, "bwdefaultdn": "5000", "bwdefaultup": "1000", "auth_method": "authserver",
          "auth_server": ["Local Auth - Local Database"], "auth_server2": [], "radiusnasid": "", "reauthenticate": False, "localauth_priv": True,
          "radmac_secret_set": False, "radmac_fallback": False, "radiussession_timeout": False, "radiustraffic_quota": False,
          "radiusperuserbw": False, "radmac_format": "default", "radacct_enable": False, "radacct_server": "", "reauthenticateacct": "none",
          "reverseacct": False, "includeidletime": False, "httpslogin": False, "httpsname": "", "certref": "", "nohttpsforwards": False,
          "customhtml": False, "customlogo": False, "custombg": False, "termsconditions": "Be kind to the network.", "maxproc": ""}
NOW = 1795946400


class Fixture(AdvancedFixture):
    def do_GET(self):
        url = urlsplit(self.path)
        if url.query and url.path in self.server.pages:
            self.path = url.path
        super().do_GET()

    def zone(self, extra):
        return {"zone": "lobby", "descr": "Guest network", "revision": self.revision} | extra

    def read(self, path):
        url = urlsplit(path)
        route = url.path.removeprefix("/api/v1")
        zone = parse_qs(url.query).get("zone", ["lobby"])[0]
        chooser = {"zones": {"lobby": "Guest network", "meeting": ""}, "zone": zone, "enabled": True}
        if route == SERVICE:
            return {"revision": self.revision, "rows": [
                {"zone": "lobby", "descr": "Guest network", "enabled": True, "interfaces": ["Guests"], "users": 3},
                {"zone": "meeting", "descr": "Meeting rooms with a long description that has to wrap in the table", "enabled": False,
                 "interfaces": ["Meeting", "Lobby annex"], "users": 0}]}
        if route == SERVICE + "/configuration":
            return self.zone({"values": VALUES, "interfaces": {"opt1": {"name": "Guests", "device": "em2"}, "lan": {"name": "LAN", "device": "em0"}},
                              "servers": ["radius - office-radius", "ldap - directory", "Local Auth - Local Database"],
                              "certificates": [{"refid": "abc123", "descr": "portal.example.net", "kind": "cert"}], "images": {"logo": "captiveportal-logo.png"},
                              "pages": {"html": True}, "containsPhp": True})
        if route == SERVICE + "/macs":
            return self.zone({"rows": [{"action": "pass", "mac": "02:00:00:aa:bb:01", "descr": "Front desk printer", "bw_up": "500", "bw_down": "2000"},
                                       {"action": "block", "mac": "02:00:00:aa:bb:02", "descr": ""}]})
        if route == SERVICE + "/allowed-ips":
            return self.zone({"rows": [{"ip": "198.51.100.10", "sn": "32", "dir": "to", "descr": "Update server"}]})
        if route == SERVICE + "/allowed-hostnames":
            return self.zone({"rows": []})
        if route == SERVICE + "/vouchers":
            return self.zone({"settings": {"enable": True, "charset": "2345678abcdefhijkmnpqrstuvwxyz", "rollbits": "16", "ticketbits": "10",
                                           "checksumbits": "5", "descrmsgnoaccess": "Voucher invalid", "descrmsgexpired": "Voucher expired",
                                           "magic": "123456", "publickey": "-----BEGIN PUBLIC KEY-----\nMCQwDQ==\n-----END PUBLIC KEY-----", "privatekey_set": True},
                              "rolls": [{"number": 1, "minutes": 60, "count": 50, "descr": "Hotel guests"},
                                        {"number": 2, "minutes": 1440, "count": 10, "descr": ""}]})
        if route == SERVICE + "/high-availability":
            return self.zone({"values": {"enablebackwardsync": True, "backwardsyncip": "192.168.1.2", "backwardsyncuser": "admin"}, "passwordSet": True})
        if route == SERVICE + "/files":
            return self.zone({"rows": [{"name": "captiveportal-terms.html", "size": 2048, "managed": True}], "remaining": 1046528, "total": 1048576})
        if route == STATUS:
            rows = [{"session": f"{n:016x}", "ip": f"10.9.0.{20 + n}", "mac": f"02:00:00:00:00:{n:02x}", "user": name, "method": "Local Auth",
                     "start": NOW - 600 * n, "ends": NOW + 3600 * n, "activity": NOW - 30, "bytes": 123456 * n} for n, name in enumerate(["alice", "bob", "carol"], 1)]
            return chooser | {"rows": rows, "showMac": True, "method": "authserver", "idletimeout": "30", "timeout": "480",
                              "vouchers": {"active": 2, "used": 5, "rolls": 2, "tickets": 60}}
        if route == STATUS + "/vouchers":
            return chooser | {"rows": [{"voucher": "x7Kd93hQ", "roll": 1, "activated": NOW - 600, "expires": NOW + 3000}]}
        if route == STATUS + "/voucher-rolls":
            return chooser | {"rows": [{"number": 1, "minutes": 60, "count": 50, "descr": "Hotel guests", "used": 5, "active": 2, "ready": 43}]}
        if route in (STATUS + "/test", STATUS + "/expire"):
            return chooser
        return None

    def write(self, command, path, body):
        if command == "testVouchers":
            self.ok({"message": "Voucher test finished.", "granted": True, "lines": ["x7Kd93hQ (1/3) good for 60 Minutes", "Access granted for 60 Minutes in total."]})
            return
        self.ok({"message": "Saved.", "zone": body.get("zone", "lobby")})


class CaptivePortalBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\CaptivePortal\\" + name for name in ("ZonesForm", "ConfigurationForm", "MacForm", "AllowedIpForm", "AllowedHostnameForm", "VoucherForm", "HaForm",
                                                                    "FilesForm", "StatusForm", "VoucherTestForm", "VoucherExpireForm")]
    pages = {page[1] for page in PAGES}
    commands = {"/api/v1" + SERVICE: "createCaptivePortalZone", "/api/v1" + SERVICE + "/remove": "removeCaptivePortalZone",
                "/api/v1" + SERVICE + "/configuration": "saveCaptivePortal", "/api/v1" + SERVICE + "/macs": "createCaptivePortalMac",
                "/api/v1" + SERVICE + "/macs/remove": "removeCaptivePortalMac", "/api/v1" + SERVICE + "/vouchers/rolls": "createVoucherRoll",
                "/api/v1" + SERVICE + "/high-availability": "saveCaptivePortalHa", "/api/v1" + STATUS + "/disconnect": "disconnectCaptivePortalSession",
                "/api/v1" + STATUS + "/test": "testVouchers"}
    permissions = {}
    name = "captive-portal"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.server.session_extra = {"pages": [{"id": i, "path": p, "title": t, "module": m, "subPaths": [], "menuSection": "Status" if p.startswith(STATUS) else "Services",
                                               "menuParent": None if p == SERVICE else "Captive Portal",
                                               "tabGroup": "status-captiveportal" if p.startswith(STATUS) else None if p == SERVICE else "services-captiveportal",
                                               "allowed": {"read": True, "edit": True}} for i, p, t, m in PAGES]}
        EVIDENCE.mkdir(parents=True, exist_ok=True)

    def setUp(self):
        self.server.state = {"counter": 1}
        super().setUp()
        self.page.on("dialog", lambda dialog: dialog.accept())

    def open(self, path, heading):
        self.sign_in(path)
        expect(self.page.get_by_role("heading", name=heading, exact=True).first).to_be_visible()
        expect(self.page.get_by_role("button", name="Try again")).to_have_count(0)

    def shots(self, name):
        self.page.screenshot(path=EVIDENCE / f"{name}-1280.png", full_page=True)
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.page.screenshot(path=EVIDENCE / f"{name}-390.png", full_page=True)
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth"), 0, name)
        self.page.set_viewport_size({"width": 1280, "height": 1000})

    def test_zones_list_and_add(self):
        self.open(SERVICE, "Captive Portal")
        expect(self.page.locator("tbody tr")).to_have_count(2)
        self.shots("zones")
        self.page.get_by_role("button", name="Add zone").click()
        dialog = self.page.locator("dialog[open]")
        dialog.get_by_label("Zone name").fill("cafe")
        dialog.get_by_label("Zone description").fill("Cafe")
        self.page.screenshot(path=EVIDENCE / "zones-add.png")
        dialog.get_by_role("button", name="Save & Continue").click()
        expect(self.page).to_have_url(self.url + SERVICE + "/configuration?zone=cafe")
        self.assertEqual(self.server.puts[-1]["body"]["zone"], "cafe")

    def test_configuration_saves_the_whole_form(self):
        self.open(SERVICE + "/configuration?zone=lobby", "Captive Portal: lobby")
        self.assertTrue(self.page.locator("[data-page-tabs] a", has_text="MACs").get_attribute("href").endswith("/macs?zone=lobby"))
        self.shots("configuration-closed")
        self.page.get_by_role("button", name="Expand all").click()
        self.shots("configuration-open")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_have_text("Saved.")
        body = self.server.puts[-1]["body"]
        self.assertEqual((body["zone"], body["interface"], body["auth_server"], body["noconcurrentlogins"], body["bwdefaultdn"]),
                         ("lobby", ["opt1"], ["Local Auth - Local Database"], "last", "5000"))

    def test_macs_add_and_delete(self):
        self.open(SERVICE + "/macs?zone=lobby", "Captive Portal: lobby")
        expect(self.page.locator("tbody tr")).to_have_count(2)
        self.shots("macs")
        self.page.get_by_role("button", name="Add", exact=True).click()
        dialog = self.page.locator("dialog[open]")
        dialog.get_by_label("MAC Address").fill("02:00:00:aa:bb:03")
        self.page.screenshot(path=EVIDENCE / "macs-dialog.png")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_have_text("Saved.")
        self.assertEqual(self.server.puts[-1]["body"]["mac"], "02:00:00:aa:bb:03")
        self.page.get_by_role("button", name="Delete 02:00:00:aa:bb:02").click()
        expect(self.page.locator("#feedback")).to_have_text("Saved.")
        self.assertEqual(self.server.puts[-1]["body"]["index"], 1)

    def test_other_tabs(self):
        self.open(SERVICE + "/vouchers?zone=lobby", "Captive Portal: lobby")
        expect(self.page.locator("tbody tr")).to_have_count(2)
        self.shots("vouchers")
        self.page.get_by_role("button", name="Voucher settings").click()
        self.page.screenshot(path=EVIDENCE / "vouchers-settings.png")
        self.page.keyboard.press("Escape")
        for slug in ("allowed-ips", "allowed-hostnames", "files", "high-availability"):
            self.page.locator(f"[data-page-tabs] a[href*='{slug}']").click()
            expect(self.page.locator("#content[data-loading]")).to_have_count(0)
            expect(self.page.get_by_role("button", name="Try again")).to_have_count(0)
            self.shots(slug)

    def test_status_pages(self):
        self.open(STATUS, "Captive Portal")
        expect(self.page.locator("tbody tr")).to_have_count(3)
        self.shots("status")
        self.page.get_by_role("button", name="Disconnect bob 10.9.0.22").click()
        expect(self.page.locator("#feedback")).to_have_text("Saved.")
        self.assertEqual(self.server.puts[-1]["body"], {"zone": "lobby", "session": "0000000000000002"})
        for slug in ("vouchers", "voucher-rolls", "expire", "test"):
            self.page.locator(f"[data-page-tabs] a[href^='{STATUS}/{slug}']").first.click()
            expect(self.page.locator("#content[data-loading]")).to_have_count(0)
            expect(self.page.get_by_role("button", name="Try again")).to_have_count(0)
            self.shots("status-" + slug)
        self.page.get_by_label("Voucher codes").fill("x7Kd93hQ")
        self.page.get_by_role("button", name="Test", exact=True).click()
        expect(self.page.locator("#content")).to_contain_text("Access granted for 60 Minutes")
        self.shots("status-test-result")


if __name__ == "__main__":
    unittest.main()
