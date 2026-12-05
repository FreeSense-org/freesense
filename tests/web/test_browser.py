"""Run with Python Playwright and its installed Chromium browser. All HTTP data is synthetic."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from email.parser import BytesParser
from email.policy import default
from pathlib import Path
from threading import Thread
import unittest
from unittest.mock import patch

from playwright.sync_api import expect, sync_playwright
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)
from ui_helpers import renders_again, sends
from menu_fixture import with_menu

SRC = Path(__file__).resolve().parents[2] / "src/usr/local"
# Serve every shipped script and style so a new module import cannot leave the fixture stale.
ASSET_ROOT = SRC / "www/assets"
ASSETS = {"/assets/" + path.relative_to(ASSET_ROOT).as_posix(): (("image/svg+xml" if path.suffix == ".svg" else ("text/css" if path.suffix == ".css" else "text/javascript") + "; charset=utf-8"), path)
          for path in sorted(ASSET_ROOT.rglob("*")) if path.suffix in {".js", ".css", ".svg"}}
NIC = {"name": "lan", "description": "Lab <LAN>", "device": "em0", "enabled": True, "link": {"state": "up"},
       "ipv4": [{"address": "192.0.2.1", "prefix": 24}], "ipv6": [], "mtu": 1500}
RULE = {"id": "b"*32, "action": "pass", "source": "192.0.2.0/24", "destination": "any", "enabled": True}
REV = "a"*64
DNS_ENDPOINT = "/api/v1/services/dns/forwarders"
DNS_FORM = {"path": DNS_ENDPOINT, "method": "PUT", "encoding": "json", "fields": {
    "revision": {"type": "revision", "required": True},
    "forwarders": {"type": "list", "required": True, "minItems": 0, "maxItems": 4, "unique": True,
                   "label": "Upstream DNS addresses", "items": {"type": "string", "maxBytes": 45, "format": "dnsUpstream"}}}}
ITEM = {k: {"type": t, "required": required} for k, t, required in [
    ("id", "id", False), ("enabled", "boolean", True), ("source", "ipMatch", True), ("destination", "ipMatch", True)]}
ITEM["family"] = {"type": "enum", "choices": ["inet", "inet6"], "required": False}
ITEM["traffic"] = {"type": "enum", "choices": ["transit", "local-in", "local-out", "broadcast-in", "broadcast-out"], "required": False}
ITEM["interface"] = {"type": "assignedRole", "required": False}
ITEM.update({"action": {"type": "enum", "required": True, "choices": ["pass", "block"]},
             "protocol": {"type": "enum", "required": False, "choices": ["any", "tcp", "udp", "tcp/udp"]}})
for side in ["source", "destination"]:
    for suffix in ["_port", "_port_end"]:
        ITEM[side+suffix] = {"type": "integer", "min": 1, "max": 65535, "required": False}
FIELD = {"required": True, "maxBytes": 65536, "maxItems": 128, "itemFields": ITEM, "ingressRoles": ["lan"],
         "ingressPassRoles": {"inet": ["lan"], "inet6": ["lan"]}}
REVISION = {"type": "revision", "required": True}
OPS = {
    "saveRules": {"method": "PUT", "path": "/api/v1/firewall/rules", "encoding": "json",
                  "fields": {"revision": REVISION, "rules": {"type": "rules", **FIELD}}},
    "natMode": {"method": "PUT", "path": "/api/v1/firewall/nat/outbound-mode", "encoding": "json",
                "fields": {"revision": REVISION, "mode": {"type": "enum", "label": "NAT mode", "required": True, "choices": ["disabled", "automatic"]}}},
    "applyFirewallRules": {"method": "PUT", "path": "/api/v1/apply/firewall", "encoding": "json",
                           "fields": {"action": {"type": "enum", "required": True, "choices": ["status", "apply"]}, "sha": {"type": "string", "required": False, "maxBytes": 64}}},
    "importRules": {"method": "PUT", "path": "/api/v1/firewall/rules/import", "encoding": "multipart",
                    "fields": {"revision": REVISION, "file": {"type": "file", "label": "JSON rules file", **FIELD}}},
    "package.tftp.remove": {"method": "PUT", "path": "/api/v1/packages/tftp/file", "encoding": "json",
                            "label": "Remove file", "confirmation": "Remove this test file?",
                            "fields": {"revision": REVISION, "filename": {"type": "string", "maxBytes": 128, "format": "filename",
                                                                       "label": "Filename", "required": True}}},
    "package.tftp.upload": {"method": "PUT", "path": "/api/v1/packages/tftp/files/upload", "encoding": "multipart",
                            "label": "Upload file", "fields": {"revision": REVISION, "file": {"type": "file",
                            "label": "Files", "required": True, "multiple": True, "minFiles": 1, "maxFiles": 8,
                            "maxBytes": 67108864, "maxTotalBytes": 67108864, "format": "filename", "maxNameBytes": 128,
                            "allowEmpty": True, "uniqueNames": True}}}
}
LIST_FIELDS = {"revision": REVISION, "active": {"type": "boolean", "required": True, "label": "Active"},
               "count": {"type": "integer", "required": True, "min": 0, "max": 10, "label": "Count"},
               "description": {"type": "string", "required": True, "minBytes": 0, "maxBytes": 6, "minChars": 0, "maxChars": 2, "label": "Text"},
               "tags": {"type": "list", "required": True, "minItems": 0, "maxItems": 3, "unique": True,
                        "items": {"type": "enum", "choices": ["red", "blue"]}, "label": "Tags"},
               "memo": {"type": "string", "required": False, "maxBytes": 4, "label": "Memo"}}
LISTS = {"package.tftp." + fmt: {"method": "PUT", "path": "/api/v1/packages/tftp/" + fmt,
         "encoding": fmt, "label": "Submit " + fmt, "fields": LIST_FIELDS} for fmt in ["json", "multipart"]}
LISTS["package.tftp.bundle"] = {"method": "PUT", "path": "/api/v1/packages/tftp/bundle", "encoding": "multipart",
    "maxUploadBytes": 6, "label": "Send bundle", "fields": {
        "primary": {"type": "file", "label": "Main file", "required": True, "maxNameBytes": 6, "maxBytes": 5},
        "extras": {"type": "file", "label": "Attachments", "required": True, "multiple": True,
                   "maxFiles": 2, "maxBytes": 4}}}
LISTS["package.tftp.network"] = {"method": "PUT", "path": "/api/v1/packages/tftp/network", "encoding": "json",
    "label": "Save network", "fields": {
        "mode": {"type": "enum", "label": "Mode", "required": True, "choices": ["auto", "static"]},
        "local": {"type": "string", "label": "Address and prefix", "required": True, "format": "ipv4Cidr", "maxBytes": 18},
        "gateway": {"type": "string", "label": "Gateway", "required": False, "format": "ipv4", "maxBytes": 15},
        "first": {"type": "integer", "label": "First", "required": True, "min": 0, "max": 10},
        "last": {"type": "integer", "label": "Last", "required": True, "min": 0, "max": 10}},
    "checks": [{"kind": "requiredWhen", "field": "gateway", "other": "mode", "equals": "static"},
               {"kind": "ordered", "field": "last", "other": "first"},
               {"kind": "ipv4GatewayFor", "field": "gateway", "other": "local"}]}


class FixtureHttp(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body, mime="application/json"):
        data = json.dumps(body).encode() if mime == "application/json" else body
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; "
                         f"connect-src 'self' ws://127.0.0.1:{self.server.server_port}; img-src 'self'; font-src 'self'; frame-ancestors 'none'; "
                         "form-action 'none'; base-uri 'none'")  # the production policy (ManagementResponse::send)
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass  # Navigating away aborts in-flight data requests.

    def do_GET(self):
        if self.path in ["/", "/overview", "/interfaces", "/firewall", "/services/dns", "/services/dhcp/lan", "/packages", "/packages/tftp"]:
            self.server.document_count += 1
            self.reply(200, (SRC / "FreeSense/web/shell.html").read_bytes(), "text/html")
            return
        if self.path in ASSETS:
            mime, path = ASSETS[self.path]
            self.reply(200, path.read_bytes(), mime)
            return
        key = self.headers.get("Authorization", "")
        resolver = key in {"Bearer resolver-read", "Bearer resolver-write"}
        dhcp = key == "Bearer dhcp-read"
        if self.server.revoked or (not resolver and not dhcp and key not in {"Bearer fixture-key", "Bearer firewall-only"}):
            self.reply(401, {"error": {"code": "unauthorized", "fields": {"token": "Fixture credential rejected."}}})
        elif self.path == "/api/v1/session":
            self.reply(200, with_menu({"data": {"authenticated": True, "csrf": "fixture-form-token", "liveStatistics": self.server.live,
                                      "permissions": {"interfaces": key == "Bearer fixture-key", "firewall": self.server.live and not resolver and not dhcp,
                                                      "resolver": resolver, "dhcp": dhcp,
                                                      "nat": self.server.writable, "packages": self.server.writable}}}))
        elif self.path == "/api/v1/status/nics":
            self.reply(200, {"data": [NIC]})
        elif self.path == "/api/v1/firewall/rules":
            status = {"dhcp_return": self.server.dhcp_return} if self.server.dhcp_return else {}
            self.reply(200, {"data": {"revision": REV, "outbound_nat": None, "rules": self.server.rules, **status}})
        elif self.path == "/api/v1/firewall/nat/outbound-mode":
            self.reply(200, {"data": {"revision": REV, "mode": self.server.nat}})
        elif self.path == "/api/v1/forms":
            operations = (OPS | (LISTS if self.server.lists else {})) if self.server.writable else {}
            if resolver:
                operations = {"saveDnsForwarders": DNS_FORM} if key == "Bearer resolver-write" else {}
            self.reply(200, {"data": {"operations": operations}})
        elif self.path == "/api/v1/services/dhcp/lan":
            self.server.dhcp_reads += 1
            if dhcp:
                self.reply(200, {"data": self.server.dhcp})
            else:
                self.reply(403, {"error": {"message": "DHCP permission required."}})
        elif self.path == DNS_ENDPOINT:
            self.server.resolver_reads += 1
            if resolver:
                self.reply(200, {"data": {"enabled": self.server.resolver_enabled, "revision": REV, "forwarders": self.server.forwarders}})
            else:
                self.reply(403, {"error": {"message": "DNS permission required."}})
        elif self.path == "/api/v1/packages":
            self.reply(200, {"data": [{"id": "tftp", "title": "TFTP files"}]})
        elif self.path == "/api/v1/packages/tftp":
            self.reply(200, {"data": {"id": "tftp", "title": "TFTP files",
                                      "operations": ["package.tftp.remove", "package.tftp.upload", *(LISTS if self.server.lists else {})],
                                      "values": {"revision": REV, "count": 0, "active": False, "files": ["<readme>.txt", "boot.txt"]}}})
        else:
            self.reply(404, {"error": {"code": "not_found"}})

    def do_POST(self):
        self.server.posts.append((self.path, self.headers.get("Origin"), self.headers.get("Authorization"),
                                  self.headers.get("X-CSRF-Token"), self.headers.get("X-FreeSense-Command"), self.headers.get_content_type(),
                                  self.rfile.read(int(self.headers.get("Content-Length", 0)))))
        if self.path != "/api/v1/status/live-ticket":
            self.reply(404, {})
            return
        self.reply(200, {"data": {"url": f"ws://127.0.0.1:{self.server.server_port}/ws/v1/status",
                                  "path": "/ws/v1/status", "protocol": "freesense.stats.v1",
                                  "ticket": "synthetic-fixture-ticket-" + str(len(self.server.posts))}})

    def do_PUT(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        operation = self.headers.get("X-FreeSense-Command")
        if self.headers.get_content_type() == "multipart/form-data":
            msg = BytesParser(policy=default).parsebytes(b"Content-Type: "+self.headers["Content-Type"].encode()+b"\r\n\r\n"+body)
            values = {}
            for part in msg.iter_parts():
                key = part.get_param("name", header="content-disposition")
                if key.endswith("[]"):
                    payload = part.get_payload(decode=True)
                    values.setdefault(key, []).append((part.get_filename(), payload) if part.get_filename() else payload)
                else:
                    values[key] = part.get_payload(decode=True)
        else:
            values = json.loads(body)
        if operation == "applyFirewallRules":
            if values["action"] == "apply":
                self.server.applies.append(values)
                self.server.pending = False
                self.reply(200, {"data": {"message": "The changes have been applied successfully.", "changed": False, "sha": REV, "error": None}})
            else:
                self.reply(200, {"data": {"changed": self.server.pending, "sha": REV, "error": None}})
            return
        self.server.puts.append((operation, self.path, self.headers.get("Origin"), self.headers.get("X-CSRF-Token"), values))
        if self.server.field_error:
            self.reply(422, {"error": {"message": "Invalid command.", "fields": {self.server.field_error: "Fixture field error."}}})
        else:
            if operation == "saveRules": self.server.rules = values["rules"]
            if operation == "natMode": self.server.nat = values["mode"]
            if operation == "saveDnsForwarders":
                if self.headers.get("Authorization") != "Bearer resolver-write":
                    self.reply(403, {"error": {"message": "DNS write permission required."}})
                    return
                self.server.forwarders = values["forwarders"]
            self.reply(200, {"data": {"revision": REV}})


class WebShellTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHttp)
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"
        cls.thread = Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.engine = sync_playwright().start()
        channel = os.environ.get("FREESENSE_BROWSER_CHANNEL", "chrome" if os.name == "nt" else None)
        cls.browser = cls.engine.chromium.launch(channel=channel)

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.engine.stop()
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def setUp(self):
        self.server.document_count = 0
        self.server.revoked = False
        self.server.posts = []
        self.server.puts = []
        self.server.writable = False
        self.server.live = True
        self.server.field_error = None
        self.server.applies = []
        self.server.pending = False
        self.server.lists = False
        self.server.rules = [RULE]
        self.server.dhcp_return = None
        self.server.nat = "disabled"
        self.server.resolver_enabled = True
        self.server.resolver_reads = 0
        self.server.forwarders = ["192.0.2.53", "198.51.100.53"]
        self.server.dhcp_reads = 0
        self.server.dhcp = {"revision": REV, "interface": "lan", "label": "LAN", "offered": True, "interfaces": [], "mappingCount": 0, "checks": [],
                            "enabled": False, "cidr": None, "device": None, "from": None, "to": None,
                            "routerMode": "auto", "gateway": None, "dns": [], "defaultLease": 7200, "maxLease": 86400}
        self.page = self.browser.new_page()
        self.page.set_default_timeout(6000)
        self.sockets = []
        self.page.route_web_socket("**/ws/v1/status", lambda connection: self.sockets.append(connection))
        self.errors = []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))

    def tearDown(self):
        self.page.close()
        self.assertEqual(self.errors, [])

    def login(self, key):
        self.page.get_by_label("API key", exact=True).fill(key)
        self.page.get_by_role("button", name="Sign in").click()

    def open_link(self, group, name):
        """Open a top-menu group and follow one of its links."""
        self.page.locator(f'.shell-group > summary[title="{group}"]').click()
        self.page.get_by_role("link", name=name, exact=True).click()

    def current_link(self):
        """The menu link marking the current page, even while its group is closed."""
        return self.page.locator('.appliance-menu a[aria-current="page"]')

    def wait_for_socket(self, count):
        for _ in range(100):
            if len(self.sockets) == count:
                return
            self.page.wait_for_timeout(50)
        self.fail(f"Expected {count} live statistics connections")

    def test_partial_navigation_validation_and_revocation(self):
        self.page.goto(self.url + "/interfaces")
        self.login("wrong-key")
        expect(self.page.locator("#api-key")).to_have_attribute("aria-invalid", "true")
        expect(self.page.get_by_text("Fixture credential rejected.")).to_be_visible()
        self.login("fixture-key")
        expect(self.page.get_by_role("heading", name="Interfaces", exact=True)).to_be_visible()
        expect(self.page.get_by_text("Lab <LAN>", exact=True)).to_be_visible()
        self.assertEqual(self.page.locator("table script").count(), 0)
        self.open_link("Firewall", "Rules")
        expect(self.page.get_by_text("192.0.2.0/24", exact=True)).to_be_visible()
        expect(self.page.locator("#content").get_by_text("Outbound NAT", exact=True)).to_have_count(0)
        self.page.go_back()
        expect(self.page.get_by_text("192.0.2.1/24", exact=True)).to_be_visible()
        self.assertEqual(self.server.document_count, 1)
        self.server.revoked = True
        self.page.get_by_role("button", name="Refresh").click()
        expect(self.page.get_by_role("heading", name="Appliance sign-in")).to_be_visible()
        expect(self.page.get_by_text("Lab <LAN>", exact=True)).to_have_count(0)
        self.assertEqual(self.page.evaluate("[localStorage.length, sessionStorage.length]"), [0, 0])

    def test_paired_snapshot_refresh_without_socket(self):
        self.server.live = False
        requests = []
        self.page.on("request", lambda request: requests.append((request.method, request.url)))
        self.page.goto(self.url + "/overview")
        self.login("fixture-key")
        expect(self.page.get_by_text("Lab <LAN>", exact=True)).to_be_visible()
        expect(self.page.get_by_role("link", name="Rules", exact=True)).to_have_count(0)
        expect(self.page.locator("#live")).to_be_hidden()
        with self.page.expect_response(lambda response: response.url.endswith("/api/v1/status/nics")):
            self.page.get_by_role("button", name="Refresh").click()
        self.open_link("Interfaces", "Assignments")
        expect(self.page.get_by_text("192.0.2.1/24", exact=True)).to_be_visible()
        self.assertEqual(self.server.document_count, 1)
        self.assertFalse(any(method != "GET" or url.endswith("/live-ticket") for method, url in requests))
        self.assertEqual(self.sockets, [])

    def test_paired_ticket_exact_https_authority(self):
        origin = "https://192.0.2.1:8443"
        endpoint = [""]
        def serve(route):
            path = route.request.url.removeprefix(origin)
            if path == "/overview":
                route.fulfill(content_type="text/html", body=(SRC / "FreeSense/web/shell.html").read_bytes())
            elif path in ASSETS:
                kind, file = ASSETS[path]
                route.fulfill(content_type=kind, body=file.read_bytes())
            elif path == "/api/v1/session":
                route.fulfill(json=with_menu({"data": {"authenticated": True, "permissions": {"interfaces": True, "firewall": False},
                                            "liveStatistics": True}}))
            elif path == "/api/v1/status/nics":
                route.fulfill(json={"data": [NIC]})
            elif path == "/api/v1/status/live-ticket":
                route.fulfill(json={"data": {"url": endpoint[0], "path": "/ws/v1/status", "protocol": "freesense.stats.v1",
                                            "ticket": "a" * 43}})
            else:
                route.abort()
        self.page.route(origin + "/**", serve)
        self.page.goto(origin + "/overview")
        for index, url in enumerate(["wss://192.0.2.1:8444/ws/v1/status", "ws://192.0.2.1:8443/ws/v1/status",
                "wss://192.0.2.1.evil.invalid:8443/ws/v1/status", "wss://192.0.2.1:8443/ws/v1/status?",
                "wss://192.0.2.1:8443/ws/v1/status"]):
            endpoint[0] = url
            with self.page.expect_response(lambda response: response.url.endswith("/live-ticket")):
                if index == 0:
                    self.login("fixture-key")
                else:
                    self.page.get_by_role("button", name="Refresh").click()
            if index < 4:
                expect(self.page.locator("#stream-state")).to_have_text("Disconnected · retrying")
                self.assertEqual(self.sockets, [])
            else:
                self.wait_for_socket(1)
                self.assertEqual(self.sockets[0].url, url)

    def test_live_samples_resets_reconnect_and_logout(self):
        self.page.goto(self.url + "/overview")
        self.login("fixture-key")
        expect(self.page.get_by_text("Assigned interfaces", exact=True).first).to_be_visible()
        self.wait_for_socket(1)
        def sample(at, rx, tx):
            data = [{**NIC, "counters": {"in_bytes": rx, "out_bytes": tx}}]
            self.sockets[-1].send(json.dumps({"type": "interfaces", "at": at, "data": data}))
        sample(100, 2048, None)
        expect(self.page.locator("#measurements")).to_contain_text("2 KiB")
        expect(self.page.locator("#measurements")).to_contain_text("Unknown")
        sample(102, 4096, 64)
        expect(self.page.locator("#measurements")).to_contain_text("1 KiB/s")
        sample(104, 3, None)
        expect(self.page.locator("#measurements")).not_to_contain_text("/s")
        self.sockets[0].close(code=1000)
        expect(self.page.locator("#stream-state")).to_contain_text("Disconnected")
        self.wait_for_socket(2)
        sample(106, 8192, 99)
        expect(self.page.locator("#measurements")).not_to_contain_text("/s")
        self.assertEqual(self.server.posts, [("/api/v1/status/live-ticket", self.url, "Bearer fixture-key",
                                             "fixture-form-token", "liveTicket", "application/json", b"{}")] * 2)
        self.page.get_by_role("button", name="Sign out").click()
        expect(self.page.get_by_role("heading", name="Appliance sign-in")).to_be_visible()
        self.assertEqual(self.page.locator("#measurements").inner_text(), "")
        self.page.reload()
        expect(self.page.get_by_role("heading", name="Appliance sign-in")).to_be_visible()

    def test_firewall_only_and_narrow_view(self):
        self.page.set_viewport_size({"width": 360, "height": 760})
        self.page.goto(self.url + "/overview")
        self.login("firewall-only")
        self.page.get_by_text("Saved revision", exact=True).click()
        expect(self.page.get_by_text(REV, exact=True)).to_be_visible()
        expect(self.page.get_by_role("link", name="Assignments")).to_have_count(0)
        self.assertEqual(self.page.evaluate("document.documentElement.scrollWidth <= innerWidth"), True)
        self.assertEqual(self.server.posts, [])

    def test_wan_dhcp_return_status(self):
        self.page.goto(self.url + "/firewall")
        self.login("firewall-only")
        title = self.page.get_by_role("heading", name="WAN IPv4 return gateway", exact=True)
        expect(title).to_have_count(0)
        refresh = self.page.get_by_role("button", name="Refresh", exact=True)
        for phase, reason, value in [("open", "verified", "Open"), ("withdrawn", "lease_unavailable", "Withdrawn"),
                                     ("pending", "tuple_changed", "Pending"), ("unavailable", None, "Unavailable")]:
            live = phase in ("open", "pending")
            self.server.dhcp_return = {"source": "dhcp", "phase": phase, "gateway": "198.51.100.2" if live else None,
                                       "expires": 1800000001 if live else None, "reason": reason}
            refresh.click()
            panel = self.page.locator("section").filter(has=title).last
            expect(panel.get_by_text(value, exact=True)).to_be_visible()
            expect(panel.get_by_text("DHCP lease", exact=True)).to_be_visible()
            expect(panel.get_by_text("198.51.100.2", exact=True)).to_have_count(int(live))
            expect(panel.get_by_text("2027-01-15 08:00:01 UTC", exact=True)).to_have_count(int(live))
            if reason == "tuple_changed":
                expect(panel.get_by_text("Check and approve the new return path.", exact=False)).to_be_visible()
        self.assertEqual(self.server.puts, [])

    def test_apply_changes_after_saved_rules(self):
        self.server.writable = True
        self.server.pending = True
        self.page.goto(self.url + "/firewall")
        self.login("fixture-key")
        banner = self.page.locator(".fs-apply-changes")
        expect(banner).to_contain_text("The changes must be applied for them to take effect.")
        banner.get_by_role("button", name="Apply Changes").click()
        expect(banner).to_have_text("The changes have been applied successfully.")
        self.assertEqual(self.server.applies, [{"action": "apply", "sha": REV}])
        # The multi-column rule editor is not a settings grid; leave it before the page-grid sweep of ui_helpers.
        self.page.goto("about:blank")

    def test_rule_list_has_the_pinned_columns_and_row_actions(self):
        self.server.writable = True
        self.server.rules = [{**RULE, "description": "Web", "protocol": "tcp", "destination_port": 443},
                             {**RULE, "id": "b" * 32, "action": "block", "description": "Guests", "log": True}]
        self.page.goto(self.url + "/firewall")
        self.login("fixture-key")
        grid = self.page.locator("table[data-rule-list]")
        expect(grid.locator("tbody tr")).to_have_count(2)
        self.assertEqual([text.strip().lower() for text in grid.locator("thead th").all_text_contents()],
                         ["select", "state", "interface", "protocol", "source", "port", "destination", "port", "gateway", "description", "actions"])
        expect(self.page.locator("dialog[open]")).to_have_count(0)
        for name in ("Move rule 2 up", "Edit rule 2", "Copy rule 2", "Disable rule 2", "Delete rule 2"):
            expect(grid.get_by_role("button", name=name, exact=True)).to_be_enabled()
        expect(grid.get_by_role("button", name="Move rule 1 up", exact=True)).to_be_disabled()
        self.page.get_by_label("Search rules").fill("guests")
        expect(grid.locator("tbody tr")).to_have_count(1)
        self.assertIn("q=guests", self.page.url)
        self.page.get_by_label("Search rules").fill("")
        with renders_again(self.page), self.page.expect_response(lambda r: r.request.method == "PUT"):
            grid.get_by_role("button", name="Disable rule 1", exact=True).click()
        self.assertEqual([r["enabled"] for r in self.server.puts[-1][-1]["rules"]], [False, True])
        grid.get_by_role("checkbox", name="Select rule 2").check()
        self.page.once("dialog", lambda dialog: dialog.accept())
        with renders_again(self.page), self.page.expect_response(lambda r: r.request.method == "PUT"):
            self.page.get_by_role("button", name="Delete selected").click()
        self.assertEqual([r["description"] for r in self.server.puts[-1][-1]["rules"]], ["Web"])
        grid.get_by_role("button", name="Copy rule 1", exact=True).click()
        copy = self.page.locator("dialog[open]")
        expect(copy.get_by_role("group", name="Rule 2", exact=True).get_by_label("Source", exact=True)).to_have_value(RULE["source"])
        copy.get_by_role("button", name="Cancel").click()
        # Focus is back on the row button and its tooltip is open; leave it before the window shrinks.
        self.page.evaluate("document.activeElement.blur()")
        self.page.mouse.move(0, 0)
        expect(self.page.get_by_role("tooltip")).to_have_count(0)
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), 390)

    def test_json_rules_nat_and_real_file_upload(self):
        self.server.writable = True
        self.page.goto(self.url + "/firewall")
        self.login("fixture-key")
        self.page.get_by_role("button", name="Edit rule 1", exact=True).click()
        editor = self.page.locator("dialog[open] form")
        source = editor.get_by_label("Source", exact=True)
        source.fill("192.0.2.1/24")
        editor.get_by_role("button", name="Save rule").click()
        expect(editor.get_by_text("Rule 1 · Invalid source IPv4 host or network.")).to_be_visible()
        self.assertFalse(self.server.puts)
        source.fill("192.0.2.0/24")
        editor.evaluate("""form => { const x = document.createElement('input'); x.name = 'unexpected'; form.append(x); }""")
        editor.get_by_role("button", name="Save rule").click()
        expect(editor.get_by_text("Unexpected form field.")).to_be_visible()
        self.assertFalse(self.server.puts)
        editor.locator('[name="unexpected"]').evaluate("field => field.remove()")
        self.server.field_error = "rules"
        editor.get_by_role("button", name="Save rule").click()
        expect(editor.get_by_text("Fixture field error.")).to_be_visible()
        self.server.field_error = None
        editor.get_by_role("button", name="Cancel").click()
        self.page.get_by_role("button", name="Add rule", exact=True).click()
        added = editor.get_by_role("group", name="Rule 2", exact=True)
        added.get_by_role("combobox", name="Action", exact=True).select_option("block")
        added.get_by_label("Source", exact=True).fill("any")
        added.get_by_label("Destination", exact=True).fill("198.51.100.2")
        added.get_by_label("Enabled", exact=True).check()
        editor.get_by_role("button", name="Save rule").click()
        expect(self.page.get_by_text("Draft saved.")).to_be_visible()
        op, path, origin, csrf, values = self.server.puts[-1]
        self.assertEqual((op, path, origin, csrf), ("saveRules", "/api/v1/firewall/rules", self.url, "fixture-form-token"))
        self.assertEqual(values["revision"], REV)
        self.assertEqual([r["action"] for r in values["rules"]], ["pass", "block"])
        self.assertEqual(values["rules"][0]["id"], RULE["id"])
        # Ordering is a row action of the list.
        self.server.rules = values["rules"]
        with renders_again(self.page):
            self.page.get_by_role("button", name="Refresh").click()
        with renders_again(self.page), self.page.expect_response(lambda r: r.request.method == "PUT"):
            self.page.get_by_role("button", name="Move rule 2 up", exact=True).click()
        self.assertEqual([r["action"] for r in self.server.puts[-1][-1]["rules"]], ["block", "pass"])
        self.page.get_by_role("button", name="Outbound NAT mode", exact=True).click()
        self.page.get_by_role("combobox", name="NAT mode", exact=True).select_option("automatic")
        with renders_again(self.page), self.page.expect_response(
                lambda r: r.request.method == "PUT" and r.url.endswith("outbound-mode")):
            self.page.get_by_role("button", name="Save NAT mode").click()
        self.assertEqual(self.server.puts[-1][-1], {"mode": "automatic", "revision": REV})
        self.page.get_by_role("button", name="Import rules", exact=True).click()
        upload = self.page.get_by_label("JSON rules file")
        submit = self.page.get_by_role("button", name="Import JSON")
        upload.set_input_files({"name": "bad.json", "mimeType": "application/json", "buffer": b"{"})
        submit.click()
        expect(self.page.get_by_text("“bad.json” · Invalid JSON rules file.")).to_be_visible()
        before_upload = len(self.server.puts)
        upload.set_input_files({"name": "large.json", "mimeType": "application/json", "buffer": b" " * 65537})
        submit.click()
        expect(self.page.get_by_text("“large.json” · The file exceeds the size limit.")).to_be_visible()
        upload.evaluate("""input => {
            input.multiple = true; const transfer = new DataTransfer();
            transfer.items.add(new File(['[]'], 'one.json')); transfer.items.add(new File(['[]'], 'two.json'));
            input.files = transfer.files;
        }""")
        submit.click()
        expect(self.page.get_by_text("“two.json” exceeds the limit", exact=False)).to_be_visible()
        self.assertEqual(len(self.server.puts), before_upload)
        raw = json.dumps([RULE]).encode()
        upload.set_input_files({"name": "rules.json", "mimeType": "application/json", "buffer": raw})
        with self.page.expect_response(lambda r: r.request.method == "PUT" and r.url.endswith("/import")):
            submit.click()
        self.assertEqual(self.server.puts[-1], ("importRules", "/api/v1/firewall/rules/import", self.url,
                                               "fixture-form-token", {"revision": REV.encode(), "file": raw}))
        self.assertEqual(self.server.document_count, 1)

    def test_optional_package_and_confirmed_command(self):
        self.server.writable = True
        self.page.goto(self.url + "/packages")
        self.login("fixture-key")
        self.page.get_by_role("link", name="TFTP files").click()
        expect(self.page.get_by_text("<readme>.txt", exact=True).first).to_be_visible()
        self.page.get_by_label("Filename", exact=True).fill("boot.txt")
        button = self.page.get_by_role("button", name="Remove file", exact=True)
        self.page.once("dialog", lambda dialog: dialog.dismiss())
        button.click()
        self.assertFalse(self.server.puts)
        self.page.once("dialog", lambda dialog: dialog.accept())
        with renders_again(self.page), sends(self.page):
            button.click()
        self.assertEqual(self.server.puts[-1][-1], {"revision": REV, "filename": "boot.txt"})
        self.assertEqual(self.server.puts[-1][0], "package.tftp.remove")
        upload = self.page.locator("form").filter(has=self.page.get_by_role("button", name="Upload file"))
        pick = upload.get_by_label("Files", exact=True)
        data = b"\x00\xff\x81binary\r\n"
        pick.set_input_files([{"name": "new.bin", "mimeType": "application/octet-stream", "buffer": data},
                              {"name": "second.bin", "mimeType": "application/octet-stream", "buffer": b"\x81\xff"}])
        with renders_again(self.page), self.page.expect_response(lambda response: response.url.endswith("/files/upload")):
            upload.get_by_role("button", name="Upload file").click()
        self.assertEqual(self.server.puts[-1][-1]["file[]"], [("new.bin", data), ("second.bin", b"\x81\xff")])
        pick.set_input_files({"name": "boot.txt", "mimeType": "application/octet-stream", "buffer": b""})
        count = len(self.server.puts)
        self.page.once("dialog", lambda dialog: dialog.dismiss())
        upload.get_by_role("button", name="Upload file").click()
        self.assertEqual(len(self.server.puts), count)
        self.page.once("dialog", lambda dialog: dialog.accept())
        with self.page.expect_response(lambda response: response.url.endswith("/files/upload")):
            upload.get_by_role("button", name="Upload file").click()
        self.assertEqual(self.server.puts[-1][-1]["file[]"], [("boot.txt", b"")])
        self.assertEqual(self.server.document_count, 1)

    def test_no_javascript_and_unregistered_forms_are_inert(self):
        context = self.browser.new_context(java_script_enabled=False)
        try:
            page = context.new_page()
            response = page.goto(self.url + "/")
            self.assertIn("form-action 'none'", response.headers["content-security-policy"])
            expect(page.get_by_role("button", name="Sign in")).to_be_disabled()
            expect(page.locator("#api-key")).to_be_disabled()
            expect(page.get_by_text("Enable JavaScript", exact=False)).to_be_visible()
        finally:
            context.close()
        self.page.goto(self.url + "/")
        expect(self.page.get_by_role("button", name="Sign in")).to_be_enabled()
        prevented = self.page.evaluate("""() => {
            const f = document.createElement('form'); f.method = 'post'; f.action = '/native';
            document.body.append(f);
            const ev = new SubmitEvent('submit', {bubbles:true,cancelable:true});
            f.dispatchEvent(ev); f.submit(); return ev.defaultPrevented;
        }""")
        self.assertTrue(prevented)
        self.page.wait_for_timeout(200)
        self.assertEqual(self.server.posts, [])
        self.assertEqual(self.page.url, self.url + "/")
        # The native submit above is blocked by form-action 'none' on purpose: that one violation is the expected result.
        self.assertTrue(any("form-action" in text for text in self.page.csp_violations))
        self.page.csp_violations[:] = [text for text in self.page.csp_violations if "form-action" not in text]

    def test_descriptor_scalars_lists_unicode_length_and_transport(self):
        self.server.writable = self.server.lists = True
        self.page.goto(self.url + "/packages/tftp")
        self.login("fixture-key")
        def controls(encoding):
            submit = self.page.get_by_role("button", name="Submit "+encoding, exact=True)
            return self.page.locator("form").filter(has=submit), submit
        first, submit = controls("json")
        for invalid in ["abc", "\U0001f603\U0001f604"]:
            first.get_by_label("Text", exact=True).fill(invalid)
            submit.click()
            expect(first.get_by_text("Text does not meet the allowed byte or character length.")).to_be_visible()
        first.get_by_label("Text", exact=True).fill("é\U0001f342")
        for i in [1, 2]:
            first.get_by_role("button", name="Add item").click()
            first.get_by_role("combobox", name=f"Tags {i}").select_option("red")
        submit.click()
        expect(first.get_by_text("Choose distinct list items.")).to_be_visible()
        self.assertFalse(self.server.puts)
        first.get_by_role("combobox", name="Tags 2").select_option("blue")
        with self.page.expect_response(lambda r: r.request.method == "PUT"):
            submit.click()
        self.assertEqual(self.server.puts[-1][-1], {"revision": REV, "active": False, "count": 0,
                          "description": "é\U0001f342", "tags": ["red", "blue"]})
        second, submit = controls("multipart")
        with self.page.expect_response(lambda r: r.request.method == "PUT"):
            submit.click()
        self.assertEqual(self.server.puts[-1][-1], {"revision": REV.encode(), "active": b"false", "count": b"0",
                         "description": b"", "tags": b"[]"})
        second.get_by_role("button", name="Add item").click()
        second.get_by_role("combobox", name="Tags 1").select_option("red")
        second.get_by_label("Include Memo", exact=True).check()
        with self.page.expect_response(lambda r: r.request.method == "PUT"):
            submit.click()
        self.assertEqual(self.server.puts[-1][-1]["tags[]"], [b"red"])
        self.assertEqual(self.server.puts[-1][-1]["memo"], b"")

    def test_multiple_file_controls_share_a_budget(self):
        self.server.writable = self.server.lists = True
        self.page.goto(self.url + "/packages/tftp")
        self.login("fixture-key")
        submit = self.page.get_by_role("button", name="Send bundle", exact=True)
        form = self.page.locator("form").filter(has=submit)
        expect(form.get_by_text("Combined limit across all file fields is 6 bytes.")).to_be_visible()
        def file(name, body):
            return {"name": name, "mimeType": "application/octet-stream", "buffer": body}
        primary = form.get_by_label("Main file", exact=True)
        extras = form.get_by_label("Attachments", exact=True)
        name = "\U0001f33f\u00e9"
        primary.set_input_files(file(name + "a", b"ab"))
        extras.set_input_files([file("a", b"abcd"), file("b", b"")])
        submit.click()
        expect(form.get_by_text("The filename is too long.", exact=False)).to_be_visible()
        primary.set_input_files(file(name, b"abc"))
        submit.click()
        expect(form.get_by_text("The files across all upload fields exceed the combined limit.")).to_be_visible()
        self.assertFalse(self.server.puts)
        primary.set_input_files(file(name, b"ab"))
        with self.page.expect_response(lambda r: r.request.method == "PUT"):
            submit.click()
        self.assertEqual(self.server.puts[-1][-1], {"primary": b"ab", "extras[]": [("a", b"abcd"), ("b", b"")]})

    def test_shared_network_format_examples(self):
        self.page.goto(self.url + "/")
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        examples = json.loads((fixtures / "formats.json").read_text(encoding="utf-8"))
        failures = self.page.evaluate("""async examples => {
            const {validFormat} = await import('/assets/shared/formats.js');
            const failures = [];
            for (const [format, cases] of Object.entries(examples)) {
                for (const [result, values] of Object.entries(cases)) {
                    for (const value of values) if (validFormat(value, format) !== (result === 'valid')) {
                        failures.push({format, value, result});
                    }
                }
            }
            return failures;
        }""", examples)
        self.assertEqual(failures, [])
        conditions = json.loads((fixtures / "form-conditions.json").read_text(encoding="utf-8"))
        actual = self.page.evaluate("""async data => {
            const {fieldError} = await import('/assets/shared/formats.js');
            return data.cases.map(({values}) => fieldError(values, data.checks)?.field ?? null);
        }""", conditions)
        self.assertEqual(actual, [next(iter(case["errors"]), None) for case in conditions["cases"]])

    def test_form_checks_before_network_submission(self):
        self.server.writable = self.server.lists = True
        self.page.goto(self.url + "/packages/tftp")
        self.login("fixture-key")
        submit = self.page.get_by_role("button", name="Save network", exact=True)
        form = self.page.locator("form").filter(has=submit)
        field = lambda label: form.get_by_label(label, exact=True)
        form.get_by_role("combobox", name="Mode", exact=True).select_option("static")
        field("Address and prefix").fill("192.0.2.999")
        field("First").fill("3")
        field("Last").fill("2")
        submit.click()
        expect(form.get_by_text("Enter a value in the specified network format.")).to_be_visible()
        field("Address and prefix").fill("192.0.2.0")
        form.get_by_role("combobox", name="Prefix length", exact=True).select_option("31")
        submit.click()
        expect(form.get_by_text("This field is required for the selected setting.")).to_be_visible()
        field("Include Gateway").check()
        field("Gateway").fill("192.0.2.2")
        submit.click()
        expect(form.get_by_text("Enter a value greater than or equal to the starting value.")).to_be_visible()
        field("Last").fill("3")
        submit.click()
        expect(form.get_by_text("Enter a different usable gateway on the local IPv4 subnet.")).to_be_visible()
        self.assertFalse(self.server.puts)
        field("Gateway").fill("192.0.2.1")
        with self.page.expect_response(lambda response: response.request.method == "PUT"):
            submit.click()
        self.assertEqual(self.server.puts[-1][-1], {"mode": "static", "local": "192.0.2.0/31",
                                                   "gateway": "192.0.2.1", "first": 3, "last": 3})

    def test_dns_resolver_read_access_and_order(self):
        self.page.goto(self.url + "/services/dns")
        self.login("firewall-only")
        expect(self.page.get_by_role("link", name="DNS Resolver", exact=True)).to_have_count(0)
        expect(self.page.locator("#feedback")).to_have_text("Your key does not grant this permission.")
        self.assertEqual(self.server.resolver_reads, 0)
        self.page.get_by_role("button", name="Sign out").click()
        self.login("resolver-read")
        expect(self.current_link()).to_have_text("DNS Resolver")
        expect(self.page.locator("#content dd")).to_have_text(["Enabled", "Disabled", "Plain DNS"])
        expect(self.page.locator("#content ol li")).to_have_text(self.server.forwarders)
        expect(self.page.get_by_role("button", name="Save forwarders")).to_have_count(0)
        self.server.resolver_enabled = False
        self.server.forwarders = []
        self.page.get_by_role("button", name="Refresh").click()
        expect(self.page.locator("#content dd")).to_have_text(["Disabled", "Disabled", "Plain DNS"])
        expect(self.page.get_by_text("No upstream servers: names are resolved from the DNS root servers.", exact=True)).to_be_visible()
        self.assertEqual(self.server.puts, [])

    def test_dns_resolver_typed_list_saves_and_clears(self):
        self.page.goto(self.url + "/overview")
        self.login("resolver-write")
        self.open_link("Services", "DNS Resolver")
        submit = self.page.get_by_role("button", name="Save forwarders")
        form = self.page.locator("form").filter(has=submit)
        add = form.get_by_role("button", name="Add item")
        address = lambda index: form.get_by_role("textbox", name=f"Upstream DNS addresses {index}", exact=True)
        expect(address(1)).to_have_value("192.0.2.53")
        for invalid in ["fe80::53", "127.0.0.53", "224.0.0.53", "0.0.0.53"]:
            address(1).fill(invalid)
            submit.click()
            expect(form.get_by_text("Item 1 · Enter a value in the specified network format.")).to_be_visible()
        address(1).fill("198.51.100.53")
        submit.click()
        expect(form.get_by_text("Choose distinct list items.")).to_be_visible()
        self.assertEqual(self.server.puts, [])
        address(1).fill("203.0.113.53")
        form.get_by_role("button", name="Move up").nth(1).click()
        for index, ip in [(3, "192.0.2.2"), (4, "192.0.2.3")]:
            add.click()
            address(index).fill(ip)
        expect(add).to_be_disabled()
        with self.page.expect_response(lambda response: response.url.endswith(DNS_ENDPOINT) and response.request.method == "PUT"):
            submit.click()
        expect(self.page.get_by_text("Forwarders saved.", exact=True)).to_be_visible()
        self.assertEqual(self.server.puts[-1], ("saveDnsForwarders", DNS_ENDPOINT, self.url, "fixture-form-token",
            {"revision": REV, "forwarders": ["198.51.100.53", "203.0.113.53", "192.0.2.2", "192.0.2.3"]}))
        for _ in range(4):
            form.get_by_role("button", name="Remove", exact=True).first.click()
        expect(add).to_be_enabled()
        with self.page.expect_response(lambda response: response.url.endswith(DNS_ENDPOINT) and response.request.method == "PUT"):
            submit.click()
        self.assertEqual(self.server.puts[-1][-1], {"revision": REV, "forwarders": []})
        self.assertEqual(self.server.document_count, 1)

    def test_icmp_rule_controls_import_and_readback(self):
        # Existing tests still use the previous descriptor, which has no ICMP field.
        schema = patch.dict(ITEM, protocol={**ITEM["protocol"], "choices": [*ITEM["protocol"]["choices"], "icmp"]},
            icmp_types={"type": "list", "minItems": 1, "maxItems": 256, "unique": True, "required": False,
                        "items": {"type": "integer", "min": 0, "max": 255}})
        schema.start()
        self.addCleanup(schema.stop)
        self.server.rules = [{**RULE, "protocol": "tcp", "destination_port": 443}]
        self.server.writable = True
        self.page.goto(self.url + "/firewall")
        self.login("fixture-key")
        def edit():
            self.page.get_by_role("button", name="Edit rule 1", exact=True).click()
        edit()
        editor = self.page.locator("dialog[open] form")
        save = editor.get_by_role("button", name="Save rule")
        row = editor.get_by_role("group", name="Rule 1", exact=True)
        protocol = row.get_by_role("combobox", name="Protocol", exact=True)
        protocol.select_option("icmp")
        types = row.get_by_role("group", name="ICMP types", exact=True)
        add = types.get_by_role("button", name="Add item")
        code = lambda index: types.get_by_role("spinbutton", name=f"ICMP types {index}", exact=True)
        add.click()
        code(1).fill("8")
        add.click()
        code(2).fill("8")
        save.click()
        expect(editor.get_by_text("Rule 1 · ICMP types · Choose distinct list items.")).to_be_visible()
        code(2).fill("256")
        save.click()
        expect(editor.get_by_text("Item 2 · Enter an integer within the allowed range.", exact=False)).to_be_visible()
        self.assertFalse(self.server.puts)
        code(2).fill("0")
        protocol.select_option("tcp")
        expect(types).not_to_be_visible()
        expect(row.get_by_role("spinbutton", name="Destination port", exact=True)).to_have_value("443")
        protocol.select_option("icmp")
        expect(code(1)).to_have_value("8")
        expect(code(2)).to_have_value("0")
        with renders_again(self.page), self.page.expect_response(lambda r: r.request.method == "PUT"):
            save.click()
        expected = {**RULE, "protocol": "icmp", "icmp_types": [8, 0]}
        self.assertEqual(self.server.puts[-1][-1]["rules"], [expected])
        self.server.writable = False
        with renders_again(self.page):
            self.page.get_by_role("button", name="Refresh").click()
        expect(self.page.get_by_text("icmp · types 8, 0", exact=True)).to_be_visible()
        self.server.writable = True
        self.server.rules = [expected]
        with renders_again(self.page):
            self.page.get_by_role("button", name="Refresh").click()
        edit()
        for _ in range(2):
            types.get_by_role("button", name="Remove", exact=True).first.click()
        with renders_again(self.page), self.page.expect_response(lambda r: r.request.method == "PUT"):
            save.click()
        self.assertEqual(self.server.puts[-1][-1]["rules"], [{**RULE, "protocol": "icmp"}])
        self.page.get_by_role("button", name="Import rules", exact=True).click()
        count = len(self.server.puts)
        upload = self.page.get_by_label("JSON rules file")
        send = self.page.get_by_role("button", name="Import JSON")
        def choose(fields):
            upload.set_input_files({"name": "icmp.json", "mimeType": "application/json",
                                    "buffer": json.dumps([{**expected, **fields}]).encode()})
        for invalid, error in [
            ({"icmp_types": []}, "Select at least one entry"), ({"icmp_types": [8, 8]}, "distinct"),
            ({"icmp_types": [256]}, "integer"), ({"icmp_types": ["8"]}, "integer"),
            ({"icmp_types": list(range(257))}, "Select no more than 256 entries"),
            ({"protocol": "udp"}, "Choose ICMP"), ({"destination_port": 53}, "Choose TCP or UDP")]:
            choose(invalid)
            send.click()
            expect(self.page.locator('[data-error-for="file"]')).to_contain_text(error)
        self.assertEqual(len(self.server.puts), count)
        choose({"icmp_types": list(range(256))})
        with self.page.expect_response(lambda r: r.request.method == "PUT" and r.url.endswith("/import")):
            send.click()

    def test_lan_dhcp_read_permissions_and_retained_pool(self):
        self.page.goto(self.url + "/services/dhcp/lan")
        self.login("firewall-only")
        expect(self.page.get_by_role("link", name="DHCP Server")).to_have_count(0)
        expect(self.page.locator("#feedback")).to_have_text("Your key does not grant this permission.")
        self.assertEqual(self.server.dhcp_reads, 0)
        self.page.get_by_role("button", name="Sign out").click()
        self.login("dhcp-read")
        expect(self.current_link()).to_have_text("DHCP Server")
        expect(self.page.get_by_text("Unassigned", exact=True)).to_be_visible()
        expect(self.page.get_by_text("No address pool is configured.")).to_be_visible()
        self.server.dhcp.update({"device": "em0", "cidr": "192.0.2.1/24", "from": "192.0.2.100", "to": "192.0.2.200",
                                 "routerMode": "explicit", "gateway": "192.0.2.254", "dns": ["192.0.2.53", "192.0.2.54"]})
        self.page.get_by_role("button", name="Refresh").click()
        for text in ["Disabled", "em0", "192.0.2.1/24", "192.0.2.100 – 192.0.2.200", "192.0.2.254",
                     "192.0.2.53, 192.0.2.54", "7200 seconds", "86400 seconds"]:
            expect(self.page.locator("#content").get_by_text(text, exact=True)).to_be_visible()
        expect(self.page.get_by_role("button", name="Save DHCP settings")).to_have_count(0)
        self.assertEqual(self.server.puts, [])


if __name__ == "__main__":
    unittest.main()
