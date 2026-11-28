"""Diagnostics > ARP Table, NDP Table and Sockets in Chromium against a fixture appliance. All tables and HTTP data are synthetic.

Run with Python Playwright. The registered read and command descriptors come from the real PHP classes (PHP 8.6 in Docker);
the page assets and shell are the staged tree (refactor2.0/freesense + candidate overlay + registration edits).
Screenshots go to test-lab/refactor12-neighbors/web.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)
from ui_helpers import workspace_mount
from menu_fixture import with_menu

CANDIDATE = Path(__file__).resolve().parents[3]
EVIDENCE = Path(__file__).resolve().parents[5] / "test-lab/refactor12-neighbors/web"
ROLES = {"wan": "em0", "lan": "em1", "loopback": "lo0"}
ARP = [
    {"state": "dynamic", "ip": "192.0.2.20", "mac": "00:50:56:f4:ab:f4", "device": "em1", "expires": 709, "type": "ethernet", "host": "printer.lab.example", "vendor": "VMware, Inc."},
    {"state": "permanent", "ip": "192.0.2.1", "mac": "58:9c:fc:10:52:dd", "device": "em1", "expires": None, "type": "ethernet"},
    {"state": "dynamic", "ip": "192.0.2.3", "mac": "00:0c:29:21:66:2c", "device": "em0", "expires": 1182, "type": "ethernet"},
    {"state": "incomplete", "ip": "192.0.2.77", "mac": None, "device": "em1", "expires": None, "type": "ethernet"},
    {"state": "permanent", "ip": "192.0.2.50", "mac": "02:00:00:00:00:50", "device": "em1", "expires": None, "type": "ethernet"},
    {"state": "dynamic", "ip": "198.51.100.9", "mac": "00:50:56:c0:00:01", "device": "em0", "expires": 65, "type": "ethernet"},
]
NDP = [
    {"state": "dynamic", "ip": "2001:db8:1::2", "mac": "58:9c:fc:10:e1:e4", "device": "em1", "expires": 30, "nd": "R", "host": "host-two.lab.example"},
    {"state": "permanent", "ip": "2001:db8:1::1", "mac": "58:9c:fc:10:52:dd", "device": "em1", "expires": None, "nd": "R"},
    {"state": "permanent", "ip": "fe80::5a9c:fcff:fe10:52dd%em1", "mac": "58:9c:fc:10:52:dd", "device": "em1", "expires": None, "nd": "R"},
    {"state": "incomplete", "ip": "2001:db8:1::99", "mac": None, "device": "em1", "expires": None, "nd": "I"},
    {"state": "expired", "ip": "2001:db8:2::5", "mac": "00:50:56:c0:00:01", "device": "em0", "expires": None, "nd": "S"},
]


def socket(user, command, pid, fd, proto, local, foreign="*:*", extra=""):
    return {"user": user, "command": command, "pid": pid, "fd": fd, "proto": proto, "local": local, "foreign": foreign, "extra": extra}


SOCKETS = {
    ("ipv4", False): [socket("root", "sshd", "1596", "7", "tcp4", "*:22"), socket("root", "syslogd", "1366", "7", "udp4", "*:514"),
                      socket("unbound", "unbound", "801", "5", "udp4", "127.0.0.1:53")],
    ("ipv4", True): [socket("root", "sshd", "1596", "7", "tcp4", "*:22"), socket("root", "sshd", "2210", "4", "tcp4", "192.0.2.1:22", "192.0.2.20:51822"),
                     socket("root", "syslogd", "1366", "7", "udp4", "*:514"), socket("unbound", "unbound", "801", "5", "udp4", "127.0.0.1:53"),
                     socket("root", "[kernel]", "410", "3", "raw4", "*:*", "*:*", "extra field")],
    ("ipv6", False): [socket("root", "sshd", "1596", "6", "tcp6", "*:22"), socket("root", "syslogd", "1366", "6", "udp6", "*:514")],
    ("ipv6", True): [socket("root", "sshd", "1596", "6", "tcp6", "*:22"), socket("root", "syslogd", "1366", "6", "udp6", "*:514")],
}


def stage(target: Path) -> Path:
    """The admitted tree is the system under test."""
    return Path(__file__).resolve().parents[2]


def descriptors(root: Path) -> dict:
    code = ('require "/check/freesense/src/usr/local/FreeSense/autoload.php"; $d=new DOMDocument(); '
            '$d->loadXML("<freesense><interfaces><wan><if>em0</if><descr>WAN</descr></wan><lan><if>em1</if><descr>LAN</descr></lan></interfaces></freesense>"); '
            '$o=[]; foreach (FreeSense\\Http\\Diagnostics\\NeighborCommand::all() as $id=>$c) { $o[$id]=$c->schema(); } '
            'echo json_encode(["operations"=>$o,"reads"=>["arp"=>FreeSense\\Http\\Diagnostics\\NeighborView::descriptor("arp",$d),'
            '"ndp"=>FreeSense\\Http\\Diagnostics\\NeighborView::descriptor("ndp",$d),"sockets"=>FreeSense\\Http\\Diagnostics\\SocketView::descriptor()]]);')
    out = subprocess.run(["docker", "run", "--rm", "--pull=never", "--network", "none", "-v", f"{workspace_mount(root.parent)}:/check:ro", "-w", "/check",
                          "php:8.6.0-cli", "php", "-r", code], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


def fresh_state():
    return {"arp": [dict(r) for r in ARP], "ndp": [dict(r) for r in NDP], "sockets": {k: [dict(r) for r in v] for k, v in SOCKETS.items()},
            "fail": None, "roles": dict(ROLES)}


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body, mime="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", mime + ("; charset=utf-8" if mime != "application/json" else ""))
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                         "img-src 'self'; font-src 'self'; form-action 'none'; base-uri 'none'")
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass

    def fail(self, status, code, message, fields=None):
        self.reply(status, {"error": {"code": code, "message": message, "fields": fields or {}}})

    @staticmethod
    def order(row):
        import ipaddress
        return (ipaddress.ip_address(row["ip"].split("%")[0]).packed, row["device"])

    def table(self, kind, query):
        """The PHP reader's semantics: scope, order, search, limit, with table-wide counts."""
        rows = self.server.state[kind]
        states = ["dynamic", "permanent", "incomplete"] + (["expired"] if kind == "ndp" else [])
        counts = {s: sum(r["state"] == s for r in rows) for s in states}
        device = query.get("interface", "all")
        device = None if device == "all" else self.server.state["roles"].get(device, device)
        state = query.get("state", "all")
        scoped = sorted((r for r in rows if (device is None or r["device"] == device) and (state == "all" or r["state"] == state)), key=self.order)
        needle = query.get("filter", "").lower()
        if needle:
            scoped = [r for r in scoped if needle in " ".join(str(r.get(k) or "") for k in ("ip", "mac", "host", "vendor", "device", "type")).lower()]
        limit = 5000 if query.get("allRows") == "true" else int(query.get("limit", "100"))
        shown = [dict(r) for r in scoped[:limit]]
        if query.get("resolve", "true") == "false":
            for r in shown:
                r.pop("host", None)
        return {"kind": kind, "rows": shown, "total": len(rows), "matched": len(scoped), "truncated": len(scoped) > len(shown),
                "devices": sorted({r["device"] for r in rows}), "counts": counts, "resolutionLimited": False}

    def sockets(self, query):
        family = query.get("family", "ipv4")
        everything = query.get("showAll") == "true"
        rows = self.server.state["sockets"][(family, everything)]
        needle = query.get("filter", "").lower()
        proto = query.get("protocol", "all").lower()
        hits = [r for r in rows if (proto == "all" or r["proto"] == proto) and (not needle or needle in " ".join(r.values()).lower())]
        limit = 5000 if query.get("allRows") == "true" else int(query.get("limit", "100"))
        shown = hits[:limit]
        return {"family": family, "showAll": everything, "rows": shown, "total": len(rows), "matched": len(hits), "truncated": len(hits) > len(shown),
                "protocols": sorted({r["proto"] for r in rows}), "counts": {"tcp": sum(r["proto"].startswith("tcp") for r in rows),
                                                                             "udp": sum(r["proto"].startswith("udp") for r in rows)}}

    def do_GET(self):
        split = urlsplit(self.path)
        path = split.path
        if path in ("/diagnostics/arp", "/diagnostics/ndp", "/diagnostics/sockets", "/overview"):
            self.reply(200, (self.server.stage / "src/usr/local/FreeSense/web/shell.html").read_bytes(), "text/html")
            return
        if path in self.server.assets:
            mime, file = self.server.assets[path]
            self.reply(200, file.read_bytes(), mime)
            return
        if self.headers.get("Authorization") != "Bearer fixture-key":
            self.reply(401, {"error": {"code": "unauthorized", "fields": {"token": "Fixture credential rejected."}}})
            return
        query = {k: v[-1] for k, v in parse_qs(split.query).items()}
        self.server.reads.append(self.path)
        permissions = self.server.permissions
        if path == "/api/v1/session":
            self.reply(200, with_menu({"data": {"authenticated": True, "csrf": "fixture-form-token", "liveStatistics": False,
                                      "permissions": {"interfaces": False, "firewall": False, **permissions}}}))
        elif path == "/api/v1/forms":
            reads = {k: v for k, v in self.server.descriptors["reads"].items() if permissions.get(k)}
            self.reply(200, {"data": {"operations": self.server.descriptors["operations"] if self.server.writable else {}, "reads": reads}})
        elif path in ("/api/v1/diagnostics/arp", "/api/v1/diagnostics/ndp") and permissions.get(path[-3:]):
            kind = path[-3:]
            if self.server.state["fail"] == "read":
                self.fail(503, kind + "_unavailable", "The kernel table could not be read within the diagnostic limit.")
            else:
                self.reply(200, {"data": self.table(kind, query)})
        elif path == "/api/v1/diagnostics/sockets" and permissions.get("sockets"):
            self.reply(200, {"data": self.sockets(query)})
        else:
            self.reply(404, {"error": {"code": "not_found", "message": "No such resource."}})

    def do_PUT(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        command = self.headers.get("X-FreeSense-Command")
        self.server.puts.append({"command": command, "path": self.path, "csrf": self.headers.get("X-CSRF-Token"),
                                 "type": self.headers.get_content_type(), "body": body})
        if self.headers.get("Authorization") != "Bearer fixture-key" or not self.server.writable:
            self.fail(403, "forbidden", "The credential cannot access this resource.")
            return
        operations = self.server.descriptors["operations"]
        if command not in operations or operations[command]["path"] != self.path:
            self.fail(400, "command_required", "Select the registered management command.")
            return
        kind = "arp" if "Arp" in command else "ndp"
        state = self.server.state
        label = kind.upper()
        if self.server.state["fail"] == "write":
            self.fail(404, "neighbor_not_found", f"{body.get('ip')} is no longer in the {label} table.")
        elif command.startswith("delete"):
            state[kind] = [r for r in state[kind] if r["ip"] != body["ip"]]
            self.reply(200, {"data": {"message": f"The {label} entry for {body['ip']} was deleted."}})
        else:
            state[kind] = []
            self.reply(200, {"data": {"message": f"The {label} table was cleared."}})


class NeighborBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = Path(tempfile.mkdtemp(prefix="neighbors-"))
        cls.stage = stage(cls.temp / "freesense")
        asset_root = cls.stage / "src/usr/local/www/assets"
        cls.assets = {"/assets/" + p.relative_to(asset_root).as_posix(): (("image/svg+xml" if p.suffix == ".svg" else ("text/css" if p.suffix == ".css" else "text/javascript") + "; charset=utf-8"), p)
                      for p in sorted(asset_root.rglob("*")) if p.suffix in {".js", ".css", ".svg"}}
        cls.descriptors = descriptors(cls.stage)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        cls.server.stage, cls.server.assets, cls.server.descriptors = cls.stage, cls.assets, cls.descriptors
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"
        Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.engine = sync_playwright().start()
        channel = os.environ.get("FREESENSE_BROWSER_CHANNEL", "chrome" if os.name == "nt" else None)
        cls.browser = cls.engine.chromium.launch(channel=channel)
        EVIDENCE.mkdir(parents=True, exist_ok=True)

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.engine.stop()
        cls.server.shutdown()
        cls.server.server_close()
        shutil.rmtree(cls.temp, ignore_errors=True)

    def setUp(self):
        self.server.state = fresh_state()
        self.server.writable = True
        self.server.permissions = {"arp": True, "ndp": True, "sockets": True}
        self.server.puts = []
        self.server.reads = []
        self.page = self.browser.new_page(viewport={"width": 1280, "height": 900})
        self.page.set_default_timeout(6000)
        self.errors = []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.on("console", lambda m: self.errors.append(m.text) if m.type == "error" and "Failed to load resource" not in m.text else None)

    def tearDown(self):
        self.page.close()
        self.assertEqual(self.errors, [])

    def open(self, path, heading):
        self.page.goto(self.url + path)
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        expect(self.page.get_by_role("heading", name=heading, exact=True)).to_be_visible()

    def sign_in(self, path):
        self.page.goto(self.url + path)
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()

    def shot(self, name):
        self.page.screenshot(path=EVIDENCE / name, full_page=True)

    def body_rows(self):
        return self.page.locator("tbody tr")

    def cells(self, row):
        return [c.inner_text().strip() for c in row.locator("td").all()]

    # ---- ARP ----------------------------------------------------------------------------------------------------

    def test_arp_columns_states_and_counts(self):
        self.open("/diagnostics/arp", "ARP Table")
        expect(self.body_rows()).to_have_count(6)
        expect(self.page.get_by_role("columnheader")).to_have_text(["Status", "IP address", "MAC address", "Hostname", "Interface", "Link type", "Actions"])
        facts = self.page.locator("dl.facts")
        expect(facts).to_contain_text("Entries")
        expect(facts.locator("div", has_text="Dynamic")).to_contain_text("3")
        expect(facts.locator("div", has_text="Permanent")).to_contain_text("2")
        expect(facts.locator("div", has_text="Incomplete")).to_contain_text("1")
        first = self.body_rows().first
        self.assertEqual(self.cells(first)[1], "192.0.2.1")
        self.assertIn("Permanent", self.cells(first)[0])
        row = self.body_rows().filter(has_text="192.0.2.20")
        expect(row).to_contain_text("Dynamic")
        expect(row).to_contain_text("expires in 11:49")
        expect(row).to_contain_text("VMware, Inc.")
        expect(row).to_contain_text("printer.lab.example")
        expect(row).to_contain_text("ethernet")
        expect(self.body_rows().filter(has_text="192.0.2.77")).to_contain_text("(Incomplete)")
        expect(self.page.get_by_label("Resolve names", exact=True)).to_be_checked()
        expect(self.page.get_by_label("State", exact=True).locator("option")).to_have_text(["All states", "Dynamic", "Permanent", "Incomplete"])
        expect(self.page.get_by_role("link", name="NDP table")).to_have_attribute("href", "/diagnostics/ndp")
        self.shot("arp-table.png")

    def test_arp_filters_search_sort_and_url(self):
        self.open("/diagnostics/arp", "ARP Table")
        self.page.get_by_label("State", exact=True).select_option("permanent")
        self.page.get_by_role("button", name="Filter", exact=True).click()
        expect(self.body_rows()).to_have_count(2)
        expect(self.page).to_have_url(re.compile("state=permanent"))
        self.page.get_by_label("State", exact=True).select_option("all")
        self.page.get_by_label("Interface", exact=True).fill("wan")
        self.page.get_by_role("button", name="Filter", exact=True).click()
        expect(self.body_rows()).to_have_count(2)
        expect(self.page).to_have_url(re.compile("interface=wan"))
        self.page.get_by_label("Interface", exact=True).fill("all")
        self.page.get_by_label("Search IP, MAC, hostname…", exact=True).fill("printer")
        self.page.get_by_role("button", name="Filter", exact=True).click()
        expect(self.body_rows()).to_have_count(1)
        self.page.get_by_label("Search IP, MAC, hostname…", exact=True).fill("")
        self.page.get_by_label("Resolve names", exact=True).uncheck()
        self.page.get_by_role("button", name="Filter", exact=True).click()
        expect(self.page.get_by_text("printer.lab.example")).to_have_count(0)
        expect(self.page).to_have_url(re.compile("resolve=false"))
        self.page.get_by_label("Resolve names", exact=True).check()
        self.page.get_by_role("button", name="Filter", exact=True).click()
        expect(self.page.get_by_text("printer.lab.example")).to_be_visible()
        expect(self.page).not_to_have_url(re.compile("resolve"))
        self.page.get_by_role("button", name="IP address", exact=True).click()
        self.page.get_by_role("button", name="IP address", exact=True).click()
        expect(self.page.get_by_role("columnheader", name="IP address")).to_have_attribute("aria-sort", "descending")
        self.assertEqual(self.cells(self.body_rows().first)[1], "198.51.100.9")
        self.page.get_by_label("Row limit", exact=True).select_option("10")
        self.page.get_by_label("Row limit", exact=True).select_option("all")
        self.page.get_by_role("button", name="Filter", exact=True).click()
        expect(self.page).to_have_url(re.compile("allRows=true"))
        self.sign_in("/diagnostics/arp?interface=lan&state=dynamic&limit=1")
        expect(self.body_rows()).to_have_count(1)
        expect(self.page.get_by_text("Showing 1 of 1 matching entries.")).to_have_count(0)
        self.sign_in("/diagnostics/arp?limit=2")
        expect(self.page.get_by_text("Showing 2 of 6 matching entries.")).to_be_visible()

    def test_arp_invalid_filters_are_marked(self):
        self.open("/diagnostics/arp", "ARP Table")
        self.page.get_by_label("Interface", exact=True).fill("em0/1")
        self.page.get_by_role("button", name="Filter", exact=True).click()
        expect(self.page.get_by_label("Interface", exact=True)).to_have_attribute("aria-invalid", "true")
        reads = len(self.server.reads)
        self.page.get_by_label("Interface", exact=True).fill("lan")
        self.page.get_by_role("button", name="Filter", exact=True).click()
        expect(self.page.get_by_label("Interface", exact=True)).not_to_have_attribute("aria-invalid", "true")
        self.assertGreater(len(self.server.reads), reads)

    def test_arp_delete_entry_needs_confirmation(self):
        self.open("/diagnostics/arp", "ARP Table")
        button = self.page.get_by_role("button", name="Delete ARP entry for 192.0.2.20", exact=True)
        messages = []
        self.page.once("dialog", lambda d: (messages.append(d.message), d.dismiss()))
        button.click()
        self.page.wait_for_timeout(200)
        self.assertEqual(self.server.puts, [])
        self.assertIn("Delete the ARP entry for 192.0.2.20?", messages[0])
        self.assertIn("learned again as soon as it sends traffic", messages[0])
        self.page.once("dialog", lambda d: d.accept())
        button.click()
        expect(self.page.get_by_text("The ARP entry for 192.0.2.20 was deleted.")).to_be_visible()
        put = self.server.puts[-1]
        self.assertEqual((put["command"], put["path"], put["body"], put["csrf"], put["type"]),
                         ("deleteArpEntry", "/api/v1/diagnostics/arp/delete", {"ip": "192.0.2.20"}, "fixture-form-token", "application/json"))
        expect(self.body_rows()).to_have_count(5)
        expect(self.body_rows().filter(has_text="192.0.2.20")).to_have_count(0)
        self.shot("arp-deleted.png")

    def test_arp_delete_failure_keeps_the_table(self):
        self.open("/diagnostics/arp", "ARP Table")
        self.server.state["fail"] = "write"
        self.page.once("dialog", lambda d: d.accept())
        self.page.get_by_role("button", name="Delete ARP entry for 192.0.2.3", exact=True).click()
        expect(self.page.locator("form[data-neighbor-action] [data-form-error]").filter(has_text="no longer in the ARP table")).to_have_count(1)
        expect(self.body_rows()).to_have_count(6)

    def test_arp_clear_table(self):
        self.open("/diagnostics/arp", "ARP Table")
        messages = []
        self.page.once("dialog", lambda d: (messages.append(d.message), d.dismiss()))
        self.page.get_by_role("button", name="Clear ARP table", exact=True).click()
        self.page.wait_for_timeout(200)
        self.assertEqual(self.server.puts, [])
        self.assertIn("Clear the ARP table?", messages[0])
        self.page.once("dialog", lambda d: d.accept())
        self.page.get_by_role("button", name="Clear ARP table", exact=True).click()
        expect(self.page.get_by_text("The ARP table was cleared.")).to_be_visible()
        self.assertEqual((self.server.puts[-1]["command"], self.server.puts[-1]["body"]), ("clearArpTable", {}))
        expect(self.page.get_by_text("The ARP table is empty.")).to_be_visible()
        expect(self.page.get_by_role("button", name="Clear ARP table", exact=True)).to_have_count(0)

    def test_read_only_key_has_no_write_controls(self):
        self.server.writable = False
        self.open("/diagnostics/arp", "ARP Table")
        expect(self.body_rows()).to_have_count(6)
        expect(self.page.get_by_role("button", name=re.compile("^Delete ARP entry"))).to_have_count(0)
        expect(self.page.get_by_role("button", name="Clear ARP table", exact=True)).to_have_count(0)
        expect(self.page.get_by_role("columnheader", name="Actions")).to_have_count(0)
        self.assertEqual(self.server.puts, [])

    def test_hostile_text_is_inert(self):
        self.server.state["arp"][0]["host"] = "<img src=x onerror=window.pwned=1>"
        self.server.state["arp"][0]["vendor"] = "<script>window.pwned=1</script>"
        self.open("/diagnostics/arp", "ARP Table")
        expect(self.body_rows().filter(has_text="192.0.2.20")).to_contain_text("<img src=x onerror=window.pwned=1>")
        expect(self.body_rows().filter(has_text="192.0.2.20")).to_contain_text("<script>window.pwned=1</script>")
        self.assertIsNone(self.page.evaluate("window.pwned ?? null"))
        self.assertEqual(self.page.locator("table img, table script").count(), 0)

    def test_read_failure_reports_and_recovers(self):
        self.server.state["fail"] = "read"
        self.page.goto(self.url + "/diagnostics/arp")
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        expect(self.page.get_by_role("alert").filter(has_text="could not be read")).to_be_visible()
        self.server.state["fail"] = None
        self.page.get_by_role("button", name="Filter", exact=True).click()
        expect(self.body_rows()).to_have_count(6)

    # ---- NDP ----------------------------------------------------------------------------------------------------

    def test_ndp_listing_and_delete(self):
        self.open("/diagnostics/ndp", "NDP Table")
        expect(self.page.get_by_role("columnheader")).to_have_text(["Status", "IPv6 address", "MAC address", "Hostname", "Interface", "Actions"])
        expect(self.body_rows()).to_have_count(5)
        facts = self.page.locator("dl.facts")
        expect(facts).to_contain_text("Neighbors")
        expect(facts.locator("div", has_text="Incomplete or expired")).to_contain_text("2")
        expect(self.body_rows().filter(has_text="2001:db8:2::5")).to_contain_text("Expired")
        expect(self.body_rows().filter(has_text="2001:db8:1::99")).to_contain_text("(Incomplete)")
        expect(self.body_rows().filter(has_text="2001:db8:1::2").first).to_contain_text("expires in 0:30")
        expect(self.page.get_by_label("State", exact=True).locator("option")).to_have_text(["All states", "Dynamic", "Permanent", "Incomplete", "Expired"])
        self.page.get_by_label("State", exact=True).select_option("expired")
        self.page.get_by_role("button", name="Filter", exact=True).click()
        expect(self.body_rows()).to_have_count(1)
        self.page.get_by_label("State", exact=True).select_option("all")
        self.page.get_by_role("button", name="Filter", exact=True).click()
        self.shot("ndp-table.png")
        zone = "fe80::5a9c:fcff:fe10:52dd%em1"
        self.page.once("dialog", lambda d: d.accept())
        self.page.get_by_role("button", name=f"Delete NDP entry for {zone}", exact=True).click()
        expect(self.page.get_by_text(f"The NDP entry for {zone} was deleted.")).to_be_visible()
        self.assertEqual((self.server.puts[-1]["command"], self.server.puts[-1]["path"], self.server.puts[-1]["body"]),
                         ("deleteNdpEntry", "/api/v1/diagnostics/ndp/delete", {"ip": zone}))
        expect(self.body_rows()).to_have_count(4)

    def test_ndp_clear_table(self):
        self.open("/diagnostics/ndp", "NDP Table")
        self.page.once("dialog", lambda d: d.accept())
        self.page.get_by_role("button", name="Clear NDP table", exact=True).click()
        expect(self.page.get_by_text("The NDP table was cleared.")).to_be_visible()
        expect(self.page.get_by_text("The NDP table is empty.")).to_be_visible()
        self.assertEqual(self.server.puts[-1]["command"], "clearNdpTable")

    # ---- Sockets ------------------------------------------------------------------------------------------------

    def test_sockets_listening_all_and_ipv6(self):
        self.open("/diagnostics/sockets", "Sockets")
        expect(self.page.get_by_role("columnheader")).to_have_text(["Command", "User", "PID", "FD", "Protocol", "Local address", "Foreign address"])
        expect(self.body_rows()).to_have_count(3)
        facts = self.page.locator("dl.facts")
        expect(facts.locator("div", has_text="Listening sockets")).to_contain_text("3")
        expect(facts.locator("div", has_text="TCP")).to_contain_text("1")
        expect(facts.locator("div", has_text="UDP")).to_contain_text("2")
        expect(self.page.get_by_text("A foreign address of *:* means the socket is not connected.", exact=False)).to_be_visible()
        self.page.get_by_label("Show all socket connections", exact=True).check()
        self.page.get_by_role("button", name="Filter", exact=True).click()
        expect(self.body_rows()).to_have_count(5)
        expect(self.page).to_have_url(re.compile("showAll=true"))
        expect(self.page.locator("dl.facts div", has_text="Sockets").first).to_contain_text("5")
        expect(self.body_rows().filter(has_text="[kernel]")).to_contain_text("extra field")
        self.page.get_by_label("Protocol", exact=True).fill("udp4")
        self.page.get_by_role("button", name="Filter", exact=True).click()
        expect(self.body_rows()).to_have_count(2)
        expect(self.page).to_have_url(re.compile("protocol=udp4"))
        self.page.get_by_label("Protocol", exact=True).fill("all")
        self.page.get_by_label("Search command, address, port…", exact=True).fill("unbound")
        self.page.get_by_role("button", name="Filter", exact=True).click()
        expect(self.body_rows()).to_have_count(1)
        self.page.get_by_label("Search command, address, port…", exact=True).fill("")
        self.page.get_by_label("Address family", exact=True).select_option("ipv6")
        self.page.get_by_role("button", name="Filter", exact=True).click()
        expect(self.body_rows()).to_have_count(2)
        expect(self.body_rows().first).to_contain_text("tcp6")
        self.shot("sockets-ipv6.png")
        self.page.get_by_role("button", name="Command", exact=True).click()
        self.page.get_by_role("button", name="Command", exact=True).click()
        self.assertEqual(self.cells(self.body_rows().first)[0], "syslogd")

    def test_sockets_truncation_and_empty(self):
        self.page.goto(self.url + "/diagnostics/sockets?limit=1")
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        expect(self.page.get_by_text("Showing 1 of 3 matching sockets.")).to_be_visible()
        self.server.state["sockets"][("ipv4", False)] = []
        self.page.get_by_role("button", name="Filter", exact=True).click()
        expect(self.page.get_by_text("No sockets were found.")).to_be_visible()

    # ---- Access -------------------------------------------------------------------------------------------------

    def test_pages_need_their_own_grant(self):
        self.server.permissions = {"arp": False, "ndp": True, "sockets": False}
        self.open("/diagnostics/ndp", "NDP Table")
        expect(self.body_rows()).to_have_count(5)
        self.page.goto(self.url + "/diagnostics/arp")
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        expect(self.page.locator("#page-title")).to_have_text("ARP Table")
        expect(self.body_rows()).to_have_count(0)
        self.assertFalse([r for r in self.server.reads if r.startswith("/api/v1/diagnostics/arp") or r.startswith("/api/v1/diagnostics/sockets")])

    def test_menu_entries_follow_grants(self):
        self.server.permissions = {"arp": True, "ndp": False, "sockets": True}
        self.open("/diagnostics/arp", "ARP Table")
        nav = self.page.locator("nav")
        for href, visible in (("/diagnostics/arp", True), ("/diagnostics/ndp", False), ("/diagnostics/sockets", True)):
            link = nav.locator(f'a[href="{href}"]').first
            self.assertEqual(not link.evaluate("element => element.hidden"), visible, href)


if __name__ == "__main__":
    unittest.main()
