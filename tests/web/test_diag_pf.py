"""Diagnostics pfInfo, pfTop, States Summary and Source Tracking in Chromium against a fixture appliance. All data is synthetic.

Run with Python Playwright. The registered read and command descriptors come from the real PHP classes (PHP 8.6 in Docker);
the page assets and shell are the staged tree (refactor2.0/freesense + candidate overlay + registration edits).
Screenshots go to test-lab/refactor12-diag-pf/web (override with FREESENSE_EVIDENCE).
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import time
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)
from ui_helpers import idle, signed_in, until, workspace_mount
from menu_fixture import with_menu

STAGE = Path(__file__).resolve().parents[2]
EVIDENCE = Path(os.environ.get("FREESENSE_EVIDENCE") or Path(__file__).resolve().parents[5] / "test-lab/refactor12-diag-pf/web")
PAGES = {"info": "/diagnostics/pf-info", "top": "/diagnostics/pf-top", "summary": "/diagnostics/states-summary", "sources": "/diagnostics/states/sources"}
GRANTS = {"info": "pfInfo", "top": "pfTop", "summary": "statesSummary", "sources": "sourceTracking"}
CSRF = "fixture-form-token"


def descriptors(root: Path) -> dict:
    code = ('require "/check/freesense/src/usr/local/FreeSense/autoload.php"; '
            'echo json_encode(["reads"=>FreeSense\\Http\\Diagnostics\\PfDiagnosticsView::descriptors(),'
            '"remove"=>(new FreeSense\\Http\\Diagnostics\\SourceTrackingForm())->schema()]);')
    out = subprocess.run(["docker", "run", "--rm", "--pull=never", "--network", "none", "-v", f"{workspace_mount(root.parent)}:/check:ro", "-w", "/check",
                          "php:8.6.0-cli", "php", "-r", code], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


def counters():
    rows = [("State Table", "current entries", "12", ""), ("State Table", "searches", "9900", "5.5/s"), ("State Table", "inserts", "400", "0.1/s"),
            ("Counters", "match", "1234", "0.8/s"), ("Counters", "short", "0", "0.0/s"), ("Limit Counters", "max-src-states", "3", "0.0/s"),
            ("Syncookies", "mode", "adaptive", "")]
    return [{"section": s, "name": n, "value": v, "rate": r} for s, n, v, r in rows]


def interface_rows(family="all", search=""):
    names = ["all", "em0", "em1", "lo0"]
    rows = []
    for index, name in enumerate(names):
        for fam in ("4", "6"):
            if search and search not in name:
                continue
            if family != "all" and family != "ipv" + fam:
                continue
            rows.append({"name": name, "family": fam, "references": str(index),
                         "inpass": [str(40 + index), str(4096 * (index + 1))] if fam == "4" else None, "inblock": ["1", "60"] if fam == "4" else None,
                         "outpass": [str(30 + index), "2048"] if fam == "4" else None, "outblock": ["0", "0"] if fam == "4" else None})
    return rows


STATES = [
    {"proto": "tcp", "dir": "out", "source": "192.0.2.2:40000", "destination": "203.0.113.5:443", "state": "ESTABLISHED:ESTABLISHED", "age": 600, "expires": 86340,
     "packets": "180", "bytes": "13000"},
    {"proto": "udp", "dir": "in", "source": "203.0.113.9:53", "destination": "192.0.2.2:30400", "state": "SINGLE:MULTIPLE", "age": 5, "expires": 25,
     "packets": "2", "bytes": "160"},
    {"proto": "tcp", "dir": "out", "source": "192.0.2.3:40001", "destination": "203.0.113.5:443", "state": "FIN_WAIT_2:FIN_WAIT_2", "age": 3700, "expires": 20,
     "packets": "10", "bytes": "18446744073709551625"},
]
TOP_COLUMNS = {
    "default": [["proto", "Protocol"], ["dir", "Dir"], ["source", "Source"], ["destination", "Destination"], ["state", "State"], ["age", "Age"],
                ["expires", "Expires"], ["packets", "Packets"], ["bytes", "Bytes"]],
    "speed": [["proto", "Protocol"], ["dir", "Dir"], ["source", "Source"], ["destination", "Destination"], ["age", "Age"], ["bytes", "Bytes"], ["rate", "Bytes per second"]],
    "rules": [["number", "Rule"], ["rule", "Definition"], ["evaluations", "Evaluations"], ["packets", "Packets"], ["bytes", "Bytes"], ["states", "States"]],
}


def sources_state():
    return [{"source": "192.0.2.2", "destination": "198.51.100.1", "states": 10, "connections": 1, "rate": "0.5/10s", "removable": True},
            {"source": "2001:db8::2", "destination": "2001:db8:1::1", "states": 2, "connections": 0, "rate": "0.0/0s", "removable": True},
            {"source": "10.0.0.0/24", "destination": "198.51.100.1", "states": 1, "connections": 0, "rate": "0.0/0s", "removable": False}]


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

    def do_GET(self):
        url = urlsplit(self.path)
        path, query = url.path, {k: v[-1] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        if path in (*PAGES.values(), "/overview"):
            self.reply(200, (self.server.stage / "src/usr/local/FreeSense/web/shell.html").read_bytes(), "text/html")
            return
        if path in self.server.assets:
            mime, file = self.server.assets[path]
            self.reply(200, file.read_bytes(), mime)
            return
        if self.headers.get("Authorization") != "Bearer fixture-key":
            self.reply(401, {"error": {"code": "unauthorized", "fields": {"token": "Fixture credential rejected."}}})
            return
        state = self.server
        if path == "/api/v1/session":
            permissions = {GRANTS[k]: k in state.granted for k in PAGES} | {"states": True, "gatewayLoadBalancing": state.settings_link,
                                                                              "interfaces": False, "firewall": False}
            self.reply(200, with_menu({"data": {"authenticated": True, "csrf": CSRF, "liveStatistics": False, "permissions": permissions}}))
        elif path == "/api/v1/forms":
            reads = {name: spec for name, spec in state.descriptors["reads"].items() if {"pfInfo": "info", "pfTop": "top", "statesSummary": "summary",
                                                                                       "sourceTracking": "sources"}[name] in state.granted}
            operations = {"removeSourceTracking": state.descriptors["remove"]} if state.removable else {}
            self.reply(200, {"data": {"operations": operations, "reads": reads}})
        elif path in [f"/api/v1{p}" for p in PAGES.values()]:
            key = next(k for k, p in PAGES.items() if path == f"/api/v1{p}")
            state.reads.append((key, dict(query)))
            if key not in state.granted:
                self.fail(403, "forbidden", "The credential cannot access this resource.")
            elif state.down:
                self.fail(503, "unavailable", "The packet filter is unavailable. Refresh to try again.")
            else:
                getattr(self, "read_" + key)(query)
        else:
            self.fail(404, "not_found", "No such resource.")

    def read_info(self, query):
        view = query.get("view", "counters")
        rows = counters()
        if query.get("section"):
            rows = [r for r in rows if r["section"] == query["section"]]
        if query.get("filter"):
            rows = [r for r in rows if query["filter"].lower() in r["name"].lower()]
        self.server.ticks += 1
        summary = {"enabled": True, "status": "Enabled", "since": "1 days 02:03:04", "stateEntries": str(12 + self.server.ticks), "stateLimit": "100000",
                   "searchRate": "5.5/s", "matches": "1234", "matchRate": "0.8/s"}
        result = {"view": view, "summary": summary, "facts": [["Debug", "Urgent"], ["Hostid", "0x20207474"]], "sections": sorted({r["section"] for r in counters()}),
                  "rows": [], "matched": 0, "truncated": False}
        if view == "counters":
            result |= {"rows": rows, "matched": len(rows)}
        elif view == "interfaces":
            rows = interface_rows(query.get("family", "all"), query.get("filter", ""))
            result |= {"rows": rows, "matched": len(rows)}
        else:
            result |= {"limits": [{"name": "states", "value": "100000"}, {"name": "src-nodes", "value": "10000"}],
                       "timeouts": [{"name": "tcp.first", "value": "120s"}, {"name": "adaptive.start", "value": "60000 states"}]}
        self.reply(200, {"data": result})

    def read_top(self, query):
        view = query.get("view", "default")
        if query.get("filter") == "bogus":
            self.fail(422, "invalid_fields", "Check the diagnostic filters.", {"filter": "Use the pfTop filter syntax shown below this field."})
            return
        if view == "queue":
            self.reply(200, {"data": {"view": "queue", "text": "queue root_em0 on em0 bandwidth 100Mb\n  [ pkts: 1 bytes: 2 ]", "truncated": False, "reasons": []}})
            return
        if view == "rules":
            rows = [{"number": 0, "rule": 'block drop in log all label "<img src=x onerror=window.pwned=1>"', "evaluations": "100", "packets": "7", "bytes": "800", "states": "0"}]
            self.reply(200, {"data": {"view": "rules", "columns": TOP_COLUMNS["rules"], "rows": rows, "matched": 1, "scanned": 1, "total": 1, "shown": 1,
                                      "truncated": False, "reasons": []}})
            return
        rows = [dict(r) for r in STATES]
        if query.get("filter"):
            rows = [r for r in rows if query["filter"] in r["proto"]]
        sort = query.get("sort", "bytes")
        keyed = {"age": lambda r: -r["age"], "bytes": lambda r: -int(r["bytes"]), "exp": lambda r: -r["expires"]}
        if sort in keyed:
            rows.sort(key=keyed[sort])
        rows = rows[:int(query.get("states", "100")) if query.get("states", "100").isdigit() else 5000]
        columns = TOP_COLUMNS["speed" if view == "speed" else "default"]
        if view == "speed":
            rows = [{**r, "rate": round(int(r["bytes"]) / r["age"])} for r in rows]
        truncated = query.get("states") == "1"
        self.reply(200, {"data": {"view": view, "columns": columns, "rows": rows, "matched": len(rows), "scanned": len(STATES), "total": len(STATES),
                                  "shown": len(rows), "truncated": truncated, "reasons": ["rows"] if truncated else []}})

    def read_summary(self, query):
        view = query.get("view", "source")
        protocols = [{"protocol": "tcp", "states": 2, "sourceDistinct": 2, "sourcePorts": [{"port": "40000", "count": 1, "service": None}, {"port": "40001", "count": 1, "service": None}],
                      "destinationDistinct": 1, "destinationPorts": [{"port": "443", "count": 2, "service": "https"}]},
                     {"protocol": "icmp", "states": 1, "sourceDistinct": 0, "sourcePorts": [], "destinationDistinct": 0, "destinationPorts": []}]
        rows = [{"address": "192.0.2.2" if view != "pair" else "192.0.2.2 → 203.0.113.5", "states": 3, "protocols": protocols},
                {"address": "2001:db8:1::2" if view != "pair" else "2001:db8:1::2 → 2001:db8:2::2", "states": 1, "protocols": protocols[1:]}]
        if query.get("filter"):
            rows = [r for r in rows if query["filter"].lower() in r["address"].lower()]
        self.reply(200, {"data": {"view": view, "rows": rows, "states": 4, "total": 4, "matched": len(rows), "sources": 2, "destinations": 2, "pairs": 2,
                                  "truncated": False, "reasons": []}})

    def read_sources(self, query):
        rows = [dict(r) for r in self.server.sources]
        if query.get("filter"):
            rows = [r for r in rows if query["filter"].lower() in (r["source"] + r["destination"]).lower()]
        self.reply(200, {"data": {"rows": rows, "sticky": self.server.sticky, "total": len(self.server.sources), "matched": len(rows),
                                  "states": sum(r["states"] for r in rows), "unparsed": 0, "truncated": False}})

    def do_PUT(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        self.server.puts.append({"command": self.headers.get("X-FreeSense-Command"), "path": self.path, "csrf": self.headers.get("X-CSRF-Token"),
                                 "type": self.headers.get_content_type(), "body": body})
        if self.headers.get("Authorization") != "Bearer fixture-key" or not self.server.removable:
            self.fail(403, "forbidden", "The credential cannot access this resource.")
            return
        if self.path != "/api/v1/diagnostics/states/sources/remove" or self.headers.get("X-FreeSense-Command") != "removeSourceTracking":
            self.fail(400, "command_required", "Select the registered management command.")
            return
        if self.server.remove_fails:
            self.fail(503, "source_tracking_unavailable", "The source tracking entries could not be removed. Refresh to try again.")
            return
        self.server.sources = [r for r in self.server.sources if (r["source"], r["destination"]) != (body["source"], body["destination"])]
        self.reply(200, {"data": {"removed": True, **body}})


class PfBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = Path(tempfile.mkdtemp(prefix="diag-pf-"))
        asset_root = STAGE / "src/usr/local/www/assets"
        cls.assets = {"/assets/" + p.relative_to(asset_root).as_posix(): (("image/svg+xml" if p.suffix == ".svg" else ("text/css" if p.suffix == ".css" else "text/javascript") + "; charset=utf-8"), p)
                      for p in sorted(asset_root.rglob("*")) if p.suffix in {".js", ".css", ".svg"}}
        cls.descriptors = descriptors(STAGE)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        cls.server.stage, cls.server.assets, cls.server.descriptors = STAGE, cls.assets, cls.descriptors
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
        s = self.server
        s.granted, s.removable, s.down, s.reads, s.puts, s.ticks = set(PAGES), True, False, [], [], 0
        s.sources, s.sticky, s.settings_link, s.remove_fails = sources_state(), True, True, False
        self.page = self.browser.new_page(viewport={"width": 1280, "height": 900})
        self.page.set_default_timeout(6000)
        self.errors = []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.on("console", lambda m: self.errors.append(m.text) if m.type == "error" and "Failed to load resource" not in m.text else None)
        self.page.on("dialog", lambda dialog: (self.dialogs.append(dialog.message), dialog.accept() if self.accept else dialog.dismiss()))
        self.dialogs, self.accept = [], True

    def tearDown(self):
        self.page.close()
        self.assertEqual(self.errors, [])

    def open(self, key, heading, query=""):
        self.page.goto(self.url + PAGES[key] + query)
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        expect(self.page.get_by_role("heading", name=heading, exact=True)).to_be_visible()

    def field(self, page, name):
        return self.page.locator(f"#{page}-{name}-trigger, #{page}-{name}:not(select)")

    def apply(self):
        self.page.locator("form[data-diagnostic-filters]").get_by_role("button", name="Filter", exact=True).click()

    def shot(self, name):
        self.page.screenshot(path=EVIDENCE / name, full_page=False)

    def reads(self, key):
        return [q for k, q in self.server.reads if k == key]

    def last_read(self, key, field, value, seconds=8.0):
        """The latest recorded read of `key`, once it carries field=value: the page requests asynchronously after a click."""
        deadline = time.monotonic() + seconds
        while True:
            rows = self.reads(key)
            if rows and rows[-1].get(field) == value or time.monotonic() > deadline:
                return rows[-1] if rows else {}
            time.sleep(0.05)

    # ---- pfInfo -------------------------------------------------------------------------------------------------

    def test_pf_info_views_filters_and_refresh(self):
        self.open("info", "pfInfo")
        facts = self.page.locator("dl.facts")
        expect(facts).to_contain_text("Enabled for 1 days 02:03:04")
        expect(facts).to_contain_text("of 100,000")
        expect(facts).to_contain_text("1,234 (0.8/s)")
        table = self.page.locator("table")
        expect(table.locator("tbody tr")).to_have_count(7)
        expect(self.page.locator("p", has_text="Hostid: 0x20207474")).to_be_visible()
        self.shot("pf-info-counters.png")
        self.field("pfInfo", "section").fill("Counters")
        self.apply()
        expect(table.locator("tbody tr")).to_have_count(2)
        self.assertEqual(self.page.url, self.url + PAGES["info"] + "?section=Counters")
        self.field("pfInfo", "filter").fill("match")
        self.apply()
        expect(table.locator("tbody tr")).to_have_count(1)
        # Sorting keeps the filter and orders by the clicked column.
        self.field("pfInfo", "section").fill("")
        self.field("pfInfo", "filter").fill("")
        self.apply()
        self.page.get_by_role("button", name="Counter", exact=True).click()
        expect(table.locator("tbody tr").first).to_contain_text("current entries")
        self.page.get_by_role("button", name="Counter", exact=True).click()
        expect(table.locator("tbody tr").first).to_contain_text("short")
        # Interfaces view: paired counters and the family filter.
        self.field("pfInfo", "view").select_option("interfaces")
        self.apply()
        expect(table.locator("tbody tr")).to_have_count(8)
        expect(self.field("pfInfo", "section")).to_be_hidden()
        expect(table.locator("tbody tr").nth(0)).to_contain_text("4,096 bytes")
        self.field("pfInfo", "family").select_option("ipv6")
        self.apply()
        expect(table.locator("tbody tr")).to_have_count(4)
        expect(table.locator("tbody tr").nth(0)).to_contain_text("IPv6")
        self.shot("pf-info-interfaces.png")
        self.field("pfInfo", "view").select_option("limits")
        self.apply()
        expect(self.page.get_by_role("heading", name="Memory limits")).to_be_visible()
        expect(self.page.get_by_role("heading", name="Timeouts")).to_be_visible()
        expect(self.page.locator("td", has_text="60000 states")).to_be_visible()
        expect(self.field("pfInfo", "limit")).to_be_hidden()
        self.page.go_back()
        expect(self.field("pfInfo", "view")).to_have_value("interfaces")
        # Automatic refresh reads again and can be paused.
        before = len(self.reads("info"))
        until(self.page, lambda: len(self.reads("info")) > before)
        self.page.get_by_role("button", name="Pause live updates").click()
        expect(self.page.get_by_role("button", name="Resume live updates")).to_be_visible()
        idle(self.page)
        paused = len(self.reads("info"))
        self.page.wait_for_timeout(3000)
        self.assertEqual(len(self.reads("info")), paused)
        expect(self.page.get_by_role("button", name="Resume live updates")).to_be_visible()

    def test_pf_info_direct_link_and_field_error(self):
        self.open("info", "pfInfo", "?view=interfaces&family=ipv4&filter=em")
        expect(self.field("pfInfo", "view")).to_have_value("interfaces")
        expect(self.page.locator("table tbody tr")).to_have_count(2)
        self.field("pfInfo", "filter").fill("a" * 101)
        self.apply()
        expect(self.page.locator("[data-error-for=filter]")).not_to_be_empty()

    def test_unavailable_filter_is_reported(self):
        self.server.down = True
        self.open("info", "pfInfo")
        expect(self.page.locator("form[data-diagnostic-filters] [data-form-error]")).to_contain_text("unavailable")

    # ---- pfTop --------------------------------------------------------------------------------------------------

    def test_pf_top_options_sort_filter_and_whole_views(self):
        self.open("top", "pfTop")
        table = self.page.locator("table")
        expect(table.locator("tbody tr")).to_have_count(3)
        expect(table.locator("tbody tr").first).to_contain_text("18,446,744,073,709,551,625")
        expect(table.locator("tbody tr").first).to_contain_text("01:01:40")
        expect(table.locator("tbody tr").first).to_contain_text("Out")
        self.shot("pf-top-default.png")
        self.field("pfTop", "sort").select_option("age")
        self.apply()
        self.assertEqual(self.last_read("top", "sort", "age").get("sort"), "age")
        self.field("pfTop", "states").select_option("50")
        self.field("pfTop", "filter").fill("tcp")
        self.apply()
        expect(table.locator("tbody tr")).to_have_count(2)
        self.assertEqual(self.last_read("top", "filter", "tcp"), {"sort": "age", "states": "50", "filter": "tcp"})
        expect(self.page.get_by_text("Filter syntax")).to_be_visible()
        self.page.get_by_text("Filter syntax").click()
        expect(self.page.get_by_text("Combine expressions")).to_be_visible()
        self.field("pfTop", "view").select_option("speed")
        self.apply()
        expect(self.page.get_by_role("button", name="Bytes per second")).to_be_visible()
        # The queue, label and rules views list every entry, so the sort, limit and filter are hidden.
        self.field("pfTop", "view").select_option("queue")
        self.apply()
        expect(self.page.locator("pre")).to_contain_text("queue root_em0")
        for name in ("filter", "sort", "states"):
            expect(self.field("pfTop", name)).to_be_hidden()
        self.field("pfTop", "view").select_option("rules")
        self.apply()
        expect(self.page.locator("table tbody tr")).to_have_count(1)
        self.field("pfTop", "view").select_option("default")
        self.apply()
        expect(self.field("pfTop", "sort")).to_be_visible()

    def test_pf_top_invalid_expression_sits_on_the_field(self):
        self.open("top", "pfTop")
        self.field("pfTop", "filter").fill("bogus")
        self.apply()
        expect(self.page.locator("[data-error-for=filter]")).to_have_text("Use the pfTop filter syntax shown below this field.")
        expect(self.field("pfTop", "filter")).to_have_attribute("aria-invalid", "true")
        self.assertEqual(self.field("pfTop", "filter").input_value(), "bogus")

    def test_pf_top_hostile_rule_text_is_inert(self):
        self.open("top", "pfTop", "?view=rules")
        expect(self.page.locator("table tbody tr").first).to_contain_text("<img src=x onerror=window.pwned=1>")
        self.assertIsNone(self.page.evaluate("window.pwned ?? null"))
        self.assertEqual(self.page.locator("table img").count(), 0)

    def test_pf_top_refreshes_and_follows_options(self):
        self.open("top", "pfTop")
        before = len(self.reads("top"))
        self.page.wait_for_timeout(3200)
        self.assertGreater(len(self.reads("top")), before)

    # ---- States Summary -----------------------------------------------------------------------------------------

    def test_states_summary_views_search_and_ports(self):
        self.open("summary", "States Summary")
        facts = self.page.locator("dl.facts")
        for label, value in (("States", "4"), ("Source IPs", "2"), ("Destination IPs", "2"), ("IP pairs", "2")):
            expect(facts.locator("div", has_text=label).first).to_contain_text(value)
        table = self.page.locator("table")
        expect(table.locator("tbody tr")).to_have_count(2)
        ports = table.locator("tbody tr").first.locator(".ports").first
        self.assertIn("tcp/40000", ports.get_attribute("title"))
        self.assertIn("tcp/443 (https): 2", table.locator("tbody tr").first.locator(".ports").nth(1).get_attribute("title"))
        self.shot("states-summary.png")
        self.field("statesSummary", "view").select_option("pair")
        self.apply()
        expect(self.page.get_by_role("button", name="Source → destination")).to_be_visible()
        expect(table.locator("tbody tr").first).to_contain_text("192.0.2.2 → 203.0.113.5")
        self.field("statesSummary", "filter").fill("2001:db8")
        self.apply()
        expect(table.locator("tbody tr")).to_have_count(1)
        self.assertEqual(self.page.url, self.url + PAGES["summary"] + "?view=pair&filter=2001%3Adb8")
        self.field("statesSummary", "filter").fill("zzz")
        self.apply()
        expect(self.page.get_by_text("No matching addresses.")).to_be_visible()

    # ---- Source tracking ----------------------------------------------------------------------------------------

    def test_source_tracking_list_filter_and_remove(self):
        self.open("sources", "Source Tracking")
        facts = self.page.locator("dl.facts")
        expect(facts.locator("div", has_text="Sticky connections")).to_contain_text("On")
        expect(facts.locator("div", has_text="States")).to_contain_text("13")
        table = self.page.locator("table")
        expect(table.locator("tbody tr")).to_have_count(3)
        expect(table.locator("tbody button[aria-label^=\"Remove\"]")).to_have_count(2)
        expect(self.page.locator("#content").get_by_role("link", name="States", exact=True)).to_have_attribute("href", "/diagnostics/states")
        self.shot("source-tracking.png")
        self.field("sourceTracking", "filter").fill("2001")
        self.apply()
        expect(table.locator("tbody tr")).to_have_count(1)
        self.field("sourceTracking", "filter").fill("")
        self.apply()
        self.accept = False
        self.page.get_by_role("button", name="Remove all source tracking entries from 192.0.2.2 to 198.51.100.1").click()
        self.page.wait_for_timeout(300)
        self.assertEqual(self.server.puts, [])
        self.assertIn("192.0.2.2 to 198.51.100.1", self.dialogs[-1])
        self.accept = True
        self.page.get_by_role("button", name="Remove all source tracking entries from 192.0.2.2 to 198.51.100.1").click()
        expect(table.locator("tbody tr")).to_have_count(2)
        self.assertEqual(self.server.puts, [{"command": "removeSourceTracking", "path": "/api/v1/diagnostics/states/sources/remove", "csrf": CSRF,
                                             "type": "application/json", "body": {"source": "192.0.2.2", "destination": "198.51.100.1"}}])
        expect(self.page.locator("td", has_text="192.0.2.2").first).to_have_count(0)

    def test_source_tracking_failed_removal_reports_and_keeps_the_row(self):
        self.server.remove_fails = True
        self.open("sources", "Source Tracking")
        self.page.get_by_role("button", name="Remove all source tracking entries from 192.0.2.2 to 198.51.100.1").click()
        expect(self.page.locator("td [data-form-error]").first).to_contain_text("could not be removed")
        expect(self.page.locator("table tbody tr")).to_have_count(3)

    def test_source_tracking_read_only_key_has_no_remove(self):
        self.server.removable = False
        self.open("sources", "Source Tracking")
        expect(self.page.locator("table tbody tr")).to_have_count(3)
        expect(self.page.get_by_role("button", name=re.compile("^Remove"))).to_have_count(0)
        self.assertEqual(self.server.puts, [])

    def test_source_tracking_empty_state_with_sticky_off(self):
        self.server.sources, self.server.sticky = [], False
        self.open("sources", "Source Tracking")
        expect(self.page.get_by_text("No source tracking entries were found.")).to_be_visible()
        expect(self.page.get_by_text("Sticky connections are off")).to_be_visible()
        expect(self.page.get_by_role("link", name="Sticky connection settings")).to_have_attribute("href", "/system/advanced/miscellaneous")
        self.server.settings_link = False
        self.page.reload()
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        expect(self.page.get_by_text("Sticky connections are off")).to_be_visible()
        expect(self.page.get_by_role("link", name="Sticky connection settings")).to_have_count(0)

    # ---- Menu and grants ----------------------------------------------------------------------------------------

    def test_menu_entries_follow_the_grants(self):
        self.server.granted = {"info", "sources"}
        self.page.goto(self.url + "/overview")
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        nav = self.page.locator("nav")
        expect(nav.locator('a[href="/diagnostics/pf-info"]')).to_be_attached()
        # The menu is filtered once the grants arrive: wait for that state instead of reading the first one.
        self.page.wait_for_function(
            "() => ['/diagnostics/pf-top', '/diagnostics/states-summary'].every(h => { const a = document.querySelector(`nav a[href=\"${h}\"]`); return a !== null && a.hidden; })")
        hidden = lambda href: nav.locator(f'a[href="{href}"]').evaluate("e => e.hidden")
        self.assertEqual([hidden("/diagnostics/pf-info"), hidden("/diagnostics/states"), hidden("/diagnostics/pf-top"), hidden("/diagnostics/states-summary")],
                         [False, False, True, True])

    def test_page_without_the_grant_is_refused(self):
        self.server.granted = {"info"}
        self.page.goto(self.url + PAGES["top"])
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        signed_in(self.page)
        expect(self.page.locator("table")).to_have_count(0)
        self.assertEqual(self.reads("top"), [])

    def test_menu_link_opens_page_and_marks_it_current(self):
        self.page.goto(self.url + "/overview")
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        self.page.locator('.shell-group > summary[title="Diagnostics"]').click()
        self.page.locator('nav a[href="/diagnostics/pf-top"]').click()
        expect(self.page.get_by_role("heading", name="pfTop", exact=True)).to_be_visible()
        self.assertEqual(self.page.url, self.url + PAGES["top"])
        expect(self.page.locator('.appliance-menu a[aria-current="page"]')).to_have_attribute("href", "/diagnostics/pf-top")


if __name__ == "__main__":
    unittest.main()
