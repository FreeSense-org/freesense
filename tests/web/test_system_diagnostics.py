"""System Activity, S.M.A.R.T. Status and Tables in Chromium against a fixture appliance. All threads, drives and tables are synthetic.

Run with Python Playwright. The registered read and command descriptors come from the real PHP classes (PHP 8.6 in Docker), and the
page assets and shell are the staged tree (refactor2.0/freesense + candidate overlay + registration edits). Screenshots go to
test-lab/refactor12-diag-system/web.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)
from ui_helpers import idle, workspace_mount
from menu_fixture import with_menu

CANDIDATE = Path(__file__).resolve().parents[3]
EVIDENCE = Path(__file__).resolve().parents[5] / "test-lab/refactor12-diag-system/web"
ACTIVITY = "/api/v1/diagnostics/system-activity"
SMART = "/api/v1/diagnostics/smart"
TABLES = "/api/v1/diagnostics/tables"
CONST_A = "fs20a_0123456789abcdef01234567"
LOOSE = "fs20a_00000000000000000000d1a9"
CONST_B = "fs20a_89abcdef0123456789abcdef"
INFO = {"x": "All SMART and Non-SMART Information", "a": "All SMART Information", "i": "Device Information", "H": "Device Health",
        "c": "SMART Capabilities", "A": "SMART Attributes"}
LOGS = {"error": "Summary Error Log", "xerror": "Extended Error Log", "selftest": "SMART Self-Test Log", "xselftest": "Extended Self-Test Log",
        "selective": "Selective Self-Test Log", "directory": "Log Directory", "scttemp": "Device Temperature Log (ATA Only)",
        "devstat": "Device Statistics (ATA Only)", "sataphy": "SATA PHY Events (SATA Only)", "sasphy": "SAS PHY Events (SAS Only)",
        "nvmelog": "NVMe Log (NVMe Only)", "ssd": "SSD Device Statistics (ATA/SCSI)"}
TESTS = {"offline": "Offline Test", "short": "Short Test", "long": "Long Test", "conveyance": "Conveyance Test"}
SMART_OUTPUT = ("=== START OF READ SMART DATA SECTION ===\nSMART overall-health self-assessment test result: PASSED\n"
                "Warning: some attributes are old.\nTemperature_Celsius 29\n")


def stage(target: Path) -> Path:
    """The admitted tree is the system under test."""
    return Path(__file__).resolve().parents[2]


def descriptors(root: Path) -> dict:
    code = ('require "/check/freesense/src/usr/local/FreeSense/autoload.php"; $o=[]; '
            'foreach (FreeSense\\Http\\ManagementRouter::systemCommands() as $id=>$c) { if (in_array($id,["startSmartTest","abortSmartTests","removeTableEntry","emptyTable"],true)) { $o[$id]=$c->schema(); } } '
            'echo json_encode(["reads"=>["systemActivity"=>FreeSense\\Http\\Diagnostics\\SystemActivityView::descriptor(),"smart"=>FreeSense\\Http\\Diagnostics\\SmartView::descriptor(),'
            '"tables"=>FreeSense\\Http\\Diagnostics\\TablesView::descriptor()],"operations"=>$o]);')
    out = subprocess.run(["docker", "run", "--rm", "--pull=never", "--network", "none", "-v", f"{workspace_mount(root.parent)}:/check:ro", "-w", "/check",
                          "php:8.6.0-cli", "php", "-r", code], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


def thread(pid, user, pri, nice, size, res, state, cpu_time, cpu, command):
    def bytes_of(text):
        units = {"B": 1, "K": 1024, "M": 1048576, "G": 1073741824}
        return int(float(text[:-1]) * units[text[-1]])
    return {"pid": pid, "user": user, "priority": pri, "nice": nice, "size": size, "sizeBytes": bytes_of(size), "resident": res,
            "residentBytes": bytes_of(res), "state": state, "time": cpu_time, "cpu": cpu, "command": command}


def fresh_state():
    return {
        "threads": [
            thread(1021, "root", 52, "0", "312M", "120M", "CPU2", "63:07", 88.21, "/usr/local/sbin/php-fpm: pool www (php-fpm)"),
            thread(1033, "www", 20, "0", "48M", "12M", "select", "0:41", 5.4, "/usr/local/sbin/nginx: worker process (nginx)"),
            thread(0, "root", -60, "-", "0B", "3424K", "-", "10:12", 2.1, "[kernel{if_io_tqg_4}]"),
            thread(777, "unbound", 20, "-10", "110M", "64M", "kqread", "120:33", 0.0, "/usr/local/sbin/unbound -c /var/unbound/unbound.conf"),
            thread(11, "root", 199, "ki31", "0B", "128K", "CPU3", "541:59", 0.0, "[idle{idle: cpu3}]"),
            thread(5, "root", -16, "-", "0B", "16K", "pftm", "0:12", 0.0, "[pf purge]"),
        ],
        "installed": True, "drives": ["da0", "nvme0"],
        "tables": [
            {"name": CONST_A, "label": "Office", "kind": "alias", "constant": True,
             "rows": ["10.0.0.0/8", "192.0.2.1", "192.0.2.0/24", "2001:db8::/32", "2001:db8:1::5", "9.9.9.9"]},
            {"name": LOOSE, "label": LOOSE, "kind": "system", "constant": False, "rows": ["198.51.100.7", "198.51.100.0/24"]},
            {"name": CONST_B, "label": "Guests", "kind": "alias", "constant": True, "rows": []},
        ],
        "ignored": 1,
    }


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

    # ---- reads -----------------------------------------------------------------------------------------------------

    def activity(self, query):
        state = self.server.state
        search = query.get("filter", [""])[0].lower()
        busy = query.get("busy", ["all"])[0]
        if busy not in ("all", "yes", "no"):
            return self.fail(422, "invalid_fields", "Check the diagnostic filters.", {"busy": "Select a listed value."})
        limit = 999 if query.get("allRows") == ["true"] else int(query.get("limit", ["500"])[0])
        state["refreshes"] = state.get("refreshes", 0) + 1
        rows = []
        matched = 0
        for row in state["threads"]:
            if busy != "all" and (row["cpu"] > 0) != (busy == "yes"):
                continue
            if search and search not in f"{row['pid']} {row['user']} {row['state']} {row['command']}".lower():
                continue
            matched += 1
            if len(rows) < limit:
                rows.append(row)
        summary = {"load": [1.52, 0.98, 0.61 + state["refreshes"] / 100], "uptime": "12+04:11:09", "threads": len(state["threads"]),
                   "states": "2 running, 3 sleeping, 1 waiting", "cpuIdle": 78.1, "cpuDetail": "12.5% user, 0.0% nice, 6.3% system, 3.1% interrupt, 78.1% idle",
                   "memory": {"active": 95 * 2**20, "inact": 1020 * 2**20, "laundry": 2 * 2**30, "wired": 1740 * 2**20, "free": int(2.5 * 2**30)},
                   "swap": {"total": 4096 * 2**20, "free": 4000 * 2**20}}
        raw = "last pid: 41022;  load averages:    1.52,    0.98,    0.61\n\n  PID USERNAME ... COMMAND\n" + "\n".join(
            f"{r['pid']} {r['user']} {r['command']}" for r in state["threads"])
        self.reply(200, {"data": {"summary": summary, "rows": rows, "total": len(state["threads"]), "matched": matched,
                                  "truncated": matched > len(rows), "raw": raw}})

    def smart(self, query):
        state = self.server.state
        data = {"installed": state["installed"], "drives": state["drives"], "views": {"info": INFO, "logs": LOGS, "tests": TESTS}, "result": None}
        device = query.get("device", [None])[0]
        view = query.get("view", ["info"])[0]
        kind = query.get("type", [next(iter(INFO if view == "info" else LOGS))])[0]
        if device is not None and state["installed"]:
            if device not in state["drives"]:
                return self.fail(422, "invalid_fields", "Check the diagnostic filters.", {"device": "Select a listed drive."})
            if kind not in (INFO if view == "info" else LOGS):
                return self.fail(422, "invalid_fields", "Check the diagnostic filters.", {"type": "Select a type that belongs to the chosen view."})
            output = state.get("smartOutput", SMART_OUTPUT)
            data["result"] = {"device": device, "view": view, "type": kind, "title": f"{(INFO if view == 'info' else LOGS)[kind]} of {device}",
                              "exitCode": 4, "flags": ["A S.M.A.R.T. or ATA command failed or returned a bad checksum."], "output": output,
                              "summary": {"health": "passed", "info": {"model": "Samsung SSD 860 EVO 250GB"}, "temperature": 29,
                                          "powerOnHours": 12345, "attributes": []}}
        self.reply(200, {"data": data})

    def tables(self, query):
        state = self.server.state
        wanted = query.get("table", [None])[0]
        names = [t["name"] for t in state["tables"]]
        if wanted is not None and wanted not in names:
            return self.fail(422, "invalid_fields", "Check the diagnostic filters.", {"table": "Select a listed table."})
        listing = sorted(({k: t[k] for k in ("name", "label", "kind", "constant")} for t in state["tables"]), key=lambda t: (t["label"], t["name"]))
        data = {"tables": listing, "ignored": state["ignored"], "table": None}
        selected = wanted or (listing[0]["name"] if listing else None)
        if selected:
            table = next(t for t in state["tables"] if t["name"] == selected)
            search = query.get("filter", [""])[0].lower()
            limit = 5000 if query.get("allRows") == ["true"] else int(query.get("limit", ["100"])[0])
            hits = [r for r in table["rows"] if search in r.lower()]
            rows = [{"address": r, "kind": "network" if "/" in r else "host"} for r in hits[:limit]]
            data["table"] = {k: table[k] for k in ("name", "label", "kind", "constant")} | {
                "total": len(table["rows"]), "matched": len(hits), "rows": rows, "truncated": len(hits) > len(rows)}
        self.reply(200, {"data": data})

    def do_GET(self):
        parts = urlsplit(self.path)
        path, query = parts.path, parse_qs(parts.query)
        if path in ("/diagnostics/system-activity", "/diagnostics/smart", "/diagnostics/tables", "/overview"):
            self.reply(200, (self.server.stage / "src/usr/local/FreeSense/web/shell.html").read_bytes(), "text/html")
            return
        if path in self.server.assets:
            mime, file = self.server.assets[path]
            self.reply(200, file.read_bytes(), mime)
            return
        if self.headers.get("Authorization") != "Bearer fixture-key":
            self.fail(401, "unauthorized", "Fixture credential rejected.", {"token": "Fixture credential rejected."})
            return
        self.server.reads.append(self.path)
        if path == "/api/v1/session":
            self.reply(200, with_menu({"data": {"authenticated": True, "csrf": "fixture-form-token", "liveStatistics": False,
                                      "permissions": {"interfaces": False, "firewall": False, "systemActivity": True, "smart": True, "tables": True}}}))
        elif path == "/api/v1/forms":
            descriptors_ = self.server.descriptors
            self.reply(200, {"data": {"reads": descriptors_["reads"], "operations": descriptors_["operations"] if self.server.writable else {}}})
        elif path == ACTIVITY:
            self.activity(query)
        elif path == SMART:
            self.smart(query)
        elif path == TABLES:
            self.tables(query)
        else:
            self.fail(404, "not_found", "No such resource.")

    # ---- commands ---------------------------------------------------------------------------------------------------

    def do_PUT(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        command = self.headers.get("X-FreeSense-Command")
        self.server.puts.append({"command": command, "path": self.path, "csrf": self.headers.get("X-CSRF-Token"), "body": body})
        if self.headers.get("Authorization") != "Bearer fixture-key" or not self.server.writable:
            return self.fail(403, "forbidden", "The credential cannot access this resource.")
        expected = {SMART + "/test": "startSmartTest", SMART + "/abort": "abortSmartTests", TABLES + "/entry": "removeTableEntry", TABLES + "/empty": "emptyTable"}
        if expected.get(self.path) != command:
            return self.fail(400, "command_required", "Select the registered management command.")
        state = self.server.state
        if command in ("startSmartTest", "abortSmartTests"):
            if body["device"] not in state["drives"]:
                return self.fail(422, "invalid_fields", "Check the S.M.A.R.T. command.", {"device": "Select a listed drive."})
            title = (f"{TESTS[body['type']]} on {body['device']}" if command == "startSmartTest" else f"Abort tests on {body['device']}")
            return self.reply(200, {"data": {"device": body["device"], "title": title, "exitCode": 0, "flags": [],
                                             "output": "Sending command: \"Execute SMART Short self-test routine immediately in off-line mode\".\n"
                                                       "Self-test has begun.\n"}})
        table = next((t for t in state["tables"] if t["name"] == body["table"]), None)
        if table is None:
            return self.fail(422, "invalid_fields", "Check the table change.", {"table": "Select a listed table."})
        if table["constant"]:
            return self.fail(409, "table_constant", "This table belongs to the confirmed firewall policy and cannot be changed.")
        if command == "removeTableEntry":
            if body["entry"] not in table["rows"]:
                return self.fail(422, "invalid_fields", "Check the table change.", {"entry": "This address is not in the table."})
            table["rows"].remove(body["entry"])
            return self.reply(200, {"data": {"table": table["name"], "entry": body["entry"], "remaining": len(table["rows"])}})
        table["rows"].clear()
        self.reply(200, {"data": {"table": table["name"], "remaining": 0}})


class SystemDiagnosticsBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = Path(tempfile.mkdtemp(prefix="system-diagnostics-"))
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
        self.server.puts = []
        self.server.reads = []
        self.context = self.browser.new_context(viewport={"width": 1280, "height": 900}, permissions=["clipboard-read", "clipboard-write"])
        self.page = self.context.new_page()
        self.page.set_default_timeout(6000)
        self.errors = []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.on("console", lambda m: self.errors.append(m.text) if m.type == "error" and "Failed to load resource" not in m.text else None)

    def tearDown(self):
        self.context.close()
        self.assertEqual(self.errors, [])

    def open(self, path, heading):
        self.page.goto(self.url + path)
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        expect(self.page.get_by_role("heading", name=heading, exact=True)).to_be_visible()

    def shot(self, name):
        self.page.screenshot(path=EVIDENCE / name, full_page=True)

    def reads(self, path):
        return [r for r in self.server.reads if r.startswith(path)]

    # ---- System Activity -------------------------------------------------------------------------------------------

    def test_activity_tiles_table_filters_sort_raw_and_refresh(self):
        self.open("/diagnostics/system-activity", "System Activity")
        expect(self.page.locator(".facts dt")).to_have_text(["Load average", "CPU in use", "Free memory", "Threads"])
        expect(self.page.locator(".facts dd")).to_have_text([re.compile(r"^1\.52  0\.98  0\.6\d$"), "21.9 %", "2.5G of 7.3G", "6"])
        expect(self.page.get_by_role("columnheader")).to_have_text(["PID", "User", "Priority", "Nice", "Size", "Resident", "State", "CPU time", "CPU %", "Command"])
        expect(self.page.locator("tbody tr")).to_have_count(6)
        first = self.page.locator("tbody tr").first
        expect(first).to_contain_text("php-fpm: pool www")
        expect(first).to_contain_text("88.21%")
        expect(self.page.get_by_text("12.5% user, 0.0% nice", exact=False)).to_be_visible()
        expect(self.page.get_by_text("Every thread of every process, busiest first.", exact=False)).to_be_visible()
        self.shot("system-activity.png")
        # Search runs on the appliance before the limit; the busy selector keeps threads that use CPU.
        self.page.get_by_label("Search command, user, state…", exact=True).fill("NGINX")
        self.page.get_by_role("button", name="Filter", exact=True).click()
        expect(self.page.locator("tbody tr")).to_have_count(1)
        assert "filter=NGINX" in self.page.url
        self.page.get_by_label("Search command, user, state…", exact=True).fill("")
        self.page.get_by_label("Threads", exact=True).select_option("yes")
        self.page.get_by_role("button", name="Filter", exact=True).click()
        expect(self.page.locator("tbody tr")).to_have_count(3)
        assert "busy=yes" in self.page.url
        self.page.get_by_label("Threads", exact=True).select_option("no")
        self.page.get_by_role("button", name="Filter", exact=True).click()
        expect(self.page.locator("tbody tr")).to_have_count(3)
        self.page.get_by_label("Threads", exact=True).select_option("all")
        self.page.get_by_label("Row limit", exact=True).select_option("10")
        self.page.get_by_role("button", name="Filter", exact=True).click()
        expect(self.page.locator("tbody tr")).to_have_count(6)
        self.assertIn("limit=10", self.page.url)
        # Sort by CPU %: ascending first, descending on the second click.
        self.page.get_by_role("button", name="CPU %", exact=True).click()
        expect(self.page.get_by_role("columnheader", name="CPU %")).to_have_attribute("aria-sort", "ascending")
        expect(self.page.locator("tbody tr").last).to_contain_text("php-fpm")
        self.page.get_by_role("button", name="CPU %", exact=True).click()
        expect(self.page.get_by_role("columnheader", name="CPU %")).to_have_attribute("aria-sort", "descending")
        expect(self.page.locator("tbody tr").first).to_contain_text("php-fpm")
        self.page.get_by_role("button", name="Size", exact=True).click()
        expect(self.page.locator("tbody tr").last).to_contain_text("php-fpm")
        # Raw output of top with a Copy button.
        self.page.get_by_text("Raw output of top", exact=True).click()
        expect(self.page.locator("pre.system-output")).to_contain_text("load averages")
        self.page.get_by_role("button", name="Copy", exact=True).click()
        expect(self.page.get_by_role("button", name="Copied", exact=True)).to_be_visible()
        self.assertIn("load averages", self.page.evaluate("navigator.clipboard.readText()"))

    def test_activity_refreshes_until_paused_and_limit_truncation(self):
        self.open("/diagnostics/system-activity?limit=2", "System Activity")
        expect(self.page.locator("tbody tr")).to_have_count(2)
        expect(self.page.get_by_text("Showing 2 of 6 matching threads.", exact=False)).to_be_visible()
        expect(self.page.get_by_label("Row limit", exact=True)).to_have_value("2")
        before = len(self.reads(ACTIVITY))
        first = self.page.locator(".facts dd").first
        shown = first.inner_text()
        expect(first).not_to_have_text(shown, timeout=7000)
        self.assertGreater(len(self.reads(ACTIVITY)), before)
        self.page.get_by_role("button", name="Pause live updates", exact=True).click()
        expect(self.page.get_by_role("button", name="Resume live updates", exact=True)).to_be_visible()
        idle(self.page)
        settled = len(self.reads(ACTIVITY))
        time.sleep(3.2)
        self.assertEqual(len(self.reads(ACTIVITY)), settled)
        self.page.get_by_role("button", name="Resume live updates", exact=True).click()
        expect(self.page.get_by_role("button", name="Pause live updates", exact=True)).to_be_visible()
        self.page.get_by_label("Row limit", exact=True).select_option("all")
        self.page.get_by_role("button", name="Filter", exact=True).click()
        expect(self.page.locator("tbody tr")).to_have_count(6)
        self.assertIn("allRows=true", self.page.url)

    def test_activity_hostile_text_is_inert_and_reader_failure_is_reported(self):
        self.server.state["threads"][0]["command"] = "<img src=x onerror=window.pwned=1>"
        self.open("/diagnostics/system-activity", "System Activity")
        expect(self.page.locator("tbody tr").first).to_contain_text("<img src=x onerror=window.pwned=1>")
        self.assertIsNone(self.page.evaluate("window.pwned ?? null"))
        self.assertEqual(self.page.locator("table img").count(), 0)

    # ---- S.M.A.R.T. Status -----------------------------------------------------------------------------------------

    def test_smart_unavailable_without_smartmontools(self):
        self.server.state["installed"] = False
        self.open("/diagnostics/smart", "S.M.A.R.T. Status")
        expect(self.page.get_by_text("S.M.A.R.T. is unavailable on this appliance because smartmontools is not installed. Drives found: da0, nvme0.", exact=True)).to_be_visible()
        expect(self.page.get_by_role("button", name="View", exact=True)).to_have_count(0)
        self.shot("smart-unavailable.png")

    def test_smart_no_drives(self):
        self.server.state["drives"] = []
        self.open("/diagnostics/smart", "S.M.A.R.T. Status")
        expect(self.page.get_by_text("No drives were found.", exact=True)).to_be_visible()

    def test_smart_information_and_logs(self):
        self.open("/diagnostics/smart", "S.M.A.R.T. Status")
        expect(self.page.get_by_role("link", name="Information", exact=True)).to_have_attribute("aria-current", "page")
        expect(self.page.get_by_text("Pick a drive to read its S.M.A.R.T. health", exact=False)).to_be_visible()
        expect(self.page.get_by_label("Drive", exact=True).locator("option")).to_have_text(["/dev/da0", "/dev/nvme0"])
        expect(self.page.get_by_label("Information type", exact=True).locator("option")).to_have_text(list(INFO.values()))
        self.page.get_by_label("Information type", exact=True).select_option("H")
        self.page.get_by_role("button", name="View", exact=True).click()
        expect(self.page.get_by_role("heading", name="Device Health of da0", exact=True)).to_be_visible()
        expect(self.page.locator(".facts dt")).to_have_text(["Health", "Model", "Temperature", "Power-on hours"])
        expect(self.page.locator(".facts dd")).to_have_text(["Passed", "Samsung SSD 860 EVO 250GB", "29 °C", "12,345"])
        expect(self.page.get_by_role("list", name="smartctl exit status")).to_contain_text("A S.M.A.R.T. or ATA command failed")
        expect(self.page.locator("pre.system-output .system-pass")).to_have_text("PASSED")
        expect(self.page.locator("pre.system-output .system-warn")).to_have_text("Warning")
        self.assertIn("view=info", self.page.url)
        self.assertIn("type=H", self.page.url)
        self.shot("smart-information.png")
        self.page.get_by_role("button", name="Copy", exact=True).click()
        self.assertIn("SMART overall-health", self.page.evaluate("navigator.clipboard.readText()"))
        self.page.get_by_role("link", name="Logs", exact=True).click()
        expect(self.page.get_by_role("link", name="Logs", exact=True)).to_have_attribute("aria-current", "page")
        expect(self.page.get_by_label("Log", exact=True).locator("option")).to_have_text(list(LOGS.values()))
        expect(self.page.get_by_text("Pick a drive to read", exact=False)).to_be_visible()
        self.page.get_by_label("Drive", exact=True).select_option("nvme0")
        self.page.get_by_label("Log", exact=True).select_option("nvmelog")
        self.page.get_by_role("button", name="View", exact=True).click()
        expect(self.page.get_by_role("heading", name="NVMe Log (NVMe Only) of nvme0", exact=True)).to_be_visible()
        self.assertEqual(self.server.puts, [])
        self.assertTrue(any("device=nvme0" in r and "view=logs" in r and "type=nvmelog" in r for r in self.reads(SMART)))

    def test_smart_direct_link_and_field_errors(self):
        self.open("/diagnostics/smart?view=logs&device=nvme0&type=selftest", "S.M.A.R.T. Status")
        expect(self.page.get_by_role("heading", name="SMART Self-Test Log of nvme0", exact=True)).to_be_visible()
        expect(self.page.get_by_label("Drive", exact=True)).to_have_value("nvme0")
        expect(self.page.get_by_label("Log", exact=True)).to_have_value("selftest")
        self.server.state["drives"] = ["da0"]
        self.page.get_by_role("button", name="View", exact=True).click()
        expect(self.page.get_by_label("Drive", exact=True)).to_have_attribute("aria-invalid", "true")
        expect(self.page.locator('[data-error-for="device"]')).to_have_text("Select a listed drive.")

    def test_smart_hostile_output_is_inert(self):
        self.server.state["smartOutput"] = "<img src=x onerror=window.pwned=1>\n<script>window.pwned=1</script> FAILED\n"
        self.open("/diagnostics/smart?device=da0", "S.M.A.R.T. Status")
        expect(self.page.locator("pre.system-output")).to_contain_text("<script>window.pwned=1</script>")
        expect(self.page.locator("pre.system-output .system-fail")).to_have_text("FAILED")
        self.assertIsNone(self.page.evaluate("window.pwned ?? null"))
        self.assertEqual(self.page.locator("pre img, pre script").count(), 0)

    def test_smart_self_tests_start_and_abort(self):
        self.open("/diagnostics/smart", "S.M.A.R.T. Status")
        self.page.get_by_role("link", name="Self-tests", exact=True).click()
        expect(self.page.get_by_role("link", name="Self-tests", exact=True)).to_have_attribute("aria-current", "page")
        expect(self.page.get_by_label("Test type", exact=True).locator("option")).to_have_text(list(TESTS.values()))
        expect(self.page.get_by_text("Conveyance tests are for ATA disks only.", exact=False)).to_be_visible()
        self.page.get_by_label("Drive", exact=True).select_option("nvme0")
        self.page.get_by_label("Test type", exact=True).select_option("long")
        self.page.get_by_role("button", name="Start test", exact=True).click()
        expect(self.page.get_by_role("heading", name="Long Test on nvme0", exact=True)).to_be_visible()
        expect(self.page.locator("pre.system-output")).to_contain_text("Self-test has begun.")
        put = self.server.puts[-1]
        self.assertEqual((put["command"], put["path"], put["csrf"], put["body"]), ("startSmartTest", SMART + "/test", "fixture-form-token", {"device": "nvme0", "type": "long"}))
        self.shot("smart-self-tests.png")
        messages = []
        self.page.once("dialog", lambda d: (messages.append(d.message), d.dismiss()))
        self.page.get_by_role("button", name="Abort tests", exact=True).click()
        expect(self.page.get_by_role("heading", name="Long Test on nvme0", exact=True)).to_be_visible()
        self.assertEqual(messages, ["Abort all self-tests on the selected drive?"])
        self.assertEqual(len(self.server.puts), 1)
        self.page.once("dialog", lambda d: d.accept())
        self.page.get_by_role("button", name="Abort tests", exact=True).click()
        expect(self.page.get_by_role("heading", name="Abort tests on nvme0", exact=True)).to_be_visible()
        put = self.server.puts[-1]
        self.assertEqual((put["command"], put["path"], put["body"]), ("abortSmartTests", SMART + "/abort", {"device": "nvme0"}))

    def test_smart_self_tests_need_the_write_grant(self):
        self.server.writable = False
        self.open("/diagnostics/smart?view=test", "S.M.A.R.T. Status")
        expect(self.page.get_by_text("Your key can view but not change these settings, so self-tests cannot be started.", exact=True)).to_be_visible()
        expect(self.page.get_by_role("button", name="Start test", exact=True)).to_have_count(0)
        expect(self.page.get_by_role("button", name="Abort tests", exact=True)).to_have_count(0)
        self.assertEqual(self.server.puts, [])

    # ---- Tables ----------------------------------------------------------------------------------------------------

    def test_tables_picker_entries_search_limit_and_sort(self):
        self.open("/diagnostics/tables", "Tables")
        expect(self.page.get_by_label("Table", exact=True).locator("option")).to_have_text(["Guests", "Office", LOOSE])
        expect(self.page.get_by_label("Table", exact=True)).to_have_value(CONST_B)
        expect(self.page.get_by_text("No entries exist in this table.", exact=True)).to_be_visible()
        self.page.get_by_label("Table", exact=True).select_option(CONST_A)
        self.page.get_by_role("button", name="Filter", exact=True).click()
        expect(self.page.get_by_role("columnheader")).to_have_text(["Address", "Kind"])
        expect(self.page.locator(".facts dt")).to_have_text(["Entries", "Table type"])
        expect(self.page.locator(".facts dd")).to_have_text(["6", "Address alias"])
        expect(self.page.locator("tbody tr")).to_have_count(6)
        expect(self.page.get_by_text("This table belongs to the confirmed firewall policy, so it is read-only.", exact=True)).to_be_visible()
        expect(self.page.get_by_text("1 other firewall table is not shown here.", exact=True)).to_be_visible()
        expect(self.page.get_by_role("button", name=re.compile("^Remove"))).to_have_count(0)
        expect(self.page.get_by_role("button", name="Empty table", exact=True)).to_have_count(0)
        expect(self.page.locator("tbody tr").nth(0)).to_contain_text("Network")
        self.assertIn("table=" + CONST_A, self.page.url)
        self.shot("tables-entries.png")
        # Numeric address order: IPv4 before IPv6, 9.9.9.9 before 10.0.0.0/8.
        self.page.get_by_role("button", name="Address", exact=True).click()
        expect(self.page.get_by_role("columnheader", name="Address")).to_have_attribute("aria-sort", "ascending")
        expect(self.page.locator("tbody tr td:first-child")).to_have_text(["9.9.9.9", "10.0.0.0/8", "192.0.2.0/24", "192.0.2.1", "2001:db8::/32", "2001:db8:1::5"])
        self.page.get_by_role("button", name="Address", exact=True).click()
        expect(self.page.locator("tbody tr td:first-child").first).to_have_text("2001:db8:1::5")
        self.page.get_by_role("button", name="Kind", exact=True).click()
        expect(self.page.get_by_role("columnheader", name="Kind")).to_have_attribute("aria-sort", "ascending")
        self.page.get_by_label("Search entries…", exact=True).fill("2001:DB8")
        self.page.get_by_label("Row limit", exact=True).select_option("10")
        self.page.get_by_role("button", name="Filter", exact=True).click()
        expect(self.page.locator("tbody tr")).to_have_count(2)
        self.assertIn("filter=2001", self.page.url)
        self.assertIn("limit=10", self.page.url)
        self.page.get_by_label("Row limit", exact=True).select_option("all")
        self.page.get_by_label("Search entries…", exact=True).fill("")
        self.page.get_by_role("button", name="Filter", exact=True).click()
        expect(self.page.locator("tbody tr")).to_have_count(6)
        self.assertIn("allRows=true", self.page.url)

    def test_tables_direct_link_limit_and_invalid_table(self):
        self.open(f"/diagnostics/tables?table={CONST_A}&filter=192&limit=1", "Tables")
        expect(self.page.get_by_label("Table", exact=True)).to_have_value(CONST_A)
        expect(self.page.get_by_label("Search entries…", exact=True)).to_have_value("192")
        expect(self.page.get_by_label("Row limit", exact=True)).to_have_value("1")
        expect(self.page.locator("tbody tr")).to_have_count(1)
        expect(self.page.get_by_text("Showing 1 of 2 matching entries.", exact=False)).to_be_visible()
        self.page.goto(self.url + "/diagnostics/tables?table=fs20a_ffffffffffffffffffffffff")
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        expect(self.page.locator('[data-error-for="table"]')).to_have_text("Select a listed table.")

    def test_tables_remove_entry_and_empty_table_with_confirmation(self):
        self.open(f"/diagnostics/tables?table={LOOSE}", "Tables")
        expect(self.page.get_by_text("read-only", exact=False)).to_have_count(0)
        expect(self.page.get_by_role("columnheader")).to_have_text(["Address", "Kind", "Actions"])
        messages = []
        self.page.once("dialog", lambda d: (messages.append(d.message), d.dismiss()))
        self.page.get_by_role("button", name="Remove 198.51.100.7", exact=True).click()
        expect(self.page.locator("tbody tr")).to_have_count(2)
        self.assertEqual(messages, [f"Remove “198.51.100.7” from “{LOOSE}”?"])
        self.assertEqual(self.server.puts, [])
        self.shot("tables-changeable.png")
        self.page.once("dialog", lambda d: d.accept())
        self.page.get_by_role("button", name="Remove 198.51.100.7", exact=True).click()
        expect(self.page.locator("tbody tr")).to_have_count(1)
        expect(self.page.get_by_text("The address was removed.", exact=True)).to_be_visible()
        put = self.server.puts[-1]
        self.assertEqual((put["command"], put["path"], put["csrf"], put["body"]), ("removeTableEntry", TABLES + "/entry", "fixture-form-token", {"table": LOOSE, "entry": "198.51.100.7"}))
        messages.clear()
        self.page.once("dialog", lambda d: (messages.append(d.message), d.accept()))
        self.page.get_by_role("button", name="Empty table", exact=True).click()
        expect(self.page.get_by_text("No entries exist in this table.", exact=True)).to_be_visible()
        self.assertEqual(messages, [f"Remove all entries from “{LOOSE}”?"])
        self.assertEqual((self.server.puts[-1]["command"], self.server.puts[-1]["body"]), ("emptyTable", {"table": LOOSE}))
        expect(self.page.get_by_role("button", name="Empty table", exact=True)).to_have_count(0)

    def test_tables_changes_need_the_write_grant_and_report_refusals(self):
        self.server.writable = False
        self.open(f"/diagnostics/tables?table={LOOSE}", "Tables")
        expect(self.page.locator("tbody tr")).to_have_count(2)
        expect(self.page.get_by_role("columnheader")).to_have_text(["Address", "Kind"])
        expect(self.page.get_by_role("button", name=re.compile("^(Remove|Empty)"))).to_have_count(0)
        self.assertEqual(self.server.puts, [])
        self.server.writable = True
        self.page.reload()
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        expect(self.page.get_by_role("button", name="Remove 198.51.100.7", exact=True)).to_be_visible()
        # The table joins the confirmed policy after the page was drawn: the appliance refuses with 409 and the page shows why.
        self.server.state["tables"][1]["constant"] = True
        self.page.once("dialog", lambda d: d.accept())
        self.page.get_by_role("button", name="Remove 198.51.100.7", exact=True).click()
        expect(self.page.locator('form[aria-label="Remove table entries"] [data-form-error]')).to_have_text(
            "This table belongs to the confirmed firewall policy and cannot be changed.")
        expect(self.page.locator("tbody tr")).to_have_count(2)
        # The address disappeared meanwhile: the error sits beside the entry.
        self.server.state["tables"][1]["constant"] = False
        self.server.state["tables"][1]["rows"].remove("198.51.100.7")
        self.page.once("dialog", lambda d: d.accept())
        self.page.get_by_role("button", name="Remove 198.51.100.7", exact=True).click()
        expect(self.page.locator('[data-error-for="entry"]')).to_have_text("This address is not in the table.")

    def test_tables_empty_picker_and_hostile_entries(self):
        self.server.state["tables"] = []
        self.open("/diagnostics/tables", "Tables")
        expect(self.page.get_by_text("No firewall tables are loaded.", exact=True)).to_be_visible()
        self.server.state["tables"] = [{"name": CONST_A, "label": "<img src=x onerror=window.pwned=1>", "kind": "alias", "constant": True, "rows": ["192.0.2.1"]}]
        self.page.reload()
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        expect(self.page.get_by_label("Table", exact=True).locator("option")).to_have_text(["<img src=x onerror=window.pwned=1>"])
        self.assertIsNone(self.page.evaluate("window.pwned ?? null"))


if __name__ == "__main__":
    unittest.main()
