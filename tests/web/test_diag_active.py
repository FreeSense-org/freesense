"""Diagnostics > Test Port and > States > Reset States in Chromium against a fixture appliance.

Run with Python Playwright. The registered command descriptors come from the real PHP classes (PHP 8.6 in Docker);
the shell and page assets are the staged tree (refactor2.0/freesense + candidate overlay + registration edits).
All HTTP data is synthetic. Screenshots go to test-lab/refactor12-diag-active/web.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from playwright.sync_api import expect, sync_playwright
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)
from ui_helpers import workspace_mount
from menu_fixture import with_menu

CANDIDATE = Path(__file__).resolve().parents[3]
EVIDENCE = Path(__file__).resolve().parents[5] / "test-lab/refactor12-diag-active/web"
TEST_PORT = "/diagnostics/test-port"
RESET = "/diagnostics/states/reset"
SOURCES = {"ipv4": {"lan/192.0.2.1": "LAN (192.0.2.1)"}, "ipv6": {"lan/fe80::1%em0": "LAN (fe80::1%em0)"}}


def stage(target: Path) -> Path:
    """The admitted tree is the system under test."""
    return Path(__file__).resolve().parents[2]


def descriptors(root: Path) -> dict:
    code = ('require "/check/freesense/src/usr/local/FreeSense/autoload.php"; $o=[]; '
            'foreach ([new FreeSense\\Http\\Diagnostics\\TestPortForm(), new FreeSense\\Http\\Diagnostics\\ResetStatesForm()] as $c) { $o[$c::OPERATION]=$c->schema(); } echo json_encode($o);')
    out = subprocess.run(["docker", "run", "--rm", "--pull=never", "--network", "none", "-v", f"{workspace_mount(root.parent)}:/check:ro", "-w", "/check",
                          "php:8.6.0-cli", "php", "-r", code], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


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

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in (TEST_PORT, RESET, "/overview"):
            self.reply(200, (self.server.stage / "src/usr/local/FreeSense/web/shell.html").read_bytes(), "text/html")
            return
        if path in self.server.assets:
            mime, file = self.server.assets[path]
            self.reply(200, file.read_bytes(), mime)
            return
        if self.headers.get("Authorization") != "Bearer fixture-key":
            self.reply(401, {"error": {"code": "unauthorized", "fields": {"token": "Fixture credential rejected."}}})
            return
        state = self.server.state
        if path == "/api/v1/session":
            self.reply(200, with_menu({"data": {"authenticated": True, "csrf": "fixture-form-token", "liveStatistics": False,
                                      "permissions": {"interfaces": False, "firewall": False, "testPort": state["testPort"], "resetStates": state["resetStates"], "states": state.get("states", False), "sourceTracking": state.get("sourceTracking", False)}}}))
        elif path == "/api/v1/forms":
            self.reply(200, {"data": {"operations": self.server.descriptors}})
        elif path == "/api/v1" + TEST_PORT:
            self.reply(200, {"data": {"values": {"family": "ipv4", "showtext": False}, "sources": SOURCES}})
        elif path == "/api/v1" + RESET:
            self.reply(200, {"data": {"sourceTracking": state["sticky"]}})
        else:
            self.reply(404, {"error": {"code": "not_found", "message": "No such resource."}})

    def do_PUT(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        command = self.headers.get("X-FreeSense-Command")
        self.server.puts.append({"command": command, "path": self.path, "csrf": self.headers.get("X-CSRF-Token"), "body": body})
        if self.headers.get("Authorization") != "Bearer fixture-key":
            self.reply(403, {"error": {"code": "forbidden", "message": "The credential cannot access this resource.", "fields": {}}})
            return
        status, payload = self.server.answers.pop(0) if self.server.answers else (200, {"data": {}})
        self.reply(status, payload)


class ActiveDiagnosticsBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = Path(tempfile.mkdtemp(prefix="diag-active-"))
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
        self.server.state = {"testPort": True, "resetStates": True, "sticky": False}
        self.server.puts = []
        self.server.answers = []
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

    def shot(self, name):
        self.page.screenshot(path=EVIDENCE / name, full_page=False)

    def answer(self, status, payload):
        self.server.answers.append((status, payload))

    def failed(self, field, message):
        return (422, {"error": {"code": "invalid_fields", "message": "Check the port test settings.", "fields": {field: message}}})

    # ---- Test Port ----------------------------------------------------------------------------------------------

    def test_connect_only_probe_and_result(self):
        self.open(TEST_PORT, "Test Port")
        for label in ["Hostname or IP address", "Port", "IP protocol", "Source address", "Show remote text"]:
            expect(self.page.get_by_label(label, exact=label == "Port")).to_have_count(1)
        expect(self.page.get_by_label("Include Source port")).not_to_be_checked()
        expect(self.page.get_by_label("Source address")).to_have_value("auto")
        expect(self.page.get_by_label("Source address").locator("option")).to_have_text(["Any", "LAN (192.0.2.1)"])
        self.page.get_by_label("Hostname or IP address").fill("example.net")
        self.page.get_by_label("Port", exact=True).fill("443")
        self.answer(200, {"data": {"ok": True, "timed_out": False, "oversized": False, "output": ""}})
        self.page.get_by_role("button", name="Test port", exact=True).click()
        expect(self.page.get_by_text("Port test to host: example.net Port: 443 successful.")).to_be_visible()
        expect(self.page.locator("pre")).to_have_count(0)
        self.assertEqual(len(self.server.puts), 1)
        put = self.server.puts[0]
        self.assertEqual((put["command"], put["path"], put["csrf"]), ("runTestPort", "/api/v1" + TEST_PORT, "fixture-form-token"))
        self.assertEqual(put["body"], {"host": "example.net", "port": 443, "family": "ipv4", "source": "auto", "showtext": False})
        self.shot("test-port-connected.png")
        self.answer(200, {"data": {"ok": False, "timed_out": False, "oversized": False, "output": ""}})
        self.page.get_by_role("button", name="Test port", exact=True).click()
        expect(self.page.get_by_text("Connection failed.")).to_be_visible()
        self.answer(200, {"data": {"ok": False, "timed_out": True, "oversized": False, "output": ""}})
        self.page.get_by_role("button", name="Test port", exact=True).click()
        expect(self.page.get_by_text("The connection attempt timed out.")).to_be_visible()

    def test_remote_text_source_port_and_source_choices(self):
        self.open(TEST_PORT, "Test Port")
        self.page.get_by_label("Hostname or IP address").fill("fe80::2")
        self.page.get_by_label("Port", exact=True).fill("22")
        self.page.get_by_label("IP protocol").select_option("ipv6")
        expect(self.page.get_by_label("Source address").locator("option")).to_have_text(["Any", "LAN (fe80::1%em0)"])
        self.page.get_by_label("Source address").select_option("lan/fe80::1%em0")
        self.page.get_by_label("Include Source port").check()
        self.page.get_by_label("Source port", exact=True).fill("40000")
        self.page.get_by_label("Show remote text").check()
        self.answer(200, {"data": {"ok": True, "timed_out": False, "oversized": False, "output": "SSH-2.0-OpenSSH_9.9\nsecond line"}})
        self.page.get_by_role("button", name="Test port", exact=True).click()
        expect(self.page.locator("pre")).to_have_text("SSH-2.0-OpenSSH_9.9\nsecond line")
        expect(self.page.get_by_role("button", name="Copy")).to_be_visible()
        self.assertEqual(self.server.puts[0]["body"], {"host": "fe80::2", "port": 22, "srcport": 40000, "family": "ipv6",
                                                       "source": "lan/fe80::1%em0", "showtext": True})
        self.shot("test-port-remote-text.png")
        self.page.get_by_label("IP protocol").select_option("ipv4")
        expect(self.page.get_by_label("Source address")).to_have_value("auto")
        self.answer(200, {"data": {"ok": False, "timed_out": False, "oversized": False, "output": ""}})
        self.page.get_by_label("Hostname or IP address").fill("192.0.2.9")
        self.page.get_by_role("button", name="Test port", exact=True).click()
        expect(self.page.get_by_text('No output received, or connection failed. Try with "Show remote text" unchecked first.')).to_be_visible()
        self.answer(200, {"data": {"ok": True, "timed_out": False, "oversized": True, "output": ""}})
        self.page.get_by_role("button", name="Test port", exact=True).click()
        expect(self.page.get_by_text("The server sent more text than can be shown.")).to_be_visible()

    def test_validation_before_and_after_the_request(self):
        self.open(TEST_PORT, "Test Port")
        host, port = self.page.get_by_label("Hostname or IP address"), self.page.get_by_label("Port", exact=True)
        submit = self.page.get_by_role("button", name="Test port", exact=True)
        submit.click()
        expect(host).to_have_attribute("aria-invalid", "true")
        host.fill("::1")
        port.fill("443")
        submit.click()
        expect(host).to_have_attribute("aria-invalid", "true")
        host.fill("example.net")
        port.fill("70000")
        submit.click()
        expect(port).to_have_attribute("aria-invalid", "true")
        self.assertEqual(self.server.puts, [])
        port.fill("443")
        self.answer(*self.failed("source", "Choose a current source address for this IP protocol."))
        submit.click()
        expect(self.page.locator('[data-error-for="source"]')).to_have_text("Choose a current source address for this IP protocol.")
        expect(self.page.get_by_label("Source address")).to_have_attribute("aria-invalid", "true")
        self.assertEqual(len(self.server.puts), 1)

    def test_link_prefill_waits_for_submission(self):
        self.open(TEST_PORT + "?host=2001%3Adb8%3A%3A2&port=8443", "Test Port")
        expect(self.page.get_by_label("Hostname or IP address")).to_have_value("2001:db8::2")
        expect(self.page.get_by_label("Port", exact=True)).to_have_value("8443")
        expect(self.page.get_by_label("IP protocol")).to_have_value("ipv6")
        self.assertEqual(self.server.puts, [])

    def test_hostile_remote_text_is_inert(self):
        self.open(TEST_PORT, "Test Port")
        self.page.get_by_label("Hostname or IP address").fill("example.net")
        self.page.get_by_label("Port", exact=True).fill("80")
        self.page.get_by_label("Show remote text").check()
        text = "<img src=x onerror=window.pwned=1><script>window.pwned=1</script>"
        self.answer(200, {"data": {"ok": True, "timed_out": False, "oversized": False, "output": text}})
        self.page.get_by_role("button", name="Test port", exact=True).click()
        expect(self.page.locator("pre")).to_have_text(text)
        self.assertIsNone(self.page.evaluate("window.pwned ?? null"))
        self.assertEqual(self.page.locator("pre img, pre script").count(), 0)

    def test_menu_follows_grants(self):
        self.page.goto(self.url + "/overview")
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        self.page.locator('.shell-group > summary[title="Diagnostics"]').click()
        expect(self.page.get_by_role("link", name="Test Port", exact=True)).to_be_visible()
        # Reset States is a tab of States in the old menu: the menu entry States opens it when only that grant is held.
        expect(self.page.locator("nav").get_by_role("link", name="States", exact=True)).to_have_attribute("href", "/diagnostics/states/reset")
        self.page.get_by_role("link", name="Test Port", exact=True).click()
        expect(self.page.get_by_role("heading", name="Test Port", exact=True)).to_be_visible()
        self.page.close()
        self.server.state.update(testPort=False, resetStates=False)
        self.page = self.browser.new_page(viewport={"width": 1280, "height": 900})
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.goto(self.url + "/overview")
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        self.page.wait_for_timeout(500)
        # The held pages go away; no greyed stub of an unported page remains (Command Prompt was removed from the menu).
        expect(self.page.locator("#menu-diagnostics-test-port")).to_be_hidden()
        expect(self.page.locator("#menu-diagnostics-states")).to_be_hidden()
        expect(self.page.locator("#menu-diagnostics-reboot")).to_be_hidden()
        expect(self.page.locator("#menu-diagnostics-command-prompt")).to_have_count(0)

    def test_page_without_grant_is_refused(self):
        self.server.state.update(testPort=False, resetStates=False)
        self.page.goto(self.url + TEST_PORT)
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        expect(self.page.get_by_label("Hostname or IP address")).to_have_count(0)
        self.page.goto(self.url + RESET)
        expect(self.page.get_by_role("button", name="Reset", exact=True)).to_have_count(0)
        self.assertEqual(self.server.puts, [])

    # ---- Reset States -------------------------------------------------------------------------------------------

    def test_reset_confirmation_and_result(self):
        # The States strip lists the pages the key may open: grant the sibling pages so the full strip shows.
        self.server.state.update({"states": True, "sourceTracking": True})
        self.open(RESET, "Reset States")
        expect(self.page.locator("[data-tabs]").get_by_role("link", name="States", exact=True)).to_have_attribute("href", "/diagnostics/states")
        expect(self.page.get_by_role("link", name="Reset States", exact=True).and_(self.page.locator("[data-tabs] a"))).to_have_attribute("aria-current", "page")
        expect(self.page.get_by_label("Firewall state table")).not_to_be_checked()
        expect(self.page.get_by_label("Source tracking table")).to_have_count(0)
        self.shot("reset-states.png")
        reset = self.page.get_by_role("button", name="Reset", exact=True)
        # Nothing selected: inline message, no confirmation, no request.
        dialogs, accept = [], []
        self.page.on("dialog", lambda d: (dialogs.append(d.message), d.accept() if accept else d.dismiss()))
        reset.click()
        expect(self.page.locator('[data-error-for="statetable"]')).to_have_text("Please select at least one reset option")
        self.assertEqual((dialogs, self.server.puts), ([], []))
        self.page.get_by_label("Firewall state table").check()
        reset.click()
        self.page.wait_for_timeout(300)
        self.assertEqual(len(dialogs), 1)
        self.assertIn("Do you really want to reset the selected states?", dialogs[0])
        self.assertEqual(self.server.puts, [], "Dismissing the confirmation must not reset anything.")
        accept.append(True)
        self.answer(200, {"data": {"states": True, "sources": False, "message": "The state table has been flushed successfully."}})
        reset.click()
        expect(self.page.locator("#feedback")).to_have_text("The state table has been flushed successfully.")
        self.assertEqual(len(self.server.puts), 1)
        put = self.server.puts[0]
        self.assertEqual((put["command"], put["path"], put["csrf"]), ("resetStates", "/api/v1" + RESET, "fixture-form-token"))
        self.assertEqual(put["body"], {"statetable": True, "sourcetracking": False, "confirm": True})
        expect(self.page.get_by_label("Firewall state table")).not_to_be_checked()
        self.shot("reset-states-done.png")

    def test_source_tracking_only_with_sticky_connections(self):
        self.server.state["sticky"] = True
        self.open(RESET, "Reset States")
        self.page.on("dialog", lambda d: d.accept())
        expect(self.page.get_by_label("Source tracking table")).to_be_visible()
        self.page.get_by_label("Source tracking table").check()
        self.answer(200, {"data": {"states": False, "sources": True, "message": "The source tracking table has been flushed successfully."}})
        self.page.get_by_role("button", name="Reset", exact=True).click()
        expect(self.page.locator("#feedback")).to_have_text("The source tracking table has been flushed successfully.")
        self.assertEqual(self.server.puts[0]["body"], {"statetable": False, "sourcetracking": True, "confirm": True})
        self.shot("reset-source-tracking.png")

    def test_failure_and_interrupted_connection(self):
        self.open(RESET, "Reset States")
        self.page.on("dialog", lambda d: d.accept())
        self.page.get_by_label("Firewall state table").check()
        self.answer(503, {"error": {"code": "reset_failed", "message": "The state table could not be flushed.", "fields": {}}})
        self.page.get_by_role("button", name="Reset", exact=True).click()
        expect(self.page.locator('form[aria-label="Reset states"] [data-form-error]')).to_have_text("The state table could not be flushed.")
        self.page.route("**/api/v1/diagnostics/states/reset", lambda r: r.abort() if r.request.method == "PUT" else r.continue_())
        self.page.get_by_role("button", name="Reset", exact=True).click()
        expect(self.page.locator("#feedback")).to_contain_text("The connection was interrupted")
        self.assertEqual(len(self.server.puts), 1)


if __name__ == "__main__":
    unittest.main()
