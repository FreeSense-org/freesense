"""System > REST API (Settings, Listeners, All Keys, My API Keys, Guide, API Explorer) and Status > REST API in Chromium against
the real management router (PHP 8.6 in Docker) on a synthetic configuration (tests/fixtures/rest-api/harness.php). Listener
processes and the packet filter are not started. Screenshots go to test-lab/api-pages-20261128/web.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import json
import os
import re
import subprocess
import tempfile
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock, Thread

from playwright.sync_api import expect, sync_playwright
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)
from ui_helpers import signed_in, workspace_mount

STAGE = Path(__file__).resolve().parents[2]
EVIDENCE = Path(__file__).resolve().parents[5] / "test-lab/api-pages-20261128/web"
SETTINGS = "/system/rest-api/settings"
LISTENERS = "/system/rest-api/listeners"
KEYS = "/system/rest-api/keys"
MINE = "/system/rest-api/my-keys"
STATUS = "/status/rest-api"
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; font-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")


class Harness:
    def __init__(self):
        self.process = subprocess.Popen(
            ["docker", "run", "--rm", "-i", "--pull=never", "--network", "none", "-v", f"{workspace_mount(STAGE.parent)}:/check:ro", "-w", "/check",
             "php:8.6.0-cli", "php", "/check/freesense/tests/fixtures/rest-api/harness.php"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open(Path(tempfile.gettempdir()) / f"rest-api-harness-{os.getpid()}.err", "w"),
            text=True, encoding="utf-8", bufsize=1)
        self.lock = Lock()

    def ask(self, payload):
        with self.lock:
            self.process.stdin.write(json.dumps(payload) + "\n")
            self.process.stdin.flush()
            line = self.process.stdout.readline()
            if not line.strip():
                raise RuntimeError("The PHP harness stopped: exit code %s" % self.process.poll())
            return json.loads(line)

    def close(self):
        self.process.stdin.close()
        self.process.wait(timeout=20)


class Appliance(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, status, data, mime, extra=None):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", CSP)
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass

    def forward(self):
        path = self.path.split("?")[0]
        if path.startswith("/assets/"):
            file = STAGE / "src/usr/local/www" / path.lstrip("/")
            if not file.is_file():
                self.send(404, b"", "text/plain")
                return
            kind = {".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2", ".svg": "image/svg+xml"}[file.suffix]
            self.send(200, file.read_bytes(), kind)
            return
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8") if length else ""
        headers = {name: value for name, value in self.headers.items()
                   if name.lower() in {"authorization", "origin", "x-freesense-command", "content-type"}}
        self.server.log.append({"method": self.command, "path": self.path, "body": body, "command": headers.get("X-FreeSense-Command")})
        packet = self.server.harness.ask({"method": self.command, "uri": self.path, "headers": headers, "body": body, "port": self.server.server_port})
        data = packet["body"].encode() if isinstance(packet["body"], str) else json.dumps(packet["body"]).encode()
        self.send(packet["status"], data, packet["type"] + ("" if packet["type"] == "application/json" else "; charset=utf-8"), packet["headers"] or {})

    do_GET = do_POST = do_PUT = forward


class RestApiBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.harness = Harness()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Appliance)
        cls.server.harness, cls.server.log = cls.harness, []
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
        cls.harness.close()

    def setUp(self):
        self.harness.ask({"control": "reset"})
        self.context = self.browser.new_context(viewport={"width": 1280, "height": 800})
        self.page = self.context.new_page()
        self.page.set_default_timeout(15000)
        self.errors = []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.on("console", lambda m: self.errors.append(m.text) if m.type == "error" and "Failed to load resource" not in m.text else None)
        self.server.log.clear()

    def tearDown(self):
        self.context.close()
        self.assertEqual([], self.errors)

    def sign_in(self, path, user="admin"):
        self.page.goto(self.url + path)
        self.page.get_by_label("User name", exact=True).fill(user)
        self.page.get_by_label("Password", exact=True).fill("fixture-pass")
        self.page.get_by_role("button", name="Sign in").click()
        signed_in(self.page)

    def config(self):
        return self.harness.ask({"control": "config"})["xml"]

    def puts(self, command):
        return [item for item in self.server.log if item["command"] == command]

    def theme(self, scheme):
        self.page.evaluate("scheme => { document.documentElement.dataset.mode = scheme; document.documentElement.dataset.bsTheme = scheme; }", scheme)

    def shots(self, name):
        for width, height, size in ((1280, 800, "desktop"), (390, 844, "mobile")):
            self.page.set_viewport_size({"width": width, "height": height})
            for scheme in ("light", "dark"):
                self.theme(scheme)
                self.page.wait_for_timeout(300)
                self.page.screenshot(path=EVIDENCE / f"{name}-{size}-{scheme}.png", full_page=True)
                overflow = self.page.evaluate("() => document.documentElement.scrollWidth - document.documentElement.clientWidth")
                self.assertLessEqual(overflow, 1, f"{name} {size} {scheme} scrolls sideways")
        self.page.set_viewport_size({"width": 1280, "height": 800})

    def test_settings_have_the_pinned_tiles_panels_fields_and_help(self):
        self.sign_in(SETTINGS)
        expect(self.page.locator("[data-rest-api-tiles] [data-stat-tile]")).to_have_count(5)
        self.assertEqual(self.page.locator("[data-settings-section] [data-panel-title]").all_text_contents(), ["General", "Access", "Request Log"])
        names = self.page.locator("#content form [name], #content form [data-computed]").evaluate_all(
            "items => items.map(item => item.getAttribute('name') || item.dataset.computed).filter(name => name !== 'revision')")
        self.assertEqual(names, ["enable", "guiapi", "allowednetworks", "allowhttp", "log_level", "log_days", "log_mb"])
        expect(self.page.get_by_label("Enable", exact=True)).to_be_checked()
        expect(self.page.get_by_label("WebGUI port", exact=True)).to_be_checked()
        expect(self.page.get_by_label("Allow HTTP", exact=True)).not_to_be_checked()
        expect(self.page.get_by_label("Allow HTTP", exact=True)).to_be_enabled()
        expect(self.page.locator("[data-http-warning]")).to_be_hidden()
        expect(self.page.get_by_text("Enable the REST API at /api/v1/")).to_be_visible()
        expect(self.page.get_by_text("Serve the API on the WebGUI port too")).to_be_visible()
        expect(self.page.get_by_text("Accept API requests over plain HTTP")).to_be_visible()
        expect(self.page.get_by_text("Clean up", exact=True)).to_be_visible()
        expect(self.page.get_by_label("Allowed networks", exact=True)).to_have_attribute("placeholder", "192.168.1.0/24 2001:db8::/48")
        self.assertEqual(self.page.get_by_label("Log", exact=True).locator("option").all_text_contents(),
                         ["Nothing", "Failed requests (4xx and 5xx)", "Changes and failed requests", "Every request"])
        expect(self.page.get_by_role("link", name="Request log").first).to_be_visible()
        expect(self.page.locator("#page-crumb")).to_have_text("System / REST API / Settings")
        for label in ("Settings", "Listeners", "All Keys", "Guide", "API Explorer"):
            expect(self.page.locator("[data-page-tabs]").get_by_role("link", name=label, exact=True)).to_be_visible()
        self.shots("settings")

    def test_settings_save_changes_the_configuration(self):
        self.sign_in(SETTINGS)
        self.page.get_by_label("Enable", exact=True).uncheck()
        self.page.get_by_label("WebGUI port", exact=True).uncheck()
        self.page.get_by_label("Keep for (days)", exact=True).fill("7")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_contain_text("REST API settings saved.")
        xml = self.config()
        self.assertNotIn("<enable/><allowednetworks>", xml)
        self.assertIn("<noguiapi/>", xml)
        self.assertIn("<log_days>7</log_days>", xml)
        expect(self.page.get_by_label("Enable", exact=True)).not_to_be_checked()
        expect(self.page.locator("[data-rest-api-tiles]")).to_contain_text("Disabled")

    def test_allow_http_warns_while_ticked_and_saves_both_ways(self):
        self.sign_in(SETTINGS)
        warning = self.page.locator("[data-http-warning]")
        box = self.page.get_by_label("Allow HTTP", exact=True)
        box.check()
        expect(warning).to_have_text("The API will be reachable unencrypted on the LAN on port 80: keys and data can be read.")
        box.uncheck()
        expect(warning).to_be_hidden()
        box.check()
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_contain_text("REST API settings saved.")
        self.assertIn("<httpport>80</httpport>", self.config())
        expect(self.page.get_by_label("Allow HTTP", exact=True)).to_be_checked()
        expect(self.page.locator("[data-http-warning]")).to_be_visible()
        expect(self.page.locator("[data-rest-api-tiles]")).to_contain_text("http(s)://")
        self.shots("settings-http")
        self.page.get_by_label("Allow HTTP", exact=True).uncheck()
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("[data-rest-api-tiles]")).not_to_contain_text("http(s)://")
        self.assertNotIn("allowhttp", self.config())

    def test_an_imported_allow_http_of_an_https_firewall_stays_off(self):
        self.harness.ask({"control": "reset", "allowhttp": True})
        self.assertIn("<allowhttp/>", self.config())
        self.sign_in(SETTINGS)
        expect(self.page.get_by_label("Allow HTTP", exact=True)).not_to_be_checked()
        expect(self.page.locator("[data-http-warning]")).to_be_hidden()

    def test_settings_field_error_stays_beside_the_field(self):
        self.sign_in(SETTINGS)
        self.page.get_by_label("Allowed networks", exact=True).fill("nope")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.get_by_text('"nope" is not a valid address or network.')).to_be_visible()

    def test_listeners_list_add_edit_disable_and_delete(self):
        self.sign_in(LISTENERS)
        rows = self.page.locator("#content tbody tr")
        expect(rows).to_have_count(2)
        expect(self.page.locator("#page-crumb")).to_have_text("System / REST API / Listeners")
        expect(rows.nth(0)).to_contain_text("Address already in use.")
        expect(rows.nth(0)).to_contain_text("Read-only")
        expect(rows.nth(0)).to_contain_text("From 203.0.113.0/24")
        expect(rows.nth(1)).to_contain_text("Disabled")
        self.shots("listeners")
        self.page.get_by_label("Access", exact=True).select_option("rw")
        expect(rows).to_have_count(1)
        self.page.get_by_label("Access", exact=True).select_option("")
        self.page.get_by_role("button", name="Add listener").first.click()
        dialog = self.page.get_by_role("dialog")
        expect(dialog.get_by_label("Port", exact=True)).to_have_value("8443")
        expect(dialog.get_by_label("Read-only", exact=True)).to_be_checked()
        expect(dialog.get_by_label("Rate limit", exact=True)).to_have_value("10")
        self.shot_dialog("listener-editor")
        dialog.get_by_label("Port", exact=True).fill("443")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(dialog.get_by_text("Port 443 is used by the WebUI or SSH.", exact=False)).to_be_visible()
        dialog.get_by_label("Port", exact=True).fill("8444")
        dialog.get_by_label("Description", exact=True).fill("Lab API")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(rows).to_have_count(3)
        self.assertIn("<port>8444</port>", self.config())
        self.page.get_by_role("button", name="Disable Lab API").click()
        expect(self.page.get_by_role("button", name="Enable Lab API")).to_be_visible()
        self.page.once("dialog", lambda box: box.accept())
        self.page.get_by_role("button", name="Delete Lab API").click()
        expect(rows).to_have_count(2)
        self.assertNotIn("Lab API", self.config())

    def shot_dialog(self, name):
        for width, height, size in ((1280, 800, "desktop"), (390, 844, "mobile")):
            self.page.set_viewport_size({"width": width, "height": height})
            for scheme in ("light", "dark"):
                self.theme(scheme)
                self.page.wait_for_timeout(300)
                self.page.screenshot(path=EVIDENCE / f"{name}-{size}-{scheme}.png")
        self.page.set_viewport_size({"width": 1280, "height": 800})

    def test_all_keys_list_filters_and_revokes(self):
        self.sign_in(KEYS)
        rows = self.page.locator("#content tbody tr")
        expect(rows).to_have_count(5)
        self.assertEqual([text for text in self.page.locator("#content thead th").all_text_contents() if text],
                         ["Key", "User", "Status", "Access", "Created", "Last used", "Actions"])
        expect(rows.nth(0)).to_contain_text("192.0.2.40")
        expect(rows.nth(1)).to_contain_text("Scope limited")
        expect(rows.nth(3)).to_contain_text("User has no REST API access")
        self.shots("all-keys")
        self.page.get_by_role("button", name="Select unusable (3)").click()
        expect(self.page.locator("[data-bulk-bar]")).to_contain_text("3 selected")
        with self.page.expect_response(lambda response: "state=revoked" in response.url):
            self.page.get_by_label("Status", exact=True).select_option("revoked")
        expect(rows).to_have_count(1)
        self.page.get_by_label("Status", exact=True).select_option("")
        expect(rows).to_have_count(5)
        self.page.once("dialog", lambda box: box.accept())
        self.page.get_by_role("button", name="Revoke fsk_000000000001", exact=True).click()
        expect(self.page.get_by_role("button", name="Revoke fsk_000000000001", exact=True)).to_have_count(0)
        self.assertEqual(self.config().count("<revoked>"), 2)

    def test_create_key_in_one_modal_and_show_it_once(self):
        self.sign_in(KEYS)
        self.page.get_by_role("button", name="Create key").click()
        dialog = self.page.get_by_role("dialog")
        dialog.get_by_label("Find a local user", exact=True).fill("autom")
        expect(dialog.get_by_label("Description", exact=True)).to_be_visible()
        dialog.get_by_label("Description", exact=True).fill("Backup job")
        dialog.get_by_label("Read-only", exact=True).check()
        dialog.get_by_label("Only the scopes selected below", exact=True).check()
        dialog.locator("[data-scope-table] input[type=checkbox]").first.check()
        self.shot_dialog("create-key")
        dialog.get_by_role("button", name="Create key", exact=True).click()
        expect(dialog.get_by_text("Copy this key now.", exact=False)).to_be_visible()
        expect(dialog.get_by_text("curl -H", exact=False)).to_be_visible()
        self.assertTrue(re.fullmatch(r"fsk_[0-9a-f]{12}_[A-Za-z0-9_-]{43}", dialog.get_by_label("New API key").input_value()))
        dialog.get_by_role("button", name="Done, I have copied it").click()
        expect(self.page.locator("#content tbody tr")).to_have_count(6)
        self.assertIn("<descr>Backup job</descr>", self.config())

    def test_empty_lists_and_disabled_warnings(self):
        self.harness.ask({"control": "reset", "enabled": False, "empty": True})
        self.sign_in(KEYS)
        expect(self.page.get_by_text("The REST API is disabled.", exact=False)).to_be_visible()
        expect(self.page.get_by_text("No API keys yet.")).to_be_visible()
        self.page.goto(self.url + LISTENERS)
        expect(self.page.get_by_text("The API is served on the WebGUI port only.")).to_be_visible()
        expect(self.page.get_by_text("The REST API is disabled, so no listener runs.")).to_be_visible()
        self.shots("listeners-empty")

    def test_status_page_tiles_chart_log_filters_and_clear(self):
        self.sign_in(STATUS)
        expect(self.page.locator("[data-rest-api-tiles] [data-stat-tile]")).to_have_count(5)
        expect(self.page.locator("[data-rest-api-chart]")).to_be_visible()
        log = self.page.locator("[data-rest-api-log]")
        expect(log.locator("[data-count]")).to_have_text("40 entries")
        expect(log.locator("tbody tr")).to_have_count(25)
        self.shots("status")
        with self.page.expect_response(lambda response: "status=failed" in response.url):
            log.get_by_label("Status", exact=True).select_option("failed")
        expect(log.locator("[data-count]")).to_have_text("5 entries")
        self.assertIn("status=failed", self.page.url)
        log.get_by_label("Status", exact=True).select_option("")
        log.get_by_label("Search the log").fill("rules monitoring")
        expect(log.locator("[data-count]")).not_to_have_text("40 entries")
        log.locator("summary").first.click()
        expect(log.get_by_text("ansible-httpget").first).to_be_visible()
        with self.page.expect_download() as download:
            self.page.get_by_role("button", name="Download").click()
        self.assertEqual(download.value.suggested_filename, "restapi-log.jsonl")
        self.page.once("dialog", lambda box: box.accept())
        self.page.get_by_role("button", name="Clear log").click()
        expect(self.page.locator("[data-rest-api-log] [data-count]")).to_have_text("0 entries")

    def test_an_account_without_api_access_signs_in_to_its_own_pages_only(self):
        self.sign_in("/", user="operator")
        expect(self.page.get_by_role("heading", name="Assigned interfaces")).to_be_visible()
        hrefs = self.page.locator("nav a[data-page]:not([hidden])").evaluate_all("links => links.map(link => link.pathname)")
        self.assertFalse([path for path in hrefs if "rest-api" in path or path.startswith("/firewall")], hrefs)
        for path in (SETTINGS, KEYS, MINE, STATUS):
            self.page.goto(self.url + path)
            expect(self.page.locator("#feedback")).not_to_have_text("Loading…")
            expect(self.page.locator("#content form, #content table")).to_have_count(0)

    def test_my_keys_guide_and_explorer(self):
        self.sign_in(MINE, user="automation")
        expect(self.page.locator("#content tbody tr")).to_have_count(2)
        expect(self.page.get_by_text("A key can do exactly what your account can do in the GUI", exact=False)).to_be_visible()
        self.shots("my-keys")
        self.page.goto(self.url + "/system/rest-api/guide")
        expect(self.page.locator("[data-accordion] > details")).to_have_count(4)
        self.page.goto(self.url + "/system/rest-api/explorer")
        catalog = self.page.locator("[data-rest-api-explorer]")
        expect(catalog).to_be_visible()
        search = catalog.get_by_role("searchbox")
        search.fill("no-such-operation-explorer-test")
        expect(catalog.get_by_text("No matching endpoints.")).to_be_visible()
        search.fill("")
        catalog.get_by_role("combobox", name="All methods").select_option("GET")
        first = catalog.locator("[data-fs-explorer-endpoints] button").first
        first.click()
        expect(catalog.locator("[data-fs-explorer-reference] > header code")).to_have_text(first.locator("code").inner_text())
        self.page.set_viewport_size({"width": 360, "height": 800})
        left = catalog.locator("[data-fs-explorer-catalog]").bounding_box()
        right = catalog.locator("[data-fs-explorer-reference]").bounding_box()
        self.assertAlmostEqual(left["x"], right["x"], delta=1)
        self.assertGreaterEqual(right["y"], left["y"] + left["height"] - 1)


if __name__ == "__main__":
    unittest.main()
