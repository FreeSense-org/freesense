"""System > Setup Guide in Chromium against a fixture appliance. All data is synthetic.

Run with Python Playwright (Chrome channel on Windows). The command descriptors and the page data come from the real PHP classes
(PHP 8.6 in Docker, a synthetic first-boot configuration); the page assets and shell are the staged tree. The fixture server mimics
check, finish, skip and confirm. Screenshots of every step go to test-lab/freesense20-ui/setup-guide.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import copy
import json
import os
import subprocess
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright
from language_fixture import bundle, is_bundle
from menu_fixture import with_menu
from ui_helpers import value_of, workspace_mount

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = Path(__file__).resolve().parents[5] / "test-lab/freesense20-ui/setup-guide"
PAGE = "/system/setup-guide"
API = "/api/v1" + PAGE
COMMANDS = {"checkSetupGuide": API + "/check", "finishSetupGuide": API, "skipSetupGuide": API + "/skip", "confirmSetupGuide": API + "/confirm"}
PHP = r'''
require "/check/freesense/src/usr/local/FreeSense/autoload.php";
require "/check/freesense/tests/IfconfigFixture.php";
use FreeSense\Auth\Accounts\AdministratorAccount;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\System\SetupGuideForm;
use FreeSense\Http\System\SetupGuidePage;
use FreeSense\Installer\FirstBootSettings;
$xml = AdministratorAccount::withHash(FirstBootSettings::fromArray(["version" => FirstBootSettings::VERSION, "hostname" => "edge1", "domain" => "home.arpa",
	"wan" => ["device" => "igc0"], "lan" => ["device" => "igc1", "address" => "192.168.1.1", "prefix" => 24]])->apply(ConfigurationStore::INITIAL_XML),
	password_hash("synthetic", PASSWORD_BCRYPT));
mkdir("/tmp/guide", 0700);
$store = new ConfigurationStore("/tmp/guide");
$store->save($xml);
$collector = IfconfigFixture::collector("igc0: flags=8843<UP,BROADCAST,RUNNING> metric 0 mtu 1500\n\tether 52:54:00:00:00:01\nigc1: flags=8843<UP,BROADCAST,RUNNING> metric 0 mtu 1500\n\tether 52:54:00:00:00:02\n");
$page = new SetupGuidePage(static fn(): array => $collector->collect()->devices);
$out = ["data" => $page->read($store, $store->document(), SetupGuideForm::PATH)->packet()["body"]["data"], "forms" => []];
foreach (SetupGuideForm::cases() as $case) { $out["forms"][$case->value] = $case->schema(); }
echo json_encode($out);
'''


def fixture() -> dict:
    out = subprocess.run(["docker", "run", "--rm", "--pull=never", "--network", "none", "-v", f"{workspace_mount(ROOT.parent)}:/check:ro", "-w", "/check",
                          "php:8.6.0-cli", "php", "-r", PHP], check=True, capture_output=True, text=True, env={**os.environ, "MSYS_NO_PATHCONV": "1"}).stdout
    return json.loads(out)


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body, mime="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", mime + ("; charset=utf-8" if mime == "text/html" else ""))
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

    def session(self):
        session = {"authenticated": True,"csrf": "fixture-form-token", "liveStatistics": False,
                   "permissions": {"interfaces": False, "firewall": False}}
        if self.server.admin:
            # General Setup gives "/" somewhere else to land: without a dashboard the shell opens the first page it may.
            session["permissions"] |= {"setupGuide": True, "generalSetup": True}
            session["setupGuide"] = {"pending": self.server.data["pending"], "confirm": bool(self.server.data["guard"] and self.server.data["guard"]["armed"])}
        self.reply(200, with_menu({"data": session}))

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path == "/api/v1/session/sign-in" and self.server.language:
            self.session()
        else:
            self.fail(404, "not_found", "No such resource.")

    def do_GET(self):
        path = urlsplit(self.path).path
        if path in ("/", PAGE, "/overview"):
            shell = (ROOT / "src/usr/local/FreeSense/web/shell.html").read_bytes()
            if self.server.language:
                # The local sign-in page: it reads the account's preferences, so the whole shell speaks the account's language.
                shell = shell.replace(b'<form id="credentials"', b'<form id="credentials" data-local-sign-in data-key-sign-in')
            self.reply(200, shell, "text/html")
        elif path == "/api/v1/me/preferences" and self.server.language:
            self.reply(200, {"data": {"language": self.server.language, "systemLanguage": "en_US", "start_page": "/"}})
        elif path in self.server.assets:
            mime, file = self.server.assets[path]
            self.reply(200, file.read_bytes(), mime)
        elif self.headers.get("Authorization") != "Bearer fixture-key":
            self.reply(401, {"error": {"code": "unauthorized", "fields": {"token": "Fixture credential rejected."}}})
        elif is_bundle(path):
            self.reply(200, bundle(self.path))
        elif path == "/api/v1/session":
            self.session()
        elif path == "/api/v1/forms":
            self.reply(200, {"data": {"operations": self.server.forms}})
        elif path == API:
            self.reply(200, {"data": self.server.data})
        else:
            self.fail(404, "not_found", "No such resource.")

    def do_PUT(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        command = self.headers.get("X-FreeSense-Command")
        self.server.puts.append({"command": command, "body": body})
        if COMMANDS.get(command) != self.path:
            self.fail(400, "command_required", "Select the registered management command.")
            return
        if command in ("skipSetupGuide", "confirmSetupGuide"):
            self.server.data["pending"] = False
            self.server.data["guard"] = None
            self.reply(200, {"data": {"message": "ok"}})
            return
        if body.get("dns_secondary") == "nope":
            self.fail(422, "invalid_fields", "DNS server 2 must be a unicast IPv4 or IPv6 address.",
                      {"dns_secondary": "DNS server 2 must be a unicast IPv4 or IPv6 address."})
            return
        step = body.get("step", "review")
        if step in ("wan", "review") and body["mode"] == "router" and body["wan_type"] == "static" and not body["wan_gateway"]:
            self.fail(422, "invalid_fields", "Enter the IPv4 gateway of the WAN link.", {"wan_gateway": "Enter the IPv4 gateway of the WAN link."})
            return
        if step in ("password", "review") and body["password"] != body["password_confirm"]:
            self.fail(422, "invalid_fields", "The passwords do not match.", {"password_confirm": "The passwords do not match."})
            return
        saved = self.server.data["answers"]
        moves = body["mode"] == "appliance" or body["lan_ip"] != saved["lan_ip"]
        restart = moves or body["wan_type"] == "pppoe"
        result = {"drafts": step == "review" and body["wan_type"] == "static", "changed": ["general", "lan"], "url": "https://" + (body["appliance_ip"] if body["mode"] == "appliance" else body["lan_ip"]) + "/",
                  "moves": moves, "restart": restart}
        if command == "finishSetupGuide":
            if body["mode"] == "appliance" and not body["confirm_removal"]:
                self.fail(422, "invalid_fields", "Confirm that the listed settings may be removed.",
                          {"confirm_removal": "Confirm that the listed settings may be removed."})
                return
            result |= {"restarting": restart and body["restart"], "steps": [{"step": "general", "ok": True, "detail": ""}], "minutes": 15}
        self.reply(200, {"data": result})


class SetupGuideBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        asset_root = ROOT / "src/usr/local/www/assets"
        kinds = {".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".woff2": "font/woff2"}
        cls.assets = {"/assets/" + p.relative_to(asset_root).as_posix(): (kinds[p.suffix], p) for p in sorted(asset_root.rglob("*")) if p.suffix in kinds}
        cls.fixture = fixture()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        cls.server.assets = cls.assets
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

    def setUp(self):
        self.server.data = copy.deepcopy(self.fixture["data"])
        self.server.data["pending"] = True
        self.server.data["timezones"] = [{"value": z, "label": z} for z in ("Etc/UTC", "Europe/Berlin", "Europe/Copenhagen")]
        self.server.forms = copy.deepcopy(self.fixture["forms"])
        zones = ["Etc/UTC", "Europe/Berlin", "Europe/Copenhagen"]
        for schema in self.server.forms.values():
            if "timezone" in (schema["fields"] or {}):
                schema["fields"]["timezone"]["choices"] = zones
        self.server.admin = True
        self.server.language = None
        self.server.puts = []
        self.page = self.browser.new_page(viewport={"width": 1280, "height": 900})
        self.page.set_default_timeout(6000)
        self.errors = []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.on("console", lambda m: self.errors.append(m.text) if m.type == "error" and "Failed to load resource" not in m.text else None)

    def tearDown(self):
        self.page.close()
        self.assertEqual(self.errors, [])

    def sign_in(self, path="/"):
        self.page.goto(self.url + path)
        if self.server.language:
            self.page.locator("#sign-in-mode").click()
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()

    def heading(self, name):
        expect(self.page.locator("[data-guide-card] h2")).to_have_text(name)

    def next(self, heading, name="Next"):
        self.page.get_by_role("button", name=name, exact=True).click()
        self.heading(heading)

    def one_button_row(self):
        boxes = [b.bounding_box() for b in self.page.locator("[data-guide-card] > [data-form-actions] > *:visible").all()]
        self.assertTrue(boxes)
        self.assertLess(max(b["y"] for b in boxes) - min(b["y"] for b in boxes), 4, "buttons are not in one row")
        bar = self.page.locator("[data-guide-card] > [data-form-actions]").bounding_box()
        self.assertLess(abs((boxes[-1]["x"] + boxes[-1]["width"]) - (bar["x"] + bar["width"])), 2, "buttons are not right-aligned")

    def test_opens_after_first_sign_in_and_can_be_skipped(self):
        self.sign_in()
        self.heading("Welcome to FreeSense")
        self.assertTrue(self.page.url.endswith(PAGE))
        self.one_button_row()
        # Refresh would redraw the guide and throw the answers away: it is not offered here, and returns on other pages.
        expect(self.page.locator("#refresh")).to_be_hidden()
        self.page.get_by_role("button", name="Skip setup").click()
        expect(self.page).not_to_have_url(self.url + PAGE)
        expect(self.page.locator("#refresh")).to_be_visible()
        self.assertEqual([p["command"] for p in self.server.puts], ["skipSetupGuide"])

    def test_no_redirect_for_others_or_once_configured(self):
        self.server.data["pending"] = False
        self.sign_in("/overview")
        expect(self.page.locator("#page-title")).to_be_visible()
        self.assertTrue(self.page.url.endswith("/overview"))
        self.sign_in(PAGE)
        expect(self.page.get_by_role("button", name="Cancel", exact=True)).to_be_visible()

    def test_router_path_checks_each_step_reviews_and_finishes(self):
        self.sign_in()
        self.heading("Welcome to FreeSense")
        expect(self.page.get_by_role("radio", name="Router / firewall")).to_be_checked()
        expect(self.page.locator("[data-guide-steps] li")).to_have_count(7)
        self.next("Name and DNS")
        expect(self.page.get_by_label("Hostname", exact=True)).to_have_value("edge1")
        self.page.get_by_label("Secondary DNS Server", exact=True).fill("nope")
        self.page.get_by_role("button", name="Next", exact=True).click()
        expect(self.page.locator("#content [data-error-for=dns_secondary]")).to_contain_text("DNS server 2")
        self.heading("Name and DNS")
        self.page.get_by_label("Secondary DNS Server", exact=True).fill("")
        self.page.get_by_label("Hostname", exact=True).fill("gate")
        self.next("Time")
        self.next("Internet connection (WAN)")
        expect(self.page.get_by_role("radio", name="DHCP")).to_be_checked()
        self.page.get_by_role("radio", name="PPPoE").check()
        # Help sits right under its checkbox, also when the label beside it takes two lines.
        for name in ("pppoe_ondemand", "wan_blockpriv", "wan_blockbogons"):
            box = self.page.locator(f"[data-computed={name}]").bounding_box()
            help_box = self.page.locator(f"[data-field]:has([data-computed={name}]) > .form-text").bounding_box()
            self.assertLess(help_box["y"] - (box["y"] + box["height"]), 10, name + ": loose gap under the checkbox")
            self.assertGreaterEqual(help_box["y"], box["y"] + box["height"], name)
        self.page.get_by_label("PPPoE Password", exact=True).fill("dsl-secret")
        expect(self.page.get_by_label("PPPoE Password", exact=True)).to_have_attribute("type", "password")
        self.page.get_by_role("button", name="Show password").click()
        expect(self.page.get_by_label("PPPoE Password", exact=True)).to_have_attribute("type", "text")
        self.page.get_by_role("radio", name="Static").check()
        self.page.get_by_label("IP Address", exact=True).fill("198.51.100.10")
        self.page.get_by_role("button", name="Next", exact=True).click()
        expect(self.page.locator("#content [data-error-for=wan_gateway]")).to_contain_text("gateway")
        self.page.get_by_label("Upstream Gateway", exact=True).fill("198.51.100.1")
        self.next("Local network (LAN)")
        self.page.get_by_label("LAN IP Address", exact=True).fill("10.0.0.1")
        self.next("Administrator password")
        self.page.get_by_label("New admin Password", exact=True).fill("a long password")
        self.page.get_by_label("Confirm admin Password", exact=True).fill("different")
        self.page.get_by_role("button", name="Next", exact=True).click()
        expect(self.page.locator("#content [data-error-for=password_confirm]")).to_contain_text("do not match")
        self.page.get_by_label("Confirm admin Password", exact=True).fill("a long password")
        self.next("Review your changes")
        review = self.page.locator("[data-guide-changes]")
        expect(review).to_contain_text("edge1 → gate")
        expect(review).to_contain_text("192.168.1.1 → 10.0.0.1")
        expect(review).to_contain_text("Will be changed")
        self.assertNotIn("a long password", self.page.content())
        expect(self.page.get_by_role("main")).to_contain_text("saved but never applied are loaded together")
        self.shot("review-unapplied-firewall.png")
        expect(self.page.locator("[data-guide-address]")).to_have_text("https://10.0.0.1/")
        expect(self.page.get_by_label("Restart the firewall now")).to_be_checked()
        self.one_button_row()
        self.assertFalse([p for p in self.server.puts if p["command"] == "finishSetupGuide"], "saved before Finish")
        # Back keeps the answers; the stepper leads back too.
        self.page.get_by_role("button", name="Change: LAN").click()
        expect(self.page.get_by_label("LAN IP Address", exact=True)).to_have_value("10.0.0.1")
        self.next("Administrator password")
        self.next("Review your changes")
        self.next("Your firewall is configured", "Finish")
        sent = [p for p in self.server.puts if p["command"] == "finishSetupGuide"][0]["body"]
        self.assertEqual((sent["hostname"], sent["wan_type"], sent["lan_ip"], sent["restart"]), ("gate", "static", "10.0.0.1", True))
        self.assertEqual(sent["revision"], self.server.data["revision"])
        expect(self.page.locator("[data-guide-address]")).to_have_text("https://10.0.0.1/")
        expect(self.page.get_by_role("link", name="Open the new address")).to_have_attribute("href", "https://10.0.0.1/")

    def test_appliance_path_lists_removals_and_needs_a_confirmation(self):
        self.sign_in()
        self.page.get_by_role("radio", name="Single-interface appliance").check()
        expect(self.page.locator("[data-guide-steps] li")).to_have_count(6)
        self.next("Name and DNS")
        self.next("Time")
        self.next("Network connection")
        expect(self.page.get_by_role("radio", name="Static")).to_be_checked()
        self.assertEqual(value_of(self.page.get_by_label("Network port", exact=True)), "igc1")
        expect(self.page.get_by_label("IP Address", exact=True)).to_have_value("192.168.1.1")
        self.shot("appliance-network.png")
        self.one_button_row()
        self.next("Administrator password")
        self.next("Review your changes")
        expect(self.page.get_by_role("main")).to_contain_text("LAN interface")
        self.shot("appliance-review.png")
        self.page.get_by_role("button", name="Finish", exact=True).click()
        expect(self.page.locator("#content [data-error-for=confirm_removal]")).to_contain_text("Confirm")
        self.page.get_by_label("Remove the listed settings").check()
        self.next("Your firewall is configured", "Finish")

    def test_waiting_confirmation_opens_from_any_page(self):
        self.server.data["pending"] = False
        self.server.data["guard"] = {"armed": True, "seconds": 700, "oldUrl": "https://192.168.1.1/", "newUrl": "https://10.0.0.1/", "minutes": 15}
        self.sign_in("/overview")
        self.heading("Keep the new address?")
        self.one_button_row()
        self.shot("confirm-dark.png")
        self.page.get_by_role("button", name="Keep these settings").click()
        expect(self.page).not_to_have_url(self.url + PAGE)
        self.assertEqual([p["command"] for p in self.server.puts], ["confirmSetupGuide"])

    def shot(self, name):
        self.page.screenshot(path=EVIDENCE / name, full_page=True)

    def look(self, nav, mode, language="en_US"):
        self.page.evaluate("""async ([nav, mode, language]) => {
            const words = await import('/assets/shared/language.js');
            await words.setLanguage(language);
            const root = document.documentElement;
            root.dataset.nav = nav; root.dataset.mode = mode; root.dataset.bsTheme = mode;
        }""", [nav, mode, language])

    def walk(self, name, german=False):
        """Screenshot every step of the router path, then check nothing overflows."""
        labels = ("Weiter", "Fertigstellen") if german else ("Next", "Finish")
        for index, step in enumerate(("welcome", "basics", "time", "wan", "lan", "password", "review", "finish")):
            self.page.wait_for_timeout(300)
            if step == "wan":
                self.page.locator("[data-choice-card] input[value=pppoe]").check()
                self.page.wait_for_timeout(200)
            if step == "lan":
                self.page.locator("[data-computed=lan_ip]").fill("10.0.0.1")
            self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth"), 0, name + " " + step)
            self.shot(f"{name}-{index}-{step}.png")
            if step != "finish":
                self.one_button_row()
                self.page.get_by_role("button", name=labels[1] if step == "review" else labels[0], exact=True).click()

    def test_screenshots_layouts_modes_widths_and_german(self):
        for name, width, nav, mode, language in (("top-dark", 1280, "top", "dark", "en_US"), ("side-light", 1280, "side", "light", "en_US"),
                                                 ("german-top-light", 1280, "top", "light", "de_DE"), ("german-side-dark", 1280, "side", "dark", "de_DE"),
                                                 ("narrow-dark", 360, "top", "dark", "en_US"), ("narrow-german-light", 360, "top", "light", "de_DE")):
            with self.subTest(name):
                german = language == "de_DE"
                self.server.data = copy.deepcopy(self.server.data)
                self.server.language = language if german else None
                self.page.set_viewport_size({"width": width, "height": 900})
                # Each combination starts signed out.
                self.page.evaluate("sessionStorage.clear()") if self.page.url.startswith(self.url) else None
                self.sign_in(PAGE)
                self.heading("Willkommen bei FreeSense" if german else "Welcome to FreeSense")
                self.look(nav, mode, language)
                if german:
                    # Menu, breadcrumb and heading name the page once, in German.
                    expect(self.page.locator("#page-title")).to_have_text("Einrichtungsassistent")
                    crumb = self.page.locator("#page-crumb").inner_text()
                    self.assertNotIn("Setup Guide", crumb)
                    self.assertEqual(crumb.count("Einrichtungsassistent"), 1, crumb)
                self.walk(name, german)


if __name__ == "__main__":
    unittest.main()
