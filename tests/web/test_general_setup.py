"""System > General Setup in Chromium against a fixture appliance. All data is synthetic.

Run with Python Playwright (Chrome channel on Windows). The registered command descriptors come from the real PHP classes (PHP 8.6
in Docker, built from the synthetic 1.2 fixture imported into the 2.0 format), the page assets and shell are the staged tree. The
fixture server mimics the save and apply commands, including a field error, a stale revision and a failing apply step.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import hashlib
import json
import os
import re
import subprocess
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright
from menu_fixture import with_menu
from ui_helpers import OPEN_PANELS, option_text, options_of, pick, value_of, workspace_mount

ROOT = Path(__file__).resolve().parents[2]
POLISH = Path(__file__).resolve().parents[5] / "test-lab/freesense20-ui/base/polish"
EVIDENCE = Path(__file__).resolve().parents[5] / "test-lab/refactor12-general-setup-ui/web"
PAGE = "/system/general"
API = "/api/v1" + PAGE
HOSTILE = '<img src=x onerror="window.__pwned=1">'
PHP = r'''
require "/check/freesense/src/usr/local/FreeSense/autoload.php";
use FreeSense\Config\{ConfigurationDocument, ConfigurationImporter12};
use FreeSense\Http\System\GeneralSetupForm;
$i = ConfigurationImporter12::import(file_get_contents("/check/freesense/tests/fixtures/legacy-1.2/general-setup-config.xml"));
$xml = str_replace("</freesense>", "<static_routing><gateway><id>" . str_repeat("ab", 16) . "</id><enabled>1</enabled><name>WAN2_GW</name>"
	. "<role>wan</role><address>198.51.100.9</address></gateway></static_routing></freesense>", $i["xml"]);
$multi = ConfigurationDocument::parse($xml);
$single = ConfigurationDocument::parse(str_replace("<static_routing>", "<x_routing>", str_replace("</static_routing>", "</x_routing>", str_replace(
	"<upstream4>198.51.100.1</upstream4>", "", $xml))));
$out = [];
foreach (["single" => $single, "multi" => $multi] as $name => $doc) {
	foreach (GeneralSetupForm::cases() as $c) { $out[$name][$c->value] = $c->schema($doc); }
}
echo json_encode($out);
'''


def descriptors() -> dict:
    out = subprocess.run(["docker", "run", "--rm", "--pull=never", "--network", "none", "-v", f"{workspace_mount(ROOT.parent)}:/check:ro", "-w", "/check",
                          "php:8.6.0-cli", "php", "-r", PHP], check=True, capture_output=True, text=True, env={**os.environ, "MSYS_NO_PATHCONV": "1"}).stdout
    return json.loads(out)


def initial() -> dict:
    return {"hostname": "edge1", "domain": "lab.example",
            "dns_servers": [{"address": "192.0.2.53", "gateway": "none"},
                            {"address": "2001:db8::53", "hostname": "dns.example.net", "gateway": "WAN_DHCP"}],
            "dns_allow_override": True, "dns_resolution": "remote", "timezone": "Europe/Berlin",
            "timeservers": ["pool.ntp.org", "time.example.net"], "language": "de_DE",
            "interfaces_sort": True, "require_state_filter": True, "require_firewall_interface": False, "row_order_dragging": False,
            "login_show_host": True, "login_hide_version": False, "login_message": "Authorized use only"}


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

    @property
    def revision(self):
        return hashlib.sha256(str(self.server.counter).encode()).hexdigest()

    def do_GET(self):
        path = urlsplit(self.path).path
        if path in (PAGE, "/overview"):
            self.reply(200, (ROOT / "src/usr/local/FreeSense/web/shell.html").read_bytes(), "text/html")
            return
        if path in self.server.assets:
            mime, file = self.server.assets[path]
            self.reply(200, file.read_bytes(), mime)
            return
        if self.headers.get("Authorization") != "Bearer fixture-key":
            self.reply(401, {"error": {"code": "unauthorized", "fields": {"token": "Fixture credential rejected."}}})
            return
        if path == "/api/v1/session":
            self.reply(200, with_menu({"data": {"authenticated": True, "csrf": "fixture-form-token", "liveStatistics": False,
                                      "permissions": {"interfaces": False, "firewall": False, "generalSetup": self.server.visible}}}))
        elif path == "/api/v1/forms":
            self.reply(200, {"data": {"operations": self.server.descriptors if self.server.writable else {}}})
        elif path == API:
            self.reply(200, {"data": {"revision": self.revision, **self.server.state, "warnings": []}})
        else:
            self.fail(404, "not_found", "No such resource.")

    def do_PUT(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        command = self.headers.get("X-FreeSense-Command")
        self.server.puts.append({"command": command, "path": self.path, "csrf": self.headers.get("X-CSRF-Token"), "body": body})
        time.sleep(self.server.delay)
        if self.headers.get("Authorization") != "Bearer fixture-key" or not self.server.writable:
            self.fail(403, "forbidden", "The credential cannot access this resource.")
            return
        known = {"saveGeneralSetup": API, "applyGeneralSetup": API + "/apply"}
        if known.get(command) != self.path:
            self.fail(400, "command_required", "Select the registered management command.")
            return
        if body.get("revision") != self.revision:
            self.fail(409, "revision_conflict", "The General Setup settings changed. Refresh before saving.")
            return
        if command == "applyGeneralSetup":
            if self.server.apply_fails:
                self.fail(502, "apply_failed", "The saved settings could not be applied completely: Timezone: The timezone could not be applied.")
                return
            steps = [{"step": s, "ok": True, "detail": "ok"} for s in ("hostname", "hosts", "resolver", "routes", "timezone", "ntp")]
            self.reply(200, {"data": {"revision": body["revision"], "ok": True, "steps": steps}})
            return
        names = [row["address"] for row in body["dns_servers"]]
        if len(set(names)) != len(names):
            self.fail(422, "invalid_fields", "Check the highlighted fields.",
                      {"dns_servers": "DNS server 2 repeats " + names[1] + ". Each DNS server needs a unique address."})
            return
        if body["domain"].endswith("."):
            self.fail(422, "invalid_fields", "Check the highlighted fields.", {"domain": "Use only letters, digits, '-' and '.' in the domain."})
            return
        self.server.state = {k: v for k, v in body.items() if k != "revision"}
        self.server.counter += 1
        warnings = ["The domain ends in '.local', which mDNS uses."] if body["domain"].endswith(".local") else []
        self.reply(200, {"data": {"revision": self.revision, "changes": ["identity"], "warnings": warnings,
                                  "browserTitle": {"host": body["hostname"] + "." + body["domain"], "pageFirst": False}}})


class GeneralSetupBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        asset_root = ROOT / "src/usr/local/www/assets"
        cls.assets = {"/assets/" + p.relative_to(asset_root).as_posix(): (("image/svg+xml" if p.suffix == ".svg" else ("text/css" if p.suffix == ".css" else "text/javascript") + "; charset=utf-8"), p)
                      for p in sorted(asset_root.rglob("*")) if p.suffix in {".js", ".css", ".svg"}}
        cls.descriptor_sets = descriptors()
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
        self.server.state = initial()
        self.server.counter = 1
        self.server.writable = True
        self.server.visible = True
        self.server.apply_fails = False
        self.server.delay = 0
        self.server.descriptors = self.descriptor_sets["multi"]
        self.server.puts = []
        self.page = self.browser.new_page(viewport={"width": 1280, "height": 1000})
        self.page.set_default_timeout(6000)
        self.errors = []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.on("console", lambda m: self.errors.append(m.text) if m.type == "error" and "Failed to load resource" not in m.text else None)

    def tearDown(self):
        pwned = self.page.evaluate("window.__pwned")
        self.page.close()
        self.assertEqual(self.errors, [])
        self.assertIsNone(pwned)

    def open(self, path=PAGE):
        self.page.add_init_script(OPEN_PANELS)
        self.page.goto(self.url + path)
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        expect(self.page.get_by_role("heading", name="General Setup", exact=True)).to_be_visible()
        expect(self.page.get_by_label("Hostname", exact=True)).to_be_visible()

    def shot(self, name):
        self.page.screenshot(path=EVIDENCE / name, full_page=True)

    def puts(self, command, wait=40):
        for _ in range(wait):
            found = [p for p in self.server.puts if p["command"] == command]
            if found:
                return found
            self.page.wait_for_timeout(50)
        return []

    def save(self):
        self.page.get_by_role("button", name="Save", exact=True).click()

    # ---- Placement ---------------------------------------------------------------------------------------------------------------

    def test_form_screenshots_both_layouts_and_modes(self):
        shots = os.environ.get("FREESENSE_FORM_SHOTS")
        if not shots:
            self.skipTest("set FREESENSE_FORM_SHOTS to a folder to write the form screenshots")
        self.open()
        expect(self.page.locator("form > [data-form-panel]").first).to_be_visible()
        for nav in ("top", "side"):
            for mode in ("dark", "light"):
                self.page.evaluate("([n, m]) => { document.documentElement.dataset.nav = n; document.documentElement.dataset.mode = m; }", [nav, mode])
                self.page.wait_for_timeout(200)
                self.page.screenshot(path=os.path.join(shots, f"general-setup-{nav}-{mode}.png"), full_page=False)

    def test_menu_entry_under_system_and_direct_link(self):
        self.page.goto(self.url + "/overview")
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        self.page.locator('.shell-group > summary[title="System"]').click()
        self.page.get_by_role("link", name="General Setup", exact=True).click()
        expect(self.page.get_by_role("heading", name="General Setup", exact=True)).to_be_visible()
        self.assertEqual(self.page.url, self.url + PAGE)
        expect(self.page.locator('.appliance-menu a[aria-current="page"]')).to_have_text("General Setup")
        self.page.reload()
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        expect(self.page.get_by_label("Hostname", exact=True)).to_have_value("edge1")

    def test_menu_entry_is_absent_without_the_grant(self):
        self.server.visible = False
        self.page.goto(self.url + "/overview")
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        expect(self.page.locator("#page-title")).to_be_visible()
        expect(self.page.locator("#menu-system-general-setup")).to_be_hidden()

    # ---- Pinned sections, labels and values ---------------------------------------------------------------------------------------

    def test_sections_labels_and_stored_values_follow_the_pinned_page(self):
        self.open()
        legends = self.page.locator("form [data-panel-title]").all_text_contents()
        self.assertEqual([t for t in legends if t in ("System", "DNS Server Settings", "Localization", "webConfigurator")],
                         ["System", "DNS Server Settings", "Localization", "webConfigurator"])
        page = self.page
        expect(page.get_by_label("Hostname", exact=True)).to_have_value("edge1")
        expect(page.get_by_label("Domain", exact=True)).to_have_value("lab.example")
        expect(page.get_by_label("Hostname", exact=True)).to_have_attribute("placeholder", "FreeSense")
        expect(page.get_by_label("DNS Server 1", exact=True)).to_have_value("192.0.2.53")
        expect(page.get_by_label("DNS Server 2", exact=True)).to_have_value("2001:db8::53")
        expect(page.get_by_label("DNS Hostname 2", exact=True)).to_have_value("dns.example.net")
        self.assertEqual(value_of(page.get_by_label("Gateway 2", exact=True)), "WAN_DHCP")
        expect(page.get_by_label("DNS Server Override", exact=True)).to_be_checked()
        self.assertEqual(value_of(page.get_by_label("DNS Resolution Behavior", exact=True)), "remote")
        self.assertEqual(value_of(page.get_by_label("Timezone", exact=True)), "Europe/Berlin")
        expect(page.get_by_label("Timeservers", exact=True)).to_have_value("pool.ntp.org time.example.net")
        self.assertEqual(value_of(page.get_by_label("Language", exact=True)), "de_DE")
        expect(page.get_by_label("Interfaces Sort", exact=True)).to_be_checked()
        expect(page.get_by_label("Require State Filter", exact=True)).to_be_checked()
        expect(page.get_by_label("Require Firewall Interface", exact=True)).not_to_be_checked()
        expect(page.get_by_label("Disable dragging", exact=True)).not_to_be_checked()
        expect(page.get_by_label("Login hostname", exact=True)).to_be_checked()
        expect(page.get_by_label("Login version", exact=True)).not_to_be_checked()
        expect(page.get_by_label("Login Message", exact=True)).to_have_value("Authorized use only")
        # Dropped pinned options are not offered (D1a-16, D1a-17, D1a-18).
        for gone in ("Login page color", "Left Column Labels", "Alias Popups", "Dashboard update period"):
            self.assertEqual(page.get_by_label(gone).count(), 0)
        expect(page.get_by_text("Name of the firewall host, without domain part.")).to_be_visible()
        self.shot("general-setup.png")

    def test_localization_rows_share_the_grid_and_the_timezone_list_searches(self):
        self.open()
        page = self.page
        lefts = page.evaluate("""() => ['Timezone', 'Timeservers', 'Language', 'Login Message'].map(name => {
            const label = [...document.querySelectorAll('label')].find(l => l.textContent.trim() === name);
            const row = label.closest('[data-field]');
            const control = [...row.children].find(c => c !== label && c.getClientRects().length);
            return [Math.round(label.getBoundingClientRect().left), Math.round(control.getBoundingClientRect().left)]; })""")
        self.assertEqual(len({label for label, _ in lefts}), 1, lefts)
        self.assertEqual(len({control for _, control in lefts}), 1, lefts)
        self.assertGreater(lefts[0][1], lefts[0][0] + 100)
        help_left = page.evaluate("""() => { const h = [...document.querySelectorAll('.form-text')].find(t => t.textContent.startsWith('Use a space'));
            return Math.round(h.getBoundingClientRect().left + parseFloat(getComputedStyle(h).paddingLeft)); }""")
        self.assertEqual(help_left, lefts[1][1])
        page.locator("[data-form-panel]", has=page.get_by_label("Timeservers", exact=True)).screenshot(path=POLISH / "general-setup-localization.png")
        zone = page.get_by_label("Timezone", exact=True)
        zone.click()
        search = page.get_by_role("combobox", name="Search")
        expect(search).to_be_focused()
        search.fill("gmt+5")
        expect(page.locator(".fs-select-popup:not([hidden]) [role=option]:not([hidden])")).to_have_count(1)
        page.screenshot(path=POLISH / "general-setup-timezone-search.png")
        page.keyboard.press("Enter")
        self.assertEqual(value_of(zone), "Etc/GMT+5")

    def test_timezone_choices_carry_the_etc_gmt_explanation(self):
        self.open()
        self.assertEqual(option_text(self.page.get_by_label("Timezone", exact=True), "Etc/GMT+5"), "Etc/GMT+5 (5 hours BEHIND GMT)")

    # ---- DNS rows ----------------------------------------------------------------------------------------------------------------------

    def test_dns_rows_add_delete_and_blank_rows_are_dropped(self):
        self.open()
        page = self.page
        page.get_by_role("button", name="Add DNS Server", exact=True).click()
        expect(page.get_by_label("DNS Server 3", exact=True)).to_be_visible()
        page.get_by_role("button", name="Delete DNS server 1", exact=True).click()
        expect(page.get_by_label("DNS Server 3", exact=True)).to_have_count(0)
        expect(page.get_by_label("DNS Server 1", exact=True)).to_have_value("2001:db8::53")
        page.get_by_role("button", name="Add DNS Server", exact=True).click()
        page.get_by_label("DNS Server 2", exact=True).fill("203.0.113.9")
        pick(page.get_by_label("Gateway 2", exact=True), "WAN2_GW")
        page.get_by_role("button", name="Add DNS Server", exact=True).click()  # left blank on purpose
        self.save()
        body = self.puts("saveGeneralSetup")[0]["body"]
        self.assertEqual(body["dns_servers"], [{"address": "2001:db8::53", "hostname": "dns.example.net", "gateway": "WAN_DHCP"},
                                              {"address": "203.0.113.9", "gateway": "WAN2_GW"}])

    def test_dns_rows_use_the_repeatable_row_layout(self):
        self.open()
        page = self.page
        group = page.get_by_role("group", name="DNS Servers", exact=True)
        expect(group).to_be_visible()
        # label once, column headers above the rows, one grid per row, trash icon button per row, outline Add button below
        expect(group.locator("[data-repeat-head] span")).to_have_text(["Address", "Hostname", "Gateway"])
        expect(group.locator("[data-repeat-row]")).to_have_count(2)
        self.assertEqual(page.get_by_text("DNS Servers", exact=True).count(), 1)
        trash = group.get_by_role("button", name="Delete DNS server 1", exact=True)
        expect(trash.locator("i.fa-trash")).to_have_count(1)
        self.assertEqual(trash.inner_text().strip(), "")
        box = trash.bounding_box()
        self.assertGreaterEqual(box["width"], 31)
        self.assertGreaterEqual(box["height"], 31)
        add = group.get_by_role("button", name="Add DNS Server", exact=True)
        self.assertIn("btn-outline", add.get_attribute("class"))
        columns = page.evaluate("""() => { const row = document.querySelector('[data-repeat-row]');
            return getComputedStyle(row).gridTemplateColumns.split(' ').length; }""")
        self.assertEqual(columns, 4)  # three inputs and the action column
        self.shot("general-setup-dns-rows.png")

    def test_shared_list_parts(self):
        self.open()
        result = self.page.evaluate("""async () => {
            const ui = await import('/assets/shared/ui.js');
            const parts = await import('/assets/shared/page-parts.js');
            const host = document.createElement('div'); document.body.append(host);
            const badge = ui.badge('Block', 'block');
            const edit = ui.iconButton('edit', 'Edit rule', () => {});
            const gone = ui.iconButton('delete', 'Delete rule', () => {}, 'danger');
            const empty = ui.emptyState('Nothing here', 'Add one');
            const grid = parts.table(['Name', 'Count', 'Actions'], [['b', '10', ui.rowActions(edit, gone)], ['a', '9', '']], {sortable: [0, 1], numeric: [1]});
            host.append(badge, empty, grid);
            const th = grid.querySelectorAll('th');
            const style = getComputedStyle(th[0]);
            const before = [...grid.querySelectorAll('tbody tr')].map(r => r.cells[0].textContent);
            th[1].click();
            const byCount = [...grid.querySelectorAll('tbody tr')].map(r => r.cells[0].textContent);
            th[1].click();
            const descending = [...grid.querySelectorAll('tbody tr')].map(r => r.cells[0].textContent);
            return {tone: badge.dataset.badge, label: [edit.getAttribute('aria-label'), gone.getAttribute('aria-label')], dangerous: 'danger' in gone.dataset,
                header: [style.textTransform, parseFloat(style.fontSize) / parseFloat(getComputedStyle(document.documentElement).fontSize), style.borderBottomWidth], sort: [th[1].getAttribute('aria-sort'), before, byCount, descending],
                hit: edit.getBoundingClientRect().width, none: parts.table(['A'], [], {empty: 'No rows'}).textContent};
        }""")
        self.assertEqual(result["tone"], "block")
        self.assertEqual(result["label"], ["Edit rule", "Delete rule"])
        self.assertTrue(result["dangerous"])
        self.assertEqual(result["header"][0], "uppercase")
        self.assertEqual(result["header"][2], "2px")
        self.assertAlmostEqual(result["header"][1], 0.72, delta=0.01)
        self.assertEqual(result["sort"], ["descending", ["b", "a"], ["a", "b"], ["b", "a"]])
        self.assertGreaterEqual(result["hit"], 31)
        self.assertEqual(result["none"], "No rows")

    def test_last_row_cannot_be_deleted_and_an_empty_list_is_saved_as_empty(self):
        self.server.state["dns_servers"] = [{"address": "192.0.2.53", "gateway": "none"}]
        self.open()
        expect(self.page.get_by_role("button", name="Delete DNS server 1", exact=True)).to_be_hidden()
        self.page.get_by_label("DNS Server 1", exact=True).fill("")
        self.save()
        self.assertEqual(self.puts("saveGeneralSetup")[0]["body"]["dns_servers"], [])

    def test_gateway_column_only_appears_with_several_gateways(self):
        self.server.descriptors = self.descriptor_sets["single"]
        self.open()
        expect(self.page.get_by_label("DNS Server 1", exact=True)).to_be_visible()
        self.assertEqual(self.page.get_by_label("Gateway 1", exact=True).count(), 0)
        self.save()
        # The stored gateway name stays with its server although the column is hidden.
        body = self.puts("saveGeneralSetup")[0]["body"]
        self.assertEqual(body["dns_servers"][1]["gateway"], "WAN_DHCP")
        self.server.descriptors = self.descriptor_sets["multi"]
        self.page.reload()
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        gateway = self.page.get_by_label("Gateway 1", exact=True)
        expect(gateway).to_be_visible()
        self.assertEqual(options_of(gateway), ["none", "WAN default IPv4 - WAN - 198.51.100.1", "WAN2_GW - WAN - 198.51.100.9"])

    # ---- Field errors and a successful save ---------------------------------------------------------------------------------------------

    def test_field_errors_beside_the_field_then_a_successful_save_with_the_loading_bar(self):
        self.open()
        page = self.page
        # Client check: an invalid host name never leaves the page.
        page.get_by_label("Hostname", exact=True).fill("edge.lab")
        self.save()
        expect(page.get_by_label("Hostname", exact=True)).to_have_attribute("aria-invalid", "true")
        self.assertEqual(self.server.puts, [])
        page.get_by_label("Hostname", exact=True).fill("edge2")
        # Server check: a repeated DNS server answers 422 at the DNS list.
        page.get_by_label("DNS Server 2", exact=True).fill("192.0.2.53")
        self.save()
        problem = page.locator('[data-error-for="dns_servers"]')
        expect(problem).to_contain_text("DNS server 2 repeats 192.0.2.53")
        expect(page.locator('[data-computed="dns_servers"]')).to_have_attribute("aria-invalid", "true")
        self.assertEqual(len(self.puts("saveGeneralSetup")), 1)
        self.assertEqual(self.puts("applyGeneralSetup", 2), [])
        self.shot("general-setup-field-error.png")
        # Fix it and save: the loading bar runs while the commands are in flight.
        page.get_by_label("DNS Server 2", exact=True).fill("192.0.2.54")
        page.get_by_label("Domain", exact=True).fill("office.local")
        pick(page.get_by_label("Timezone", exact=True), "Etc/GMT+5")
        page.get_by_label("Timeservers", exact=True).fill("Time.Example.net  pool.ntp.org")
        page.get_by_label("Login Message", exact=True).fill(HOSTILE)
        self.server.delay = 0.6
        self.save()
        expect(page.locator("#fs-progress")).to_have_attribute("data-state", "running")
        expect(page.locator("#feedback")).to_contain_text("General Setup saved and applied: Host name, Hosts file, Resolver configuration, DNS server routes, Timezone, Time servers.")
        expect(page.locator("#feedback")).to_contain_text("'.local'")
        expect(page.locator("#fs-progress")).to_have_attribute("data-state", "idle")
        saves = self.puts("saveGeneralSetup", 1)
        self.assertEqual(len(saves), 2)
        sent = saves[1]
        self.assertEqual(sent["csrf"], "fixture-form-token")
        self.assertEqual(sent["body"]["hostname"], "edge2")
        self.assertEqual(sent["body"]["domain"], "office.local")
        self.assertEqual(sent["body"]["timeservers"], ["Time.Example.net", "pool.ntp.org"])
        self.assertEqual(sent["body"]["login_message"], HOSTILE)
        self.assertEqual(sent["body"]["timezone"], "Etc/GMT+5")
        self.assertEqual(sent["body"]["dns_servers"][1], {"address": "192.0.2.54", "hostname": "dns.example.net", "gateway": "WAN_DHCP"})
        applied = self.puts("applyGeneralSetup")
        self.assertEqual(len(applied), 1)
        self.assertEqual(set(applied[0]["body"]), {"revision"})
        self.assertNotEqual(applied[0]["body"]["revision"], sent["body"]["revision"])
        # The page was read again; the hostile text is shown as text, in a textarea.
        expect(page.get_by_label("Login Message", exact=True)).to_have_value(HOSTILE)
        expect(page.get_by_label("Hostname", exact=True)).to_have_value("edge2")
        self.shot("general-setup-saved.png")

    def test_domain_error_from_the_server_is_shown_at_the_domain(self):
        self.open()
        # A value the browser accepts but the appliance refuses (the fixture mirrors the server rule for a trailing dot).
        self.page.evaluate("document.querySelector('[name=domain]').value = 'lab.example.'")
        self.save()
        expect(self.page.get_by_label("Domain", exact=True)).to_have_attribute("aria-invalid", "true")

    def test_apply_failure_is_reported_and_a_second_save_retries(self):
        self.server.apply_fails = True
        self.open()
        self.save()
        expect(self.page.locator("[data-form-error]").last).to_contain_text("The settings were saved. The saved settings could not be applied completely: Timezone")
        self.assertEqual(len(self.puts("applyGeneralSetup")), 1)
        self.server.apply_fails = False
        self.save()
        expect(self.page.locator("#feedback")).to_contain_text("General Setup saved and applied")
        self.assertEqual(len(self.server.puts), 4)

    def test_stale_revision_is_shown_on_the_form(self):
        self.open()
        self.server.counter += 1
        self.save()
        expect(self.page.locator("[data-form-error]").last).to_contain_text("The General Setup settings changed. Refresh before saving.")

    def test_read_only_caller_sees_the_values_without_a_form(self):
        self.server.writable = False
        self.open_read_only()

    def open_read_only(self):
        self.page.goto(self.url + PAGE)
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        expect(self.page.get_by_role("term").filter(has_text="Hostname")).to_be_visible()
        expect(self.page.get_by_text("edge1", exact=True)).to_be_visible()
        self.assertEqual(self.page.get_by_role("button", name="Save", exact=True).count(), 0)

    def test_mobile_width_keeps_the_form_usable(self):
        self.page.set_viewport_size({"width": 390, "height": 800})
        self.open()
        box = self.page.get_by_label("Hostname", exact=True).bounding_box()
        self.assertGreater(box["width"], 150)
        self.assertLessEqual(box["x"] + box["width"], 390)
        self.shot("general-setup-mobile.png")


if __name__ == "__main__":
    unittest.main()
