"""Dashboard in Chromium against a fixture appliance (synthetic data, real PHP command descriptors).

Checks the 1.2 look and behaviour: 12-column masonry grid, widget cards with tone icon, count pill, live dot, refresh and ellipsis menu,
page actions (Add widget, Edit layout, Live), edit mode, the Add widget drawer, the System, Interfaces and Traffic widgets.
Screenshots (top and side layout, light and dark, edit mode, menu, catalogue, mobile) go to test-lab/freesense20-ui/dashboard/.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import copy
import json
import re
import subprocess
import time
import unittest
from pathlib import Path

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)
from ui_helpers import workspace_mount

from advanced_fixture import STAGE, AdvancedBrowserCase, AdvancedFixture

SHOTS = Path(__file__).resolve().parents[5] / "test-lab/freesense20-ui/base/dashboard"
LAYOUT = "/api/v1/dashboard/layout"
def php_layout():
    """The real catalogue, refresh list and default rows from PHP 8.6, so the fixture cannot drift from the server."""
    code = (r'require "/check/freesense/src/usr/local/FreeSense/autoload.php"; echo json_encode(["catalogue"=>FreeSense\Web\DashboardLayout::CATALOGUE,'
            r'"refresh"=>FreeSense\Web\DashboardLayout::REFRESH,"defaults"=>FreeSense\Web\DashboardLayout::defaultRows()]);')
    out = subprocess.run(["docker", "run", "--rm", "--pull=never", "--network", "none", "-v", f"{workspace_mount(STAGE.parent)}:/check:ro", "-w", "/check",
                          "php:8.6.0-cli", "php", "-r", code], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


PHP = php_layout()
CATALOGUE, REFRESH = PHP["catalogue"], PHP["refresh"]


def fresh_state():
    def row(ident, kind, **extra):
        settings = {key: spec["default"] for key, spec in CATALOGUE[kind].get("settings", {}).items()}
        return {"id": ident * 32, "type": kind, "size": CATALOGUE[kind]["size"], "collapsed": False} | settings | extra
    return {"counter": 1, "reads": 0, "widgets": [
        row("a", "system", size="lg"), row("b", "interfaces"), row("c", "gateways", size="md"),
        row("d", "dhcp-leases", size="md"), row("e", "quick-actions", size="sm")]}


class Fixture(AdvancedFixture):
    def do_GET(self):
        if self.path == "/api/v1/forms" and self.headers.get("Authorization") == "Bearer fixture-key":
            reads = {"systemInfo": {"path": "/api/v1/system/info"}, "systemMetrics": {"path": "/api/v1/status/system"},
                     "gatewayStatus": {"path": "/api/v1/status/gateways"}, "dhcpLeases": {"path": "/api/v1/status/dhcp-leases"}}
            self.reply(200, {"data": {"operations": self.server.descriptors if self.server.writable else {}, "reads": reads}})
            return
        super().do_GET()

    def layout(self):
        return {"widgets": copy.deepcopy(self.server.state["widgets"]), "catalogue": CATALOGUE, "refresh": REFRESH, "revision": self.revision}

    def read(self, path):
        route = path.split("?")[0]
        state = self.server.state
        if route == LAYOUT:
            return self.layout()
        if route == "/api/v1/me/preferences":
            return {}
        if route == "/api/v1/system/info":
            return {"name": "gateway.example.test", "product": "FreeSense", "version": "2.0.0-DEVELOPMENT", "arch": "amd64", "uptime_seconds": 93784,
                    "hardware": "Synthetic appliance", "cpu": "Synthetic CPU 2.4 GHz", "cpu_count": 4, "dns_servers": ["192.0.2.53", "2001:db8::53"],
                    "config_changed": 1700000000, "kernel": "FreeBSD 16.0-CURRENT", "bios": {"vendor": "Example", "version": "1.0", "date": "2026-01-01"},
                    "boot_method": "UEFI", "timezone": "UTC"}
        if route == "/api/v1/status/system":
            return {"cpu": {"usage": 35, "user": 20, "system": 10, "interrupt": 5, "cores": [50, 20, 80, 12], "load": [0.5, 0.4, 0.3], "freq_mhz": 2400},
                    "memory": {"total_bytes": 4 << 30, "used_bytes": 2 << 30}, "swap": {"total_bytes": 1 << 30, "used_bytes": 128 << 20}}
        if route == "/api/v1/status/nics":
            state["reads"] += 1
            n = state["reads"]
            def nic(name, device, label, link, speed, v4, rx, tx):
                return {"name": name, "device": device, "description": label, "link": {"state": link, "speed_mbps": speed, "duplex": "full" if speed else None},
                        "ipv4": [{"address": a} for a in v4], "ipv6": [{"address": "2001:db8::1"}] if v4 else [],
                        "counters": {"in_bytes": rx * n, "out_bytes": tx * n}}
            return [nic("wan", "igc0", "WAN", "up", 1000, ["203.0.113.10"], 400000, 90000),
                    nic("lan", "igc1", "LAN", "up", 2500, ["192.0.2.1"], 120000, 600000),
                    nic("opt1", "igc2", "OPT1", "no_carrier", None, [], 0, 0)]
        if route == "/api/v1/status/gateways":
            return {"gateways": [{"name": "WAN_DHCP", "state": "online", "latency_ms": 4.2, "deviation_ms": 0.5, "loss_percent": 0}], "counts": {}, "total": 1, "sampled_at": 1}
        if route == "/api/v1/status/dhcp-leases":
            return {"state": "running", "leases": [{"address": "192.0.2.20", "hostname": "laptop", "reserved": False}, {"address": "192.0.2.21", "hostname": "printer", "reserved": True}]}
        if route == "/api/v1/services/dynamic-dns":
            return {"rows": [{"index": 0, "enabled": True, "service": "Cloudflare", "hostname": "firewall.dynamic.example.test", "description": "Office",
                    "cached": "203.0.113.10", "state": "updated", "message": ""},
                    {"index": 1, "enabled": False, "service": "Cloudflare", "hostname": "off.example.test", "description": "", "cached": None, "state": "pending", "message": ""}]}
        if route == "/api/v1/services/wake-on-lan":
            return {"devices": [{"index": 0, "interface": "lan", "mac": "02:00:00:00:00:0A", "descr": "Workstation"}]}
        if route == "/api/v1/status/captive-portal":
            return {"zone": "guests", "zones": {"guests": "guests"}, "rows": [{"user": "visitor", "ip": "192.0.2.55", "start": 1700000000, "session": "0123456789abcdef"}]}
        if route == "/api/v1/services/dynamic-dns":
            return {"rows": [{"index": 0, "enabled": True, "service": "Cloudflare", "hostname": "firewall.dynamic.example.test", "description": "Office",
                    "cached": "203.0.113.10", "state": "updated", "message": ""},
                    {"index": 1, "enabled": False, "service": "Cloudflare", "hostname": "off.example.test", "description": "", "cached": None, "state": "pending", "message": ""}]}
        if route == "/api/v1/services/wake-on-lan":
            return {"devices": [{"index": 0, "interface": "lan", "mac": "02:00:00:00:00:0A", "descr": "Workstation"}]}
        if route == "/api/v1/status/captive-portal":
            return {"zone": "guests", "zones": {"guests": "guests"}, "rows": [{"user": "visitor", "ip": "192.0.2.55", "start": 1700000000, "session": "0123456789abcdef"}]}
        return None

    def write(self, command, path, body):
        if command == "resetDashboardLayout":
            self.server.state["widgets"] = fresh_state()["widgets"]
        else:
            self.server.state["widgets"] = body["widgets"]
        self.ok(self.layout() | {})


class DashboardBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\DashboardForm", "FreeSense\\Http\\WakeOnLan\\WakeOnLanForm", "FreeSense\\Http\\CaptivePortal\\StatusForm"]
    pages = {"/dashboard"}
    commands = {LAYOUT: "saveDashboardLayout", LAYOUT + "/reset": "resetDashboardLayout"}
    permissions = {"dashboard": True, "interfaces": True, "gatewayStatus": True, "firewall": True, "states": True}
    name = "dashboard"

    def setUp(self):
        self.server.state = fresh_state()
        self.server.session_extra = {}
        super().setUp()
        self.page.on("dialog", lambda dialog: dialog.accept())

    def open(self):
        self.sign_in("/dashboard")
        expect(self.page.get_by_role("heading", name="Dashboard", exact=True)).to_be_visible()
        expect(self.card("System").get_by_text("gateway.example.test")).to_be_visible()
        expect(self.card("Interfaces").locator(".fs-nic")).to_have_count(3)

    def card(self, title):
        return self.page.get_by_role("article", name=title, exact=True)

    def menu(self, title):
        card = self.card(title)
        card.get_by_role("button", name=f"Options for {title}").click()
        return card

    def saved(self):
        return [put for put in self.server.puts if put["command"] == "saveDashboardLayout"]

    def test_masonry_grid_and_card_style(self):
        self.open()
        grid = self.page.locator(".fs-grid")
        style = self.page.evaluate("""() => { const g = getComputedStyle(document.querySelector('.fs-grid')); const w = getComputedStyle(document.querySelector('.fs-widget'));
			const head = document.querySelector('.fs-widget-head').getBoundingClientRect().height;
			const tile = document.querySelector('.fs-widget-icon').getBoundingClientRect();
			return {display: g.display, columns: g.gridTemplateColumns.split(' ').length, rows: g.gridAutoRows, gap: g.columnGap, radius: w.borderTopLeftRadius,
				shadow: w.boxShadow, border: w.borderTopWidth, head, tile: [tile.width, tile.height]}; }""")
        self.assertEqual(style["display"], "grid")
        self.assertEqual(style["columns"], 12)
        self.assertEqual(style["rows"], "6px")
        self.assertEqual(style["gap"], "18px")
        self.assertEqual(style["radius"], "14px")
        self.assertNotEqual(style["shadow"], "none")
        self.assertGreaterEqual(style["head"], 50)
        self.assertEqual(style["tile"], [28, 28])
        # Every card spans rows for its own height, and no two cards overlap.
        self.page.wait_for_timeout(300)
        spans = self.page.evaluate("[...document.querySelectorAll('.fs-widget')].map(w => w.style.gridRowEnd)")
        self.assertTrue(all(s.startswith("span ") and int(s[5:]) > 3 for s in spans), spans)
        boxes = self.page.evaluate("[...document.querySelectorAll('.fs-widget')].map(w => { const r = w.getBoundingClientRect(); return [r.left, r.top, r.right, r.bottom]; })")
        for i, a in enumerate(boxes):
            for b in boxes[i + 1:]:
                self.assertFalse(a[0] < b[2] - 1 and b[0] < a[2] - 1 and a[1] < b[3] - 1 and b[1] < a[3] - 1, (a, b))
        sizes = {w: self.page.locator(f'[data-widget="{w * 32}"]').bounding_box()["width"] for w in "ae"}
        self.assertGreater(sizes["a"], sizes["e"])
        self.assertEqual(grid.count(), 1)

    def test_no_permanent_control_rows(self):
        self.open()
        for name in ("Move earlier", "Move later", "Remove widget", "Collapse"):
            expect(self.page.get_by_role("button", name=name)).to_have_count(0)
            expect(self.page.get_by_role("menuitem", name=name)).to_have_count(0)
        expect(self.page.locator(".fs-wmenu:visible")).to_have_count(0)
        card = self.menu("Interfaces")
        expect(card.get_by_role("menuitem", name="Move later")).to_be_visible()
        self.page.keyboard.press("Escape")
        expect(card.get_by_role("menuitem", name="Move later")).to_have_count(0)

    def test_system_widget_helpers(self):
        self.open()
        card = self.card("System")
        expect(card.get_by_text("2.0.0-DEVELOPMENT", exact=True)).to_be_visible()
        for meter, now in (("CPU", "35"), ("Memory", "50"), ("Swap", "13")):
            expect(card.get_by_role("progressbar", name=meter, exact=True)).to_have_attribute("aria-valuenow", now)
        # The per-core bars gave way to one live stacked CPU graph (uPlot) that keeps its own accessible summary.
        expect(card.get_by_role("img", name=re.compile("CPU usage"))).to_be_visible()
        self.assertEqual(card.locator(".fs-syscore").count(), 0)
        height = self.page.evaluate("document.querySelector('.fs-meter').getBoundingClientRect().height")
        self.assertEqual(height, 7)
        label, row = self.page.evaluate("""() => { const d = document.querySelector('.fs-kv > div'); return [d.querySelector('dt').getBoundingClientRect().width, d.getBoundingClientRect().width]; }""")
        self.assertAlmostEqual(label / row, 0.36, delta=0.08)
        expect(card.locator(".fs-kv dt", has_text="Uptime")).to_be_visible()
        self.assertEqual(card.locator("table").count(), 0)

    def test_interfaces_are_rows_not_a_table(self):
        self.open()
        card = self.card("Interfaces")
        self.assertEqual(card.locator("table").count(), 0)
        wan = card.locator(".fs-nic").first
        expect(wan.locator(".fs-dot")).to_have_attribute("data-status", "ok")
        expect(wan.get_by_text("WAN", exact=True)).to_be_visible()
        expect(wan.get_by_text("igc0", exact=True)).to_be_visible()
        expect(wan.get_by_text("1 Gbit/s · full")).to_be_visible()
        expect(wan.get_by_text("203.0.113.10")).to_be_visible()
        expect(card.locator(".fs-nic").nth(2).get_by_text("No carrier").first).to_be_visible()
        expect(card.locator(".fs-widget-count")).to_have_text("2/3")
        # Rates appear once a second sample exists.
        self.page.wait_for_timeout(2300)
        card.get_by_role("button", name="Refresh Interfaces").click()
        expect(wan.locator(".fs-nic-bps")).to_contain_text("KiB/s")

    def test_page_actions_and_live_toggle(self):
        self.open()
        header = self.page.locator("[data-page-actions]")
        add, edit, live = (header.get_by_role("button", name=n, exact=True) for n in ("Add widget", "Edit layout", "Pause live updates"))
        for button in (add, edit, live):
            expect(button).to_be_visible()
        expect(live).to_have_text("Live")
        self.assertIn("btn-solid", add.get_attribute("class"))
        live.click()
        resume = header.get_by_role("button", name="Resume live updates", exact=True)
        expect(resume).to_be_visible()
        expect(resume).to_have_text("Paused")
        expect(self.page.locator(".fs-dash")).to_have_class(__import__("re").compile("fs-live-paused"))
        resume.click()
        expect(header.get_by_role("button", name="Pause live updates", exact=True)).to_have_text("Live")

    def test_add_widget_drawer_and_traffic_tabs(self):
        self.open()
        self.page.get_by_role("button", name="Add widget", exact=True).click()
        drawer = self.page.get_by_role("dialog", name="Add widget")
        expect(drawer).to_be_visible()
        box = drawer.bounding_box()
        self.assertGreater(box["x"], 600)
        expect(drawer.get_by_role("button", name="System", exact=True)).to_be_disabled()
        drawer.get_by_role("button", name="Traffic", exact=True).click()
        expect(drawer).to_be_hidden()
        card = self.card("Traffic")
        expect(card).to_be_visible()
        expect(self.page.get_by_text("Dashboard layout saved.", exact=True)).to_be_visible()
        self.assertEqual([w["type"] for w in self.saved()[-1]["body"]["widgets"]][-1], "traffic")
        tabs = card.locator(".fs-seg button")
        expect(tabs).to_have_text(["WAN", "LAN", "OPT1"])
        expect(tabs.first).to_have_attribute("aria-pressed", "true")
        tabs.nth(1).click()
        expect(tabs.nth(1)).to_have_attribute("aria-pressed", "true")
        self.page.wait_for_timeout(2300)
        card.get_by_role("button", name="Refresh Traffic").click()
        expect(card.locator("svg.fs-spark")).to_be_visible(timeout=8000)
        expect(card.locator(".fs-legend")).to_have_count(2)

    def test_edit_mode_and_menu_actions(self):
        self.open()
        self.page.get_by_role("button", name="Edit layout", exact=True).click()
        dash = self.page.locator(".fs-dash")
        expect(dash).to_have_class(__import__("re").compile("fs-dash-editing"))
        expect(self.page.get_by_role("button", name="Reset to default")).to_be_visible()
        expect(self.page.get_by_role("button", name="Done")).to_be_enabled()
        self.assertEqual(self.page.evaluate("getComputedStyle(document.querySelector('.fs-widget')).outlineStyle"), "dashed")
        expect(self.page.locator(".fs-widget-grip").first).to_be_visible()
        card = self.menu("Interfaces")
        card.get_by_role("menuitemradio", name="Full width").click()
        expect(self.page.get_by_text("Dashboard layout saved.", exact=True)).to_be_visible()
        self.assertEqual(next(w for w in self.saved()[-1]["body"]["widgets"] if w["type"] == "interfaces")["size"], "full")
        self.menu("Interfaces").get_by_role("menuitem", name="Move later").click()
        expect(self.page.get_by_role("button", name="Done")).to_be_enabled()
        order = [w["type"] for w in self.saved()[-1]["body"]["widgets"]]
        self.assertEqual(order[:3], ["system", "gateways", "interfaces"])
        self.menu("Interfaces").get_by_role("menuitem", name="Collapse").click()
        expect(self.card("Interfaces").locator(".fs-nic")).to_have_count(0)
        self.menu("Interfaces").get_by_role("menuitem", name="Expand").click()
        expect(self.card("Interfaces").locator(".fs-nic")).to_have_count(3)
        self.menu("DHCP leases").get_by_role("menuitem", name="Remove widget").click()
        expect(self.card("DHCP leases")).to_have_count(0)
        with self.page.expect_response(lambda r: r.url.endswith("/reset")):
            self.page.get_by_role("button", name="Reset to default").click()
        expect(self.card("DHCP leases")).to_be_visible()
        expect(self.page.get_by_role("button", name="Reset to default")).to_have_count(0)

    def test_drag_reorders_in_edit_mode(self):
        self.open()
        # The CPU graph makes the System card taller, so Quick actions sits below a 1000 px fold and a scroll in the middle of the
        # drag keeps the browser from starting it: use a window tall enough to show both cards.
        self.page.set_viewport_size({"width": 1280, "height": 1500})
        self.page.get_by_role("button", name="Edit layout", exact=True).click()
        self.card("Quick actions").get_by_role("heading").drag_to(self.card("System"))
        expect(self.page.get_by_text("Dashboard layout saved.", exact=True)).to_be_visible()
        self.assertEqual(self.saved()[-1]["body"]["widgets"][0]["type"], "quick-actions")

    def test_read_only_credential_has_no_layout_controls(self):
        self.server.writable = False
        self.sign_in("/dashboard")
        expect(self.card("System")).to_be_visible()
        expect(self.page.get_by_role("button", name="Add widget")).to_have_count(0)
        expect(self.page.get_by_role("button", name="Edit layout")).to_have_count(0)
        expect(self.page.get_by_role("button", name="Options for System")).to_have_count(0)
        expect(self.card("System").get_by_role("button", name="Refresh System")).to_be_visible()

    def last(self, kind=None):
        rows = self.saved()[-1]["body"]["widgets"]
        return rows if kind is None else next(w for w in rows if w["type"] == kind)

    def assert_saved(self, read, expected, seconds=6.0):
        """A save is sent after the click returns: wait for the stored value, then compare it."""
        deadline = time.monotonic() + seconds
        while True:
            try:
                value = read()
            except (IndexError, KeyError, StopIteration):
                value = None
            if value == expected or time.monotonic() > deadline:
                self.assertEqual(value, expected)
                return
            self.page.wait_for_timeout(50)

    def radio(self, card, name):
        return card.get_by_role("menuitemradio", name=name, exact=True)

    def item(self, card, name):
        return card.get_by_role("menuitem", name=name, exact=True)

    def test_menu_has_the_1_2_sections_and_check_marks(self):
        self.open()
        card = self.menu("Interfaces")
        expect(card.get_by_role("menu", name="Options for Interfaces")).to_be_visible()
        expect(card.get_by_role("group", name="Refresh")).to_be_visible()
        expect(card.get_by_role("group", name="Size")).to_be_visible()
        labels = ["Off", "Every 2 seconds", "Every 5 seconds", "Every 10 seconds", "Every 30 seconds", "Every minute"]
        expect(card.get_by_role("group", name="Refresh").get_by_role("menuitemradio")).to_have_text(labels)
        for label in labels:
            expect(self.radio(card, label)).to_have_attribute("aria-checked", "true" if label == "Every 5 seconds" else "false")
        expect(card.get_by_role("group", name="Size").get_by_role("menuitemradio")).to_have_text(["Medium", "Large", "Wide", "Full width"])
        expect(self.radio(card, "Large")).to_have_attribute("aria-checked", "true")
        expect(self.radio(card, "Medium")).to_have_attribute("aria-checked", "false")
        # Only the active radios show their check mark.
        marks = self.page.evaluate("""() => [...document.querySelectorAll('.fs-wmenu-item[role=menuitemradio]')]
            .filter(i => i.closest('[data-widget]').dataset.type === 'interfaces')
            .map(i => [i.getAttribute('aria-checked'), getComputedStyle(i.querySelector('.fs-wmenu-mark')).visibility])""")
        self.assertEqual({tuple(m) for m in marks}, {("true", "visible"), ("false", "hidden")})
        self.assertEqual(sum(m[1] == "visible" for m in marks), 2)
        for name in ("Settings…", "Move earlier", "Move later", "Collapse", "Remove widget"):
            expect(self.item(card, name)).to_be_visible()
        # Icons are accent coloured, Remove widget is red, and rules separate the sections.
        colours = self.page.evaluate("""() => {
            const probe = (v) => { const d = document.createElement('div'); d.style.color = v; document.body.append(d); const c = getComputedStyle(d).color; d.remove(); return c; };
            const icon = n => getComputedStyle(document.querySelector('.fs-wmenu.show [data-item="' + n + '"] > i')).color;
            return {accent: probe('var(--accent)'), block: probe('var(--fs-block)'), settings: icon('settings'), later: icon('later'), remove: icon('remove'), size: icon('size-lg')}; }""")
        for key in ("settings", "later", "size"):
            self.assertEqual(colours[key], colours["accent"], key)
        self.assertEqual(colours["remove"], colours["block"])
        expect(card.get_by_role("separator")).to_have_count(3)
        # A widget without refresh has no Refresh section; one without settings has no Settings item.
        self.page.keyboard.press("Escape")
        quick = self.menu("Quick actions")
        expect(quick.get_by_role("group", name="Refresh")).to_have_count(0)
        expect(quick.get_by_role("menuitem", name="Settings…")).to_have_count(0)
        expect(quick.get_by_role("group", name="Size").get_by_role("menuitemradio")).to_have_text(["Small", "Medium", "Large"])

    def test_menu_keyboard_and_focus_return(self):
        self.open()
        more = self.card("Gateways").get_by_role("button", name="Options for Gateways")
        more.focus()
        self.page.keyboard.press("Enter")
        menu = self.card("Gateways").get_by_role("menu")
        expect(menu).to_be_visible()
        expect(more).to_have_attribute("aria-expanded", "true")
        expect(menu.get_by_role("menuitemradio", name="Off")).to_be_focused()
        self.page.keyboard.press("ArrowDown")
        expect(menu.get_by_role("menuitemradio", name="Every 2 seconds")).to_be_focused()
        self.page.keyboard.press("ArrowUp")
        self.page.keyboard.press("ArrowUp")
        expect(menu.get_by_role("menuitem", name="Remove widget")).to_be_focused()
        self.page.keyboard.press("ArrowDown")
        expect(menu.get_by_role("menuitemradio", name="Off")).to_be_focused()
        self.page.keyboard.press("End")
        expect(menu.get_by_role("menuitem", name="Remove widget")).to_be_focused()
        self.page.keyboard.press("Home")
        expect(menu.get_by_role("menuitemradio", name="Off")).to_be_focused()
        self.page.keyboard.press("Escape")
        expect(menu).to_be_hidden()
        expect(more).to_be_focused()
        expect(more).to_have_attribute("aria-expanded", "false")
        more.press("ArrowUp")
        expect(menu.get_by_role("menuitem", name="Remove widget")).to_be_focused()
        self.page.keyboard.press("Escape")
        # Choosing an item saves and puts the focus back on the (rebuilt) options button.
        more.press("Enter")
        self.page.keyboard.press("ArrowDown")
        self.page.keyboard.press("Enter")
        expect(self.page.get_by_text("Dashboard layout saved.", exact=True)).to_be_visible()
        expect(self.card("Gateways").get_by_role("button", name="Options for Gateways")).to_be_focused()
        self.assert_saved(lambda: self.last("gateways")["refresh"], 2)

    def test_refresh_interval_is_per_widget_and_saved_without_edit_mode(self):
        self.open()
        self.radio(self.menu("Gateways"), "Off").click()
        expect(self.page.get_by_text("Dashboard layout saved.", exact=True)).to_be_visible()
        self.assert_saved(lambda: self.last("gateways")["refresh"], 0)
        self.assertNotIn("refresh", self.last("interfaces"))
        expect(self.page.locator(".fs-dash")).not_to_have_class(re.compile("fs-dash-editing"))
        card = self.menu("Gateways")
        expect(self.radio(card, "Off")).to_have_attribute("aria-checked", "true")
        expect(self.radio(card, "Every 5 seconds")).to_have_attribute("aria-checked", "false")
        self.page.keyboard.press("Escape")
        self.radio(self.menu("Interfaces"), "Every 2 seconds").click()
        expect(self.page.get_by_text("Dashboard layout saved.", exact=True)).to_be_visible()
        self.assert_saved(lambda: self.last("interfaces")["refresh"], 2)
        gateways = lambda: self.server.reads.count("/api/v1/status/gateways")
        nics = lambda: self.server.reads.count("/api/v1/status/nics")
        before = (gateways(), nics())
        # The scheduler ticks once a second, so a 2 second interval fires every 2-3 seconds: leave room for two refreshes.
        self.page.wait_for_timeout(8000)
        self.assertEqual(gateways(), before[0], "Gateways kept refreshing although it is Off.")
        self.assertGreaterEqual(nics() - before[1], 2, "Interfaces did not follow its 2 second interval.")
        # The global Live toggle still wins over a widget's interval.
        self.page.get_by_role("button", name="Pause live updates", exact=True).click()
        paused = nics()
        self.page.wait_for_timeout(3500)
        self.assertEqual(nics(), paused)
        # Choosing the default again drops the stored override.
        self.page.get_by_role("button", name="Resume live updates", exact=True).click()
        self.radio(self.menu("Gateways"), "Every 5 seconds").click()
        expect(self.page.get_by_text("Dashboard layout saved.", exact=True)).to_be_visible()
        self.assertNotIn("refresh", self.last("gateways"))

    def test_size_move_collapse_remove_persist_for_the_user(self):
        self.open()
        width = lambda: self.card("Interfaces").bounding_box()["width"]
        large = width()
        self.radio(self.menu("Interfaces"), "Medium").click()
        expect(self.card("Interfaces")).to_have_attribute("data-size", "md")
        self.assert_saved(lambda: self.last("interfaces")["size"], "md")
        self.radio(self.menu("Interfaces"), "Full width").click()
        expect(self.card("Interfaces")).to_have_attribute("data-size", "full")
        self.assertGreater(width(), large)
        expect(self.radio(self.menu("Interfaces"), "Full width")).to_have_attribute("aria-checked", "true")
        self.page.keyboard.press("Escape")
        # Move: the ends are disabled, a move reorders and is saved.
        expect(self.item(self.menu("System"), "Move earlier")).to_be_disabled()
        self.page.keyboard.press("Escape")
        self.item(self.menu("Gateways"), "Move earlier").click()
        expect(self.page.get_by_text("Dashboard layout saved.", exact=True)).to_be_visible()
        self.assert_saved(lambda: [w["type"] for w in self.last()][:3], ["system", "gateways", "interfaces"])
        self.assertEqual(self.page.locator(".fs-widget-title").all_inner_texts()[:3], ["System", "Gateways", "Interfaces"])
        # Collapse toggles to Expand and keeps the card in the grid.
        self.item(self.menu("DHCP leases"), "Collapse").click()
        expect(self.card("DHCP leases")).to_have_class(re.compile("is-collapsed"))
        expect(self.card("DHCP leases").locator(".fs-widget-body")).to_have_count(0)
        self.assert_saved(lambda: self.last("dhcp-leases")["collapsed"], True)
        expect(self.item(self.menu("DHCP leases"), "Expand")).to_be_visible()
        self.page.keyboard.press("Escape")
        # Remove, then reload: everything comes back from the stored layout.
        self.item(self.menu("Quick actions"), "Remove widget").click()
        expect(self.card("Quick actions")).to_have_count(0)
        self.sign_in("/dashboard")
        expect(self.card("System")).to_be_visible()
        self.assertEqual([w.get_attribute("data-type") for w in self.page.locator(".fs-widget").all()], ["system", "gateways", "interfaces", "dhcp-leases"])
        expect(self.card("Interfaces")).to_have_attribute("data-size", "full")
        expect(self.card("DHCP leases")).to_have_class(re.compile("is-collapsed"))

    def test_settings_dialog_per_widget_and_persistence(self):
        self.server.state["widgets"].append({"id": "f" * 32, "type": "traffic", "size": "lg", "collapsed": False, "iface": "", "window": "5m"})
        self.open()
        # Interfaces: which interfaces to show, and link-less ones.
        self.item(self.menu("Interfaces"), "Settings…").click()
        dialog = self.page.get_by_role("dialog", name="Interfaces settings")
        expect(dialog).to_be_visible()
        expect(dialog.get_by_role("checkbox", name="Show interfaces without link")).to_be_checked()
        for name in ("WAN", "LAN", "OPT1"):
            expect(dialog.get_by_role("checkbox", name=name, exact=True)).to_be_checked()
        dialog.get_by_role("checkbox", name="OPT1", exact=True).uncheck()
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(dialog).to_have_count(0)
        expect(self.card("Interfaces").locator(".fs-nic")).to_have_count(2)
        self.assert_saved(lambda: (self.last("interfaces")["only"], self.last("interfaces")["showDown"]), ("wan,lan", True))
        expect(self.card("Interfaces").get_by_role("button", name="Options for Interfaces")).to_be_focused()
        # Cancel and Escape change nothing and return the focus.
        saves = len(self.saved())
        self.item(self.menu("Interfaces"), "Settings…").click()
        dialog = self.page.get_by_role("dialog", name="Interfaces settings")
        expect(dialog.get_by_role("checkbox", name="OPT1", exact=True)).not_to_be_checked()
        dialog.get_by_role("checkbox", name="WAN", exact=True).uncheck()
        dialog.get_by_role("button", name="Cancel", exact=True).click()
        expect(dialog).to_have_count(0)
        self.item(self.menu("Interfaces"), "Settings…").click()
        expect(dialog).to_be_visible()
        self.page.keyboard.press("Escape")
        expect(dialog).to_have_count(0)
        expect(self.card("Interfaces").get_by_role("button", name="Options for Interfaces")).to_be_focused()
        self.assertEqual(len(self.saved()), saves)
        # Traffic: interface and window.
        self.item(self.menu("Traffic"), "Settings…").click()
        dialog = self.page.get_by_role("dialog", name="Traffic settings")
        dialog.get_by_label("Interface", exact=True).select_option("lan")
        dialog.get_by_label("Time window", exact=True).select_option("1m")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.card("Traffic").locator(".fs-seg button").nth(1)).to_have_attribute("aria-pressed", "true")
        self.assert_saved(lambda: (self.last("traffic")["iface"], self.last("traffic")["window"]), ("lan", "1m"))
        # Gateways: history. System: rows. DHCP leases: how many.
        self.item(self.menu("Gateways"), "Settings…").click()
        self.page.get_by_role("dialog", name="Gateways settings").get_by_role("checkbox", name="Show history").uncheck()
        self.page.get_by_role("button", name="Save", exact=True).click()
        self.assert_saved(lambda: self.last("gateways")["showHistory"], False)
        self.item(self.menu("System"), "Settings…").click()
        self.page.get_by_role("dialog", name="System settings").get_by_label("Rows", exact=True).select_option("full")
        self.page.get_by_role("button", name="Save", exact=True).click()
        self.assert_saved(lambda: self.last("system")["detail"], "full")
        self.item(self.menu("DHCP leases"), "Settings…").click()
        self.page.get_by_role("dialog", name="DHCP leases settings").get_by_label("Leases to show", exact=True).select_option("24")
        self.page.get_by_role("button", name="Save", exact=True).click()
        self.assert_saved(lambda: self.last("dhcp-leases")["limit"], "24")
        self.card("DHCP leases").get_by_role("button", name="Refresh DHCP leases").click()
        self.page.wait_for_timeout(500)
        self.assertIn("/api/v1/status/dhcp-leases?limit=24", self.server.reads)
        # The stored layout comes back after a reload.
        self.sign_in("/dashboard")
        expect(self.card("Interfaces").locator(".fs-nic")).to_have_count(2)
        expect(self.card("Traffic").locator(".fs-seg button").nth(1)).to_have_attribute("aria-pressed", "true")

    def test_fresh_dashboard_shows_interfaces_once(self):
        self.server.session_extra = {"liveStatistics": True}
        self.open()
        self.page.wait_for_timeout(1500)
        expect(self.page.get_by_role("article", name="Interfaces", exact=True)).to_have_count(1)
        expect(self.page.locator(".fs-nic")).to_have_count(3)
        expect(self.page.locator("#live")).to_be_hidden()
        expect(self.page.locator("#measurements table")).to_have_count(0)
        self.assertEqual(self.page.locator(".fs-widget-title").all_inner_texts().count("Interfaces"), 1)
        # The legacy live table opened its own ticket; the dashboard must not.
        self.assertNotIn("/api/v1/status/live-ticket", self.server.reads)

    def test_sidebar_host_card_reads_the_hostname(self):
        self.server.session_extra = {"browserTitle": {"host": "gateway.example.test", "pageFirst": False}}
        self.open()
        self.page.evaluate("document.documentElement.dataset.nav = 'side'")
        card = self.page.locator(".rail-host")
        expect(card.locator("b")).to_have_text("FreeSense")
        expect(card.locator("#rail-host-name")).to_have_text("gateway.example.test")

    def test_accent_matrix_screenshots_and_contrast(self):
        SHOTS.mkdir(parents=True, exist_ok=True)
        self.open()
        self.page.wait_for_timeout(1200)
        for accent in ("blue", "teal", "green", "violet", "amber"):
            for mode in ("light", "dark"):
                self.page.evaluate("([a, m]) => { document.documentElement.dataset.accent = a; document.documentElement.dataset.mode = m; document.documentElement.dataset.nav = 'top'; }", [accent, mode])
                self.page.wait_for_timeout(250)
                ratio = self.page.evaluate(r"""() => { const lum = c => { const [r, g, b] = c.match(/[\d.]+/g).slice(0, 3).map(Number).map(v => { v /= 255; return v <= .03928 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4; }); return .2126 * r + .7152 * g + .0722 * b; };
                    const fg = getComputedStyle(document.querySelector('.fs-widget h2')).color, bg = getComputedStyle(document.querySelector('.fs-widget')).backgroundColor;
                    const [a, b] = [lum(fg), lum(bg)].sort((x, y) => y - x); return (a + .05) / (b + .05); }""")
                self.assertGreaterEqual(ratio, 4.5, (accent, mode))
                self.page.screenshot(path=SHOTS / f"dashboard-accent-{accent}-{mode}.png")

    def test_dashboard_loads_quickly_without_long_tasks(self):
        self.page.add_init_script("""window.__long = 0; new PerformanceObserver(list => { for (const e of list.getEntries()) window.__long += e.duration; })
            .observe({type: 'longtask', buffered: true});""")
        started = self.page.evaluate("performance.now()")
        self.open()
        ready = self.page.evaluate("performance.now()") - started
        self.assertLess(ready, 5000)
        self.page.wait_for_timeout(1500)
        self.assertLess(self.page.evaluate("window.__long"), 1500)

    def test_service_widgets_show_their_records(self):
        def row(ident, kind):
            return {"id": ident * 32, "type": kind, "size": CATALOGUE[kind]["size"], "collapsed": False}
        self.server.state["widgets"] = fresh_state()["widgets"][:2] + [row("1", "dyndns"), row("2", "wol"), row("3", "captive-portal")]
        self.open()
        dns, wake, portal = self.card("Dynamic DNS Status"), self.card("Wake-on-LAN"), self.card("Captive portal")
        expect(dns.get_by_role("cell", name="firewall.dynamic.example.test", exact=True)).to_be_visible()
        expect(dns.get_by_text("off.example.test")).to_have_count(0)
        expect(wake.get_by_role("cell", name="Workstation", exact=True)).to_be_visible()
        expect(wake.get_by_role("button", name="Wake Workstation")).to_be_visible()
        expect(portal.get_by_role("cell", name="visitor", exact=True)).to_be_visible()
        expect(portal.get_by_role("button", name="Disconnect visitor")).to_be_visible()
        SHOTS.mkdir(parents=True, exist_ok=True)
        self.page.screenshot(path=SHOTS / "service-widgets.png", full_page=True)
        self.page.set_viewport_size({"width": 360, "height": 800})
        self.page.wait_for_timeout(300)
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth"), 0)
        self.page.screenshot(path=SHOTS / "service-widgets-mobile.png", full_page=True)

    def test_screenshots(self):
        SHOTS.mkdir(parents=True, exist_ok=True)
        self.open()
        self.page.wait_for_timeout(2300)
        self.card("Interfaces").get_by_role("button", name="Refresh Interfaces").click()
        self.page.wait_for_timeout(500)
        for mode in ("light", "dark"):
            for nav in ("top", "side"):
                self.page.set_viewport_size({"width": 1440, "height": 900})
                self.page.evaluate("([m, n]) => { document.documentElement.dataset.mode = m; document.documentElement.dataset.nav = n; }", [mode, nav])
                self.page.wait_for_timeout(300)
                self.page.screenshot(path=SHOTS / f"dashboard-{mode}-{nav}.png", full_page=True)
        self.page.evaluate("() => { document.documentElement.dataset.mode = 'light'; document.documentElement.dataset.nav = 'top'; }")
        self.page.set_viewport_size({"width": 1440, "height": 900})
        self.menu("Interfaces")
        self.page.screenshot(path=SHOTS / "dashboard-menu-open.png")
        self.page.keyboard.press("Escape")
        # The widget menu, a collapsed widget and the settings dialog in both colour modes and both menu layouts.
        for mode in ("light", "dark"):
            for nav in ("top", "side"):
                self.page.evaluate("([m, n]) => { document.documentElement.dataset.mode = m; document.documentElement.dataset.nav = n; }", [mode, nav])
                self.page.set_viewport_size({"width": 1440, "height": 900})
                self.menu("Interfaces")
                self.page.wait_for_timeout(200)
                self.page.screenshot(path=SHOTS / f"widget-menu-{mode}-{nav}.png")
                self.item(self.card("Interfaces"), "Settings…").click()
                expect(self.page.get_by_role("dialog", name="Interfaces settings")).to_be_visible()
                self.page.screenshot(path=SHOTS / f"widget-settings-{mode}-{nav}.png")
                self.page.keyboard.press("Escape")
                self.item(self.menu("DHCP leases"), "Collapse").click()
                self.page.wait_for_timeout(500)
                self.page.screenshot(path=SHOTS / f"widget-collapsed-{mode}-{nav}.png", full_page=True)
                self.item(self.menu("DHCP leases"), "Expand").click()
                self.page.wait_for_timeout(300)
        self.page.evaluate("() => { document.documentElement.dataset.mode = 'light'; document.documentElement.dataset.nav = 'top'; }")
        self.page.get_by_role("button", name="Add widget", exact=True).click()
        self.page.wait_for_timeout(200)
        self.page.screenshot(path=SHOTS / "dashboard-add-widget.png")
        self.page.keyboard.press("Escape")
        self.page.get_by_role("button", name="Edit layout", exact=True).click()
        self.page.wait_for_timeout(200)
        self.page.screenshot(path=SHOTS / "dashboard-edit-mode.png", full_page=True)
        self.page.get_by_role("button", name="Done").click()
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.page.wait_for_timeout(300)
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth"), 0)
        self.page.screenshot(path=SHOTS / "dashboard-mobile.png", full_page=True)


if __name__ == "__main__":
    unittest.main()
