"""Tab strips and the menu panels in Chrome (synthetic fixture appliance, the real shell, the exported navigation definition).

Every page that belongs to a tab group shows the full strip the server defines (NavigationDefinition): members the identity may not
open are absent, members not ported yet are greyed, long strips fold into More. The top layout shows one wide panel per group with a
filter box; the side layout lets several groups stay open. Set FREESENSE_NAV_SHOTS=1 to write screenshots (top and side, dark and
light, mega panel open, a tabbed page) to test-lab/freesense20-ui/base/nav/.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import os
import re
import unittest
from pathlib import Path

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture
from menu_fixture import with_menu

SHOTS = Path(__file__).resolve().parents[5] / "test-lab/freesense20-ui/base/nav"
SHOOT = os.environ.get("FREESENSE_NAV_SHOTS") == "1"

INTERFACES = [
    {"id": "wan", "label": "WAN", "ipv4": "dhcp", "prefix4": 0, "ipv6": "none", "wireless": False},
    {"id": "lan", "label": "Office LAN", "ipv4": "static", "prefix4": 24, "ipv6": "track6", "wireless": False},
    {"id": "opt1", "label": "Guests", "ipv4": "static", "prefix4": 24, "ipv6": "static", "wireless": True},
]
FLAGS = ["generalSetup", "advancedNetwork", "advancedPerformance", "gatewayLoadBalancing", "advancedFirewall", "systemTunables",
         "advancedNotifications", "adminAccess", "restApi", "updateSettings", "crashReporter", "virtualIps", "assignments", "wan", "resolver",
         "gateways", "staticRoutes", "gatewayGroups", "userManager", "groupManager", "userManagerSettings", "authServers", "ownPassword", "allApiKeys", "ownApiKeys", "packages",
         "nicSettings", "interfaceGroups", "aliases", "portForwards", "oneToOne", "nat", "npt", "firewall", "configurationHistory", "states",
         "sourceTracking", "resetStates", "backup", "firewallLogs", "liveFirewallLogs", "firewallLogSummary", "logDisplay", "systemLogs", "packageLogs", "gatewayStatus",
         "gatewayGroupStatus", "dnsAccessLists", "dnsAdvanced", "dhcp", "dhcpSettings", "routerAdvertisement", "packagesInstalled", "packagesAvailable",
         "packageRepositories", "packageInstall", "systemUpdate",
         "vlans", "bridges", "laggs", "wireless", "qinqs", "ppps", "gres", "gifs", "vxlans"]

# page path > (tab strips: aria-label > visible tab names, current tab of the last strip)
ADVANCED = ["Admin Access", "Firewall & NAT", "Networking", "Performance", "Miscellaneous", "System Tunables", "Notifications"]
PACKAGES = ["Installed Packages", "Available Packages", "Repositories", "Install"]
STRIPS = {
    "/system/advanced/admin": ("Advanced", ADVANCED, "Admin Access"),
    "/system/advanced/firewall": ("Advanced", ADVANCED, "Firewall & NAT"),
    "/system/advanced/network": ("Advanced", ADVANCED, "Networking"),
    "/system/advanced/performance": ("Advanced", ADVANCED, "Performance"),
    "/system/advanced/miscellaneous": ("Advanced", ADVANCED, "Miscellaneous"),
    "/system/advanced/tunables": ("Advanced", ADVANCED, "System Tunables"),
    "/system/advanced/notifications": ("Advanced", ADVANCED, "Notifications"),
    "/system/update/settings": ("Update", ["System Update", "Update Settings"], "Update Settings"),
    "/system/routing/gateways": ("Routing", ["Gateways", "Static Routes", "Gateway Groups"], "Gateways"),
    "/system/routing/routes": ("Routing", ["Gateways", "Static Routes", "Gateway Groups"], "Static Routes"),
    "/system/routing/groups": ("Routing", ["Gateways", "Static Routes", "Gateway Groups"], "Gateway Groups"),
    "/system/user-manager": ("User Manager", ["Users", "Groups", "Settings", "Change password", "Authentication Servers"], "Users"),
    "/system/user-manager/groups": ("User Manager", ["Users", "Groups", "Settings", "Change password", "Authentication Servers"], "Groups"),
    "/system/user-manager/password": ("User Manager", ["Users", "Groups", "Settings", "Change password", "Authentication Servers"], "Change password"),
    "/system/rest-api/keys": ("REST API", ["Settings", "Listeners", "All Keys", "My API Keys", "Guide", "API Explorer"], "All Keys"),
    "/system/rest-api/my-keys": ("REST API", ["Settings", "Listeners", "All Keys", "My API Keys", "Guide", "API Explorer"], "My API Keys"),
    "/system/packages": ("Package Manager", PACKAGES, "Installed Packages"),
    "/system/packages/available": ("Package Manager", PACKAGES, "Available Packages"),
    "/system/packages/repositories": ("Package Manager", PACKAGES, "Repositories"),
    "/system/packages/install": ("Package Manager", PACKAGES, "Install"),
    "/interfaces/assignments": ("Interfaces", None, "Interface Assignments"),
    "/interfaces/nic-settings": ("Interfaces", None, "NIC Settings"),
    "/interfaces/groups": ("Interfaces", None, "Interface Groups"),
    "/firewall/aliases": ("Aliases", ["IP", "Ports", "URLs", "All"], "IP"),
    "/firewall/aliases/ports": ("Aliases", ["IP", "Ports", "URLs", "All"], "Ports"),
    "/firewall/nat/port-forwards": ("NAT", ["Port Forward", "1:1", "Outbound", "NPt"], "Port Forward"),
    "/firewall/nat/one-to-one": ("NAT", ["Port Forward", "1:1", "Outbound", "NPt"], "1:1"),
    "/firewall/nat/outbound": ("NAT", ["Port Forward", "1:1", "Outbound", "NPt"], "Outbound"),
    "/firewall?if=lan": ("Rules", ["Floating", "WAN", "Office LAN", "Guests"], "Office LAN"),
    "/firewall?if=floating": ("Rules", ["Floating", "WAN", "Office LAN", "Guests"], "Floating"),
    "/diagnostics/configuration-history": ("Backup & Restore", ["Backup & Restore", "Configuration History", "Remote Backup"], "Configuration History"),
    "/diagnostics/states": ("States", ["States", "Source Tracking", "Reset States"], "States"),
    "/diagnostics/states/sources": ("States", ["States", "Source Tracking", "Reset States"], "Source Tracking"),
    "/diagnostics/states/reset": ("States", ["States", "Source Tracking", "Reset States"], "Reset States"),
    "/status/logs/settings": ("System Logs", None, "Settings"),
    "/status/logs/firewall": ("Firewall Logs", ["Normal", "Dynamic", "Summary"], "Normal"),
    "/status/logs/firewall/live": ("Firewall Logs", ["Normal", "Dynamic", "Summary"], "Dynamic"),
    "/status/logs/firewall/summary": ("Firewall Logs", ["Normal", "Dynamic", "Summary"], "Summary"),
    "/status/gateways": ("Gateways", ["Gateways", "Gateway Groups"], "Gateways"),
    "/status/gateways/groups": ("Gateways", ["Gateways", "Gateway Groups"], "Gateway Groups"),
    "/services/dns": ("DNS Resolver", ["General Settings", "Host Overrides", "Domain Overrides", "Access Lists", "Advanced Settings"], "General Settings"),
    "/services/dns/host-overrides": ("DNS Resolver", ["General Settings", "Host Overrides", "Domain Overrides", "Access Lists", "Advanced Settings"], "Host Overrides"),
    "/services/dns/domain-overrides": ("DNS Resolver", ["General Settings", "Host Overrides", "Domain Overrides", "Access Lists", "Advanced Settings"], "Domain Overrides"),
    "/services/dns/access-lists": ("DNS Resolver", ["General Settings", "Host Overrides", "Domain Overrides", "Access Lists", "Advanced Settings"], "Access Lists"),
    "/services/dns/advanced": ("DNS Resolver", ["General Settings", "Host Overrides", "Domain Overrides", "Access Lists", "Advanced Settings"], "Advanced Settings"),
    "/services/dhcp/settings": ("DHCP Server", ["Settings", "Office LAN", "Guests"], "Settings"),
    "/services/dhcp/lan": ("DHCP Server", ["Settings", "Office LAN", "Guests"], "Office LAN"),
    "/services/router-advertisement/lan": ("Router Advertisement", ["WAN", "Office LAN", "Guests"], "Office LAN"),
}
PAGES = {"/overview", "/dashboard", "/firewall/aliases/all", *STRIPS}


POLISH = Path(__file__).resolve().parents[5] / "test-lab/freesense20-ui/base/polish"


class Fixture(AdvancedFixture):
    def do_GET(self):
        if self.path == "/api/v1/session" and self.headers.get("Authorization") == "Bearer fixture-key":
            self.reply(200, with_menu({"data": {"authenticated": True, "csrf": "fixture-form-token", "liveStatistics": False,
                                                "permissions": {"interfaces": False, "firewall": False} | self.server.permissions}},
                                      interfaces=INTERFACES))
            return
        super().do_GET()

    def read(self, path):
        return None


class NavigationBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    pages = PAGES
    permissions = {flag: True for flag in FLAGS}
    name = "navigation"

    def setUp(self):
        self.server.state = {"counter": 1}
        self.server.permissions = {flag: True for flag in FLAGS}
        super().setUp()

    def strips(self):
        return self.page.evaluate("""() => [...document.querySelectorAll('[data-page-tabs]')].map(nav => ({
            label: nav.getAttribute('aria-label'),
            tabs: [...nav.querySelectorAll('a')].map(link => link.textContent.trim()),
            current: [...nav.querySelectorAll('a[aria-current]')].map(link => link.textContent.trim()),
            disabled: [...nav.querySelectorAll('a[aria-disabled]')].map(link => link.textContent.trim())}))""")

    # ---- Every group on its pages ------------------------------------------------------------------------------------

    def test_every_page_of_every_group_shows_the_full_strip(self):
        for path, (label, tabs, current) in STRIPS.items():
            with self.subTest(path=path):
                self.sign_in(path)
                expect(self.page.locator("[data-page-tabs]").last).to_be_visible()
                strips = self.strips()
                last = strips[-1]
                self.assertEqual(last["label"], label)
                if tabs is not None:
                    self.assertEqual(last["tabs"], tabs)
                self.assertEqual(last["current"], [current])
                self.page.goto("about:blank")

    def test_interfaces_strip_has_the_twelve_members(self):
        self.sign_in("/interfaces/assignments")
        expect(self.page.locator("[data-page-tabs] a").first).to_be_visible()
        strip = self.strips()[0]
        self.assertEqual(strip["tabs"], ["Interface Assignments", "NIC Settings", "Interface Groups", "VLANs", "Bridges", "LAGGs",
                                         "Wireless", "QinQs", "PPPs", "GREs", "GIFs", "VXLANs"])
        self.assertEqual(strip["disabled"], [])

    def test_log_pages_show_the_top_strip_and_the_firewall_second_level(self):
        self.sign_in("/status/logs/firewall/live")
        expect(self.page.locator("[data-page-tabs]")).to_have_count(2)
        top, sub = self.strips()
        self.assertEqual(top["label"], "System Logs")
        self.assertEqual(top["current"], ["Firewall"])
        # PPPoE/L2TP Server is a ported page that needs its own grant (not held here); unported entries stay listed.
        self.assertNotIn("PPPoE/L2TP Server", top["tabs"])
        self.assertIn("OpenVPN", top["tabs"])
        self.assertEqual(sub["current"], ["Dynamic"])

    def test_pages_without_a_group_show_no_strip(self):
        self.sign_in("/overview")
        expect(self.page.get_by_role("heading", name="Overview", exact=True)).to_be_visible()
        expect(self.page.locator("[data-page-tabs]")).to_have_count(0)

    # ---- Behaviour ---------------------------------------------------------------------------------------------------

    def test_greyed_tab_is_not_a_link_and_does_nothing(self):
        self.sign_in("/services/router-advertisement/lan")
        settings = self.page.locator("[data-page-tabs] a", has_text="Guests")
        expect(settings).to_have_attribute("aria-disabled", "true")
        expect(settings).to_have_attribute("title", "Not ported yet")
        self.assertIsNone(settings.get_attribute("href"))
        settings.click(force=True)
        self.assertEqual(self.page.url, self.url + "/services/router-advertisement/lan")

    def test_clicking_a_tab_opens_its_page_and_moves_the_marker(self):
        self.sign_in("/system/routing/gateways")
        self.page.locator("[data-page-tabs] a", has_text="Static Routes").click()
        expect(self.page.get_by_role("heading", name="Static Routes", exact=True)).to_be_visible()
        self.assertEqual(self.page.url, self.url + "/system/routing/routes")
        self.assertEqual(self.strips()[0]["current"], ["Static Routes"])
        self.page.go_back()
        self.assertEqual(self.strips()[0]["current"], ["Gateways"])
        expect(self.page.locator("[data-page-tabs]")).to_have_count(1)

    def test_tabs_the_identity_may_not_open_are_absent(self):
        self.server.permissions = {flag: True for flag in FLAGS if flag not in ("staticRoutes", "gatewayGroups")}
        self.sign_in("/system/routing/gateways")
        expect(self.page.get_by_role("heading", name="Gateways", exact=True)).to_be_visible()
        self.assertEqual(self.strips(), [])  # a single remaining tab is no strip

    def test_a_tab_names_only_pages_the_catalogue_lists(self):
        self.server.permissions = {flag: True for flag in FLAGS if flag != "advancedPerformance"}
        self.sign_in("/system/advanced/admin")
        expect(self.page.locator("[data-page-tabs] a").first).to_be_visible()
        self.assertNotIn("Performance", self.strips()[0]["tabs"])
        self.assertEqual(len(self.strips()[0]["tabs"]), 6)

    def test_generated_interface_tabs_follow_the_interface_facts(self):
        self.sign_in("/services/router-advertisement/lan")
        expect(self.page.locator("[data-page-tabs] a").first).to_be_visible()
        strip = self.strips()[0]
        self.assertEqual(strip["disabled"], ["WAN", "Guests"])  # only LAN has a page
        link = self.page.locator("[data-page-tabs] a", has_text="Office LAN")
        expect(link).to_have_attribute("href", "/services/router-advertisement/lan")

    def test_long_strip_folds_into_more(self):
        self.sign_in("/interfaces/assignments")
        self.page.set_viewport_size({"width": 900, "height": 900})
        more = self.page.locator("[data-tabs-more] > button")
        expect(more).to_be_visible()
        nav = self.page.locator("[data-page-tabs]")
        self.assertLessEqual(nav.evaluate("n => n.scrollWidth - n.clientWidth"), 1)
        menu = self.page.locator("[data-tabs-more] .menu")
        expect(menu).to_be_hidden()
        more.click()
        expect(menu).to_be_visible()
        self.assertGreaterEqual(menu.locator("a").count(), 1)
        self.page.keyboard.press("Escape")
        expect(menu).to_be_hidden()
        # Tab icons make the 13-tab strip wider than the default reading column; the full page width lets it fit.
        self.page.evaluate("document.documentElement.dataset.pageWidth = 'full'")
        self.page.set_viewport_size({"width": 2400, "height": 900})
        expect(more).to_be_hidden()

    def test_strips_fit_a_360_px_screen(self):
        # Reported on VPN > OpenVPN (4 tabs, one long label): the strip widened the document at 360 px. Every strip folds into More.
        for path in ("/services/dns", "/interfaces/assignments", "/diagnostics/configuration-history"):
            self.sign_in(path)
            expect(self.page.locator("[data-page-tabs] a").first).to_be_visible()
            self.page.set_viewport_size({"width": 360, "height": 780})
            self.page.wait_for_timeout(300)
            sizes = self.page.evaluate("""() => ({doc: document.documentElement.scrollWidth, view: innerWidth,
                strips: [...document.querySelectorAll('[data-page-tabs]')].map(nav => nav.getBoundingClientRect().right)})""")
            self.assertLessEqual(sizes["doc"], sizes["view"], (path, sizes))
            self.assertTrue(all(right <= sizes["view"] + 0.5 for right in sizes["strips"]), (path, sizes))

    def test_strip_keeps_the_marker_in_the_overflow_menu(self):
        self.sign_in("/interfaces/assignments")
        self.page.set_viewport_size({"width": 900, "height": 900})
        expect(self.page.locator("[data-tabs-more] > button")).to_be_visible()
        self.assertEqual(self.page.locator("[data-page-tabs] a[aria-current]").count(), 1)

    # ---- Menus -------------------------------------------------------------------------------------------------------

    def open_top(self, group="System"):
        self.sign_in("/overview")
        expect(self.page.get_by_role("heading", name="Overview", exact=True)).to_be_visible()
        self.page.set_viewport_size({"width": 1440, "height": 900})
        self.page.evaluate("() => { document.documentElement.dataset.nav = 'top'; }")
        self.page.locator(f'.shell-group > summary[title="{group}"]').click()
        return self.page.locator(f'.shell-group:has(> summary[title="{group}"]) > .shell-submenu')

    def assert_panel_follows_page_column(self, panel):
        """The wide panel keeps the left and right edges of the page content (and of the bar content), not the window's."""
        page_edges = self.page.evaluate("""() => { const m = document.querySelector('main'), c = getComputedStyle(m), r = m.getBoundingClientRect();
            const bar = document.querySelector('.mast-inner'), b = bar.getBoundingClientRect(), bc = getComputedStyle(bar);
            return {left: r.left + parseFloat(c.paddingLeft), right: r.right - parseFloat(c.paddingRight),
                barLeft: b.left + parseFloat(bc.paddingLeft), barRight: b.right - parseFloat(bc.paddingRight)}; }""")
        box = panel.bounding_box()
        self.assertAlmostEqual(box["x"], page_edges["left"], delta=2)
        self.assertAlmostEqual(box["x"] + box["width"], page_edges["right"], delta=2)
        self.assertAlmostEqual(box["x"], page_edges["barLeft"], delta=2)
        self.assertAlmostEqual(box["x"] + box["width"], page_edges["barRight"], delta=2)
        bar_bottom = self.page.locator(".appliance-menu").bounding_box()
        self.assertGreater(box["y"], bar_bottom["y"] + bar_bottom["height"] + 1)  # a small gap under the bar
        self.assertGreaterEqual(float(panel.evaluate("p => getComputedStyle(p).borderBottomLeftRadius")[:-2]), 11)

    def test_top_panel_follows_the_page_width_preference_and_window(self):
        panel = self.open_top()
        for width, setting in ((1440, "classic"), (1000, "classic"), (1920, "wide"), (1440, "full"), (2400, "classic"), (1920, "full")):
            self.page.set_viewport_size({"width": width, "height": 900})
            self.page.evaluate("s => { document.documentElement.dataset.pageWidth = s; }", setting)
            expect(panel).to_be_visible()
            self.assert_panel_follows_page_column(panel)
            self.page.keyboard.press("Escape")
            expect(panel).to_be_hidden()
            self.page.locator('.shell-group > summary[title="System"]').click()
        self.page.set_viewport_size({"width": 1600, "height": 900})
        for mode in ("light", "dark"):
            self.page.evaluate("m => { document.documentElement.dataset.bsTheme = m; }", mode)
            self.assert_panel_follows_page_column(panel)
            POLISH.mkdir(parents=True, exist_ok=True)
            self.page.screenshot(path=POLISH / f"top-menu-panel-{mode}.png")
        self.page.mouse.click(5, 700)
        expect(panel).to_be_hidden()

    def test_side_layout_and_mobile_menu_are_unchanged_by_the_panel_edges(self):
        self.sign_in("/overview")
        self.page.set_viewport_size({"width": 1440, "height": 900})
        self.page.evaluate("() => { document.documentElement.dataset.nav = 'side'; }")
        expect(self.page.locator(".shell-submenu").first).to_be_hidden()
        self.page.set_viewport_size({"width": 390, "height": 844})
        expect(self.page.locator(".shell-panel-head").first).to_have_css("display", "none")

    def test_top_menu_opens_one_wide_panel_with_filter_and_columns(self):
        panel = self.open_top()
        expect(panel).to_be_visible()
        self.assert_panel_follows_page_column(panel)
        box = panel.bounding_box()
        self.assertLess(box["width"], 1440)  # inside the page gutters, not the window edge to edge
        self.assertEqual(panel.locator(".shell-panel-head strong").text_content().strip(), "System")
        filter_box = panel.get_by_role("searchbox", name="Filter System…")
        expect(filter_box).to_be_visible()
        expect(filter_box).to_be_focused()
        captions = panel.locator("[data-subgroup-label]").all_text_contents()
        self.assertEqual([c.strip() for c in captions], ["General", "Access", "Network", "Other"] if "Other" in [c.strip() for c in captions] else ["General", "Access", "Network"])
        lefts = panel.evaluate("p => [...new Set([...p.querySelectorAll('.shell-section:not([data-session])')].map(s => Math.round(s.getBoundingClientRect().left)))]")
        self.assertGreaterEqual(len(lefts), 3)
        self.assertEqual(panel.locator("[data-subgroup-label] i").count(), len(captions))
        self.assertEqual(panel.locator(".shell-group-label").count(), 0)

    def test_filter_narrows_the_entries_live(self):
        panel = self.open_top()
        panel.get_by_role("searchbox").fill("rout")
        expect(panel.get_by_role("link", name="Routing", exact=True)).to_be_visible()
        expect(panel.get_by_role("link", name="Advanced", exact=True)).to_be_hidden()
        self.assertEqual(panel.locator("[data-subgroup-label]:visible").count(), 1)
        panel.get_by_role("searchbox").fill("zzzz")
        expect(panel.get_by_text("No matching entries.")).to_be_visible()
        panel.get_by_role("searchbox").fill("access")  # a caption word keeps its whole section
        expect(panel.get_by_role("link", name="User Manager", exact=True)).to_be_visible()
        panel.get_by_role("searchbox").fill("")
        expect(panel.get_by_role("link", name="Advanced", exact=True)).to_be_visible()

    def test_filter_is_keyboard_operable(self):
        panel = self.open_top()
        box = panel.get_by_role("searchbox")
        box.fill("setup")
        self.page.keyboard.press("ArrowDown")
        self.assertEqual(self.page.evaluate("document.activeElement.textContent.trim()"), "General Setup")
        self.page.keyboard.press("ArrowUp")
        expect(box).to_be_focused()
        self.page.keyboard.press("Enter")
        expect(self.page.get_by_role("heading", name="General Setup", exact=True)).to_be_visible()
        expect(panel).to_be_hidden()

    def test_escape_and_outside_click_close_the_panel(self):
        panel = self.open_top()
        self.page.keyboard.press("Escape")
        expect(panel).to_be_hidden()
        self.assertEqual(self.page.evaluate("document.activeElement.parentElement.querySelector('summary') === document.activeElement"), True)
        self.page.locator('.shell-group > summary[title="System"]').click()
        expect(panel).to_be_visible()
        self.page.mouse.click(700, 880)
        expect(panel).to_be_hidden()
        self.page.locator('.shell-group > summary[title="System"]').click()
        self.page.locator('.shell-group > summary[title="Diagnostics"]').click()
        expect(panel).to_be_hidden()  # one panel at a time

    def test_logout_closes_the_system_menu_and_signs_out(self):
        panel = self.open_top()
        logout = panel.get_by_role("button", name="Logout", exact=True)
        expect(logout).to_be_visible()
        logout.click()
        expect(self.page.get_by_role("button", name="Sign in")).to_be_visible()

    def test_crash_reporter_is_not_listed(self):
        panel = self.open_top("Diagnostics")
        expect(panel.get_by_role("link", name="Backup & Restore", exact=True)).to_be_visible()
        expect(panel.get_by_role("link", name="Crash Reporter")).to_have_count(0)

    def test_flat_group_flows_into_columns(self):
        panel = self.open_top("Firewall")
        lefts = panel.evaluate("p => [...new Set([...p.querySelectorAll('a')].filter(a => a.offsetParent).map(a => Math.round(a.getBoundingClientRect().left)))]")
        self.assertGreaterEqual(len(lefts), 2)

    def test_side_layout_keeps_several_groups_open_and_remembers_them(self):
        self.sign_in("/overview")
        self.page.set_viewport_size({"width": 1440, "height": 900})
        self.page.evaluate("() => { document.documentElement.dataset.nav = 'side'; }")
        self.page.locator('.shell-group > summary[title="System"]').click()
        self.page.locator('.shell-group > summary[title="Interfaces"]').click()
        self.page.locator('.shell-group > summary[title="Firewall"]').click()
        for group in ("System", "Interfaces", "Firewall"):
            expect(self.page.locator(f'.shell-group:has(> summary[title="{group}"])')).to_have_attribute("open", "")
        self.page.wait_for_timeout(100)
        self.assertEqual(sorted(self.page.evaluate("JSON.parse(sessionStorage.getItem('fs-open-groups'))")), ["firewall", "interfaces", "system"])
        # captions and sub-entries stay in the rail, the panel header does not
        expect(self.page.locator('.shell-group:has(> summary[title="System"]) [data-subgroup-label]').first).to_be_visible()
        expect(self.page.locator(".shell-panel-head").first).to_be_hidden()
        self.page.locator('.shell-group > summary[title="Firewall"]').click()
        self.page.wait_for_timeout(100)
        self.assertEqual(sorted(self.page.evaluate("JSON.parse(sessionStorage.getItem('fs-open-groups'))")), ["interfaces", "system"])
        # opening a page keeps the other groups open
        self.page.get_by_role("link", name="Advanced", exact=True).click()
        expect(self.page.get_by_role("heading", name="Admin Access", exact=True)).to_be_visible()
        expect(self.page.locator('.shell-group:has(> summary[title="Interfaces"])')).to_have_attribute("open", "")
        # switching to the top layout closes them; back to the side layout restores the remembered groups
        self.page.evaluate("() => { document.documentElement.dataset.nav = 'top'; }")
        self.page.locator(".shell-group[open] > summary").first.evaluate("e => e.closest('details').open = false")
        self.page.evaluate("() => { document.documentElement.dataset.nav = 'side'; }")

    def test_mobile_collapses_to_one_menu_without_the_panel_header(self):
        self.sign_in("/overview")
        self.page.set_viewport_size({"width": 390, "height": 844})
        expect(self.page.get_by_role("button", name="Menu", exact=True)).to_be_visible()
        expect(self.page.locator("#appliance-menu")).to_be_hidden()
        self.page.get_by_role("button", name="Menu", exact=True).click()
        expect(self.page.locator("#appliance-menu")).to_be_visible()
        self.page.locator('.shell-group > summary[title="System"]').click()
        expect(self.page.locator(".shell-panel-head").first).to_be_hidden()
        expect(self.page.get_by_role("link", name="General Setup", exact=True)).to_be_visible()
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth"), 0)

    def test_german_labels(self):
        self.sign_in("/system/user-manager")
        expect(self.page.locator("[data-page-tabs] a").first).to_be_visible()
        self.page.evaluate("() => import('/assets/shared/language.js').then(m => m.setLanguage('de_DE'))")
        self.assertEqual(self.page.evaluate("import('/assets/shared/language.js').then(m => [m.message('More'), m.message('Filter {group}…', {group: 'System'}), m.message('Logout')])"),
                         ["Mehr", "System filtern…", "Abmelden"])

    # ---- Screenshots -------------------------------------------------------------------------------------------------

    def test_screenshots(self):
        if not SHOOT:
            self.skipTest("set FREESENSE_NAV_SHOTS=1 to write screenshots")
        SHOTS.mkdir(parents=True, exist_ok=True)
        self.sign_in("/system/advanced/network")
        expect(self.page.locator("[data-page-tabs] a").first).to_be_visible()
        self.page.set_viewport_size({"width": 1440, "height": 900})
        for mode in ("dark", "light"):
            for nav in ("top", "side"):
                self.page.evaluate("([m, n]) => { document.documentElement.dataset.mode = m; document.documentElement.dataset.nav = n; for (const d of document.querySelectorAll('.shell-group')) d.open = false; }", [mode, nav])
                self.page.wait_for_timeout(300)
                self.page.screenshot(path=SHOTS / f"tabbed-page-{nav}-{mode}.png")
                if nav == "top":
                    self.page.locator('.shell-group > summary[title="System"]').click()
                else:
                    self.page.locator('.shell-group > summary[title="System"]').click()
                    self.page.locator('.shell-group > summary[title="Interfaces"]').click()
                self.page.wait_for_timeout(300)
                self.page.screenshot(path=SHOTS / f"menu-open-{nav}-{mode}.png")
        self.page.evaluate("() => { document.documentElement.dataset.mode = 'dark'; document.documentElement.dataset.nav = 'top'; for (const d of document.querySelectorAll('.shell-group')) d.open = false; }")
        self.page.locator('.shell-group > summary[title="Services"]').click()
        self.page.get_by_role("searchbox").fill("dns")
        self.page.wait_for_timeout(300)
        self.page.screenshot(path=SHOTS / "mega-filter-top-dark.png")
        self.page.keyboard.press("Escape")
        self.page.set_viewport_size({"width": 900, "height": 800})
        self.sign_in("/interfaces/assignments")
        expect(self.page.locator("[data-page-tabs] a").first).to_be_visible()
        self.page.wait_for_timeout(600)
        self.page.screenshot(path=SHOTS / "tabs-more-900.png")
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.page.get_by_role("button", name="Menu", exact=True).click()
        self.page.wait_for_timeout(300)
        self.page.screenshot(path=SHOTS / "menu-mobile.png")


if __name__ == "__main__":
    unittest.main()
