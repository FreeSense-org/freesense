"""System > Advanced > Admin Access in Chromium against a fixture appliance (synthetic data, real PHP command descriptors)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)
from ui_helpers import options_of

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

PAGE = "/system/advanced/admin"
API = "/api/v1" + PAGE
ENDPOINT_ONLY = {"revision", "lockoutInterface", "certificates"}


def fresh_state():
    return {"counter": 1, "values": {
        "ssl-certref": "", "webguiport": 443, "webgui-hsts": False, "webgui-login-messages": False, "noantilockout": False, "nodnsrebindcheck": False,
        "althostnames": ["fw.lab.test"], "pagenamefirst": False, "webgui-api-key-sign-in": False,
        "enablesshd": False, "sshdkeyonly": "disabled", "sshdagentforwarding": False, "sshport": 22,
        "sshguard_threshold": 30, "sshguard_blocktime": 120, "sshguard_detection_time": 1800, "sshguard_whitelist": ["192.0.2.0/24"],
        "enableserial": False, "serialspeed": "115200", "primaryconsole": "video", "disableconsolemenu": False}}


class Fixture(AdvancedFixture):
    def read(self, path):
        if path != API:
            return None
        return self.server.state["values"] | {"revision": self.revision, "lockoutInterface": "LAN",
                                                    "certificates": {"5f2c9a1b7d3e4": "Lab certificate"}}

    def write(self, command, path, body):
        s = self.server.state
        errors = {}
        if body["sshport"] == 443:
            errors["sshport"] = "The secure shell port must differ from the webConfigurator port."
        if body["noantilockout"] and not s["values"]["noantilockout"]:
            errors["noantilockout"] = "Create and confirm a firewall rule that permits access to the webConfigurator before disabling the anti-lockout rule."
        if body["primaryconsole"] == "serial" and not body["enableserial"]:
            errors["primaryconsole"] = "Enable the serial terminal before making the serial console primary."
        if errors:
            self.fail(422, "invalid_fields", "Check the highlighted fields.", errors)
            return
        s["values"] = {k: v for k, v in body.items() if k not in ENDPOINT_ONLY}
        self.ok({"steps": [], "browserTitle": {"host": "edge.lab.test", "pageFirst": body["pagenamefirst"]}})


class AdminAccessBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\System\\AdminAccessForm"]
    pages = {PAGE}
    commands = {API: "saveAdminAccess"}
    permissions = {"adminAccess": True}
    name = "admin-access"

    def setUp(self):
        self.server.state = fresh_state()
        super().setUp()

    def open(self, expand=True, form=True):
        self.sign_in(PAGE)
        expect(self.page.get_by_role("heading", name="Admin Access", exact=True).first).to_be_visible()
        if form:
            expect(self.page.locator("form details").first).to_be_attached()
        if expand:
            self.page.evaluate("document.querySelectorAll('form details').forEach(panel => { panel.open = true; })")

    def test_panels_are_an_accordion_that_remembers_and_validation_opens_a_closed_one(self):
        self.open(expand=False)
        panels = self.page.locator("form > details[data-form-panel]")
        expect(panels).to_have_count(5)
        # Every panel is collapsible: the first (webConfigurator) is open, the other four are closed.
        expect(self.page.locator("form > details[open]")).to_have_count(1)
        panels.nth(1).locator("summary").click()
        expect(self.page.locator("form > details[open]")).to_have_count(2)
        # The choice is stored on the toggle event, which follows the open attribute.
        self.page.wait_for_function("localStorage.getItem('fs-accordion:system-admin-access') !== null")
        self.assertGreaterEqual(self.page.evaluate("Object.keys(JSON.parse(localStorage.getItem('fs-accordion:system-admin-access'))).length"), 1)

    def test_accent_matrix_keeps_panel_headings_readable(self):
        self.open()
        lum = r"""el => { const parse = c => c.match(/[\d.]+/g).slice(0, 3).map(Number).map(v => { v /= 255; return v <= .03928 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4; });
            const l = c => { const [r, g, b] = parse(c); return .2126 * r + .7152 * g + .0722 * b; };
            const title = el.querySelector('[data-panel-title]'), bar = el; const bg = getComputedStyle(bar).backgroundColor;
            const [a, b] = [l(getComputedStyle(title).color), l(bg.startsWith('rgba(0, 0, 0, 0)') ? getComputedStyle(document.body).backgroundColor : bg)].sort((x, y) => y - x);
            return (a + .05) / (b + .05); }"""
        for accent in ("blue", "teal", "green", "violet", "amber"):
            for mode in ("light", "dark"):
                self.page.evaluate("([a, m]) => { document.documentElement.dataset.accent = a; document.documentElement.dataset.mode = m; }", [accent, mode])
                self.page.wait_for_timeout(150)
                header = self.page.locator("[data-panel-header]").first
                expect(header.locator("[data-panel-icon]")).to_be_visible()
                self.assertGreaterEqual(header.evaluate(lum), 4.5, (accent, mode))
                self.shot("accent-%s-%s" % (accent, mode))

    def test_layout_mode_viewport_matrix_screenshots(self):
        for nav in ("top", "side"):
            for mode in ("light", "dark"):
                for width, height, tag in ((1280, 800, "desktop"), (390, 800, "mobile")):
                    self.page.set_viewport_size({"width": width, "height": height})
                    self.open()
                    self.page.evaluate("([m, n]) => { document.documentElement.dataset.mode = m; document.documentElement.dataset.nav = n; }", [mode, nav])
                    self.page.wait_for_timeout(200)
                    self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), width + 1, (nav, mode, tag))
                    self.shot("matrix-%s-%s-%s" % (nav, mode, tag))

    def test_settings_page_has_panels_and_label_left_rows(self):
        self.open()
        panels = self.page.locator("form > [data-form-panel]")
        expect(panels.first).to_be_visible()
        self.assertGreaterEqual(panels.count(), 5)
        label = self.page.get_by_text("SSH port", exact=True).first.bounding_box()
        field = self.page.get_by_label("SSH port", exact=True).bounding_box()
        self.assertLess(label["x"] + label["width"], field["x"])
        self.assertLess(abs(label["y"] - field["y"]), 20)
        bar = self.page.locator("form > [data-form-actions]")
        expect(bar.get_by_role("button", name="Save")).to_be_enabled()
        self.assertEqual(self.page.evaluate("getComputedStyle(document.querySelector('[data-form-actions]')).position"), "sticky")
        self.page.set_viewport_size({"width": 700, "height": 900})
        label = self.page.get_by_text("SSH port", exact=True).first.bounding_box()
        field = self.page.get_by_label("SSH port", exact=True).bounding_box()
        self.assertLess(label["y"], field["y"])
        self.assertLess(abs(label["x"] - field["x"]), 4)

    def test_form_screenshots_both_layouts_and_modes(self):
        import os
        out = os.environ.get("FREESENSE_FORM_SHOTS")
        if not out:
            self.skipTest("set FREESENSE_FORM_SHOTS to a folder to write the form screenshots")
        self.open()
        for nav in ("top", "side"):
            for mode in ("dark", "light"):
                self.page.evaluate("([n, m]) => { document.documentElement.dataset.nav = n; document.documentElement.dataset.mode = m; }", [nav, mode])
                self.page.wait_for_timeout(200)
                self.page.screenshot(path=os.path.join(out, f"admin-access-{nav}-{mode}.png"), full_page=False)

    def test_sections_fields_and_values_of_the_pinned_page(self):
        self.open()
        expect(self.page.get_by_text("System / Advanced / Admin Access")).to_be_visible()
        for legend in ["webConfigurator", "Secure Shell", "Login Protection", "Serial Communications", "Console Options"]:
            expect(self.page.locator("legend, summary", has_text=legend).first).to_be_visible()
        for label in ["SSL/TLS Certificate", "TCP port", "Disable HTTP Strict Transport Security", "Lower syslog level for successful GUI login events", "Disable webConfigurator anti-lockout rule",
                      "Disable DNS Rebinding Checks", "Display page name first in browser tab", "Allow API key sign-in", "Enable Secure Shell",
                      "Allow Agent Forwarding", "SSH port", "Threshold", "Blocktime", "Detection time", "Serial Terminal", "Serial Speed", "Primary Console", "Console menu"]:
            expect(self.page.get_by_label(label, exact=True)).to_be_visible()
        expect(self.page.get_by_label("SSHd Key Only", exact=True)).to_have_value("disabled")
        self.assertEqual(["Password or Public Key", "Public Key Only", "Require Both Password and Public Key"],
                         options_of(self.page.get_by_label("SSHd Key Only", exact=True)))
        expect(self.page.get_by_label("Serial Speed", exact=True).locator("option")).to_have_text(["115200", "57600", "38400", "19200", "14400", "9600"])
        expect(self.page.get_by_label("Primary Console", exact=True).locator("option")).to_have_text(["Serial Console", "Video Console"])
        expect(self.page.get_by_label("SSH port", exact=True)).to_have_value("22")
        expect(self.page.get_by_label("Threshold", exact=True)).to_have_value("30")
        expect(self.page.get_by_label("Blocktime", exact=True)).to_have_value("120")
        expect(self.page.get_by_label("Detection time", exact=True)).to_have_value("1800")
        expect(self.page.get_by_label("TCP port", exact=True)).to_have_value("443")
        expect(self.page.get_by_label("SSL/TLS Certificate", exact=True)).to_have_value("")
        self.assertEqual(["Default (self-signed)", "Lab certificate"], options_of(self.page.get_by_label("SSL/TLS Certificate", exact=True)))
        expect(self.page.get_by_text("The webConfigurator is served over HTTPS only.")).to_be_visible()
        # The dropped options of the pinned page have no control.
        for gone in ["Protocol", "Max Processes", "WebGUI redirect", "Roaming", "Browser HTTP_REFERER enforcement", "OCSP Must-Staple", "WebGUI Login Autocomplete"]:
            expect(self.page.get_by_label(gone, exact=False)).to_have_count(0)
        # Lists show their saved entries.
        expect(self.page.get_by_label("Alternate Hostnames 1", exact=True)).to_have_value("fw.lab.test")
        expect(self.page.get_by_label("Pass list 1", exact=True)).to_have_value("192.0.2.0/24")
        self.shot("page")

    def test_save_sends_the_whole_form_and_reloads_the_values(self):
        self.open()
        self.page.get_by_label("Enable Secure Shell", exact=True).check()
        self.page.get_by_label("SSHd Key Only", exact=True).select_option("enabled")
        self.page.get_by_label("SSH port", exact=True).fill("2222")
        self.page.get_by_label("Threshold", exact=True).fill("60")
        self.page.get_by_label("Serial Terminal", exact=True).check()
        self.page.get_by_label("Serial Speed", exact=True).select_option("57600")
        self.page.get_by_label("Primary Console", exact=True).select_option("serial")
        self.page.get_by_role("button", name="Add item").first.click()
        self.page.get_by_label("Alternate Hostnames 2").fill("firewall.lab.test")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_have_text("Admin Access settings saved.")
        put = self.server.puts[-1]
        self.assertEqual(put["command"], "saveAdminAccess")
        self.assertEqual(put["csrf"], "fixture-form-token")
        body = put["body"]
        self.assertTrue(body["enablesshd"] and body["enableserial"])
        self.assertEqual((body["sshdkeyonly"], body["sshport"], body["sshguard_threshold"], body["serialspeed"], body["primaryconsole"]),
                         ("enabled", 2222, 60, "57600", "serial"))
        self.assertEqual(body["althostnames"], ["fw.lab.test", "firewall.lab.test"])
        self.assertEqual(body["sshguard_whitelist"], ["192.0.2.0/24"])
        self.assertEqual(len(body), 22)
        self.assertEqual(self.server.state["values"]["sshport"], 2222)
        expect(self.page.get_by_label("SSH port", exact=True)).to_have_value("2222")
        expect(self.page.get_by_label("Enable Secure Shell", exact=True)).to_be_checked()
        self.shot("saved")

    def test_field_errors_stay_beside_their_controls(self):
        self.open()
        self.page.get_by_label("SSH port", exact=True).fill("443")
        self.page.get_by_label("Disable webConfigurator anti-lockout rule", exact=True).check()
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator('[data-error-for="sshport"]')).to_have_text("The secure shell port must differ from the webConfigurator port.")
        expect(self.page.locator('[data-error-for="noantilockout"]')).to_contain_text("Create and confirm a firewall rule")
        expect(self.page.get_by_label("SSH port", exact=True)).to_have_attribute("aria-invalid", "true")
        self.assertEqual(self.server.state["values"]["sshport"], 22)
        self.shot("errors")
        self.page.get_by_label("SSH port", exact=True).fill("2200")
        self.page.get_by_label("Disable webConfigurator anti-lockout rule", exact=True).uncheck()
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_have_text("Admin Access settings saved.")

    def test_client_validation_before_any_request(self):
        self.open()
        self.page.get_by_label("SSH port", exact=True).fill("70000")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.get_by_label("SSH port", exact=True)).to_have_attribute("aria-invalid", "true")
        self.assertEqual(self.server.puts, [])

    def test_read_only_key_sees_no_form(self):
        self.server.writable = False
        self.open(expand=False, form=False)
        expect(self.page.get_by_text("Your key does not allow changing the admin access settings.")).to_be_visible()
        expect(self.page.get_by_role("button", name="Save", exact=True)).to_have_count(0)


if __name__ == "__main__":
    unittest.main()
