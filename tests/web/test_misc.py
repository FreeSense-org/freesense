"""System > Advanced > Miscellaneous in Chromium against a fixture appliance (synthetic data, real PHP command descriptors)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)
from ui_helpers import OPEN_PANELS

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

PAGE = "/system/advanced/miscellaneous"
API = "/api/v1" + PAGE
SECRET = "fixture-proxy-secret-7Hq"
DEFERRED = {
    "proxyurl": "Saved. Updates, packages and alias URL tables use the proxy once those services read this setting.",
    "keep_failover_states": "Saved. Gateway monitoring reads it when the gateway monitor service is added.",
    "use_mfs_tmpvar": "Saved. The boot scripts do not create the RAM disks from this setting yet.",
}


def fresh_state():
    return {"counter": 1, "values": {
        "proxyurl": "", "proxyuser": "", "proxypassSet": False, "lb_use_sticky": False, "srctrack": 0, "schedule_states": False,
        "remove_failover_states_default": "default", "keep_failover_states": False, "gw_down_kill_states": "none",
        "skip_rules_gw_down": False, "dpinger_dont_add_static_routes": False, "use_mfs_tmpvar": False}}


class Fixture(AdvancedFixture):
    def read(self, path):
        if path != API:
            return None
        s = self.server.state
        return dict(s["values"]) | {"revision": self.revision, "deferred": DEFERRED, "held": {"harddiskstandby": True, "captiveportalbackup": False,
                "php_memory_limit": True, "pkg_nochecksig": False}, "memory": {"ram": 1073741824, "withSwap": 2147483648}}

    def write(self, command, path, body):
        errors = {}
        if body["proxyuser"] and ("proxypass" not in body or not body["proxypass"]) and not self.server.state["values"]["proxypassSet"]:
            errors["proxypass"] = "Enter a proxy password when you set a proxy user name."
        if errors:
            self.fail(422, "invalid_fields", "Check the highlighted fields.", errors)
            return
        s = self.server.state
        values = {k: v for k, v in body.items() if k not in {"revision", "proxypass"}}
        if "proxypass" in body:
            values["proxypassSet"] = body["proxypass"] != ""
        else:
            values["proxypassSet"] = s["values"]["proxypassSet"]
        s["values"] = s["values"] | values
        reboot = body["use_mfs_tmpvar"] != s.get("ramdisks", False)
        s["ramdisks"] = body["use_mfs_tmpvar"]
        self.ok({"reboot": reboot, "message": "The settings were saved. Reboot the firewall to apply the RAM disk change." if reboot
                 else "The settings were saved."})


class MiscBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\System\\MiscSettingsForm"]
    pages = {PAGE}
    commands = {API: "saveMiscSettings"}
    permissions = {"gatewayLoadBalancing": True}
    name = "misc"

    def setUp(self):
        self.server.state = fresh_state()
        super().setUp()
        self.page.add_init_script(OPEN_PANELS)

    def open(self):
        self.sign_in(PAGE)
        expect(self.page.locator("#page-title")).to_have_text("Miscellaneous")

    def test_sections_labels_notes_and_held_notice(self):
        self.open()
        expect(self.page.get_by_text("System / Advanced / Miscellaneous")).to_be_visible()
        expect(self.page.locator("[data-panel-title]")).to_have_text(["Proxy Support", "Load Balancing", "Schedules", "Gateway Monitoring",
                                                          "RAM Disk Settings (Reboot to Apply Changes)"])
        expect(self.page.get_by_text("Imported settings kept unchanged and not editable here: the hard disk standby time, the PHP memory limit.")).to_be_visible()
        for label in ["Proxy URL", "Proxy Username", "State Killing on Gateway Recovery", "State Killing on Gateway Failure"]:
            expect(self.page.get_by_label(label, exact=True)).to_be_visible()
        for label in ["Use sticky connections", "Do not kill connections when schedule expires", "Do not create rules when gateway is down",
                      "Do not add static routes for gateway monitor IP addresses", "Use memory file system for /tmp and /var"]:
            expect(self.page.get_by_label(label, exact=True)).not_to_be_checked()
        # The Performance and held fields are not here.
        for label in ["Hard disk standby time", "PHP memory limit", "Cryptographic Hardware"]:
            self.assertEqual(self.page.get_by_label(label).count(), 0)
        expect(self.page.get_by_text("No proxy password is saved.")).to_be_visible()
        expect(self.page.get_by_text(DEFERRED["proxyurl"])).to_be_visible()
        expect(self.page.get_by_text(DEFERRED["keep_failover_states"])).to_be_visible()
        expect(self.page.get_by_text("Free memory: 1024 MiB; with swap: 2048 MiB.")).to_be_visible()
        self.shot("form")

    def test_source_tracking_follows_sticky(self):
        self.open()
        timeout = self.page.get_by_label("Source tracking timeout (seconds)", exact=True)
        expect(timeout).to_be_hidden()
        self.page.get_by_label("Use sticky connections", exact=True).check()
        expect(timeout).to_be_visible()
        timeout.fill("20")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_have_text("The settings were saved.")
        put = self.server.puts[-1]
        self.assertEqual(put["csrf"], "fixture-form-token")
        self.assertTrue(put["body"]["lb_use_sticky"])
        self.assertEqual(put["body"]["srctrack"], 20)

    def test_password_is_write_only_and_a_field_error_shows_at_the_field(self):
        self.open()
        self.page.get_by_label("Proxy URL", exact=True).fill("proxy.example.net")
        self.page.get_by_label("Proxy Username", exact=True).fill("svc")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator('[data-error-for="proxypass"]')).to_have_text("Enter a proxy password when you set a proxy user name.")
        self.assertNotIn("proxypass", self.server.puts[0]["body"])
        # The password input is a masked field and starts empty; it is only sent when its Include box is ticked.
        include = self.page.get_by_label("Include Proxy Password", exact=True)
        password = self.page.get_by_label("Proxy Password", exact=True)
        expect(password).to_have_attribute("type", "password")
        expect(password).to_have_value("")
        include.check()
        password.fill(SECRET)
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_have_text("The settings were saved.")
        self.assertEqual(self.server.puts[-1]["body"]["proxypass"], SECRET)
        # After the reload the page says a password is saved and never shows it.
        expect(self.page.get_by_text("A proxy password is saved.")).to_be_visible()
        self.assertNotIn(SECRET, self.page.content())
        self.assertNotIn(SECRET, self.page.locator("input").evaluate_all("els => els.map(e => e.value).join('|')"))
        expect(self.page.get_by_label("Proxy Password", exact=True)).to_have_value("")
        # Saving again without ticking Include leaves the password field out of the request.
        self.page.get_by_label("Proxy URL", exact=True).fill("proxy2.example.net")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_have_text("The settings were saved.")
        self.assertNotIn("proxypass", self.server.puts[-1]["body"])
        self.shot("saved")

    def test_ram_disk_change_says_a_reboot_is_needed(self):
        self.open()
        self.page.get_by_label("Use memory file system for /tmp and /var", exact=True).check()
        self.page.get_by_label("Include /tmp RAM Disk Size (MiB)", exact=True).check()
        self.page.get_by_label("/tmp RAM Disk Size (MiB)", exact=True).fill("100")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_have_text("The settings were saved. Reboot the firewall to apply the RAM disk change.")
        body = self.server.puts[-1]["body"]
        self.assertTrue(body["use_mfs_tmpvar"])
        self.assertEqual(body["use_mfs_tmp_size"], 100)
        self.assertNotIn("use_mfs_var_size", body)

    def test_minimum_size_is_checked_in_the_browser(self):
        self.open()
        self.page.get_by_label("Include /tmp RAM Disk Size (MiB)", exact=True).check()
        size = self.page.get_by_label("/tmp RAM Disk Size (MiB)", exact=True)
        size.fill("10")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(size).to_have_attribute("aria-invalid", "true")
        self.assertEqual(self.server.puts, [])

    def test_menu_entry_under_system_advanced(self):
        self.sign_in("/overview")
        self.page.locator('.shell-group > summary[title="System"]').click()
        self.page.get_by_role("link", name="Advanced", exact=True).click()
        expect(self.page.locator("#page-title")).to_have_text("Miscellaneous")
        self.assertEqual(self.page.url, self.url + PAGE)


if __name__ == "__main__":
    unittest.main()
