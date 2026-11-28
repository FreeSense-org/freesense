"""System > Update > Settings in Chromium against a fixture appliance (synthetic data, real PHP command descriptors)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

PAGE = "/system/update/settings"
API = "/api/v1" + PAGE
TESTING = ("Testing installs nightly builds of the next Stable patch before it is released. Use it on test systems only. "
           "Once that patch is released on Stable, this system can return to the Stable branch.")
LABELS = {"stable": "Stable", "testing": "Testing", "devel": "Development"}


class Fixture(AdvancedFixture):
    def read(self, path):
        if path != API:
            return None
        s = self.server.state
        return {"revision": self.revision, "fwbranch": s["channel"], "disablecheck": s["disablecheck"],
                "choices": [{"value": v, "label": label} for v, label in LABELS.items()], "version": "2.0.0-DEVELOPMENT",
                "channelLabel": LABELS[s["channel"]], "warning": None}

    def write(self, command, path, body):
        if body["fwbranch"] not in LABELS:
            self.fail(422, "invalid_fields", "Check the update settings.",
                      {"fwbranch": "That firmware branch would downgrade the running system and cannot be selected."})
            return
        self.server.state["channel"] = body["fwbranch"]
        self.server.state["disablecheck"] = body["disablecheck"]
        self.ok({"fwbranch": body["fwbranch"], "disablecheck": body["disablecheck"]})


class UpdateSettingsBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\Update\\UpdateSettingsForm"]
    pages = {PAGE}
    commands = {API: "saveUpdateSettings"}
    permissions = {"updateSettings": True}
    name = "update-settings"

    def setUp(self):
        self.server.state = {"counter": 1, "channel": "stable", "disablecheck": False}
        super().setUp()

    def open(self):
        self.sign_in(PAGE)
        expect(self.page.get_by_role("heading", name="Update Settings", exact=True)).to_be_visible()
        expect(self.page.get_by_label("Branch", exact=True)).to_be_visible()

    def test_shows_the_settings_and_the_running_version(self):
        self.open()
        # The shell header owns the one breadcrumb; the page no longer repeats it.
        expect(self.page.locator("#page-crumb")).to_contain_text("Update")
        expect(self.page.get_by_text("2.0.0-DEVELOPMENT")).to_be_visible()
        branch = self.page.get_by_label("Branch", exact=True)
        expect(branch).to_have_value("stable")
        self.assertEqual(branch.locator("option").all_text_contents(), ["Stable", "Testing", "Development"])
        expect(self.page.get_by_text("Please select the branch from which to update the system firmware.")).to_be_visible()
        expect(self.page.get_by_label("Disable the dashboard auto-update check.", exact=True)).not_to_be_checked()
        expect(self.page.get_by_text(TESTING)).to_have_count(0)
        self.shot("settings")

    def test_save_branch_and_check_flag(self):
        self.open()
        self.page.get_by_label("Branch", exact=True).select_option("testing")
        expect(self.page.get_by_text(TESTING)).to_be_visible()
        self.page.get_by_label("Disable the dashboard auto-update check.", exact=True).check()
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_have_text("Update settings saved.")
        put = self.server.puts[-1]
        self.assertEqual((put["command"], put["csrf"]), ("saveUpdateSettings", "fixture-form-token"))
        self.assertEqual((put["body"]["fwbranch"], put["body"]["disablecheck"]), ("testing", True))
        self.assertEqual((self.server.state["channel"], self.server.state["disablecheck"]), ("testing", True))
        expect(self.page.get_by_label("Branch", exact=True)).to_have_value("testing")
        expect(self.page.get_by_text(TESTING)).to_be_visible()
        self.shot("saved")

    def test_save_shows_a_toast_that_closes_itself(self):
        self.open()
        self.page.get_by_label("Disable the dashboard auto-update check.", exact=True).check()
        self.page.get_by_role("button", name="Save", exact=True).click()
        toast = self.page.locator(".fs-toast")
        expect(toast.locator("[data-text]")).to_have_attribute("data-text", "Update settings saved.")
        expect(toast).to_have_attribute("data-kind", "success")
        expect(toast).to_have_count(0, timeout=8000)

    def test_toast_pauses_on_hover_and_can_be_dismissed(self):
        self.open()
        self.page.get_by_role("button", name="Save", exact=True).click()
        toast = self.page.locator(".fs-toast")
        expect(toast).to_be_visible()
        toast.hover()
        self.page.wait_for_timeout(4800)
        expect(toast).to_have_count(1)
        toast.get_by_role("button", name="Dismiss").click()
        expect(toast).to_have_count(0)

    def test_a_stale_revision_is_reported(self):
        self.open()
        self.server.state["counter"] += 1
        self.page.get_by_label("Branch", exact=True).select_option("devel")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("[data-form-error]", has_text="The settings changed. Refresh before saving.")).to_be_visible()
        expect(self.page.locator(".fs-toast[data-kind=error] [data-text]")).to_have_attribute("data-text", "Nothing was saved. See the message on the form.")
        self.assertEqual(self.server.state["channel"], "stable")

    def test_read_only_credential_sees_no_form(self):
        self.server.writable = False
        self.sign_in(PAGE)
        expect(self.page.get_by_text("Your key does not allow changing the update settings.")).to_be_visible()
        expect(self.page.get_by_role("button", name="Save", exact=True)).to_have_count(0)

    def test_menu_entry_under_system(self):
        self.sign_in("/overview")
        self.page.locator('.shell-group > summary[title="System"]').click()
        self.page.get_by_role("link", name="Update", exact=True).click()
        expect(self.page.get_by_role("heading", name="Update Settings", exact=True)).to_be_visible()
        self.assertEqual(self.page.url, self.url + PAGE)


if __name__ == "__main__":
    unittest.main()
