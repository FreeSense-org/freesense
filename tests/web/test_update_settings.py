"""System > Update > Update Settings in Chromium against a fixture appliance (synthetic data, real PHP command descriptors)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

PAGE = "/system/update/settings"
API = "/api/v1" + PAGE
SYSTEM = "/api/v1/system/update"
REBOOT = SYSTEM + "/reboot"
READY = "Check for updates"
LABELS = {"test": "Test", "devel": "Development", "stable": "Stable"}
WARNINGS = {"test": "Test builds come from every successful build, before they have been tried. Use them on lab systems only.",
            "devel": "Development builds are experimental and unsupported. Use them on test systems only."}
POLICY = {"check_interval": "weekly", "check_day": 0, "check_time": "03:00", "behaviour": "notify", "security_auto": False,
          "channel": "devel", "window_start": "02:00", "window_end": "05:00"}
IDLE = {"checkedAt": None, "current": "2.0.0-dev.1", "offered": None, "security": False, "refusal": None, "rebootRequired": False,
        "rebootPending": False, "installBlocker": None}


class Fixture(AdvancedFixture):
    def read(self, path):
        if path == SYSTEM:
            return {"status": {"state": "succeeded"}, "log": {"text": "", "offset": 0, "size": 0}}
        if path != API:
            return None
        s = self.server.state
        return {"revision": self.revision, **s.get("policy", POLICY), "choices": [{"value": v, "label": label} for v, label in LABELS.items()],
                "version": "2.0.0-dev.1", "channelLabel": LABELS[s.get("policy", POLICY)["channel"]], "warning": None, "warnings": WARNINGS,
                "status": s.get("status", IDLE), "nextCheck": 1796000000}

    def write(self, command, path, body):
        s = self.server.state
        if command == "saveUpdateSettings":
            if body["window_start"] == body["window_end"]:
                self.fail(422, "invalid_fields", "Check the update settings.",
                          {"window_end": "The maintenance window must not be empty. Choose different start and end times."})
                return
            s["policy"] = {key: body[key] for key in POLICY}
            self.ok(dict(s["policy"]))
        elif command == "checkSystemUpdate":
            s["status"] = s.get("found", IDLE) | {"checkedAt": 1795990000}
            self.ok({"message": "Checking for updates.", "job": "job-1"})
        elif command == "installUpdateNow":
            s["status"] = IDLE | {"checkedAt": 1795990000, "rebootPending": True}
            self.ok({"message": "The update is installed.", "status": s["status"]})
        elif command == "rebootSystem":
            s["rebooted"] = True
            self.ok({"message": "The appliance is restarting."})


class UpdateSettingsBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\Update\\UpdateSettingsForm", "FreeSense\\Http\\Update\\SystemUpdateForm"]
    pages = {PAGE}
    commands = {API: "saveUpdateSettings", SYSTEM + "/check": "checkSystemUpdate", API + "/install": "installUpdateNow", REBOOT: "rebootSystem"}
    permissions = {"updateSettings": True}
    name = "update-settings"

    def setUp(self):
        self.server.state = {"counter": 1}
        super().setUp()

    def open(self):
        self.sign_in(PAGE)
        expect(self.page.get_by_role("heading", name="Update Settings", exact=True)).to_be_visible()
        expect(self.page.get_by_label(READY, exact=True)).to_be_visible()

    def field(self, label):
        return self.page.get_by_label(label, exact=True)

    def save(self):
        self.page.get_by_role("button", name="Save", exact=True).click()

    def test_shows_the_defaults_and_the_state(self):
        self.open()
        expect(self.page.locator("#page-crumb")).to_contain_text("Update")
        expect(self.page.get_by_text("2.0.0-dev.1").first).to_be_visible()
        self.assertEqual(self.field(READY).locator("option").all_text_contents(), ["Never", "Every day", "Every week", "Every month"])
        expect(self.field(READY)).to_have_value("weekly")
        expect(self.field("Day of the week")).to_have_value("0")
        self.assertEqual(self.field("Day of the week").locator("option").all_text_contents()[:2], ["Sunday", "Monday"])
        expect(self.field("Time")).to_have_value("03:00")
        expect(self.field("When an update is found")).to_have_value("notify")
        expect(self.field("Release channel")).to_have_value("devel")
        expect(self.page.get_by_role("button", name="Check now")).to_be_visible()
        expect(self.page.get_by_text("Not checked yet")).to_be_visible()
        # Window rows only matter when something installs by itself; the save bar only while something is unsaved.
        expect(self.field("Window starts")).to_be_hidden()
        expect(self.page.get_by_role("button", name="Save", exact=True)).to_be_hidden()
        expect(self.page.get_by_text(WARNINGS["devel"])).to_be_visible()
        self.shot("settings")

    def test_choices_show_and_hide_the_rows_they_decide(self):
        self.open()
        self.field(READY).select_option("monthly")
        expect(self.field("Day of the month")).to_have_value("1")
        self.assertEqual(len(self.field("Day of the month").locator("option").all_text_contents()), 28)
        self.field(READY).select_option("daily")
        expect(self.field("Day of the month")).to_be_hidden()
        expect(self.field("Time")).to_be_visible()
        self.field(READY).select_option("off")
        expect(self.field("Time")).to_be_hidden()
        self.field("Install security updates automatically").check()
        expect(self.field("Window starts")).to_be_visible()
        self.field("Install security updates automatically").uncheck()
        expect(self.field("Window starts")).to_be_hidden()
        self.field("When an update is found").select_option("install")
        expect(self.field("Window starts")).to_be_visible()
        expect(self.field("Install security updates automatically")).to_be_hidden()

    def test_save_the_policy(self):
        self.open()
        self.field(READY).select_option("monthly")
        self.field("Day of the month").select_option("15")
        self.field("Time").fill("04:30")
        self.field("When an update is found").select_option("install")
        self.field("Window starts").fill("22:00")
        self.field("Window ends").fill("01:30")
        self.field("Release channel").select_option("stable")
        expect(self.page.get_by_text(WARNINGS["devel"])).to_be_hidden()
        self.save()
        expect(self.page.locator("#feedback")).to_have_text("Update settings saved.")
        put = self.server.puts[-1]
        self.assertEqual((put["command"], put["csrf"]), ("saveUpdateSettings", "fixture-form-token"))
        self.assertEqual(put["body"] | {"revision": None}, {"revision": None, "check_interval": "monthly", "check_day": 15, "check_time": "04:30",
                         "behaviour": "install", "security_auto": False, "channel": "stable", "window_start": "22:00", "window_end": "01:30"})
        self.assertEqual(self.server.state["policy"]["channel"], "stable")
        expect(self.field("Day of the month")).to_have_value("15")
        self.shot("saved")

    def test_an_invalid_time_is_marked_before_sending(self):
        self.open()
        self.field("Time").fill("25:00")
        self.field("Time").blur()
        expect(self.page.get_by_text("Enter a time as HH:MM, for example 03:00.")).to_be_visible()
        self.save()
        self.assertEqual(self.server.puts, [])

    def test_an_empty_window_is_refused_at_its_field(self):
        self.open()
        self.field("When an update is found").select_option("install")
        self.field("Window starts").fill("03:00")
        self.field("Window ends").fill("03:00")
        self.save()
        expect(self.page.get_by_text("The maintenance window must not be empty.")).to_be_visible()
        self.assertEqual(self.server.state.get("policy"), None)

    def test_check_now_shows_the_offered_release_and_install_now_asks_first(self):
        self.server.state["found"] = IDLE | {"offered": "2.0.0-dev.2", "security": True, "rebootRequired": True}
        self.open()
        self.page.get_by_role("button", name="Check now").click()
        expect(self.page.locator("#feedback")).to_have_text("The check is finished.")
        self.assertEqual(self.server.puts[-1]["command"], "checkSystemUpdate")
        expect(self.page.get_by_text("Release 2.0.0-dev.2 is available.")).to_be_visible()
        expect(self.page.get_by_text("Update available")).to_be_visible()
        expect(self.page.get_by_text("This release needs a restart after it is installed.")).to_be_visible()
        self.page.once("dialog", lambda dialog: dialog.dismiss())
        self.page.get_by_role("button", name="Install now").click()
        self.assertEqual([put["command"] for put in self.server.puts], ["checkSystemUpdate"])
        self.page.once("dialog", lambda dialog: dialog.accept())
        self.page.get_by_role("button", name="Install now").click()
        expect(self.page.get_by_text("An installed update waits for a restart.")).to_be_visible()
        self.assertEqual(self.server.puts[-1]["command"], "installUpdateNow")
        # The restart is its own confirmed step.
        self.page.once("dialog", lambda dialog: dialog.accept())
        self.page.get_by_role("button", name="Restart now").click()
        expect(self.page.locator("#feedback")).to_have_text("The appliance is restarting.")
        self.assertTrue(self.server.state["rebooted"])

    def test_install_now_is_disabled_with_the_reason_on_a_system_without_boot_environments(self):
        reason = "Automatic update needs ZFS; use the console recovery or reinstall."
        self.server.state["status"] = IDLE | {"checkedAt": 1795990000, "offered": "2.0.0-dev.2", "installBlocker": reason}
        self.open()
        expect(self.page.get_by_role("button", name="Install now")).to_be_disabled()
        expect(self.page.get_by_text(reason)).to_be_visible()

    def test_a_refused_check_is_shown(self):
        self.server.state["status"] = IDLE | {"checkedAt": 1795990000, "refusal": "The channel signature is invalid."}
        self.open()
        expect(self.page.get_by_text("The channel signature is invalid.")).to_be_visible()
        expect(self.page.get_by_text("Update refused")).to_be_visible()
        expect(self.page.get_by_role("button", name="Install now")).to_have_count(0)

    def test_save_shows_a_toast_that_closes_itself(self):
        self.open()
        self.field("Time").fill("04:00")
        self.save()
        toast = self.page.locator(".fs-toast")
        expect(toast.locator("[data-text]")).to_have_attribute("data-text", "Update settings saved.")
        expect(toast).to_have_attribute("data-kind", "success")
        expect(toast).to_have_count(0, timeout=8000)

    def test_toast_pauses_on_hover_and_can_be_dismissed(self):
        self.open()
        self.field("Time").fill("04:00")
        self.save()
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
        self.field("Release channel").select_option("stable")
        self.save()
        expect(self.page.locator("[data-form-error]", has_text="The settings changed. Refresh before saving.")).to_be_visible()
        expect(self.page.locator(".fs-toast[data-kind=error] [data-text]")).to_have_attribute("data-text", "Nothing was saved. See the message on the form.")
        self.assertEqual(self.server.state.get("policy"), None)

    def test_read_only_credential_sees_no_form_and_no_actions(self):
        self.server.writable = False
        self.sign_in(PAGE)
        expect(self.page.get_by_text("Your key does not allow changing the update settings.")).to_be_visible()
        expect(self.page.get_by_role("button", name="Save", exact=True)).to_have_count(0)
        expect(self.page.get_by_role("button", name="Check now")).to_have_count(0)

    def test_menu_entry_under_system(self):
        self.sign_in("/overview")
        self.page.locator('.shell-group > summary[title="System"]').click()
        self.page.get_by_role("link", name="Update", exact=True).click()
        expect(self.page.get_by_role("heading", name="Update Settings", exact=True)).to_be_visible()
        self.assertEqual(self.page.url, self.url + PAGE)


if __name__ == "__main__":
    unittest.main()
