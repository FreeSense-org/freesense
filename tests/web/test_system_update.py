"""System > Update > System Update in Chromium against a fixture appliance (synthetic data, real PHP command descriptors)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import unittest
from urllib.parse import parse_qs, urlparse

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

PAGE = "/system/update"
API = "/api/v1" + PAGE
BUILD = "2.0.0-dev.20261110.9"
OFFER = "2.0.0-dev.20261117.1"
LOG = ["Checking channel devel\n", "Running " + BUILD + "; offered " + OFFER + " (restart required)\n", "Release " + OFFER + " is staged in boot environment update-20261117-010000. Restart to start it.\n"]
RELEASE = {"id": OFFER, "layers": [{"name": "base", "digest": "a" * 64}, {"name": "system", "digest": "b" * 64}, {"name": "optional", "digest": "c" * 64}]}


def fresh_state():
    return {"counter": 1, "zfs": True, "channel": "devel", "installed": BUILD, "available": OFFER, "release": RELEASE,
            "notes": ["Faster boot", "Fixes the update page"], "reasons": [], "rebootRequired": False, "rebootAfter": True, "upToDate": False,
            "security": False, "rollback": False, "failure": None,
            "job": {"state": "idle", "job": None, "exitCode": None, "gets": 0}}


class Fixture(AdvancedFixture):
    def status(self):
        job = self.server.state["job"]
        return {"state": job["state"], "job": job["job"], "exitCode": job["exitCode"]}

    def read(self, path):
        url = urlparse(path)
        if url.path != API:
            return None
        s = self.server.state
        job = s["job"]
        if job["state"] == "running":
            job["gets"] += 1
        visible = "".join(LOG[:min(job["gets"] + 1, 3)]) if job["state"] != "idle" else ""
        if job["state"] == "running" and job["gets"] >= 2:
            job["state"], job["exitCode"] = "succeeded", 0
            if job["job"]["operation"] == "system-update":
                s.update(release=None, upToDate=True, rebootRequired=True, notes=[])
        offset = int({key: values[0] for key, values in parse_qs(url.query).items()}.get("offset", 0))
        installable = s["zfs"] and not s["reasons"] and not s["upToDate"] and s["release"] is not None and not s["rebootRequired"]
        return {"channel": s["channel"], "channelLabel": {"stable": "Stable", "test": "Test", "devel": "Development"}[s["channel"]], "channelOffered": True,
                "checkDisabled": False, "installedVersion": s["installed"], "availableVersion": s["available"] if s["release"] else None,
                "checkedAt": 1790000000, "zfs": s["zfs"], "rebootRequired": s["rebootRequired"], "status": self.status(), "release": s["release"], "notes": s["notes"],
                "rebootAfter": s["rebootAfter"], "reasons": s["reasons"], "upToDate": s["upToDate"], "security": s["security"], "rollback": s["rollback"],
                "updaterTooOld": False, "failure": s["failure"], "trial": None, "installable": installable,
                "log": {"text": visible[offset:], "offset": len(visible), "size": len(visible)}}

    def write(self, command, path, body):
        s = self.server.state
        if command == "startSystemUpdate":
            s["job"] = {"state": "running", "job": {"id": "0123456789ab", "operation": "system-update", "package": "", "repository": "", "bootEnvironment": None},
                        "exitCode": None, "gets": 0}
            self.ok({"message": "The update started.", "job": "0123456789ab", "bootEnvironment": None})
        elif command == "checkSystemUpdate":
            s["job"] = {"state": "running", "job": {"id": "0123456789ab", "operation": "system-check", "package": "", "repository": ""}, "exitCode": None, "gets": 0}
            self.ok({"message": "Checking for updates.", "job": "0123456789ab"})
        elif command == "rebootSystem":
            self.ok({"message": "The appliance is restarting."})


class SystemUpdateBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\Update\\SystemUpdateForm"]
    pages = {PAGE}
    commands = {API + "/check": "checkSystemUpdate", API + "/start": "startSystemUpdate", API + "/reboot": "rebootSystem"}
    permissions = {"systemUpdate": True, "updateSettings": True}
    name = "system-update"

    def setUp(self):
        self.server.state = fresh_state()
        super().setUp()

    def open(self):
        self.sign_in(PAGE)
        expect(self.page.get_by_role("heading", name="System Update", exact=True)).to_be_visible()
        expect(self.page.get_by_text("System status", exact=True)).to_be_visible()

    def puts(self, command):
        return [put for put in self.server.puts if put["command"] == command]

    def test_shows_build_channel_release_layers_and_what_is_new(self):
        self.open()
        for text in (BUILD, "Development", "The update is installed into a new boot environment that must pass a health check on its first boot.", "An update is available.",
                     "Restart required"):
            expect(self.page.get_by_text(text, exact=True).first).to_be_visible()
        expect(self.page.get_by_text(OFFER, exact=True).first).to_be_visible()
        expect(self.page.locator("tbody tr")).to_have_count(3)
        expect(self.page.locator("tbody tr").nth(1)).to_contain_text("FreeSense System")
        expect(self.page.get_by_text("Faster boot")).to_be_visible()
        expect(self.page.get_by_role("button", name="Update now")).to_be_enabled()
        expect(self.page.get_by_role("button", name="Check for updates")).to_be_enabled()
        expect(self.page.get_by_role("button", name="Restart now")).to_have_count(0)
        expect(self.page.locator("[data-page-tabs=system-update] > a")).to_have_text(["System Update", "Update Settings"])
        self.shot("update-available")

    def test_up_to_date_has_no_update_button(self):
        self.server.state.update(release=None, upToDate=True, installed=OFFER, notes=[])
        self.open()
        expect(self.page.get_by_text("The system is up to date.")).to_be_visible()
        expect(self.page.get_by_role("button", name="Update now")).to_have_count(0)
        expect(self.page.get_by_role("button", name="Check for updates")).to_be_enabled()

    def test_a_security_release_and_a_rollback_are_marked(self):
        self.server.state.update(security=True, rollback=True)
        self.open()
        expect(self.page.get_by_text("Security update", exact=True)).to_be_visible()
        expect(self.page.get_by_text("Rollback", exact=True)).to_be_visible()

    def test_a_failed_first_boot_shows_its_reason(self):
        self.server.state.update(failure={"at": 1790000000, "release": OFFER, "reason": "The packet filter is not enabled with a rule set."})
        self.open()
        expect(self.page.get_by_text("The packet filter is not enabled with a rule set.", exact=False)).to_be_visible()

    def test_the_channel_is_shown(self):
        self.server.state.update(channel="test")
        self.open()
        expect(self.page.get_by_text("This system follows the Test channel.")).to_be_visible()

    def test_update_confirms_runs_polls_the_log_and_asks_for_a_restart(self):
        self.open()
        questions = []
        self.page.once("dialog", lambda d: (questions.append(d.message), d.accept()))
        self.page.get_by_role("button", name="Update now").click()
        expect(self.page.get_by_text("Update progress")).to_be_visible()
        expect(self.page.locator("[data-package-log]")).to_contain_text("Checking channel devel")
        self.assertIn("Install the update now?", questions[0])
        self.assertEqual(self.puts("startSystemUpdate")[-1]["body"], {})
        expect(self.page.get_by_text("Restart required.", exact=False)).to_be_visible(timeout=15000)
        expect(self.page.get_by_role("button", name="Restart now")).to_be_visible()
        expect(self.page.get_by_role("button", name="Update now")).to_have_count(0)
        expect(self.page.locator("[data-package-log]")).to_contain_text("is staged in boot environment")
        self.shot("restart-required")

    def test_declining_the_confirmation_starts_nothing(self):
        self.open()
        self.page.once("dialog", lambda d: d.dismiss())
        self.page.get_by_role("button", name="Update now").click()
        self.assertEqual(self.puts("startSystemUpdate"), [])
        expect(self.page.get_by_text("Update progress")).to_have_count(0)

    def test_ufs_only_notifies(self):
        self.server.state["zfs"] = False
        self.open()
        expect(self.page.get_by_text("Not available (UFS): the update cannot be rolled back.")).to_be_visible()
        expect(self.page.get_by_text("Automatic update needs ZFS; use the console recovery or reinstall.")).to_be_visible()
        expect(self.page.get_by_role("button", name="Update now")).to_have_count(0)
        expect(self.page.get_by_role("button", name="Check for updates")).to_be_enabled()
        self.shot("ufs")

    def test_check_for_updates_starts_the_check_job(self):
        self.open()
        self.page.get_by_role("button", name="Check for updates").click()
        expect(self.page.get_by_text("Check progress")).to_be_visible()
        expect(self.page.locator("[data-package-log]")).to_contain_text("Checking channel devel")
        self.assertEqual(len(self.puts("checkSystemUpdate")), 1)

    def test_restart_asks_first_and_then_restarts(self):
        self.server.state.update(release=None, upToDate=True, rebootRequired=True, notes=[])
        self.open()
        expect(self.page.get_by_text("Restart required.", exact=False)).to_be_visible()
        self.page.once("dialog", lambda d: d.dismiss())
        self.page.get_by_role("button", name="Restart now").click()
        self.assertEqual(self.puts("rebootSystem"), [])
        questions = []
        self.page.once("dialog", lambda d: (questions.append(d.message), d.accept()))
        self.page.get_by_role("button", name="Restart now").click()
        expect(self.page.locator("#feedback")).to_have_text("The appliance is restarting.")
        self.assertIn("Restart the appliance now?", questions[0])
        self.assertEqual(len(self.puts("rebootSystem")), 1)

    def test_another_package_operation_disables_the_buttons(self):
        self.server.state["job"] = {"state": "running", "job": {"id": "ba9876543210", "operation": "install", "package": "tool", "repository": "acme"}, "exitCode": None, "gets": -50}
        self.open()
        expect(self.page.get_by_text("A package operation is running. Wait until it finishes.")).to_be_visible()
        expect(self.page.get_by_role("button", name="Update now")).to_be_disabled()
        expect(self.page.get_by_role("button", name="Check for updates")).to_be_disabled()

    def test_a_refusal_hides_the_update_button_and_says_why(self):
        self.server.state["reasons"] = ["This release needs a newer updater. Update the updater first."]
        self.open()
        expect(self.page.get_by_text("Update the updater first.", exact=False)).to_be_visible()
        expect(self.page.get_by_role("button", name="Update now")).to_have_count(0)

    def test_without_the_write_grant_there_are_no_buttons(self):
        self.server.writable = False
        self.open()
        expect(self.page.get_by_text(OFFER, exact=True).first).to_be_visible()
        for name in ("Update now", "Check for updates", "Restart now"):
            expect(self.page.get_by_role("button", name=name)).to_have_count(0)


if __name__ == "__main__":
    unittest.main()
