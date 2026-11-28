"""System > Update > System Update in Chromium against a fixture appliance (synthetic data, real PHP command descriptors)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import unittest
from urllib.parse import parse_qs, urlparse

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

PAGE = "/system/update"
API = "/api/v1" + PAGE
LOG = ["Updating FreeSense repository catalogue...\n", "Upgrading FreeSense-system: 2.0.0 -> 2.0.1\n", "Extracting FreeSense-system-2.0.1: 100%\n"]
PLAN = {"new": [], "changed": [{"name": "FreeSense-kernel-freesense", "detail": "2.0.0 -> 2.0.1", "repository": "FreeSense"},
                               {"name": "FreeSense-system", "detail": "2.0.0 -> 2.0.1", "repository": "FreeSense"}], "removed": []}
NONE = {"new": [], "changed": [], "removed": []}


def fresh_state():
    return {"counter": 1, "zfs": True, "channel": "stable", "checkDisabled": False, "installed": "2.0.0", "available": "2.0.1", "plan": PLAN,
            "notes": ["Faster boot", "Fixes the update page"], "reasons": [], "rebootRequired": False, "rebootAfter": True, "upToDate": False,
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
                s.update(plan=NONE, upToDate=True, installed=s["available"], rebootRequired=True, notes=[])
        offset = int({key: values[0] for key, values in parse_qs(url.query).items()}.get("offset", 0))
        return {"channel": s["channel"], "channelLabel": {"stable": "Stable", "testing": "Testing", "devel": "Development"}[s["channel"]], "channelOffered": True,
                "checkDisabled": s["checkDisabled"], "repositories": ["FreeSense"], "installedVersion": s["installed"], "availableVersion": s["available"],
                "checkedAt": 1790000000, "zfs": s["zfs"], "rebootRequired": s["rebootRequired"], "status": self.status(), "plan": s["plan"], "notes": s["notes"],
                "downgrade": False, "rebootAfter": s["rebootAfter"], "reasons": s["reasons"], "upToDate": s["upToDate"],
                "log": {"text": visible[offset:], "offset": len(visible), "size": len(visible)}}

    def write(self, command, path, body):
        s = self.server.state
        if command == "startSystemUpdate":
            if not s["zfs"] and body["confirmUfs"] is not True:
                self.fail(409, "ufs_confirmation_required", "This system has no boot environments (UFS). A failed update cannot be rolled back. Confirm to continue.")
                return
            s["job"] = {"state": "running", "job": {"id": "0123456789ab", "operation": "system-update", "package": "", "repository": "",
                                                    "bootEnvironment": "pre-update-20261127-010000" if s["zfs"] else None}, "exitCode": None, "gets": 0}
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

    def test_shows_versions_branch_plan_and_what_is_new(self):
        self.open()
        for text in ("2.0.0", "2.0.1", "Stable", "The update is installed into a new boot environment that must pass a health check on its first boot.", "Enabled", "An update is available."):
            expect(self.page.get_by_text(text, exact=True).first).to_be_visible()
        expect(self.page.locator("tbody tr")).to_have_count(2)
        expect(self.page.locator("tbody tr").nth(1)).to_contain_text("FreeSense-system")
        expect(self.page.get_by_text("Faster boot")).to_be_visible()
        expect(self.page.get_by_text("This update needs a restart afterwards.")).to_be_visible()
        expect(self.page.get_by_role("button", name="Update now")).to_be_enabled()
        expect(self.page.get_by_role("button", name="Check for updates")).to_be_enabled()
        expect(self.page.get_by_role("button", name="Restart now")).to_have_count(0)
        expect(self.page.locator("[data-page-tabs=system-update] > a")).to_have_text(["System Update", "Update Settings"])
        self.shot("update-available")

    def test_up_to_date_has_no_update_button(self):
        self.server.state.update(plan=NONE, upToDate=True, installed="2.0.1", notes=[])
        self.open()
        expect(self.page.get_by_text("The system is up to date.")).to_be_visible()
        expect(self.page.get_by_role("button", name="Update now")).to_have_count(0)
        expect(self.page.get_by_role("button", name="Check for updates")).to_be_enabled()

    def test_disabled_dashboard_check_and_branch_are_shown(self):
        self.server.state.update(checkDisabled=True, channel="testing")
        self.open()
        expect(self.page.get_by_text("Disabled in Update Settings")).to_be_visible()
        expect(self.page.get_by_text("This system follows the Testing branch.")).to_be_visible()

    def test_update_confirms_runs_polls_the_log_and_asks_for_a_restart(self):
        self.open()
        questions = []
        self.page.once("dialog", lambda d: (questions.append(d.message), d.accept()))
        self.page.get_by_role("button", name="Update now").click()
        expect(self.page.get_by_text("Update progress")).to_be_visible()
        expect(self.page.locator("[data-package-log]")).to_contain_text("Updating FreeSense repository catalogue...")
        self.assertIn("Install the update now?", questions[0])
        self.assertEqual(self.puts("startSystemUpdate")[-1]["body"], {"confirmUfs": False})
        expect(self.page.get_by_text("Boot environment: pre-update-20261127-010000")).to_be_visible()
        expect(self.page.get_by_text("Restart required.", exact=False)).to_be_visible(timeout=15000)
        expect(self.page.get_by_role("button", name="Restart now")).to_be_visible()
        expect(self.page.get_by_role("button", name="Update now")).to_have_count(0)
        expect(self.page.locator("[data-package-log]")).to_contain_text("Extracting FreeSense-system-2.0.1: 100%")
        self.shot("restart-required")

    def test_declining_the_confirmation_starts_nothing(self):
        self.open()
        self.page.once("dialog", lambda d: d.dismiss())
        self.page.get_by_role("button", name="Update now").click()
        self.assertEqual(self.puts("startSystemUpdate"), [])
        expect(self.page.get_by_text("Update progress")).to_have_count(0)

    def test_ufs_needs_the_confirmation_checkbox(self):
        self.server.state["zfs"] = False
        self.open()
        expect(self.page.get_by_text("Not available (UFS): the update cannot be rolled back.")).to_be_visible()
        expect(self.page.get_by_text("This system has no boot environments (UFS). A failed update cannot be rolled back.")).to_be_visible()
        update = self.page.get_by_role("button", name="Update now")
        expect(update).to_be_disabled()
        self.page.get_by_label("I understand that this system cannot roll the update back.").check()
        expect(update).to_be_enabled()
        self.page.once("dialog", lambda d: d.accept())
        update.click()
        expect(self.page.get_by_text("Update progress")).to_be_visible()
        self.assertEqual(self.puts("startSystemUpdate")[-1]["body"], {"confirmUfs": True})
        self.shot("ufs")

    def test_check_for_updates_starts_the_check_job(self):
        self.open()
        self.page.get_by_role("button", name="Check for updates").click()
        expect(self.page.get_by_text("Check progress")).to_be_visible()
        expect(self.page.locator("[data-package-log]")).to_contain_text("Updating FreeSense repository catalogue...")
        self.assertEqual(len(self.puts("checkSystemUpdate")), 1)

    def test_restart_asks_first_and_then_restarts(self):
        self.server.state.update(plan=NONE, upToDate=True, rebootRequired=True, notes=[])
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
        self.server.state["reasons"] = ["The repository offers an older version than the installed one. FreeSense never downgrades."]
        self.open()
        expect(self.page.get_by_text("FreeSense never downgrades.", exact=False)).to_be_visible()
        expect(self.page.get_by_role("button", name="Update now")).to_have_count(0)

    def test_without_the_write_grant_there_are_no_buttons(self):
        self.server.writable = False
        self.open()
        expect(self.page.get_by_text("2.0.1", exact=True).first).to_be_visible()
        for name in ("Update now", "Check for updates", "Restart now"):
            expect(self.page.get_by_role("button", name=name)).to_have_count(0)


if __name__ == "__main__":
    unittest.main()
