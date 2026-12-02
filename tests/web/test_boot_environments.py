"""System > Boot Environments in Chromium against a fixture appliance (synthetic data, real PHP command descriptors)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import re
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

PAGE = "/system/boot-environments"
API = "/api/v1" + PAGE
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def fresh_state():
    return {"counter": 1, "zfs": True, "list": {
        "default": {"now": True, "reboot": True, "once": False, "created": "2026-10-01 08:00", "space": "1.25G"},
        "before-upgrade": {"now": False, "reboot": False, "once": False, "created": "2026-11-02 09:30", "space": "320M"},
        "trial": {"now": False, "reboot": False, "once": True, "created": "2026-11-03 10:00", "space": "4.5M"}}}


class Fixture(AdvancedFixture):
    def read(self, path):
        if path != API:
            return None
        s = self.server.state
        if not s["zfs"]:
            return {"available": False, "running": None, "environments": []}
        rows = [{"name": n, "activeNow": e["now"], "activeReboot": e["reboot"], "activeOnce": e["once"], "mountpoint": "/" if e["now"] else None,
                 "space": e["space"], "spaceBytes": 1, "created": e["created"], "createdAt": 1700000000 + i * 86400, "nickname": "lab copy" if n == "trial" else None,
                 "canDestroy": not (e["now"] or e["reboot"] or e["once"]), "canRename": not e["now"],
                 "health": {"default": "healthy", "trial": "pending"}.get(n), "version": {"default": "2.0.0", "trial": "2.0.1"}.get(n),
                 "origin": "automatic" if n == "trial" else None, "description": s.get("descriptions", {}).get(n), "locked": n == "old-release"} for i, (n, e) in enumerate(s["list"].items())]
        return {"available": True, "running": "default", "environments": rows}

    def write(self, command, path, body):
        s = self.server.state
        items = s["list"]
        if command == "rebootSystem":
            s["rebooted"] = True
            self.ok({"message": "The appliance is restarting."})
            return
        name = body["name"]
        if not NAME.match(name):
            self.fail(422, "invalid_fields", "Check the highlighted fields.", {"name": "Use letters, digits, \".\", \"_\" and \"-\", starting with a letter or digit, up to 64 characters."})
            return
        if command == "createBootEnvironment":
            if name in items:
                self.fail(422, "invalid_fields", "Check the highlighted fields.", {"name": "A boot environment with this name already exists."})
                return
            items[name] = {"now": False, "reboot": False, "once": False, "created": "2026-11-27 12:00", "space": "0"}
            self.ok({"message": "Boot environment created."})
        elif command == "renameBootEnvironment":
            if body["newName"] in items:
                self.fail(422, "invalid_fields", "Check the highlighted fields.", {"newName": "A boot environment with this name already exists."})
                return
            items[body["newName"]] = items.pop(name)
            self.ok({"message": "Boot environment renamed."})
        elif command == "describeBootEnvironment":
            s.setdefault("descriptions", {})[name] = body["description"]
            self.ok({"message": "Description saved."})
        elif command == "activateBootEnvironment":
            if body["mode"] == "next":
                for e in items.values():
                    e["reboot"] = e["once"] = False
                items[name]["reboot"] = True
            else:
                items[name]["once"] = body["mode"] == "once"
            self.ok({"message": "The boot environment is used from the next boot on." if body["mode"] == "next" else "Done."})
        else:
            e = items[name]
            if e["now"] or e["reboot"] or e["once"]:
                self.fail(409, "boot_environment_refused", "The running boot environment cannot be destroyed.")
                return
            del items[name]
            self.ok({"message": "Boot environment destroyed."})


class BootEnvironmentBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\Update\\BootEnvironmentForm", "FreeSense\\Http\\Update\\SystemUpdateForm"]
    pages = {PAGE}
    commands = {API + "/create": "createBootEnvironment", API + "/rename": "renameBootEnvironment",
                API + "/activate": "activateBootEnvironment", API + "/destroy": "destroyBootEnvironment", API + "/describe": "describeBootEnvironment",
                "/api/v1/system/update/reboot": "rebootSystem"}
    permissions = {"bootEnvironments": True}
    name = "boot-environments"

    def setUp(self):
        self.server.state = fresh_state()
        super().setUp()

    def open(self):
        self.sign_in(PAGE)
        expect(self.page.get_by_role("heading", name="Boot Environments", exact=True)).to_be_visible()
        expect(self.page.get_by_role("table")).to_be_visible()

    def row(self, name):
        return self.page.get_by_role("row", name=re.compile("^" + re.escape(name) + " "))

    def test_lists_the_environments_with_their_state(self):
        self.open()
        expect(self.page.locator("thead th")).to_have_text(["Name", "State", "Health", "Version", "Created", "Space", "Actions"])
        expect(self.page.locator("tbody tr")).to_have_count(3)
        default = self.row("default")
        expect(default.locator("td").nth(1).locator("[data-badge=pass]")).to_have_text("Running")
        expect(default.locator("td").nth(1).locator("[data-badge=info]")).to_have_text("At reboot")
        expect(default).to_contain_text("1.25G")
        expect(self.row("trial").locator("td").nth(1).locator("[data-badge=warn]")).to_have_text("Next boot only")
        expect(self.row("trial")).to_contain_text("lab copy")
        expect(default.locator("td").nth(2).locator("[data-badge=pass]")).to_have_text("Healthy")
        expect(default.locator("td").nth(3)).to_have_text("2.0.0")
        expect(self.row("trial").locator("td").nth(2).locator("[data-badge=warn]")).to_have_text("Pending")
        expect(self.row("before-upgrade").locator("td").nth(2)).to_have_text("-")
        expect(self.page.locator("[data-count]")).to_have_text("3 boot environments")
        self.shot("list")

    def test_the_running_and_next_boot_environments_cannot_be_destroyed(self):
        self.open()
        expect(self.page.get_by_role("button", name="Delete default")).to_have_count(0)
        expect(self.page.get_by_role("button", name="Delete trial")).to_have_count(0)
        expect(self.page.get_by_role("button", name="Rename default")).to_have_count(0)
        expect(self.page.get_by_role("button", name="Delete before-upgrade")).to_be_visible()
        expect(self.page.get_by_role("button", name="Rename before-upgrade")).to_be_visible()

    def test_create_clones_the_running_environment(self):
        self.open()
        self.page.get_by_role("button", name="Create", exact=True).click()
        dialog = self.page.get_by_role("dialog")
        expect(dialog.get_by_role("heading", name="Create boot environment")).to_be_visible()
        expect(dialog.get_by_label("Clone of")).to_have_value("")
        self.assertEqual(dialog.get_by_label("Clone of").locator("option").all_text_contents(), ["Running environment", "default", "before-upgrade", "trial"])
        dialog.get_by_label("Name", exact=True).fill("pre-change")
        dialog.get_by_role("button", name="Save").click()
        expect(self.page.get_by_role("dialog")).to_have_count(0)
        put = self.server.puts[-1]
        self.assertEqual((put["command"], put["csrf"], put["body"]), ("createBootEnvironment", "fixture-form-token", {"name": "pre-change", "source": ""}))
        expect(self.row("pre-change")).to_be_visible()
        expect(self.page.locator(".fs-toast[data-kind=success] [data-text]")).to_have_attribute("data-text", "Boot environment created.")

    def test_clone_from_a_row_preselects_the_source(self):
        self.open()
        self.page.get_by_role("button", name="Clone before-upgrade").click()
        dialog = self.page.get_by_role("dialog")
        expect(dialog.get_by_label("Clone of")).to_have_value("before-upgrade")
        expect(dialog.get_by_label("Name", exact=True)).to_have_value("before-upgrade-copy")
        dialog.get_by_role("button", name="Save").click()
        expect(self.row("before-upgrade-copy")).to_be_visible()
        self.assertEqual(self.server.puts[-1]["body"], {"name": "before-upgrade-copy", "source": "before-upgrade"})

    def test_create_shows_the_field_error_and_keeps_the_dialog(self):
        self.open()
        self.page.get_by_role("button", name="Create", exact=True).click()
        dialog = self.page.get_by_role("dialog")
        dialog.get_by_label("Name", exact=True).fill("default")
        dialog.get_by_role("button", name="Save").click()
        expect(dialog.locator("[data-error-for=name]")).to_have_text("A boot environment with this name already exists.")
        dialog.get_by_role("button", name="Cancel").click()
        expect(self.page.get_by_role("dialog")).to_have_count(0)

    def test_activate_once_and_reboot_like_1_2(self):
        self.open()
        questions = []
        self.page.on("dialog", lambda d: (questions.append(d.message), d.accept()))
        self.page.get_by_role("button", name="Activate once and reboot before-upgrade").click()
        expect(self.page.locator(".fs-toast[data-kind=success] [data-text]")).to_have_attribute("data-text", "The appliance is restarting.")
        self.assertEqual([p["command"] for p in self.server.puts], ["activateBootEnvironment", "rebootSystem"])
        self.assertEqual(self.server.puts[0]["body"], {"name": "before-upgrade", "mode": "once"})
        self.assertTrue(questions[0].startswith("Reboot into boot environment before-upgrade now?"))
        expect(self.page.get_by_role("button", name="Activate once and reboot default")).to_have_count(0)

    def test_an_older_release_is_locked_like_1_2(self):
        self.server.state["list"]["old-release"] = {"now": False, "reboot": False, "once": False, "created": "2026-09-01 08:00", "space": "900M"}
        self.open()
        expect(self.row("old-release").locator("[data-badge=warn]")).to_have_text("Older release")
        expect(self.page.get_by_role("button", name="Activate old-release", exact=True)).to_have_count(0)
        expect(self.page.get_by_role("button", name="Activate once old-release")).to_have_count(0)
        expect(self.page.get_by_role("button", name="Activate once and reboot old-release")).to_have_count(0)
        expect(self.page.get_by_role("button", name="Delete old-release")).to_be_visible()

    def test_edit_description_like_1_2(self):
        self.open()
        self.page.get_by_role("button", name="Edit description before-upgrade").click()
        dialog = self.page.get_by_role("dialog")
        dialog.get_by_label("Description").fill("before the firewall change")
        dialog.get_by_role("button", name="Save").click()
        expect(self.row("before-upgrade")).to_contain_text("before the firewall change")
        self.assertEqual(self.server.puts[-1]["body"], {"name": "before-upgrade", "description": "before the firewall change"})

    def test_rename(self):
        self.open()
        self.page.get_by_role("button", name="Rename before-upgrade").click()
        dialog = self.page.get_by_role("dialog")
        expect(dialog.get_by_label("New name")).to_have_value("before-upgrade")
        expect(dialog.get_by_label("Boot environment")).to_have_count(0)
        dialog.get_by_label("New name").fill("kept")
        dialog.get_by_role("button", name="Save").click()
        expect(self.row("kept")).to_be_visible()
        expect(self.page.get_by_text("before-upgrade", exact=True)).to_have_count(0)
        self.assertEqual(self.server.puts[-1]["body"], {"name": "before-upgrade", "newName": "kept"})

    def test_activate_asks_first_and_changes_the_next_boot(self):
        self.open()
        questions = []
        self.page.on("dialog", lambda d: (questions.append(d.message), d.accept()))
        self.page.get_by_role("button", name="Activate before-upgrade", exact=True).click()
        expect(self.row("before-upgrade").locator("td").nth(1).locator("[data-badge=info]")).to_have_text("At reboot")
        self.assertEqual(questions, ["Use before-upgrade from the next boot on?"])
        self.assertEqual(self.server.puts[-1]["body"], {"name": "before-upgrade", "mode": "next"})

    def test_activate_once_and_cancel_it(self):
        self.open()
        self.page.on("dialog", lambda d: d.accept())
        self.page.get_by_role("button", name="Activate once before-upgrade").click()
        expect(self.row("before-upgrade").locator("td").nth(1).locator("[data-badge=warn]")).to_have_text("Next boot only")
        self.page.get_by_role("button", name="Cancel one-time boot trial").click()
        expect(self.row("trial").locator("td").nth(1).locator("[data-badge=warn]")).to_have_count(0)
        self.assertEqual(self.server.puts[-1]["body"], {"name": "trial", "mode": "cancel-once"})

    def test_a_declined_confirmation_sends_nothing(self):
        self.open()
        self.page.on("dialog", lambda d: d.dismiss())
        self.page.get_by_role("button", name="Delete before-upgrade").click()
        self.assertEqual(self.server.puts, [])
        expect(self.row("before-upgrade")).to_be_visible()

    def test_destroy_confirms_and_removes_the_row(self):
        self.open()
        questions = []
        self.page.on("dialog", lambda d: (questions.append(d.message), d.accept()))
        self.page.get_by_role("button", name="Delete before-upgrade").click()
        expect(self.page.get_by_text("before-upgrade", exact=True)).to_have_count(0)
        self.assertEqual(questions, ["Destroy the boot environment before-upgrade? Its data cannot be recovered."])
        self.assertEqual((self.server.puts[-1]["command"], self.server.puts[-1]["body"]), ("destroyBootEnvironment", {"name": "before-upgrade"}))

    def test_search_filters_and_reports_no_match(self):
        self.open()
        self.page.get_by_label("Search boot environments").fill("lab")
        expect(self.page.locator("tbody tr")).to_have_count(1)
        expect(self.page.locator("[data-count]")).to_have_text("1 boot environment")
        self.page.get_by_label("Search boot environments").fill("nothing-like-this")
        expect(self.page.get_by_text("No matching boot environments.")).to_be_visible()

    def test_a_system_without_zfs_explains_it(self):
        self.server.state["zfs"] = False
        self.sign_in(PAGE)
        expect(self.page.get_by_text("Boot environments need ZFS", exact=True)).to_be_visible()
        expect(self.page.get_by_text("This system does not run from a ZFS root")).to_be_visible()
        expect(self.page.get_by_role("table")).to_have_count(0)
        expect(self.page.get_by_role("button", name="Create", exact=True)).to_have_count(0)
        self.shot("no-zfs")

    def test_read_only_credential_sees_the_list_without_actions(self):
        self.server.writable = False
        self.sign_in(PAGE)
        expect(self.page.get_by_role("table")).to_be_visible()
        expect(self.page.locator("tbody tr")).to_have_count(3)
        expect(self.page.get_by_role("button", name="Create", exact=True)).to_have_count(0)
        expect(self.page.locator("tbody button")).to_have_count(0)

    def test_menu_entry_under_system(self):
        self.sign_in("/overview")
        self.page.locator('.shell-group > summary[title="System"]').click()
        self.page.get_by_role("link", name="Boot Environments", exact=True).click()
        expect(self.page.get_by_role("heading", name="Boot Environments", exact=True)).to_be_visible()
        self.assertEqual(self.page.url, self.url + PAGE)


SETTINGS = PAGE + "/settings"


class SettingsFixture(AdvancedFixture):
    def read(self, path):
        if path != "/api/v1" + SETTINGS:
            return None
        return self.server.state["settings"] | {"revision": self.revision}

    def write(self, command, path, body):
        if not 1 <= body["retention_auto"] <= 10:
            self.fail(422, "invalid_fields", "Check the boot environment settings.", {"retention_auto": "Enter a number from 1 to 10."})
            return
        self.server.state["settings"] = {k: body[k] for k in ("enabled", "automatic_rollback", "retention_auto", "health_timeout")}
        self.ok(self.server.state["settings"])


class BootEnvironmentSettingsBrowserTests(AdvancedBrowserCase):
    handler = SettingsFixture
    enums = ["FreeSense\\Http\\Update\\BootEnvironmentSettingsForm"]
    pages = {PAGE, SETTINGS}
    commands = {"/api/v1" + SETTINGS: "saveBootEnvironmentSettings"}
    permissions = {"bootEnvironments": True}
    name = "boot-environment-settings"

    def setUp(self):
        self.server.state = {"counter": 1, "settings": {"enabled": True, "automatic_rollback": True, "retention_auto": 3, "health_timeout": 300}}
        super().setUp()

    def test_settings_tab_shows_the_12_upgrade_protection_fields(self):
        self.sign_in(SETTINGS)
        expect(self.page.locator("[data-panel-title]", has_text=re.compile("^Upgrade Protection"))).to_be_visible()
        expect(self.page.get_by_label("Create boot environments automatically during upgrades")).to_be_checked()
        expect(self.page.get_by_label("Automatically roll back failed first boots")).to_be_checked()
        expect(self.page.get_by_label("Environments to keep")).to_have_value("3")
        expect(self.page.get_by_label("Health timeout")).to_have_value("300")
        expect(self.page.get_by_role("link", name="Environments", exact=True)).to_have_attribute("href", PAGE)
        expect(self.page.get_by_role("link", name="Settings", exact=True)).to_have_attribute("href", SETTINGS)
        self.shot("settings")

    def test_save_sends_the_four_values(self):
        self.sign_in(SETTINGS)
        self.page.get_by_label("Automatically roll back failed first boots").uncheck()
        self.page.get_by_label("Environments to keep").fill("5")
        self.page.get_by_label("Health timeout").fill("120")
        self.page.get_by_role("button", name="Save").click()
        expect(self.page.locator(".fs-toast[data-kind=success] [data-text]")).to_have_attribute("data-text", "Boot environment settings saved.")
        put = self.server.puts[-1]
        self.assertEqual(put["command"], "saveBootEnvironmentSettings")
        self.assertEqual({k: put["body"][k] for k in ("enabled", "automatic_rollback", "retention_auto", "health_timeout")},
                         {"enabled": True, "automatic_rollback": False, "retention_auto": 5, "health_timeout": 120})

    def test_out_of_range_is_refused_in_the_browser(self):
        self.sign_in(SETTINGS)
        self.page.get_by_label("Environments to keep").fill("11")
        self.page.get_by_role("button", name="Save").click()
        self.assertEqual(self.server.puts, [])

    def test_read_only_credential_cannot_save(self):
        self.server.writable = False
        self.sign_in(SETTINGS)
        expect(self.page.get_by_text("Your key does not allow changing the boot environment settings.")).to_be_visible()


if __name__ == "__main__":
    unittest.main()
