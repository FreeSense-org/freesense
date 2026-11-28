"""System > Advanced > System Tunables in Chromium against a fixture appliance (synthetic data, real PHP command descriptors)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import hashlib
import re
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

PAGE = "/system/advanced/tunables"
API = "/api/v1" + PAGE
KNOWN = {"kern.randompid", "net.inet.ip.forwarding", "net.inet.tcp.blackhole"}
SENSITIVE = "This switches IPv4 routing. A wrong value can cut off the firewall or the management connection."
VALUE = re.compile(r"^[A-Za-z0-9.\-_%/]+$")


def ident(name):
    return hashlib.md5(name.encode()).hexdigest()


def fresh_state():
    defaults = {f"net.test.default{n:02d}": (str(n), f"Fixture default number {n}.") for n in range(1, 31)}
    defaults["net.inet.tcp.blackhole"] = ("2", "Silently drop TCP segments sent to closed ports.")
    custom = {"net.test.default02": {"value": "9", "note": "Raised for the lab"}}
    return {"counter": 1, "defaults": defaults, "custom": custom, "pending": False}


class Fixture(AdvancedFixture):
    def rows(self):
        s = self.server.state
        rows = []
        for name in sorted(s["custom"], key=lambda n: [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", n)]):
            item = s["custom"][name]
            default = s["defaults"].get(name, (None,))[0]
            uses = item["value"] == "default"
            rows.append({"id": ident(name), "name": name, "value": (default or "") if uses else item["value"], "usesDefault": uses,
                         "defaultValue": default, "descr": item["note"] or s["defaults"].get(name, ("", ""))[1], "note": item["note"],
                         "state": "custom", "running": None})
        for name, (value, text) in sorted(s["defaults"].items()):
            if name not in s["custom"]:
                rows.append({"id": ident(name), "name": name, "value": value, "usesDefault": True, "defaultValue": value, "descr": text,
                             "note": "", "state": "default", "running": value})
        return rows

    def read(self, path):
        if path != API:
            return None
        s = self.server.state
        return {"revision": self.revision, "rows": self.rows(), "maxCustom": 200, "pending": s["pending"], "failures": [], "bootSkip": None,
                "kernelAvailable": True}

    def write(self, command, path, body):
        s = self.server.state
        if command == "applySystemTunables":
            s["pending"] = False
            self.ok({"applied": 1, "unchanged": 0, "skipped": 0, "failures": [], "message": "The tunables were applied and verified."})
            return
        if command == "removeSystemTunable":
            name = next((n for n in s["custom"] if ident(n) == body["id"]), None)
            if name is None:
                self.fail(422, "invalid_fields", "Check the highlighted fields.", {"id": "Only a saved custom tunable can be deleted."})
                return
            del s["custom"][name]
            s["pending"] = True
            self.ok({})
            return
        name, value = body["tunable"], body["value"]
        errors = {}
        if name not in KNOWN and name not in s["defaults"]:
            errors["tunable"] = "This kernel has no setting with this name."
        elif command == "createSystemTunable" and name in s["custom"]:
            errors["tunable"] = "A custom tunable with this name already exists."
        elif name == "net.inet.ip.forwarding" and not body["acknowledge"]:
            errors["acknowledge"] = SENSITIVE + " Confirm that you understand the risk."
        if not VALUE.match(value):
            errors["value"] = "The value may only contain letters, digits, \".\", \"-\", \"_\", \"%\" and \"/\"."
        if errors:
            self.fail(422, "invalid_fields", "Check the highlighted fields.", errors)
            return
        s["custom"][name] = {"value": value, "note": body["descr"]}
        s["pending"] = True
        self.ok({"id": ident(name)})


class SystemTunablesBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\System\\SystemTunableForm"]
    pages = {PAGE}
    commands = {API: "createSystemTunable", API + "/edit": "editSystemTunable", API + "/remove": "removeSystemTunable",
                API + "/apply": "applySystemTunables"}
    permissions = {"systemTunables": True}
    name = "tunables"

    def setUp(self):
        self.server.state = fresh_state()
        super().setUp()
        self.page.on("dialog", lambda dialog: dialog.accept())

    def open(self):
        self.sign_in(PAGE)
        expect(self.page.get_by_role("heading", name="System Tunables", exact=True)).to_be_visible()
        expect(self.page.locator("tbody tr").first).to_be_visible()

    def editor(self):
        return self.page.locator("dialog[open]")

    def test_listing_filter_search_and_paging(self):
        self.open()
        expect(self.page.get_by_text("System / Advanced / System Tunables")).to_be_visible()
        expect(self.page.get_by_role("columnheader")).to_have_text(["Tunable", "Value", "State", "Actions"])
        expect(self.page.locator("tbody tr")).to_have_count(25)
        first = self.page.locator("tbody tr").first
        expect(first).to_contain_text("net.test.default02")
        expect(first).to_contain_text("Raised for the lab")
        expect(first).to_contain_text("Custom")
        expect(self.page.get_by_text("Page 1 of 2 (31 tunables)")).to_be_visible()
        expect(self.page.get_by_role("button", name="Previous")).to_be_disabled()
        self.page.get_by_role("button", name="Next").click()
        expect(self.page.locator("tbody tr")).to_have_count(6)
        self.page.get_by_label("Show", exact=True).select_option("custom")
        expect(self.page.locator("tbody tr")).to_have_count(1)
        self.page.get_by_label("Show", exact=True).select_option("default")
        self.page.get_by_label("Search tunables", exact=True).fill("default05")
        expect(self.page.locator("tbody tr")).to_have_count(1)
        expect(self.page.locator("tbody tr")).to_contain_text("Default")
        self.page.get_by_label("Search tunables", exact=True).fill("no such tunable")
        expect(self.page.get_by_text("No matching tunables.")).to_be_visible()
        expect(self.page.get_by_text("These options are intended for advanced users. Saved changes take effect after Apply.")).to_be_visible()
        self.shot("list")

    def test_field_error_stays_in_the_dialog_then_save_and_apply(self):
        self.open()
        expect(self.page.get_by_text("The firewall tunables have changed.")).to_have_count(0)
        self.page.get_by_role("button", name="Add tunable", exact=True).click()
        dialog = self.editor()
        expect(dialog.get_by_role("heading", name="Add tunable")).to_be_visible()
        dialog.get_by_label("Tunable", exact=True).fill("net.nothing.here")
        dialog.get_by_label("Value", exact=True).fill("1")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(dialog.locator('[data-error-for="tunable"]')).to_have_text("This kernel has no setting with this name.")
        expect(dialog.get_by_label("Tunable", exact=True)).to_have_attribute("aria-invalid", "true")
        expect(dialog).to_be_visible()
        self.assertEqual(self.server.state["custom"].keys(), {"net.test.default02"})
        self.shot("error")
        # A bad value is reported at the value field.
        dialog.get_by_label("Tunable", exact=True).fill("kern.randompid")
        dialog.get_by_label("Value", exact=True).fill("two words")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(dialog.locator('[data-error-for="value"]')).to_contain_text("The value may only contain")
        expect(dialog.locator('[data-error-for="tunable"]')).to_have_text("")
        dialog.get_by_label("Value", exact=True).fill("300")
        dialog.get_by_label("Description", exact=True).fill("Pid range")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_have_text("Tunable saved. Apply the changes to set it in the kernel.")
        expect(self.editor()).to_have_count(0)
        put = self.server.puts[-1]
        self.assertEqual((put["command"], put["body"]["tunable"], put["body"]["value"], put["body"]["descr"]), ("createSystemTunable", "kern.randompid", "300", "Pid range"))
        self.assertEqual(put["csrf"], "fixture-form-token")
        expect(self.page.get_by_text("The firewall tunables have changed. The changes must be applied for them to take effect.")).to_be_visible()
        self.page.get_by_label("Search tunables", exact=True).fill("randompid")
        expect(self.page.locator("tbody tr")).to_have_count(1)
        expect(self.page.locator("tbody tr")).to_contain_text("Custom")
        self.page.get_by_role("button", name="Apply Changes").click()
        expect(self.page.locator("#feedback")).to_have_text("The tunables were applied and verified.")
        expect(self.page.get_by_text("The firewall tunables have changed.")).to_have_count(0)
        self.assertEqual(self.server.puts[-1]["command"], "applySystemTunables")
        self.shot("saved")

    def test_sensitive_tunable_needs_an_acknowledgement(self):
        self.open()
        self.page.get_by_role("button", name="Add tunable", exact=True).click()
        dialog = self.editor()
        acknowledge = dialog.get_by_label("I understand that this setting can interrupt the firewall", exact=True)
        expect(acknowledge).to_be_hidden()
        dialog.get_by_label("Tunable", exact=True).fill("net.inet.ip.forwarding")
        dialog.get_by_label("Value", exact=True).fill("0")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(dialog.locator('[data-error-for="acknowledge"]')).to_contain_text("This switches IPv4 routing.")
        expect(acknowledge).to_be_visible()
        acknowledge.check()
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.editor()).to_have_count(0)
        self.assertTrue(self.server.puts[-1]["body"]["acknowledge"])
        self.assertIn("net.inet.ip.forwarding", self.server.state["custom"])

    def test_edit_a_default_and_delete_a_custom_entry(self):
        self.open()
        self.page.get_by_label("Search tunables", exact=True).fill("blackhole")
        self.page.get_by_role("button", name="Edit net.inet.tcp.blackhole", exact=True).click()
        dialog = self.editor()
        expect(dialog.get_by_label("Tunable", exact=True)).to_have_value("net.inet.tcp.blackhole")
        expect(dialog.get_by_label("Tunable", exact=True)).to_have_attribute("readonly", "")
        expect(dialog.get_by_label("Value", exact=True)).to_have_value("2")
        dialog.get_by_label("Value", exact=True).fill("1")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.editor()).to_have_count(0)
        self.assertEqual((self.server.puts[-1]["command"], self.server.puts[-1]["body"]["id"]), ("editSystemTunable", ident("net.inet.tcp.blackhole")))
        self.assertEqual(self.server.state["custom"]["net.inet.tcp.blackhole"]["value"], "1")
        self.page.get_by_label("Search tunables", exact=True).fill("")
        self.page.get_by_label("Show", exact=True).select_option("custom")
        expect(self.page.locator("tbody tr")).to_have_count(2)
        self.page.get_by_role("button", name="Delete net.test.default02", exact=True).click()
        expect(self.page.locator("#feedback")).to_have_text("Tunable deleted. Apply the changes to restore the running value.")
        self.assertNotIn("net.test.default02", self.server.state["custom"])
        self.page.get_by_label("Show", exact=True).select_option("custom")
        expect(self.page.locator("tbody tr")).to_have_count(1)

    def test_read_only_credential_lists_without_actions(self):
        self.server.writable = False
        self.open()
        expect(self.page.get_by_role("button", name="Add tunable", exact=True)).to_have_count(0)
        expect(self.page.get_by_role("button", name=re.compile("^(Edit|Delete) "))).to_have_count(0)
        expect(self.page.locator("tbody tr")).to_have_count(25)

    def test_menu_entry_under_system_advanced(self):
        self.sign_in("/overview")
        self.page.locator('.shell-group > summary[title="System"]').click()
        self.page.get_by_role("link", name="Advanced", exact=True).click()
        expect(self.page.get_by_role("heading", name="System Tunables", exact=True)).to_be_visible()
        self.assertEqual(self.page.url, self.url + PAGE)


if __name__ == "__main__":
    unittest.main()
