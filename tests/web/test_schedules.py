"""Firewall > Schedules and the schedule of a firewall rule in Chromium against a fixture appliance (synthetic data)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import copy
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

PAGES = [{"id": "firewall-schedules", "path": "/firewall/schedules", "title": "Schedules", "module": "/assets/firewall/schedules.js", "subPaths": [],
          "menuSection": "Firewall", "menuParent": None, "tabGroup": None, "allowed": {"read": True, "edit": False}}]
SCHEDULES = [
    {"name": "night", "descr": "Block the guest network at night", "schedlabel": "6560a1", "active": False, "rules": [],
     "timerange": [{"position": "1,2,3,4,5,6,7", "hour": "20:00-23:59"}]},
    {"name": "office", "descr": "Office hours", "schedlabel": "6560a2", "active": True, "rules": ["Office web access"],
     "timerange": [{"position": "1,2,3,5", "hour": "8:00-17:00", "rangedescr": "Work days"}, {"month": "12,12,12", "day": "24,25,26", "hour": "9:00-12:00"}]},
]
RULES = [
    {"id": "a" * 32, "enabled": True, "action": "pass", "source": "any", "destination": "any", "description": "Office web access", "sched": "office"},
    {"id": "b" * 32, "enabled": True, "action": "block", "source": "192.0.2.66", "destination": "any", "description": "Guests", "sched": "night"},
]


class Fixture(AdvancedFixture):
    def read(self, path):
        if path == "/api/v1/firewall/schedules":
            return {"revision": self.revision, "schedules": self.server.state["schedules"], "now": "2026-11-30 12:00", "timezone": "Europe/Berlin"}
        if path == "/api/v1/firewall/rules":
            return {"revision": self.revision, "rules": RULES, "editable_roles": None, "outbound_nat": None,
                    "schedules": {"office": {"active": True, "descr": "Office hours"}, "night": {"active": False, "descr": ""}}}
        return None

    def write(self, command, path, body):
        if command == "applyFirewallRules":
            self.reply(200, {"data": {"changed": True, "sha": "c" * 64, "error": None}})
        elif command == "removeSchedule" and body["name"] == "office":
            self.fail(422, "invalid_fields", "Check the schedule.", {"name": "Cannot delete schedule. Currently in use by Office web access."})
        else:
            self.ok({"name": body.get("name", "")})


class ScheduleBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\Firewall\\ScheduleForm", "FreeSense\\Http\\Firewall\\FirewallForm", "FreeSense\\Http\\ApplyChangesForm"]
    pages = {"/firewall/schedules", "/firewall"}
    commands = {"/api/v1/firewall/schedules": "saveSchedule", "/api/v1/firewall/schedules/remove": "removeSchedule",
                "/api/v1/apply/firewall": "applyFirewallRules", "/api/v1/firewall/rules": "saveRules"}
    name = "schedules"
    permissions = {"schedules": True, "firewall": True}

    def setUp(self):
        self.server.state = {"counter": 1, "schedules": copy.deepcopy(SCHEDULES)}
        self.server.session_extra = {"pages": PAGES}
        self.server.descriptors["saveRules"]["fields"]["rules"].update({"scheduleNames": ["night", "office"], "ingressRoles": ["lan"], "aliasNames": [],
                                                               "ingressPassRoles": {"inet": ["lan"], "inet6": ["lan"]}})
        super().setUp()
        self.page.on("dialog", lambda dialog: dialog.accept())

    def saved(self):
        return [put["body"] for put in self.server.puts if put["command"] == "saveSchedule"]

    def overflows(self):
        return self.page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")

    def test_list_add_edit_and_delete(self):
        self.sign_in("/firewall/schedules")
        expect(self.page.get_by_role("cell", name="office", exact=True)).to_be_visible()
        expect(self.page.get_by_text("Mon - Wed, Fri / 8:00 - 17:00 / Work days")).to_be_visible()
        expect(self.page.get_by_text("December 24 - 26 / 9:00 - 12:00")).to_be_visible()
        expect(self.page.get_by_text("Active", exact=True)).to_be_visible()
        self.shot("list")

        self.page.get_by_role("button", name="Add schedule", exact=True).click()
        dialog = self.page.get_by_role("dialog")
        dialog.get_by_label("Schedule Name", exact=True).fill("holidays")
        dialog.get_by_label("Description", exact=True).fill("Closed days")
        dialog.get_by_role("button", name="Add time", exact=True).click()
        expect(dialog.get_by_text("Select at least one day before adding a time.")).to_be_visible()
        dialog.get_by_role("button", name="Every Saturday", exact=True).click()
        dialog.get_by_role("button", name="November 30", exact=True).click()
        dialog.get_by_label("Range description", exact=True).fill("Weekend")
        expect(dialog.get_by_text("Select at least one day before adding a time.")).to_have_count(0)
        expect(dialog.get_by_text("Selected: Sat, 1 date", exact=True)).to_be_visible()
        self.shot("editor")
        dialog.get_by_role("button", name="Add time", exact=True).click()
        expect(dialog.get_by_text("Weekly", exact=True)).to_be_visible()
        expect(dialog.get_by_text("Dates", exact=True)).to_be_visible()
        dialog.get_by_role("button", name="Save schedule", exact=True).click()
        expect(self.page.get_by_role("dialog")).to_have_count(0)
        body = self.saved()[-1]
        self.assertEqual((body["name"], body["original"], body["descr"]), ("holidays", "", "Closed days"))
        self.assertEqual(body["ranges"], [{"month": "11", "day": "30", "hour": "0:00-23:59", "rangedescr": "Weekend"},
                                          {"position": "6", "hour": "0:00-23:59", "rangedescr": "Weekend"}])

        self.page.get_by_role("button", name="Edit schedule office", exact=True).click()
        dialog = self.page.get_by_role("dialog")
        expect(dialog.get_by_label("Schedule Name", exact=True)).not_to_be_editable()
        dialog.get_by_role("button", name="Remove time range 2", exact=True).click()
        dialog.get_by_label("Description of time range 1", exact=True).fill("Open")
        dialog.get_by_role("button", name="Save schedule", exact=True).click()
        expect(self.page.get_by_role("dialog")).to_have_count(0)
        body = self.saved()[-1]
        self.assertEqual((body["original"], body["ranges"]), ("office", [{"position": "1,2,3,5", "hour": "8:00-17:00", "rangedescr": "Open"}]))

        self.page.get_by_role("button", name="Delete schedule office", exact=True).click()
        expect(self.page.get_by_text("Currently in use by Office web access").first).to_be_visible()
        self.page.get_by_label("Search schedules", exact=True).fill("guest")
        expect(self.page.get_by_role("cell", name="office", exact=True)).to_have_count(0)
        self.assertIn("q=guest", self.page.url)

    def test_narrow_screen_in_dark(self):
        self.page.set_viewport_size({"width": 360, "height": 800})
        self.page.emulate_media(color_scheme="dark")
        self.sign_in("/firewall/schedules")
        self.assertLessEqual(self.overflows(), 0)
        self.shot("mobile-list")
        self.page.get_by_role("button", name="Add schedule", exact=True).click()
        dialog = self.page.get_by_role("dialog")
        dialog.get_by_role("button", name="Every Monday", exact=True).click()
        dialog.get_by_role("button", name="Add time", exact=True).click()
        self.assertLessEqual(dialog.evaluate("node => node.scrollWidth - node.clientWidth"), 1)
        self.shot("mobile-editor")

    def test_rule_list_and_editor(self):
        self.sign_in("/firewall")
        expect(self.page.get_by_title("Schedule office: active now (Office hours)")).to_be_visible()
        expect(self.page.get_by_title("Schedule night: not active now")).to_be_visible()
        self.shot("rules")
        self.page.get_by_role("button", name="Edit rule 1", exact=True).click()
        dialog = self.page.get_by_role("dialog")
        schedule = dialog.get_by_label("Schedule", exact=True)
        expect(schedule).to_have_value("office")
        schedule.select_option("")
        self.shot("rule-editor")
        dialog.get_by_role("button", name="Save rule", exact=True).click()
        expect(self.page.get_by_role("dialog")).to_have_count(0)
        rules = [put["body"] for put in self.server.puts if put["command"] == "saveRules"][-1]["rules"]
        self.assertEqual([rule.get("sched") for rule in rules], ["", "night"])


if __name__ == "__main__":
    unittest.main()
