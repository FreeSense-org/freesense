"""Firewall > Traffic Shaper, Status > Queues and Limiter Info in Chromium; the page data comes from the real PHP readers."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import json
import subprocess
import unittest

from playwright.sync_api import expect
import ui_helpers
from ui_helpers import workspace_mount

from advanced_fixture import STAGE, AdvancedBrowserCase, AdvancedFixture


def page(identifier, path, title, section="Firewall", group="firewall-shaper"):
    return {"id": identifier, "path": path, "title": title, "module": MODULES[identifier], "subPaths": [], "menuSection": section,
            "menuParent": None, "tabGroup": group if section == "Firewall" else None, "allowed": {"read": True, "edit": True}}


MODULES = {"firewall-shaper": "/assets/firewall/shaper.js", "firewall-shaper-queues": "/assets/firewall/shaper-queues.js",
           "firewall-limiters": "/assets/firewall/limiters.js", "firewall-shaper-wizards": "/assets/firewall/shaper-wizards.js",
           "status-queues": "/assets/status/queues.js", "diagnostics-limiter-info": "/assets/diagnostics/limiter-info.js"}
PAGES = [page("firewall-shaper", "/firewall/shaper", "Traffic Shaper"), page("firewall-shaper-queues", "/firewall/shaper/queues", "By Queue"),
         page("firewall-limiters", "/firewall/shaper/limiters", "Limiters"), page("firewall-shaper-wizards", "/firewall/shaper/wizards", "Wizards"),
         page("status-queues", "/status/queues", "Queues", "Status"), page("diagnostics-limiter-info", "/diagnostics/limiter-info", "Limiter Info", "Diagnostics")]
READS = {"/api/v1/firewall/shaper": "shaper", "/api/v1/firewall/shaper/queues": "queues", "/api/v1/firewall/shaper/limiters": "limiters",
         "/api/v1/firewall/shaper/wizards": "wizards", "/api/v1/status/queues": "status", "/api/v1/diagnostics/limiter-info": "info"}


def data() -> dict:
    out = subprocess.run(["docker", "run", "--rm", "--pull=never", "--network", "none", "-v", f"{workspace_mount(STAGE.parent)}:/check:ro",
                          "-w", "/check", "php:8.6.0-cli", "php", "freesense/tests/fixtures/shaper-browser.php"],
                         check=True, capture_output=True, text=True).stdout
    return json.loads(out)


RULES = [{"id": "a" * 32, "enabled": True, "action": "pass", "source": "any", "destination": "any", "description": "Shaped web",
          "defaultqueue": "qDefault", "ackqueue": "qACK", "dnpipe": "Upload", "pdnpipe": "Download"}]


class Fixture(AdvancedFixture):
    def read(self, path):
        if path == "/api/v1/firewall/rules":
            return {"revision": self.revision, "rules": RULES, "editable_roles": None, "outbound_nat": None}
        name = READS.get(path.partition("?")[0])
        if name is None:
            return None
        body = dict(self.server.data[name])
        if "revision" in body:
            body["revision"] = self.revision
        return body

    def write(self, command, path, body):
        if command == "applyFirewallRules":
            self.reply(200, {"data": {"changed": True, "sha": "c" * 64, "error": None}})
        elif command == "saveShaperQueue" and body.get("newname") == "qACK":
            self.fail(422, "invalid_fields", "Check the highlighted fields.", {"newname": "A queue with the same name already exists."})
        else:
            self.ok({})


class ShaperBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\Firewall\\ShaperForm", "FreeSense\\Http\\Firewall\\LimiterForm",
             "FreeSense\\Http\\Firewall\\ShaperWizardForm", "FreeSense\\Http\\Firewall\\FirewallForm", "FreeSense\\Http\\ApplyChangesForm"]
    pages = {item["path"] for item in PAGES} | {"/firewall"}
    commands = {"/api/v1/firewall/shaper/interface": "saveShaperInterface", "/api/v1/firewall/shaper/queue": "saveShaperQueue",
                "/api/v1/firewall/shaper/queue/remove": "removeShaperQueue", "/api/v1/firewall/shaper/queue/clone": "cloneShaperQueue",
                "/api/v1/firewall/shaper/reset": "resetShaper", "/api/v1/firewall/shaper/limiters/save": "saveLimiter",
                "/api/v1/firewall/shaper/limiters/remove": "removeLimiter", "/api/v1/firewall/shaper/limiters/reset": "resetLimiters",
                "/api/v1/firewall/shaper/wizards/run": "runShaperWizard", "/api/v1/firewall/rules": "saveRules",
                "/api/v1/apply/firewall": "applyFirewallRules"}
    name = "shaper"
    permissions = {"firewall": True}

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.server.data = data()

    def setUp(self):
        self.server.descriptors["saveRules"]["fields"]["rules"].update({
            "ingressRoles": ["lan"], "aliasNames": [], "ingressPassRoles": {"inet": ["lan"], "inet6": ["lan"]},
            "queueNames": ["qACK", "qDefault", "qVoIP"], "limiterNames": {"Download": "pipe", "Upload": "pipe", "UploadPerHost": "queue"}})
        self.server.state = {"counter": 1}
        self.server.session_extra = {"pages": PAGES}
        super().setUp()
        self.page.on("dialog", lambda dialog: dialog.accept())

    def sent(self, command):
        return [put["body"] for put in self.server.puts if put["command"] == command]

    def overflows(self):
        return self.page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")

    def test_interfaces_and_queue_editor(self):
        self.sign_in("/firewall/shaper")
        expect(self.page.get_by_role("cell", name="qInternet", exact=True).first).to_be_visible()
        self.shot("by-interface")
        self.page.get_by_role("button", name="Edit queue qACK on WAN", exact=True).click()
        dialog = self.page.get_by_role("dialog")
        expect(dialog.get_by_label("Name", exact=True)).to_have_value("qACK")
        self.shot("queue-editor")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(dialog.get_by_text("A queue with the same name already exists.")).to_be_visible()
        dialog.get_by_label("Name", exact=True).fill("qAcks")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.get_by_role("dialog")).to_have_count(0)
        body = self.sent("saveShaperQueue")[-1]
        self.assertEqual((body["interface"], body["original"], body["newname"], body["linkshare"]), ("wan", "qACK", "qAcks", True))
        self.assertNotIn("priority", body)
        self.page.get_by_role("button", name="Add shaper", exact=True).click()
        dialog = self.page.get_by_role("dialog")
        dialog.get_by_label("Bandwidth", exact=True).fill("100")
        self.shot("interface-editor")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.get_by_role("dialog")).to_have_count(0)
        self.assertEqual((self.sent("saveShaperInterface")[-1]["interface"], self.sent("saveShaperInterface")[-1]["scheduler"]), ("opt1", "HFSC"))

    def test_by_queue_and_limiters(self):
        self.sign_in("/firewall/shaper/queues")
        ui_helpers.pick(self.page.get_by_label("Queue", exact=True), "qACK")
        expect(self.page.get_by_role("cell", name="Guest network", exact=True)).to_be_visible()
        self.shot("by-queue")
        self.page.get_by_role("button", name="Clone the queue to Guest network", exact=True).click()
        ui_helpers.until(self.page, lambda: self.sent("cloneShaperQueue"))
        self.assertEqual(self.sent("cloneShaperQueue")[-1]["interface"], "opt1")
        self.sign_in("/firewall/shaper/limiters")
        expect(self.page.get_by_role("cell", name="Download Guest download cap")).to_be_visible()
        self.shot("limiters")
        self.page.get_by_role("button", name="Edit Download", exact=True).click()
        dialog = self.page.get_by_role("dialog")
        expect(dialog.get_by_label("FQ_CODEL target", exact=True)).to_be_visible()
        self.shot("limiter-editor")
        dialog.get_by_role("button", name="Add bandwidth", exact=True).click()
        dialog.get_by_label("Bandwidth 2", exact=True).fill("20")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.get_by_role("dialog")).to_have_count(0)
        body = self.sent("saveLimiter")[-1]
        self.assertEqual((body["original"], body["sched"], body["aqm"], body["ecn"], len(body["bandwidth"])), ("Download", "fq_codel", "codel", True, 2))
        self.assertNotIn("weight", body)

    def test_rule_shaping_fields(self):
        self.sign_in("/firewall")
        expect(self.page.get_by_title("Shaped: In pipe Upload, Out pipe Download, Ackqueue qACK, Queue qDefault")).to_be_visible()
        self.page.get_by_role("button", name="Edit rule 1", exact=True).click()
        dialog = self.page.get_by_role("dialog")
        expect(dialog.get_by_label("In pipe", exact=True)).to_be_visible()
        dialog.get_by_label("Ackqueue", exact=True).select_option("")
        dialog.get_by_label("Out pipe", exact=True).select_option("")
        dialog.get_by_label("In pipe", exact=True).scroll_into_view_if_needed()
        self.shot("rule-editor")
        dialog.get_by_role("button", name="Save rule", exact=True).click()
        expect(self.page.get_by_role("dialog")).to_have_count(0)
        rule = self.sent("saveRules")[-1]["rules"][0]
        self.assertEqual((rule["dnpipe"], rule["pdnpipe"], rule["defaultqueue"], rule["ackqueue"]), ("Upload", "", "qDefault", ""))

    def test_wizard_steps(self):
        self.sign_in("/firewall/shaper/wizards")
        self.shot("wizards")
        self.page.get_by_role("button", name="Start wizard: Multiple LAN/WAN", exact=True).click()
        self.page.get_by_role("button", name="Next", exact=True).click()
        self.page.get_by_label("WAN 1 upload", exact=True).fill("40")
        self.page.get_by_label("WAN 1 download", exact=True).fill("200")
        self.shot("wizard-interfaces")
        self.page.get_by_role("button", name="Next", exact=True).click()
        self.page.get_by_role("button", name="Next", exact=True).click()
        self.page.get_by_role("button", name="Next", exact=True).click()
        self.page.get_by_role("button", name="Next", exact=True).click()
        self.page.get_by_label("Raise the priority of network games.", exact=True).check()
        self.page.get_by_label("Steam", exact=True).check()
        self.shot("wizard-games")
        self.page.get_by_role("button", name="Next", exact=True).click()
        self.page.get_by_role("button", name="Next", exact=True).click()
        self.shot("wizard-review")
        self.page.get_by_role("button", name="Finish", exact=True).click()
        ui_helpers.until(self.page, lambda: self.sent("runShaperWizard"))
        body = self.sent("runShaperWizard")[-1]
        self.assertEqual((body["type"], body["links"][0]["upload"], body["games_enable"], body["games"]), ("multi", "40", True, ["steam"]))
        self.assertEqual(body["locals"][0]["interface"], "lan")

    def test_status_pages_and_narrow_dark(self):
        self.sign_in("/status/queues")
        expect(self.page.get_by_role("link", name="qDefault", exact=True)).to_be_visible()
        self.shot("status-queues")
        self.sign_in("/diagnostics/limiter-info")
        expect(self.page.get_by_text("00001: 50.000 Mbit/s")).to_be_visible()
        self.shot("limiter-info")
        self.page.set_viewport_size({"width": 360, "height": 800})
        self.page.emulate_media(color_scheme="dark")
        for path, name in (("/firewall/shaper", "mobile-by-interface"), ("/firewall/shaper/limiters", "mobile-limiters"),
                           ("/firewall/shaper/wizards", "mobile-wizards")):
            self.sign_in(path)
            ui_helpers.settle(self.page)
            self.assertLessEqual(self.overflows(), 0, path)
            self.shot(name)


if __name__ == "__main__":
    unittest.main()
