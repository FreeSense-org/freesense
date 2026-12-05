"""System > Central Management (Fleet node) in Chromium: status, the join stepper, the manual path, approval and leaving (synthetic data).

The command descriptors come from the real PHP PackageRegistration reading the System Fleet node manifest (PHP 8.6 in Docker); the page
module is the System node's own page.js. Nothing here is a real enrollment token: every key and link is made up.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import hashlib
import json
import re
import subprocess
import unittest
from pathlib import Path

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)
from ui_helpers import german_texts, workspace_mount

from advanced_fixture import STAGE, AdvancedBrowserCase, AdvancedFixture

PAGE = "/system/central-management"
API = "/api/v1/packages/fleet"
FLEET = STAGE / "src/usr/local"
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
DATA = "Q" * 19
KEY = "FLT-QQQQ-QQQQ-QQQQ-QQQQ-QQQ" + ALPHABET[hashlib.sha256(DATA.encode()).digest()[0] >> 3]
SECRET = "A" * 43
FINGERPRINT = "ab" * 32
LINK = f"https://fleet.example.net:8443/fleet/join#{'0123456789ab'}.{SECRET}.{FINGERPRINT}.d"
INVITATION = f"FreeSense Fleet invitation\n{LINK}\nKey: {KEY}"
CODE = "123456"
NODE = "node-0123456789abcdef"


def fresh_state():
    return {"counter": 1, "state": "not enrolled", "seed": None, "approved": False, "joinError": None, "calls": []}


def values(s):
    if s["state"] == "enrolled":
        return {"state": "enrolled", "management": "Transport pending", "fingerprint": FINGERPRINT, "node": NODE, "controller": "https://fleet.example.net:8443",
                "role": "monitor", "transport": "direct", "origin": s.get("origin", "Disabled")}
    if s["state"] in ("awaiting approval", "completing"):
        return {"state": s["state"], "code": CODE}
    if s["seed"]:
        return {"state": "seed ready", "mode": s["seed"], "transport": "direct", "controller": "https://fleet.example.net:8443"}
    return {"state": "not enrolled"}


class Fixture(AdvancedFixture):
    def read(self, path):
        if path != API:
            return None
        s = self.server.state
        return {"id": "fleet", "title": "Central Management", "operations": [name for name in self.server.descriptors], "values": values(s)}

    def write(self, command, path, body):
        s = self.server.state
        op = command.rsplit(".", 1)[1]
        s["calls"].append((op, body))
        if op == "check":
            self.ok({"controller": "https://fleet.example.net:8443", "transport": "direct", "transportLabel": "Direct", "fingerprint": FINGERPRINT,
                     "keyInInvitation": "Key:" in body["invitation"], "keyValid": "Key:" in body["invitation"] or bool(body.get("join_key"))})
        elif op == "join":
            if s["joinError"]:
                self.fail(422, "invalid_fields", s["joinError"], {})
                return
            s["state"] = "awaiting approval"
            s["seed"] = None
            self.ok(values(s))
        elif op == "resume":
            if s["state"] == "awaiting approval" and s["approved"]:
                s["state"] = "enrolled"
                self.ok(values(s) | {"settle": True})
            else:
                self.ok(values(s))
        elif op in ("cancel", "discard"):
            s["state"] = "not enrolled"
            self.ok(values(s))
        elif op in ("originEnable", "originDisable"):
            s["origin"] = "Listening" if op == "originEnable" else "Disabled"
            self.ok(values(s))
        elif op == "transport":
            self.ok(values(s))
        elif op == "leave":
            s["state"] = "not enrolled"
            self.ok(values(s))
        else:
            self.fail(400, "unknown", "Unknown operation.")

    def ok(self, data):
        self.server.state["counter"] += 1
        self.reply(200, {"data": data})


def registered_commands():
    code = ('require "/check/freesense/src/usr/local/FreeSense/autoload.php"; '
            '$r = FreeSense\\Http\\Packages\\PackageRegistration::installed("/check/freesense/src/usr/local"); '
            'echo json_encode($r["fleet"]->commands);')
    out = subprocess.run(["docker", "run", "--rm", "--pull=never", "--network", "none", "-v", f"{workspace_mount(STAGE.parent)}:/check:ro", "-w", "/check",
                          "php:8.6.0-cli", "php", "-r", code], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


class CentralManagementTests(AdvancedBrowserCase):
    handler = Fixture
    pages = {PAGE}
    commands = {f"{API}/{name}": f"package.fleet.{name}" for name in ("check", "join", "resume", "cancel", "discard", "leave", "transport")}
    commands.update({f"{API}/origin-enable": "package.fleet.originEnable", f"{API}/origin-disable": "package.fleet.originDisable"})
    commands.update({f"{API}/{path}": f"package.fleet.{name}" for path, name in (("origin-enable-managed", "originEnableManaged"),
        ("network-configure", "networkConfigure"), ("network-disable", "networkDisable"), ("dns-release", "dnsRelease"),
        ("replicas-enable", "replicasEnable"), ("replicas-disable", "replicasDisable"))})
    permissions = {"packages": True}
    name = "central-management"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.server.descriptors = registered_commands()
        page = FLEET / "www/assets/system/central-management.js"
        cls.server.assets["/assets/system/central-management.js"] = ("text/javascript; charset=utf-8", page)
        cls.server.session_extra = {"packagePages": [{"id": "fleet", "title": "Central Management", "path": PAGE}]}

    def setUp(self):
        self.server.state = fresh_state()
        super().setUp()

    def open(self):
        self.sign_in(PAGE)
        expect(self.page.locator("[data-fleet-membership]")).to_be_visible()

    def panel(self, title):
        return self.page.locator("fieldset[data-form-panel]").filter(has=self.page.locator("legend", has_text=title))

    def alert(self):
        return self.page.locator("[data-fleet-join] [role=alert]").filter(has_text=re.compile(r"\S")).first

    def ops(self):
        return [op for op, _ in self.server.state["calls"]]

    def test_not_enrolled_shows_status_and_the_first_step_only(self):
        self.open()
        expect(self.page.locator("[data-fleet-membership]")).to_contain_text("Not enrolled")
        steps = self.page.locator("[data-stepper] > li")
        self.assertEqual(steps.all_text_contents(), ["Paste", "Check", "Join key", "Review", "Join", "Approve", "Done"])
        expect(self.page.locator("[data-stepper] > li[aria-current=step]")).to_have_text("Paste")
        expect(self.page.get_by_label("Invitation")).to_be_visible()
        self.assertEqual(self.page.locator("fieldset[data-form-panel]").count(), 2)
        expect(self.page.get_by_role("button", name="Leave the fleet")).to_have_count(0)
        self.shot("paste")

    def test_garbage_is_refused_in_the_browser_before_anything_is_sent(self):
        self.open()
        self.page.get_by_label("Invitation").fill("hello")
        self.page.get_by_role("button", name="Next: check it").click()
        expect(self.alert()).to_contain_text("This is not a Fleet invitation.")
        self.assertEqual(self.server.state["calls"], [])

    def test_full_join_with_the_key_in_the_invitation(self):
        self.open()
        self.page.get_by_label("Invitation").fill(INVITATION)
        self.page.get_by_role("button", name="Next: check it").click()
        expect(self.page.locator("[data-stepper] > li[aria-current=step]")).to_have_text("Check")
        expect(self.page.locator("[data-form-panel]").nth(1)).to_contain_text("https://fleet.example.net:8443")
        expect(self.page.locator("[data-form-panel]").nth(1)).to_contain_text(FINGERPRINT)
        expect(self.page.locator("[data-stepper] > li[data-step=key]")).to_have_attribute("data-state", "skipped")
        self.shot("check")
        self.page.get_by_role("button", name="Next", exact=True).click()
        expect(self.page.locator("[data-stepper] > li[aria-current=step]")).to_have_text("Review")
        self.page.get_by_role("button", name="Join", exact=True).click()
        expect(self.page.locator("[data-fleet-code]")).to_have_text(CODE)
        expect(self.page.locator("[data-stepper] > li[aria-current=step]")).to_have_text("Approve")
        join = [body for op, body in self.server.state["calls"] if op == "join"][0]
        self.assertEqual(join, {"invitation": INVITATION})
        for secret in (SECRET, KEY, DATA):
            self.assertNotIn(secret, self.page.content())
        self.shot("approve")
        # Still pending: stays on the approval step.
        self.page.get_by_role("button", name="Check approval").click()
        expect(self.page.locator("[data-fleet-code]")).to_have_text(CODE)
        self.server.state["approved"] = True
        self.page.get_by_role("button", name="Check approval").click()
        expect(self.page.locator("[data-fleet-membership]")).to_contain_text("Enrolled")
        expect(self.page.locator("[data-fleet-membership]")).to_contain_text(NODE)
        expect(self.page.locator("[data-fleet-membership]")).to_contain_text(FINGERPRINT)
        expect(self.page.locator("[data-fleet-membership]")).to_contain_text("Transport pending")
        self.assertEqual(self.ops()[-3:], ["resume", "resume", "resume"][-3:])
        expect(self.page.get_by_role("button", name="Leave the fleet")).to_be_visible()
        expect(self.page.locator(".fs-toast[data-kind=success]")).to_be_visible()
        self.shot("enrolled")

    def test_link_alone_asks_for_a_masked_key_and_checks_its_shape(self):
        self.open()
        self.page.get_by_label("Invitation").fill(LINK)
        self.page.get_by_role("button", name="Next: check it").click()
        self.page.get_by_role("button", name="Next", exact=True).click()
        expect(self.page.locator("[data-stepper] > li[aria-current=step]")).to_have_text("Join key")
        key = self.page.get_by_label("Join key")
        expect(key).to_have_attribute("type", "password")
        self.page.get_by_role("button", name="Next: review").click()
        expect(self.alert()).to_contain_text("Enter the join key.")
        key.fill("FLT-1234")
        self.page.get_by_role("button", name="Next: review").click()
        expect(self.alert()).to_contain_text("not valid")
        key.fill(KEY)
        self.page.get_by_role("button", name="Next: review").click()
        expect(self.page.locator("[data-stepper] > li[aria-current=step]")).to_have_text("Review")
        # Back keeps what was typed.
        self.page.get_by_role("button", name="Back").click()
        expect(self.page.get_by_label("Join key")).to_have_value(KEY)
        self.page.get_by_role("button", name="Next: review").click()
        self.page.get_by_role("button", name="Join", exact=True).click()
        expect(self.page.locator("[data-fleet-code]")).to_have_text(CODE)
        join = [body for op, body in self.server.state["calls"] if op == "join"][0]
        self.assertEqual(join, {"invitation": LINK, "join_key": KEY})
        self.assertNotIn(KEY, self.page.content())

    def test_manual_path_joins_with_a_link_and_a_key(self):
        self.open()
        self.page.get_by_role("button", name="Manual", exact=True).click()
        expect(self.page.locator("[data-stepper]")).to_have_count(0)
        self.page.get_by_label("Join link").fill(LINK)
        self.page.get_by_label("Join key").fill("FLT-1234")
        self.page.get_by_role("button", name="Join", exact=True).click()
        expect(self.alert()).to_contain_text("not valid")
        self.assertEqual(self.server.state["calls"], [])
        self.page.get_by_label("Join key").fill(KEY)
        self.page.get_by_role("button", name="Join", exact=True).click()
        expect(self.page.locator("[data-fleet-code]")).to_have_text(CODE)
        self.assertEqual([body for op, body in self.server.state["calls"] if op == "join"], [{"invitation": LINK, "join_key": KEY}])

    def test_a_refusal_from_the_appliance_is_shown_on_the_step(self):
        self.server.state["joinError"] = "The invitation expired, was consumed or was withdrawn."
        self.open()
        self.page.get_by_label("Invitation").fill(INVITATION)
        self.page.get_by_role("button", name="Next: check it").click()
        self.page.get_by_role("button", name="Next", exact=True).click()
        self.page.get_by_role("button", name="Join", exact=True).click()
        expect(self.alert()).to_contain_text("The invitation expired")
        expect(self.page.locator("[data-stepper] > li[aria-current=step]")).to_have_text("Review")
        expect(self.page.get_by_role("button", name="Join", exact=True)).to_be_enabled()

    def test_a_staged_seed_asks_only_for_the_key(self):
        self.server.state["seed"] = "attended"
        self.open()
        expect(self.page.locator("[data-fleet-membership]")).to_contain_text("Factory seed ready")
        expect(self.page.locator("[data-fleet-membership]")).to_contain_text("https://fleet.example.net:8443")
        expect(self.page.locator("[data-stepper] > li[aria-current=step]")).to_have_text("Join key")
        expect(self.page.get_by_label("Invitation", exact=True)).to_have_count(0)
        expect(self.page.get_by_role("button", name="Back")).to_have_count(0)
        self.page.get_by_label("Join key").fill(KEY)
        self.page.get_by_role("button", name="Next: review").click()
        self.page.get_by_role("button", name="Join", exact=True).click()
        expect(self.page.locator("[data-fleet-code]")).to_have_text(CODE)
        self.assertEqual([body for op, body in self.server.state["calls"] if op == "join"], [{"join_key": KEY}])

    def test_cancel_a_waiting_request_and_leave_the_fleet(self):
        self.server.state["state"] = "awaiting approval"
        self.open()
        expect(self.page.locator("[data-fleet-code]")).to_have_text(CODE)
        self.page.once("dialog", lambda dialog: dialog.accept())
        self.page.get_by_role("button", name="Cancel request").click()
        expect(self.page.locator("[data-fleet-membership]")).to_contain_text("Not enrolled")
        self.assertEqual(self.ops(), ["cancel"])
        self.server.state["state"] = "enrolled"
        self.page.locator("[data-fleet-membership]").get_by_role("button", name="Refresh", exact=True).click()
        expect(self.page.get_by_role("button", name="Leave the fleet")).to_be_visible()
        self.page.once("dialog", lambda dialog: dialog.dismiss())
        self.page.get_by_role("button", name="Leave the fleet").click()
        self.assertEqual(self.ops(), ["cancel"])
        self.page.once("dialog", lambda dialog: dialog.accept())
        self.page.get_by_role("button", name="Leave the fleet").click()
        expect(self.page.locator("[data-fleet-membership]")).to_contain_text("Not enrolled")
        self.assertEqual(self.ops(), ["cancel", "leave"])

    def test_origin_enable_and_disable(self):
        self.server.state["state"] = "enrolled"
        self.open()
        self.page.get_by_role("button", name="Enable local listener").click()
        expect(self.page.get_by_role("button", name="Disable local listener")).to_be_visible()
        self.page.get_by_role("button", name="Disable local listener").click()
        expect(self.page.get_by_role("button", name="Enable local listener")).to_be_visible()
        self.assertEqual(self.ops(), ["originEnable", "originDisable"])

    def test_descriptors_hide_secrets_and_use_the_shared_formats(self):
        fields = {op: self.server.descriptors[f"package.fleet.{op}"]["fields"] for op in ("check", "join")}
        for op in fields:
            self.assertTrue(fields[op]["invitation"]["sensitive"] and fields[op]["join_key"]["sensitive"])
            self.assertEqual((fields[op]["invitation"]["format"], fields[op]["join_key"]["format"]), ("fleetInvitation", "fleetJoinKeyOrEmpty"))
        self.assertEqual(set(self.server.descriptors), set(self.commands.values()))

    def test_every_translatable_text_has_a_german_entry(self):
        source = (FLEET / "www/assets/system/central-management.js").read_text(encoding="utf-8")
        german = german_texts()
        texts = set(re.findall(r"\bt\('((?:[^'\\]|\\.)*)'\)", source)) | set(re.findall(r"\bt\(completing \? HELP\.completing : '((?:[^'\\]|\\.)*)'\)", source))
        texts |= set(re.findall(r"\['([A-Z][^']*)', '(?:neutral|info|warn|pass|block)'\]", source))
        texts |= set(re.findall(r"(?:tunnel|tailscale|direct|paste|check|key|review|join|approve|done): '([A-Z][^']*)'", source))
        texts |= set(re.findall(r"^\t'(?:seed ready|awaiting approval|completing|needs attention)': '((?:[^'\\]|\\.)*)',?$", source, re.M))
        texts |= set(re.findall(r"action\('([^']+)'", source)) | set(re.findall(r"confirmation: '([^']+)'", source)) | set(re.findall(r"busy: '([^']+)'", source))
        texts |= set(re.findall(r"\['((?:Controller|Node ID|Role|Management connection|Controller fingerprint|Factory mode|Invitation transport))'", source))
        self.assertGreater(len(texts), 30)
        missing = [text for text in sorted(texts) if text.replace("\\'", "'") not in german]
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
