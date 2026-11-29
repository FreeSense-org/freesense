"""System > High Availability Sync in Chromium against a fixture appliance (synthetic data, real PHP command descriptors)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import re
import unittest
from pathlib import Path

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)
from ui_helpers import sends

from advanced_fixture import STAGE, AdvancedBrowserCase, AdvancedFixture

PAGE = "/system/high-availability"
API = "/api/v1" + PAGE
PIN = "ab" * 32
SECTIONS = [("synchronizeusers", "Users and Groups"), ("synchronizeauthservers", "Authentication servers"), ("synchronizecerts", "Certificates"),
            ("synchronizerules", "Firewall rules"), ("synchronizeschedules", "Firewall schedules"), ("synchronizealiases", "Firewall aliases"),
            ("synchronizenat", "NAT"), ("synchronizeipsec", "IPsec"), ("synchronizeopenvpn", "OpenVPN"), ("synchronizedhcpd", "DHCP server"),
            ("synchronizedhcrelay", "DHCP relay"), ("synchronizekea6", "DHCPv6 server"), ("synchronizedhcrelay6", "DHCPv6 relay"),
            ("synchronizewol", "Wake-on-LAN"), ("synchronizestaticroutes", "Static routes"), ("synchronizevirtualip", "Virtual IPs"),
            ("synchronizetrafficshaper", "Traffic shaper (queues)"), ("synchronizetrafficshaperlimiter", "Traffic shaper (limiters)"),
            ("synchronizednsforwarder", "DNS"), ("synchronizecaptiveportal", "Captive portal")]
SECRET = "synthetic-secret-0001"


def fresh_state():
    values = {"pfsyncenabled": False, "pfsyncinterface": "", "pfhostid": "", "pfsyncpeerip": "", "synchronizetoip": "", "synctlsinsecure": False,
              "syncpeerpin": "", "username": "", "adminsync": False} | {name: False for name, _ in SECTIONS}
    return {"counter": 1, "values": values, "password": "", "status": {"test": None, "sync": None, "lastSuccess": None, "fingerprint": ""}, "peer": "ok"}


def configured(state):
    state["values"] |= {"pfsyncenabled": True, "pfsyncinterface": "opt1", "pfhostid": "ff01", "synchronizetoip": "192.0.2.10", "username": "sync",
                        "synchronizerules": True, "synchronizealiases": True}
    state["password"] = SECRET
    state["status"] = {"test": {"at": 1800000000, "ok": True, "message": "The other firewall accepts the synchronization.", "sections": ["synchronizerules"], "bytes": 2048, "trust": "authority"},
                       "sync": {"at": 1800000100, "ok": True, "message": "The configuration was sent and saved on the other firewall.", "sections": ["synchronizerules", "synchronizealiases"],
                                "bytes": 4096, "trust": "authority"}, "lastSuccess": 1800000100, "fingerprint": PIN}


class Fixture(AdvancedFixture):
    def read(self, path):
        if path != API:
            return None
        s = self.server.state
        return {"revision": self.revision, "passwordSet": s["password"] != "", **s["values"],
                "interfaces": [{"role": "lan", "device": "em0"}, {"role": "opt1", "device": "em1"}],
                "sections": [{"name": name, "label": label, "caption": label} for name, label in SECTIONS], "received": s.get("received", {"at": None, "results": {}, "verify": None}),
                "status": s["status"], "sending": s["values"]["synchronizetoip"] != ""}

    def write(self, command, path, body):
        s = self.server.state
        if command == "saveHaSyncSettings":
            if body["synchronizetoip"] and not body["username"]:
                self.fail(422, "invalid_fields", "Check the highlighted fields.", {"username": "Enter the user name on the other firewall."})
                return
            if body["synchronizetoip"] and not body["password"] and not s["password"]:
                self.fail(422, "invalid_fields", "Check the highlighted fields.", {"password": "Enter the password of the user on the other firewall."})
                return
            s["values"] = {k: v for k, v in body.items() if k not in ("revision", "password")}
            if body["password"]:
                s["password"] = body["password"]
            if not body["synchronizetoip"]:
                s["password"] = ""
            self.ok({"message": "The high availability settings were saved."})
        elif s["peer"] != "ok":
            self.fail(503, "ha_sync_failed", "The certificate of the other firewall does not match the saved fingerprint.", {"fingerprint": PIN})
            s["status"]["fingerprint"] = PIN
        elif command == "testHaSyncConnection":
            s["status"]["test"] = {"at": 1800000200, "ok": True, "message": "The other firewall accepts the synchronization.", "sections": [], "bytes": 10, "trust": "authority"}
            self.ok({"message": "The other firewall accepts the synchronization."})
        else:
            s["status"]["sync"] = {"at": 1800000300, "ok": True, "message": "The configuration was sent and saved on the other firewall.", "sections": ["synchronizerules"],
                                   "bytes": 2048, "trust": "authority"}
            s["status"]["lastSuccess"] = 1800000300
            self.ok({"message": "The configuration was sent and saved on the other firewall."})


class HighAvailabilityBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\System\\HaSyncForm"]
    pages = {PAGE}
    commands = {API: "saveHaSyncSettings", API + "/test": "testHaSyncConnection", API + "/sync": "runHaSync", API + "/apply": "applyHaSyncPayload"}
    permissions = {"highAvailability": True}
    name = "high-availability"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        # The server fills the interface choices from the configuration; the fixture has two assigned roles.
        cls.server.descriptors["saveHaSyncSettings"]["fields"]["pfsyncinterface"]["choices"] = ["", "lan", "opt1"]

    def setUp(self):
        self.server.state = fresh_state()
        super().setUp()

    def open(self):
        self.sign_in(PAGE)
        expect(self.page.get_by_role("heading", name="High Availability Sync", exact=True)).to_be_visible()
        expect(self.page.locator("[data-ha-status]")).to_be_visible()

    def panel(self, title):
        return self.page.locator("details[data-form-panel]").filter(has=self.page.locator("summary", has_text=title))

    def expand(self, *titles):
        for title in titles:
            panel = self.panel(title)
            if panel.get_attribute("open") is None:
                panel.locator("summary").click()

    def save(self):
        self.page.get_by_role("button", name="Save", exact=True).click()

    def test_six_panels_each_within_eight_rows(self):
        self.open()
        titles = self.page.locator("details[data-form-panel] > summary").all_text_contents()
        self.assertEqual(titles, ["State Synchronization (pfsync)", "Configuration Synchronization", "Synchronize Accounts", "Synchronize Firewall and Network",
                                  "Synchronize VPN", "Synchronize Services"])
        for panel in self.page.locator("details[data-form-panel]").all():
            self.assertLessEqual(panel.locator("[data-field]").count(), 8)
        expect(self.page.locator("details[data-form-panel]").first).to_have_attribute("open", "")
        self.shot("empty")

    def test_status_card_explains_a_node_that_does_not_send(self):
        self.open()
        expect(self.page.locator("[data-ha-status]")).to_contain_text("Configuration synchronization is off on this node.")
        expect(self.page.get_by_role("button", name="Test connection")).to_have_count(0)
        expect(self.page.get_by_role("button", name="Sync now")).to_have_count(0)

    def test_saved_values_load_and_the_password_is_never_shown(self):
        configured(self.server.state)
        self.open()
        for panel in ["Configuration Synchronization"]:
            expect(self.panel(panel)).to_have_attribute("open", "")
        expect(self.page.get_by_label("Synchronize config to IP")).to_have_value("192.0.2.10")
        expect(self.page.get_by_label("Remote system username")).to_have_value("sync")
        expect(self.page.get_by_label("Remote system password")).to_have_value("")
        expect(self.page.get_by_label("Remote system password")).to_have_attribute("type", "password")
        expect(self.page.get_by_label("Synchronize interface")).to_have_value("opt1")
        self.assertEqual(self.page.get_by_label("Synchronize interface").locator("option").all_text_contents(), ["None", "LAN (em0)", "OPT1 (em1)"])
        expect(self.page.get_by_label("Synchronize Firewall rules")).to_be_checked()
        expect(self.page.get_by_label("Synchronize NAT")).not_to_be_checked()
        self.assertNotIn(SECRET, self.page.content())
        expect(self.page.get_by_text("A password is saved. Leave this empty to keep it.")).to_be_visible()
        status = self.page.locator("[data-ha-status]")
        expect(status).to_contain_text("The configuration was sent and saved on the other firewall.")
        expect(status).to_contain_text("Sections sent: 2, 4 KiB")
        expect(status.locator("[data-ha-fingerprint]")).to_contain_text(PIN)
        expect(status.get_by_text("Certificate authority")).to_be_visible()
        self.shot("configured")

    def test_save_sends_every_option_and_keeps_an_untouched_password(self):
        configured(self.server.state)
        self.open()
        self.page.get_by_label("Filter host ID").fill("AB12")
        self.expand("Synchronize Firewall and Network")
        self.page.get_by_label("Synchronize NAT").check()
        self.save()
        expect(self.page.locator(".fs-toast[data-kind=success] [data-text]")).to_have_attribute("data-text", "The high availability settings were saved.")
        put = self.server.puts[-1]
        self.assertEqual((put["command"], put["csrf"]), ("saveHaSyncSettings", "fixture-form-token"))
        body = put["body"]
        self.assertEqual(body["password"], "")
        self.assertEqual((body["pfhostid"], body["synchronizenat"], body["pfsyncinterface"], body["synchronizetoip"]), ("AB12", True, "opt1", "192.0.2.10"))
        self.assertEqual(sorted(body), sorted(["revision", "pfsyncenabled", "pfsyncinterface", "pfhostid", "pfsyncpeerip", "synchronizetoip", "synctlsinsecure", "syncpeerpin",
                                               "username", "password", "adminsync"] + [name for name, _ in SECTIONS]))
        self.assertEqual(self.server.state["password"], SECRET)

    def test_a_new_password_is_sent_once(self):
        self.open()
        self.expand("Configuration Synchronization")
        self.page.get_by_label("Synchronize config to IP").fill("192.0.2.10")
        self.page.get_by_label("Remote system username").fill("sync")
        self.page.get_by_label("Remote system password").fill("synthetic-secret-0002")
        self.save()
        expect(self.page.locator(".fs-toast[data-kind=success]")).to_be_visible()
        self.assertEqual(self.server.puts[-1]["body"]["password"], "synthetic-secret-0002")
        self.assertNotIn("synthetic-secret-0002", self.page.content())
        expect(self.page.get_by_label("Remote system password")).to_have_value("")

    def test_invalid_values_are_flagged_before_anything_is_sent(self):
        self.open()
        self.expand("State Synchronization (pfsync)", "Configuration Synchronization")
        # The first invalid field is flagged and focused; each fix moves on to the next one. Nothing is sent meanwhile.
        steps = [("Filter host ID", "0", "pfhostid", "ff01"), ("pfsync peer IP", "2001:db8::1", "pfsyncpeerip", ""),
                 ("Peer certificate fingerprint", "abcd", "syncpeerpin", ":".join(["ab"] * 32)), ("Synchronize config to IP", "not-an-ip", "synchronizetoip", "2001:db8::5")]
        for label, bad, name, good in steps:
            self.page.get_by_label(label).fill(bad)
            self.save()
            expect(self.page.locator("[data-form-panel] [data-error-for=" + name + "]")).not_to_be_empty()
            self.assertEqual(self.server.puts, [])
            self.page.get_by_label(label).fill(good)
        self.page.get_by_label("Remote system username").fill("sync")
        self.page.get_by_label("Remote system password").fill("synthetic-secret-0002")
        self.save()
        expect(self.page.locator(".fs-toast[data-kind=success]")).to_be_visible()
        self.assertEqual(self.server.puts[-1]["body"]["synchronizetoip"], "2001:db8::5")

    def test_server_field_errors_open_the_panel_and_show_inline(self):
        self.open()
        self.expand("Configuration Synchronization")
        self.page.get_by_label("Synchronize config to IP").fill("192.0.2.10")
        self.save()
        expect(self.page.locator("[data-form-panel] [data-error-for=username]")).to_have_text("Enter the user name on the other firewall.")
        self.assertEqual(self.server.puts[-1]["command"], "saveHaSyncSettings")
        expect(self.panel("Configuration Synchronization")).to_have_attribute("open", "")

    def test_sections_that_are_not_in_effect_are_listed_on_both_sides(self):
        configured(self.server.state)
        held = {"state": "held", "message": "Not sent: the sending firewall has unapplied changes there. Apply them on the sending firewall."}
        self.server.state["status"]["sync"] |= {"results": {"synchronizerules": held, "synchronizealiases": held,
                                                            "synchronizewol": {"state": "applied", "message": "Saved. The devices are used when they are woken."}}}
        self.server.state["received"] = {"at": 1800000100, "verify": {"sha": "a" * 64}, "results": {"synchronizenat": {
            "state": "failed", "message": "Saved, not activated: this firewall already had unapplied firewall changes of its own. Review and apply the firewall policy here."}}}
        self.open()
        rows = self.page.locator("[data-ha-status] [data-ha-results] li")
        expect(rows).to_have_count(1)
        expect(rows).to_contain_text("Firewall rules, Firewall aliases:")
        received = self.page.locator("[data-ha-received]")
        expect(received).to_contain_text("NAT:")
        expect(received).to_contain_text("unapplied firewall changes of its own")
        expect(received).to_contain_text("waits for the sending firewall to confirm it")
        self.shot("results")

    def test_test_connection_uses_the_saved_settings_and_shows_the_result(self):
        configured(self.server.state)
        self.server.state["status"]["test"] = None
        self.open()
        with sends(self.page):
            self.page.get_by_role("button", name="Test connection").click()
        put = self.server.puts[-1]
        self.assertEqual((put["command"], put["path"]), ("testHaSyncConnection", API + "/test"))
        self.assertEqual(list(put["body"]), ["revision"])
        expect(self.page.locator("[data-ha-status]")).to_contain_text("Last connection test")
        expect(self.page.locator("[data-ha-status]")).to_contain_text("The other firewall accepts the synchronization.")

    def test_sync_now_asks_first(self):
        configured(self.server.state)
        self.open()
        questions = []
        self.page.on("dialog", lambda d: (questions.append(d.message), d.dismiss()))
        self.page.get_by_role("button", name="Sync now").click()
        self.assertEqual(self.server.puts, [])
        self.assertEqual(questions, ["Send the selected configuration to the other firewall now? It replaces those sections there."])

    def test_sync_now_sends_and_reports(self):
        configured(self.server.state)
        self.server.state["status"]["sync"] = None
        self.open()
        self.page.on("dialog", lambda d: d.accept())
        with sends(self.page):
            self.page.get_by_role("button", name="Sync now").click()
        self.assertEqual(self.server.puts[-1]["command"], "runHaSync")
        expect(self.page.locator("[data-ha-status]")).to_contain_text("Sections sent: 1, 2 KiB")

    def test_a_refused_exchange_shows_the_message_and_keeps_the_fingerprint(self):
        configured(self.server.state)
        self.server.state["peer"] = "mismatch"
        self.server.state["status"]["fingerprint"] = ""
        self.open()
        self.page.get_by_role("button", name="Test connection").click()
        expect(self.page.get_by_text("does not match the saved fingerprint").first).to_be_visible()
        self.assertEqual(self.server.puts[-1]["command"], "testHaSyncConnection")

    def test_read_only_credential_gets_the_explanation(self):
        self.server.writable = False
        self.sign_in(PAGE)
        expect(self.page.get_by_text("Your key does not allow changing the high availability settings.")).to_be_visible()
        expect(self.page.get_by_role("button", name="Save", exact=True)).to_have_count(0)

    def test_menu_entry_under_system(self):
        self.sign_in("/overview")
        self.page.locator('.shell-group > summary[title="System"]').click()
        self.page.get_by_role("link", name="High Availability", exact=True).click()
        expect(self.page.get_by_role("heading", name="High Availability Sync", exact=True)).to_be_visible()
        self.assertEqual(self.page.url, self.url + PAGE)

    def test_every_translatable_text_has_a_german_entry(self):
        source = (STAGE / "src/usr/local/www/assets/system/high-availability.js").read_text(encoding="utf-8")
        german = (STAGE / "src/usr/local/www/assets/locales/de.js").read_text(encoding="utf-8")
        texts = set(re.findall(r"message\('((?:[^'\\]|\\.)*)'\)", source)) | set(re.findall(r"(?:help|label|title|caption): '((?:[^'\\]|\\.)*)'", source))
        texts |= {text for text in re.findall(r"\n\t\t(?:pfsyncenabled|pfsyncinterface|pfsyncpeerip|pfhostid|synchronizetoip|username|syncpeerpin|synctlsinsecure|adminsync): '((?:[^'\\]|\\.)*)'", source)}
        self.assertGreater(len(texts), 20)
        missing = [text for text in sorted(texts) if '"' + text.replace("\\'", "'").replace('"', '\\"') + '":' not in german]
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
