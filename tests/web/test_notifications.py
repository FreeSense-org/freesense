"""System > Advanced > Notifications in Chromium against a fixture appliance (synthetic data, real PHP command descriptors)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)
from ui_helpers import OPEN_PANELS

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

PAGE = "/system/advanced/notifications"
API = "/api/v1" + PAGE
PASSWORD = "S3cret-pass-fixture"
TOKEN = "123456789:FIXTUREkeyONLY"
HOOK = "https://hooks.lab.test/services/T000/fixture-secret"


def fresh_state():
    return {"counter": 1, "values": {
        "cert_enable_notify": True, "revoked_cert_ignore_notify": False, "certexpiredays": 27, "disable_smtp": False,
        "smtpipaddress": "mail.lab.test", "smtpport": 587, "smtptimeout": 20, "smtpsecurity": "starttls", "sslvalidate": True,
        "smtpfromaddress": "", "smtpnotifyemailaddress": "ops@lab.test", "smtpusername": "mailer", "smtpauthmech": "PLAIN",
        "consolebell": True, "disablebeep": False, "enable_telegram": False, "chatid": "", "enable_webhook": False, "webhook_allow_private": False},
        "secrets": {"smtppassword": PASSWORD, "api": "", "webhookurl": ""}, "tests": [], "test_result": {"ok": True, "message": "SMTP testing e-mail successfully sent"}}


class Fixture(AdvancedFixture):
    def read(self, path):
        if path != API:
            return None
        s = self.server.state
        return s["values"] | {"revision": self.revision, "smtppasswordSet": bool(s["secrets"]["smtppassword"]), "apiSet": bool(s["secrets"]["api"]),
                              "webhookurlSet": bool(s["secrets"]["webhookurl"]), "webhookhost": "hooks.lab.test" if s["secrets"]["webhookurl"] else ""}

    def write(self, command, path, body):
        s = self.server.state
        if command.startswith("testNotification"):
            s["tests"].append(command)
            self.reply(200, {"data": s["test_result"] if command == "testNotificationEmail" else
                             {"ok": False, "message": "Telegram answered HTTP 401: Unauthorized. Check the API key."}})
            return
        if body["smtpipaddress"] and not body["disable_smtp"] and not body["smtpnotifyemailaddress"]:
            self.fail(422, "invalid_fields", "Check the notification settings.", {"smtpnotifyemailaddress": "Please enter valid notification E-Mail address."})
            return
        s["values"] = {k: v for k, v in body.items() if k not in {"revision", "smtppassword", "api", "webhookurl"}}
        for name in ("smtppassword", "api", "webhookurl"):
            if name in body:
                s["secrets"][name] = body[name]
        self.ok({"message": "saved"})


class NotificationsBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\System\\NotificationForm"]
    pages = {PAGE}
    commands = {API: "saveNotifications", API + "/test/email": "testNotificationEmail", API + "/test/telegram": "testNotificationTelegram",
                API + "/test/webhook": "testNotificationWebhook"}
    permissions = {"advancedNotifications": True}
    name = "notifications"

    def setUp(self):
        self.server.state = fresh_state()
        super().setUp()
        self.page.add_init_script(OPEN_PANELS)

    def open(self):
        self.sign_in(PAGE)
        expect(self.page.locator("#page-title")).to_have_text("Notifications")

    def test_sections_labels_and_write_only_secrets(self):
        self.open()
        expect(self.page.get_by_text("System / Advanced / Notifications")).to_be_visible()
        expect(self.page.locator("[data-panel-title]")).to_have_text(["General Settings", "E-Mail", "Sounds", "Telegram", "Webhook"])
        for label in ["Enable daily notifications of expired and soon-to-expire certificates", "Ignore notifications for revoked certificates",
                      "Certificate Expiration Threshold", "Disable SMTP Notifications", "E-Mail server", "SMTP Port of E-Mail server",
                      "Connection timeout to E-Mail server", "Secure SMTP Connection", "Validate the SSL/TLS certificate presented by the server",
                      "From e-mail address", "Notification E-Mail address", "Notification E-Mail auth username (optional)",
                      "Notification E-Mail auth mechanism", "Enable the console bell", "Disable the startup/shutdown beep",
                      "Enable Telegram Notifications", "Chat ID", "Enable Webhook Notifications", "Allow private and local network targets"]:
            expect(self.page.get_by_label(label, exact=True)).to_be_visible()
        expect(self.page.get_by_label("E-Mail server", exact=True)).to_have_value("mail.lab.test")
        expect(self.page.get_by_label("Secure SMTP Connection", exact=True)).to_have_value("starttls")
        expect(self.page.get_by_label("SMTP Port of E-Mail server", exact=True)).to_have_value("587")
        expect(self.page.get_by_label("Certificate Expiration Threshold", exact=True)).to_have_value("27")
        expect(self.page.get_by_label("Validate the SSL/TLS certificate presented by the server", exact=True)).to_be_checked()
        expect(self.page.get_by_label("Enable the console bell", exact=True)).to_be_checked()
        # Secrets are never rendered: a saved password only shows as a hint and an unticked Include box.
        expect(self.page.get_by_text("The saved password is never shown.")).to_be_visible()
        include = self.page.get_by_label("Include Notification E-Mail auth password", exact=True)
        expect(include).not_to_be_checked()
        self.assertNotIn(PASSWORD, self.page.content())
        self.assertEqual(self.page.locator("[data-settings-section] input[type=password]").count(), 3)
        expect(self.page.locator("[data-settings-section] input[type=password]").first).to_be_disabled()
        self.shot("form")

    def test_security_choice_follows_the_default_port(self):
        self.open()
        port = self.page.get_by_label("SMTP Port of E-Mail server", exact=True)
        select = self.page.get_by_label("Secure SMTP Connection", exact=True)
        select.select_option("ssl")
        expect(port).to_have_value("465")
        select.select_option("none")
        expect(port).to_have_value("25")
        select.select_option("starttls")
        port.fill("2525")
        select.select_option("ssl")
        expect(port).to_have_value("2525")

    def test_field_errors_from_the_browser_and_from_the_server(self):
        self.open()
        # The shared client checks the address format before anything is sent.
        self.page.get_by_label("Notification E-Mail address", exact=True).fill("not-an-address")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator('[data-error-for="smtpnotifyemailaddress"]')).not_to_be_empty()
        expect(self.page.get_by_label("Notification E-Mail address", exact=True)).to_have_attribute("aria-invalid", "true")
        self.assertEqual(self.server.puts, [])
        # A rule only the server knows is shown next to the same field, and the input is kept.
        self.page.get_by_label("Notification E-Mail address", exact=True).fill("")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator('[data-error-for="smtpnotifyemailaddress"]')).to_have_text("Please enter valid notification E-Mail address.")
        expect(self.page.get_by_label("E-Mail server", exact=True)).to_have_value("mail.lab.test")
        self.assertEqual(len(self.server.puts), 1)
        self.assertEqual(self.server.state["values"]["smtpnotifyemailaddress"], "ops@lab.test")
        self.shot("error")

    def test_save_sends_secrets_only_when_included(self):
        self.open()
        self.page.get_by_label("Certificate Expiration Threshold", exact=True).fill("14")
        self.page.get_by_label("Enable Telegram Notifications", exact=True).check()
        self.page.get_by_label("Chat ID", exact=True).fill("-100123")
        self.page.get_by_label("Include API Key", exact=True).check()
        self.page.get_by_label("API Key", exact=True).fill(TOKEN)
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.get_by_text("Notification settings saved.")).to_be_visible()
        body = self.server.puts[-1]["body"]
        self.assertEqual(self.server.puts[-1]["csrf"], "fixture-form-token")
        self.assertEqual((body["certexpiredays"], body["enable_telegram"], body["chatid"], body["api"]), (14, True, "-100123", TOKEN))
        self.assertNotIn("smtppassword", body)
        self.assertNotIn("webhookurl", body)
        self.assertEqual(self.server.state["secrets"]["smtppassword"], PASSWORD)
        # The page comes back with the new values and still shows no secret.
        expect(self.page.get_by_label("Certificate Expiration Threshold", exact=True)).to_have_value("14")
        expect(self.page.get_by_text("The saved API key is never shown.")).to_be_visible()
        self.assertNotIn(TOKEN, self.page.content())
        self.shot("saved")

    def test_test_buttons_show_a_result_in_place(self):
        self.open()
        self.page.get_by_label("E-Mail server", exact=True).fill("typed.lab.test")
        self.page.get_by_role("button", name="Test SMTP Settings").click()
        expect(self.page.get_by_text("SMTP testing e-mail successfully sent")).to_be_visible()
        # The page was not reloaded: the typed value is still there, and the test sent no settings.
        expect(self.page.get_by_label("E-Mail server", exact=True)).to_have_value("typed.lab.test")
        self.assertEqual(self.server.state["tests"], ["testNotificationEmail"])
        self.assertEqual(self.server.puts[-1]["body"], {})
        expect(self.page.get_by_text("The last SAVED values will be used", exact=False).first).to_be_visible()
        self.page.get_by_role("button", name="Test Telegram Settings").click()
        failure = self.page.get_by_text("Telegram answered HTTP 401: Unauthorized. Check the API key.")
        expect(failure).to_be_visible()
        expect(failure).to_have_attribute("role", "alert")
        self.shot("test-result")

    def test_menu_entry_under_system_advanced(self):
        self.sign_in("/overview")
        self.page.locator('.shell-group > summary[title="System"]').click()
        self.page.get_by_role("link", name="Advanced", exact=True).click()
        expect(self.page.locator("#page-title")).to_have_text("Notifications")
        self.assertEqual(self.page.url, self.url + PAGE)

    def test_credential_without_the_write_grant_gets_no_form(self):
        self.server.writable = False
        self.open()
        expect(self.page.get_by_role("button", name="Save", exact=True)).to_have_count(0)
        expect(self.page.get_by_text("Your key does not allow changing the notification settings.")).to_be_visible()


if __name__ == "__main__":
    unittest.main()
