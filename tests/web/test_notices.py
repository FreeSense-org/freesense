"""The notice centre (bell) in Chromium against a fixture appliance (synthetic data, shell and assets from the staged tree).

Set FREESENSE_NOTICE_SHOTS=1 to also write screenshots (empty and three severities, dark and light, top and side layout) to
test-lab/freesense20-ui/base/notices/.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import os
import time
import unittest
from pathlib import Path

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import AdvancedBrowserCase
from test_notifications import Fixture as NotificationsFixture, fresh_state

PAGE = "/system/advanced/notifications"
SHOTS = Path(__file__).resolve().parents[5] / "test-lab/freesense20-ui/base/notices"
NOW = int(time.time())


def notice(index, severity, subject, body="", source="gateway", url="", count=1, read=False, age=60):
    return {"id": f"{NOW - age:010d}{index:012x}", "severity": severity, "source": source, "subject": subject, "body": body, "url": url,
            "created": NOW - age, "updated": NOW - age, "count": count, "read": read}


def counts(items):
    unread = [n for n in items if not n["read"]]
    rank = {"info": 0, "warning": 1, "error": 2, "critical": 3}
    highest = max((n["severity"] for n in unread), key=rank.get, default=None)
    return {"unread": len(unread), "total": len(items), "highest": highest}


class Fixture(NotificationsFixture):
    def read(self, path):
        items = sorted(self.server.notices, key=lambda n: (n["updated"], n["id"]), reverse=True)
        if path == "/api/v1/notices":
            return {"items": items, "unread": counts(items)["unread"], "total": len(items)}
        if path == "/api/v1/notices/count":
            return counts(items)
        return super().read(path)

    def write(self, command, path, body):
        if command in {"markNoticesRead", "dismissNotice", "clearNotices"}:
            known = {n["id"] for n in self.server.notices}
            if "id" in body and body["id"] not in known:
                self.fail(404, "not_found", "That notification is no longer in the list.")
                return
            if command == "markNoticesRead":
                for n in self.server.notices:
                    if "id" not in body or n["id"] == body["id"]:
                        n["read"] = True
            elif command == "dismissNotice":
                self.server.notices = [n for n in self.server.notices if n["id"] != body["id"]]
            else:
                self.server.notices = []
            self.reply(200, {"data": {"changed": 1} | counts(self.server.notices)})
            return
        super().write(command, path, body)


class NoticeBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = []
    pages = {PAGE}
    commands = {"/api/v1/notices/read": "markNoticesRead", "/api/v1/notices/dismiss": "dismissNotice", "/api/v1/notices/clear": "clearNotices"}
    permissions = {"notices": True, "noticesEditor": True, "advancedNotifications": True, "advancedNetwork": False}
    name = "notices"

    def setUp(self):
        self.server.state = fresh_state()
        self.server.notices = []
        super().setUp()

    def open(self, items=()):
        self.server.notices = list(items)
        self.sign_in(PAGE)
        expect(self.page.locator("#page-title")).to_have_text("Notifications")
        expect(self.page.locator("#notices-link")).to_be_visible()

    def three(self):
        return [notice(1, "info", "Gateway WAN_DHCP is up again", source="gateway", url="/status/gateways", age=3000),
                notice(2, "warning", "Certificate expires soon", "The certificate \"web\" expires in 12 day(s).", source="certificates", age=600),
                notice(3, "error", "Configuration restored", "Sections: Interfaces.", source="config", url="/diagnostics/configuration-history", count=3, age=30)]

    def test_empty_state_and_dropdown_behaviour(self):
        self.open()
        bell, panel = self.page.locator("#notices-link"), self.page.locator("#notice-panel")
        expect(bell).to_have_class("mast-bell is-clear")
        expect(bell.locator(".bell-badge")).to_be_hidden()
        expect(panel).to_be_hidden()
        self.assertEqual(self.page.evaluate("document.querySelector('#notices-link').tagName"), "BUTTON")
        bell.click()
        expect(panel).to_be_visible()
        expect(bell).to_have_attribute("aria-expanded", "true")
        expect(panel.get_by_role("heading", name="Notifications")).to_be_visible()
        expect(panel.get_by_text("No notifications. Everything is quiet.")).to_be_visible()
        expect(panel.get_by_role("button", name="Mark all as read")).to_have_count(0)
        expect(panel.get_by_role("link", name="Notification settings")).to_have_attribute("href", PAGE)
        # The card is anchored under the bell and not a navigation.
        self.assertEqual(self.page.url, self.url + PAGE)
        box, anchor = panel.bounding_box(), bell.bounding_box()
        self.assertGreaterEqual(box["y"], anchor["y"] + anchor["height"] - 1)
        self.assertLessEqual(box["x"] + box["width"], self.page.viewport_size["width"])
        # Escape closes and returns the focus; so does a click outside; the bell toggles.
        self.page.keyboard.press("Escape")
        expect(panel).to_be_hidden()
        self.assertEqual(self.page.evaluate("document.activeElement.id"), "notices-link")
        bell.click()
        expect(panel).to_be_visible()
        self.page.locator("#page-title").click()
        expect(panel).to_be_hidden()
        bell.click()
        bell.click()
        expect(panel).to_be_hidden()
        self.assertEqual(self.server.puts, [])

    def test_focus_moves_into_the_card_and_stays_there(self):
        self.open(self.three())
        self.page.locator("#notices-link").click()
        panel = self.page.locator("#notice-panel")
        expect(panel.locator(".notice-item")).to_have_count(3)
        self.assertTrue(self.page.evaluate("document.querySelector('#notice-panel').contains(document.activeElement)"))
        for _ in range(30):
            self.page.keyboard.press("Tab")
            self.assertTrue(self.page.evaluate("document.querySelector('#notice-panel').contains(document.activeElement)"), "Tab left the card")
        self.page.keyboard.press("ArrowDown")
        self.assertTrue(self.page.evaluate("document.querySelector('#notice-panel').contains(document.activeElement)"))
        self.page.keyboard.press("Escape")
        self.assertEqual(self.page.evaluate("document.activeElement.id"), "notices-link")

    def test_three_severities_badge_rows_and_dismiss(self):
        self.open(self.three())
        bell, panel = self.page.locator("#notices-link"), self.page.locator("#notice-panel")
        badge = bell.locator(".bell-badge")
        expect(badge).to_have_text("3")
        expect(badge).to_have_attribute("data-severity", "error")
        expect(bell).not_to_have_class("mast-bell is-clear")
        self.assertIn("3 unread notifications", bell.get_attribute("aria-label"))
        self.assertIn("3 unread notifications", self.page.locator("#notice-live").text_content())
        bell.click()
        rows = panel.locator(".notice-item")
        expect(rows).to_have_count(3)
        # Newest first, severity icon plus a text label, category, relative time, count and a link to the source page.
        expect(rows.nth(0).locator(".notice-title")).to_contain_text("Configuration restored")
        expect(rows.nth(0).locator(".notice-title .visually-hidden")).to_have_text("Error: ")
        expect(rows.nth(0).locator(".notice-count")).to_contain_text("×3")
        expect(rows.nth(0).locator(".notice-meta")).to_contain_text("Configuration")
        expect(rows.nth(0).locator("time")).to_have_text("now")
        expect(rows.nth(0).get_by_role("link")).to_have_attribute("href", "/diagnostics/configuration-history")
        expect(rows.nth(1).locator(".notice-title .visually-hidden")).to_have_text("Warning: ")
        expect(rows.nth(1).get_by_role("link")).to_have_count(0)
        expect(rows.nth(2).locator(".notice-title .visually-hidden")).to_have_text("Info: ")
        expect(rows.nth(2).locator("time")).to_contain_text("minutes")
        self.assertEqual([self.page.evaluate("(e) => e.dataset.severity", rows.nth(i).element_handle()) for i in range(3)], ["error", "warning", "info"])
        # Details expand and show the body as text.
        details = rows.nth(1).locator("details")
        expect(details.locator("pre")).to_be_hidden()
        details.locator("summary").click()
        expect(details.locator("pre")).to_contain_text('The certificate "web" expires in 12 day(s).')
        # Mark all as read keeps the notices and removes the badge.
        panel.get_by_role("button", name="Mark all as read").click()
        expect(badge).to_be_hidden()
        expect(rows).to_have_count(3)
        expect(panel.get_by_role("button", name="Mark all as read")).to_be_disabled()
        self.assertEqual(self.server.puts[-1]["command"], "markNoticesRead")
        self.assertEqual(self.server.puts[-1]["csrf"], "fixture-form-token")
        self.assertEqual(self.server.puts[-1]["path"], "/api/v1/notices/read")
        # Dismiss one: the row goes, the others stay, the request names the id.
        panel.get_by_role("button", name="Dismiss: Certificate expires soon").click()
        expect(rows).to_have_count(2)
        expect(panel.get_by_text("Certificate expires soon")).to_have_count(0)
        self.assertEqual(self.server.puts[-1]["command"], "dismissNotice")
        self.assertEqual(self.server.puts[-1]["body"], {"id": self.three()[1]["id"]})
        # Dismiss all (clear): empty state, green bell, nothing left on the appliance.
        panel.get_by_role("button", name="Dismiss all").click()
        expect(panel.get_by_text("No notifications. Everything is quiet.")).to_be_visible()
        expect(bell).to_have_class("mast-bell is-clear")
        self.assertEqual(self.server.puts[-1]["command"], "clearNotices")
        self.assertEqual(self.server.notices, [])

    def test_a_vanished_notice_is_not_an_error(self):
        self.open(self.three())
        self.page.locator("#notices-link").click()
        panel = self.page.locator("#notice-panel")
        expect(panel.locator(".notice-item")).to_have_count(3)
        self.server.notices = [n for n in self.server.notices if n["severity"] != "warning"]
        panel.get_by_role("button", name="Dismiss: Certificate expires soon").click()
        expect(panel.locator(".notice-item")).to_have_count(2)
        expect(panel.locator(".notice-error")).to_be_hidden()

    def test_notice_text_is_never_parsed_as_html(self):
        evil = notice(9, "error", "<img src=x onerror=\"window.__xss=1\">", "<script>window.__xss=2</script><b>bold</b>")
        self.open([evil])
        self.page.locator("#notices-link").click()
        panel = self.page.locator("#notice-panel")
        expect(panel.locator(".notice-title")).to_contain_text("<img src=x onerror=")
        panel.locator("summary").click()
        expect(panel.locator("pre")).to_contain_text("<script>window.__xss=2</script><b>bold</b>")
        self.assertEqual(panel.locator("img, script, b").count(), 0)
        self.assertIsNone(self.page.evaluate("window.__xss ?? null"))

    def test_a_hostile_link_is_not_made_a_link(self):
        bad = notice(8, "warning", "Odd link", url="javascript:alert(1)")
        self.open([bad])
        self.page.locator("#notices-link").click()
        expect(self.page.locator("#notice-panel").get_by_role("link", name="Odd link")).to_have_count(0)

    def test_the_badge_follows_polling(self):
        self.page.clock.install()
        self.open()
        bell = self.page.locator("#notices-link")
        badge = bell.locator(".bell-badge")
        expect(badge).to_be_hidden()
        self.server.notices = [notice(5, "warning", "Gateway WAN is down", age=5)]
        self.page.clock.run_for(31_000)
        expect(badge).to_have_text("1")
        expect(badge).to_have_attribute("data-severity", "warning")
        expect(bell).not_to_have_class("mast-bell is-clear")
        self.assertIn("1 unread notifications", self.page.locator("#notice-live").text_content())
        self.assertIn("/api/v1/notices/count", self.server.reads)
        # An open card refreshes faster and lists the new notice without a click.
        bell.click()
        expect(self.page.locator("#notice-panel .notice-item")).to_have_count(1)
        self.server.notices.append(notice(6, "error", "Another one", age=1))
        self.page.clock.run_for(11_000)
        expect(self.page.locator("#notice-panel .notice-item")).to_have_count(2)
        expect(badge).to_have_text("2")
        expect(badge).to_have_attribute("data-severity", "error")

    def test_sign_out_stops_polling_and_hides_the_bell(self):
        self.page.clock.install()
        self.open(self.three())
        self.page.locator("#notices-link").click()
        self.page.get_by_role("button", name="Sign out", exact=True).click()
        expect(self.page.locator("#notices-link")).to_be_hidden()
        expect(self.page.locator("#notice-panel")).to_be_hidden()
        self.assertEqual(self.page.locator("#notice-panel").inner_html(), "")
        before = len(self.server.reads)
        self.page.clock.run_for(120_000)
        self.page.wait_for_timeout(200)
        self.assertEqual([p for p in self.server.reads[before:] if p.startswith("/api/v1/notices")], [])

    def test_german_labels(self):
        self.open()
        self.page.evaluate("import('/assets/shared/language.js').then(m => m.setLanguage('de_DE'))")
        self.page.locator("#notices-link").click()
        panel = self.page.locator("#notice-panel")
        expect(panel.get_by_text("Keine Meldungen. Alles ruhig.")).to_be_visible()
        expect(panel.get_by_role("heading", name="Benachrichtigungen")).to_be_visible()
        expect(panel.get_by_role("link", name="Benachrichtigungseinstellungen")).to_be_visible()
        self.page.keyboard.press("Escape")
        self.server.notices = self.three()
        self.page.locator("#notices-link").click()
        expect(panel.get_by_role("button", name="Alle als gelesen markieren")).to_be_visible()
        expect(panel.get_by_role("button", name="Alle verwerfen")).to_be_visible()
        expect(panel.get_by_role("button", name="Verwerfen: Certificate expires soon")).to_be_visible()
        expect(panel.locator(".notice-title .visually-hidden").first).to_have_text("Fehler: ")
        expect(panel.locator("summary").first).to_have_text("Details")
        self.assertIn("ungelesene Meldungen", self.page.locator("#notices-link").get_attribute("aria-label"))

    def test_a_viewer_cannot_change_notices(self):
        self.server.permissions = {"notices": True, "advancedNotifications": True}
        try:
            self.open(self.three())
            self.page.locator("#notices-link").click()
            panel = self.page.locator("#notice-panel")
            expect(panel.locator(".notice-item")).to_have_count(3)
            expect(panel.get_by_role("button", name="Mark all as read")).to_have_count(0)
            expect(panel.get_by_role("button", name="Dismiss all")).to_have_count(0)
            expect(panel.locator(".notice-dismiss")).to_have_count(0)
            expect(panel.get_by_role("link", name="Notification settings")).to_have_count(1)
        finally:
            self.server.permissions = type(self).permissions

    def test_no_bell_without_the_privilege(self):
        self.server.permissions = {"advancedNotifications": True}
        try:
            self.sign_in(PAGE)
            expect(self.page.locator("#page-title")).to_have_text("Notifications")
            expect(self.page.locator("#notices-link")).to_be_hidden()
            self.assertEqual([p for p in self.server.reads if p.startswith("/api/v1/notices")], [])
        finally:
            self.server.permissions = type(self).permissions

    def test_no_horizontal_overflow_on_a_phone(self):
        self.open(self.three())
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.page.locator("#notices-link").click()
        expect(self.page.locator("#notice-panel .notice-item")).to_have_count(3)
        self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth"), 0)
        box = self.page.locator("#notice-panel").bounding_box()
        self.assertGreaterEqual(box["x"], 0)
        self.assertLessEqual(box["x"] + box["width"], 390)

    def test_screenshots(self):
        if os.environ.get("FREESENSE_NOTICE_SHOTS") != "1":
            self.skipTest("set FREESENSE_NOTICE_SHOTS=1 to write screenshots")
        SHOTS.mkdir(parents=True, exist_ok=True)
        self.page.set_viewport_size({"width": 1280, "height": 760})
        self.open()
        for label, items in (("empty", []), ("three", self.three())):
            self.server.notices = items
            for mode in ("dark", "light"):
                for nav in ("top", "side"):
                    self.page.evaluate("([m, n]) => { document.documentElement.dataset.mode = m; document.documentElement.dataset.nav = n; }", [mode, nav])
                    self.page.locator("#notices-link").click()
                    expect(self.page.locator("#notice-panel")).to_be_visible()
                    if items:
                        expect(self.page.locator("#notice-panel .notice-item")).to_have_count(3)
                        self.page.locator("#notice-panel summary").nth(1).click()
                    else:
                        expect(self.page.locator("#notice-panel .notice-empty")).to_be_visible()
                    self.page.wait_for_timeout(250)
                    self.page.screenshot(path=SHOTS / f"{label}-{mode}-{nav}.png")
                    self.page.keyboard.press("Escape")
        # The closed bell with its badge, both layouts.
        self.page.evaluate("() => { document.documentElement.dataset.mode = 'dark'; document.documentElement.dataset.nav = 'top'; }")
        self.page.wait_for_timeout(250)
        self.page.screenshot(path=SHOTS / "bell-badge-dark-top.png", clip={"x": 880, "y": 0, "width": 400, "height": 70})


if __name__ == "__main__":
    unittest.main()
