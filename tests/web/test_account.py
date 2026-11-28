"""Account page and per-user profiles in Chromium against the real management router (PHP 8.6 in Docker, synthetic accounts).

Two local accounts keep their own appearance; mode, accent, density, menu and width apply while they are picked and after a reload,
and the saved look is painted before the application script runs. Screenshots of every tab (light and dark, top and side menu,
accent list open) go to test-lab/freesense20-ui/base/account/. Reuses the harness of test_sign_in.py.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import json
import os
import unittest
from pathlib import Path
from threading import Thread
from http.server import ThreadingHTTPServer

from playwright.sync_api import expect, sync_playwright
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from test_sign_in import ADMIN, PASSWORD, STAGE, Appliance, Harness

SHOTS = Path(__file__).resolve().parents[5] / "test-lab/freesense20-ui/base/account"
SECOND, SECOND_PASSWORD = "olga", "fixture-olga-pass"
TABS = ["Profile", "Appearance", "Preferences", "Security"]


class AccountBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.harness = Harness(STAGE.parent)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Appliance)
        cls.server.harness, cls.server.log = cls.harness, []
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"
        Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.engine = sync_playwright().start()
        channel = os.environ.get("FREESENSE_BROWSER_CHANNEL", "chrome" if os.name == "nt" else None)
        cls.browser = cls.engine.chromium.launch(channel=channel)
        SHOTS.mkdir(parents=True, exist_ok=True)

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.engine.stop()
        cls.server.shutdown()
        cls.harness.close()

    def setUp(self):
        self.harness.ask({"control": "reset"})
        self.harness.ask({"control": "settings", "values": {"threshold": 30, "block": 120, "window": 1800, "pass": []}})
        self.harness.ask({"control": "second-user", "name": SECOND, "password": SECOND_PASSWORD, "descr": "Olga Test"})
        self.context = self.browser.new_context(viewport={"width": 1280, "height": 900}, color_scheme="light")
        self.page = self.context.new_page()
        self.errors = []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.root = self.page.locator("html")
        self.server.log.clear()

    def tearDown(self):
        self.context.close()
        self.assertEqual([], self.errors)

    # ---- helpers ------------------------------------------------------------------------------------------------
    def sign_in(self, user=ADMIN, password=PASSWORD, path="/account/appearance"):
        self.page.goto(self.url + path)
        self.page.locator("#sign-in-user").fill(user)
        self.page.locator("#sign-in-password").fill(password)
        self.page.locator("#sign-in-password").press("Enter")
        expect(self.page.locator("#workspace")).to_be_visible()
        expect(self.page.locator(".account-card")).to_be_visible()

    def sign_out(self):
        self.page.locator("#account-toggle").click()
        self.page.locator("#sign-out").click()
        expect(self.page.locator("#sign-in")).to_be_visible()

    def pick(self, label, value):
        self.page.get_by_role("combobox", name=label, exact=True).select_option(value)

    def accent(self, name):
        self.page.get_by_role("combobox", name="Accent colour", exact=True).click()
        self.page.get_by_role("option", name=name, exact=True).click()

    def save(self):
        with self.page.expect_response(lambda r: r.url.endswith("/api/v1/me/preferences") and r.request.method == "PUT") as response:
            self.page.get_by_role("button", name="Save", exact=True).click()
        self.assertEqual(200, response.value.status)

    def look(self):
        return self.root.evaluate("""r => ({mode: r.dataset.mode ?? null, accent: r.dataset.accent ?? null, density: r.dataset.density ?? null,
            nav: r.dataset.nav ?? null, width: r.dataset.pageWidth ?? null, theme: r.dataset.bsTheme})""")

    # ---- tests --------------------------------------------------------------------------------------------------
    def test_header_card_and_the_four_tabs(self):
        self.sign_in()
        card = self.page.locator(".account-card")
        expect(card).to_contain_text("admin")
        expect(card).to_contain_text("admins")
        expect(card.locator(".account-card-avatar")).to_have_text("SA")
        tabs = self.page.locator("[data-tabs] a")
        self.assertEqual(TABS, tabs.all_text_contents())
        for tab in TABS:
            self.page.get_by_role("link", name=tab, exact=True).click()
            expect(self.page.locator("[data-tabs] a[aria-current=page]")).to_have_text(tab)
            expect(self.page.locator(".account-card")).to_be_visible()

    def test_profile_is_created_on_first_sign_in_and_kept_per_user(self):
        self.assertEqual([], self.harness.ask({"control": "profile-files"})["files"])
        self.sign_in()
        self.assertEqual(1, len(self.harness.ask({"control": "profile-files"})["files"]))
        self.sign_out()
        self.sign_in(SECOND, SECOND_PASSWORD)
        self.assertEqual(2, len(self.harness.ask({"control": "profile-files"})["files"]))

    def test_changes_apply_live_and_after_reload(self):
        self.sign_in()
        self.pick("Mode", "light")
        expect(self.root).to_have_attribute("data-bs-theme", "light")
        self.pick("Mode", "dark")
        expect(self.root).to_have_attribute("data-bs-theme", "dark")
        self.pick("Mode", "auto")
        self.page.emulate_media(color_scheme="light")
        expect(self.root).to_have_attribute("data-bs-theme", "light")
        self.page.emulate_media(color_scheme="dark")
        expect(self.root).to_have_attribute("data-bs-theme", "dark")
        self.pick("Mode", "light")
        self.accent("Teal")
        expect(self.root).to_have_attribute("data-accent", "teal")
        self.pick("Density", "compact")
        self.pick("Page width", "wide")
        self.pick("Menu", "side")
        expect(self.root).to_have_attribute("data-nav", "side")
        expect(self.page.get_by_role("combobox", name="Top menu bar", exact=True)).to_be_hidden()
        # Nothing is saved yet: a reload goes back to the stored profile.
        before = self.look()
        self.assertEqual("teal", before["accent"])
        self.save()
        saved = self.look()
        self.assertEqual({"mode": "light", "accent": "teal", "density": "compact", "nav": "side", "width": "wide", "theme": "light"}, saved)
        self.page.reload()
        expect(self.page.locator(".account-card")).to_be_visible()
        self.assertEqual(saved, self.look())

    def test_unsaved_changes_are_dropped_on_reload(self):
        self.sign_in()
        self.pick("Mode", "light")
        self.pick("Menu", "side")
        self.page.reload()
        expect(self.page.locator(".account-card")).to_be_visible()
        self.assertEqual("top", self.look()["nav"])
        self.assertEqual("dark", self.look()["theme"])

    def test_saved_look_is_painted_before_the_application_script(self):
        self.sign_in()
        self.pick("Mode", "light")
        self.accent("Violet")
        self.pick("Menu", "side")
        self.save()
        # With the application script blocked, only the early script can have set the look.
        self.page.route("**/assets/shell/app.js", lambda route: route.abort())
        self.page.reload()
        self.page.wait_for_load_state("domcontentloaded")
        self.assertEqual({"mode": "light", "accent": "violet", "density": None, "nav": "side", "width": None, "theme": "light"}, self.look())

    def test_two_users_keep_different_settings(self):
        self.sign_in()
        self.pick("Mode", "light")
        self.accent("Teal")
        self.pick("Density", "compact")
        self.pick("Menu", "side")
        self.save()
        self.sign_out()
        # The next user starts from the defaults, not from the previous look.
        self.assertIsNone(self.page.evaluate("sessionStorage.getItem('freesense.appearance')"))
        self.sign_in(SECOND, SECOND_PASSWORD)
        self.assertEqual({"mode": "dark", "accent": "", "density": "comfortable", "nav": "top", "width": "", "theme": "dark"}, self.look())
        self.accent("Amber")
        self.pick("Mode", "auto")
        self.save()
        self.sign_out()
        self.sign_in()
        self.assertEqual({"mode": "light", "accent": "teal", "density": "compact", "nav": "side", "width": "", "theme": "light"}, self.look())
        expect(self.page.get_by_role("combobox", name="Mode", exact=True)).to_have_value("light")
        self.sign_out()
        self.sign_in(SECOND, SECOND_PASSWORD)
        self.assertEqual("amber", self.look()["accent"])
        expect(self.page.get_by_role("combobox", name="Mode", exact=True)).to_have_value("auto")
        expect(self.page.locator(".account-card")).to_contain_text("olga")

    def test_accent_list_marks_the_current_colour(self):
        self.sign_in()
        self.page.get_by_role("combobox", name="Accent colour", exact=True).click()
        options = self.page.locator(".fs-select-popup").get_by_role("option")
        self.assertEqual(["Coral", "Blue", "Teal", "Green", "Violet", "Amber"], options.all_text_contents())
        expect(self.page.get_by_role("option", name="Coral", exact=True)).to_have_attribute("aria-selected", "true")
        expect(self.page.get_by_role("option", name="Coral", exact=True).locator("i")).to_be_visible()
        expect(self.page.get_by_role("option", name="Blue", exact=True).locator("i")).to_be_hidden()
        self.page.keyboard.press("ArrowDown")
        self.page.keyboard.press("Enter")
        expect(self.root).to_have_attribute("data-accent", "blue")
        expect(self.page.get_by_role("listbox")).to_be_hidden()
        self.page.get_by_role("button", name="Cancel", exact=True).click()
        expect(self.root).not_to_have_attribute("data-accent", "blue")

    def test_save_is_sticky_and_amber(self):
        self.sign_in()
        footer = self.page.locator(".account-form footer")
        self.assertEqual("sticky", footer.evaluate("e => getComputedStyle(e).position"))
        button = self.page.locator("[data-save]")
        self.assertEqual("rgb(240, 169, 31)", button.evaluate("e => getComputedStyle(e).backgroundColor"))
        expect(button.locator("i")).to_have_count(1)

    def test_security_tab_sends_the_password_change_to_the_user_manager_command(self):
        # The harness has no FreeBSD account database, so the appliance side stops at applying it; the request is what matters here.
        self.sign_in(path="/account/security")
        form = self.page.get_by_role("form", name="Change password")
        form.get_by_label("Current password").fill(PASSWORD)
        form.get_by_label("New password").fill("another-Long-pass-9")
        form.get_by_label("Confirmation").fill("different-Long-pass-9")
        form.get_by_role("button", name="Save").click()
        expect(form.locator("[data-error-for=confirm]")).to_have_text("The passwords do not match.")
        form.get_by_label("Confirmation").fill("another-Long-pass-9")
        form.get_by_role("button", name="Save").click()
        expect(form.locator("[data-form-error]")).not_to_have_text("")
        puts = [r for r in self.server.log if r["command"] == "changeOwnPassword"]
        self.assertEqual(1, len(puts))
        self.assertEqual({"current", "new", "confirm"}, set(json.loads(puts[0]["body"])))
        expect(self.page.get_by_role("heading", name="API keys")).to_be_visible()

    def test_layout_mode_viewport_matrix(self):
        # Account in both menu layouts, light and dark, desktop and phone width: no sideways page scroll, header card visible.
        for nav in ("top", "side"):
            for mode in ("light", "dark"):
                for width, height, tag in ((1280, 800, "desktop"), (390, 800, "mobile")):
                    self.page.set_viewport_size({"width": width, "height": height})
                    if self.page.locator("#workspace").is_visible():
                        self.page.reload()
                    else:
                        self.sign_in()
                    expect(self.page.locator("#workspace")).to_be_visible()
                    self.page.evaluate("([m, n]) => { document.documentElement.dataset.mode = m; document.documentElement.dataset.nav = n; }", [mode, nav])
                    self.page.wait_for_timeout(150)
                    expect(self.page.locator(".account-card")).to_be_visible()
                    self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), width + 1, (nav, mode, tag))
                    self.page.screenshot(path=SHOTS / f"matrix-{nav}-{mode}-{tag}.png")

    @unittest.skipUnless(os.environ.get("FREESENSE_ACCOUNT_SHOTS") == "1", "set FREESENSE_ACCOUNT_SHOTS=1 for screenshots")
    def test_screenshots(self):
        def with_fonts(route):
            response = route.fetch()
            headers = dict(response.headers)
            headers["content-security-policy"] = headers.get("content-security-policy", "").replace("img-src 'self';", "img-src 'self'; font-src 'self';")
            route.fulfill(response=response, headers=headers)
        self.page.route("**/*", with_fonts)
        self.sign_in()
        for mode in ("light", "dark"):
            for nav in ("top", "side"):
                self.page.get_by_role("link", name="Appearance", exact=True).click()
                self.pick("Mode", mode)
                self.pick("Menu", nav)
                if self.page.get_by_role("button", name="Save", exact=True).is_enabled():
                    self.save()
                for tab in TABS:
                    self.page.get_by_role("link", name=tab, exact=True).click()
                    expect(self.page.locator("[data-tabs] a[aria-current=page]")).to_have_text(tab)
                    self.page.wait_for_timeout(300)
                    self.page.screenshot(path=SHOTS / f"{tab.lower()}-{mode}-{nav}.png")
                    if tab == "Appearance":
                        self.page.get_by_role("combobox", name="Accent colour", exact=True).click()
                        self.page.screenshot(path=SHOTS / f"appearance-accent-open-{mode}-{nav}.png")
                        self.page.keyboard.press("Escape")


if __name__ == "__main__":
    unittest.main()
