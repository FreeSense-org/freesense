"""The WebUI language comes from the server bundle (GET /api/v1/language), not from a script, in Chromium against the real router.

German pages show text of lang/core/de_DE.json, English shows the built-in text, the page language follows `_meta.tag`, and
a plural entry picks its form from `values.count`. Reuses the harness of test_sign_in.py and test_account.py.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import json
import os
import unittest
from http.server import ThreadingHTTPServer
from threading import Thread

from playwright.sync_api import expect, sync_playwright
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from test_sign_in import ADMIN, PASSWORD, STAGE, Appliance, Harness

BUNDLE = STAGE / "src/usr/local/share/FreeSense/lang/core/de_DE.json"


class LanguageBrowserTests(unittest.TestCase):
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
        cls.german = json.loads(BUNDLE.read_text(encoding="utf-8"))

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.engine.stop()
        cls.server.shutdown()
        cls.harness.close()

    def setUp(self):
        self.harness.ask({"control": "reset"})
        self.context = self.browser.new_context(viewport={"width": 1280, "height": 900}, color_scheme="light")
        self.page = self.context.new_page()
        self.errors, self.requests = [], []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.on("request", lambda request: self.requests.append(request.url.removeprefix(self.url)))
        self.server.log.clear()

    def tearDown(self):
        self.context.close()
        self.assertEqual([], self.errors)

    def sign_in(self, path="/account/appearance"):
        self.page.goto(self.url + path)
        self.page.locator("#sign-in-user").fill(ADMIN)
        self.page.locator("#sign-in-password").fill(PASSWORD)
        self.page.locator("#sign-in-password").press("Enter")
        expect(self.page.locator("#workspace")).to_be_visible()
        expect(self.page.locator(".account-card")).to_be_visible()

    def save(self):
        with self.page.expect_response(lambda r: r.url.endswith("/api/v1/me/preferences") and r.request.method == "PUT") as response:
            self.page.get_by_role("button", name="Save", exact=True).click()
        self.assertEqual(200, response.value.status)

    def test_bundle_endpoint_serves_the_session_language(self):
        self.sign_in()
        result = self.page.evaluate("""async () => {
            const language = await import('/assets/shared/language.js');
            await language.setLanguage('de_DE');
            const german = [language.message('Save'), document.documentElement.lang];
            await language.setLanguage('en_US');
            return [german, language.message('Save'), document.documentElement.lang];
        }""")
        self.assertEqual([["Speichern", "de-DE"], "Save", "en-US"], result)
        self.assertEqual(self.german["Save"], "Speichern")

    def test_german_comes_from_the_bundle_and_de_js_is_never_loaded(self):
        self.sign_in()
        self.page.get_by_role("combobox", name="Language", exact=True).select_option("de_DE")
        self.save()
        expect(self.page.locator("html")).to_have_attribute("lang", "de-DE")
        expect(self.page.get_by_role("heading", name="Darstellung", exact=True)).to_be_visible()
        expect(self.page.get_by_role("button", name="Speichern", exact=True)).to_be_visible()
        self.assertIn("/api/v1/language?lang=de_DE", self.requests)
        self.assertEqual([], [url for url in self.requests if "/assets/locales/" in url])
        # The page text is exactly the bundle's text.
        self.assertEqual(self.german["Save"], self.page.get_by_role("button", name="Speichern", exact=True).inner_text().strip())
        # After a reload the saved account language is loaded from the endpoint again.
        self.requests.clear()
        self.page.reload()
        expect(self.page.get_by_role("button", name="Speichern", exact=True)).to_be_visible()
        expect(self.page.locator("html")).to_have_attribute("lang", "de-DE")
        self.assertTrue(any(url.startswith("/api/v1/language") for url in self.requests))
        self.assertEqual([], [url for url in self.requests if "/assets/locales/" in url])
        self.page.get_by_role("combobox", name="Sprache", exact=True).select_option("en_US")
        self.page.get_by_role("button", name="Speichern", exact=True).click()
        expect(self.page.locator("html")).to_have_attribute("lang", "en-US")
        expect(self.page.get_by_role("button", name="Save", exact=True)).to_be_visible()

    def test_plural_entries_follow_the_count(self):
        self.sign_in()
        result = self.page.evaluate("""async () => {
            const language = await import('/assets/shared/language.js');
            language.configureLanguage(async code => ({meta: {tag: code === 'ar_AE' ? 'ar' : 'de-DE'}, messages: {
                '{count} entries': {one: '{count} Eintrag', other: '{count} Einträge'},
                '{count} files': {zero: 'keine Dateien', one: 'eine Datei', two: 'zwei Dateien', few: '{count} Dateien (few)', many: '{count} Dateien (many)', other: '{count} Dateien'},
                'Plain': 'Schlicht'}}));
            await language.setLanguage('de_DE');
            const german = [language.message('{count} entries', {count: 1}), language.message('{count} entries', {count: 0}),
                language.message('{count} entries', {count: 2}), language.message('{count} entries', {count: 1.5}),
                language.message('{count} entries'), language.message('{count} entries', {name: 'x'}), language.message('Plain', {count: 1}),
                language.message('{count} unknown', {count: 3})];
            await language.setLanguage('ar_AE');
            const arabic = [0, 1, 2, 5, 11, 100].map(count => language.message('{count} files', {count}));
            return [german, arabic, document.documentElement.lang];
        }""")
        self.assertEqual(["1 Eintrag", "0 Einträge", "2 Einträge", "1.5 Einträge", "{count} Einträge", "{count} Einträge", "Schlicht", "3 unknown"], result[0])
        self.assertEqual(["keine Dateien", "eine Datei", "zwei Dateien", "5 Dateien (few)", "11 Dateien (many)", "100 Dateien"], result[1])
        self.assertEqual("ar", result[2])

    def test_the_language_pickers_list_the_installed_languages_by_native_name(self):
        self.sign_in()
        labels = self.page.get_by_role("combobox", name="Language", exact=True).locator("option").all_inner_texts()
        labels = [label.strip() for label in labels]
        # Every installed language is listed by its native name; more languages may be installed.
        self.assertEqual(["System default", "English"], labels[:2])
        self.assertIn("Deutsch", labels)
        self.assertEqual(sorted(labels[2:]), labels[2:])
        # A native name stays as it is in every language: German does not rename English.
        self.page.get_by_role("combobox", name="Language", exact=True).select_option("de_DE")
        self.save()
        labels = self.page.get_by_role("combobox", name="Sprache", exact=True).locator("option").all_inner_texts()
        labels = [label.strip() for label in labels]
        self.assertEqual(["Systemvorgabe", "English"], labels[:2])
        self.assertIn("Deutsch", labels)

    def test_a_server_validation_error_is_german_on_a_german_account_without_browser_matching(self):
        self.sign_in()
        self.page.get_by_role("combobox", name="Language", exact=True).select_option("de_DE")
        self.save()
        expect(self.page.get_by_role("button", name="Speichern", exact=True)).to_be_visible()
        # The browser keeps no sentence patterns: serverMessage is message().
        self.assertTrue(self.page.evaluate("() => import('/assets/shared/language.js').then(m => m.serverMessage === m.message)"))

        def invalid(route):
            if route.request.method != "PUT":
                return route.continue_()
            body = json.loads(route.request.post_data)
            body["mode"] = "bogus"
            route.continue_(post_data=json.dumps(body))

        self.page.route("**/api/v1/me/preferences", invalid)
        self.page.get_by_role("combobox", name="Sprache", exact=True).select_option("en_US")
        with self.page.expect_response(lambda r: r.url.endswith("/api/v1/me/preferences") and r.request.method == "PUT") as response:
            self.page.get_by_role("button", name="Speichern", exact=True).click()
        answer = response.value.json()["error"]
        # Codes and field names stay English; the text is German as it leaves the server.
        self.assertEqual((422, "invalid_fields", ["mode"]), (response.value.status, answer["code"], list(answer["fields"])))
        self.assertEqual(self.german["Select a listed value."], answer["fields"]["mode"])
        self.assertEqual(self.german["Check the highlighted fields."], answer["message"])
        # The form shows the server's German summary as it is.
        expect(self.page.get_by_text(self.german["Check the highlighted fields."]).first).to_be_visible()

    def test_the_english_bundle_carries_the_plural_forms_english_needs(self):
        self.sign_in()
        result = self.page.evaluate("""async () => {
            const language = await import('/assets/shared/language.js');
            const text = async code => { await language.setLanguage(code); return [1, 2].map(count => language.message('{count} fields need attention.', {count})); };
            return [await text('en_US'), await text('de_DE')];
        }""")
        self.assertEqual([["1 field needs attention.", "2 fields need attention."], ["1 Feld braucht Aufmerksamkeit.", "2 Felder brauchen Aufmerksamkeit."]], result)

    def test_a_failed_bundle_leaves_english(self):
        self.sign_in()
        result = self.page.evaluate("""async () => {
            const language = await import('/assets/shared/language.js');
            language.configureLanguage(async () => { throw new Error('offline'); });
            const changed = await language.setLanguage('de_DE');
            return [changed, language.message('Save'), document.documentElement.lang];
        }""")
        self.assertEqual([False, "Save", "en-US"], result)


if __name__ == "__main__":
    unittest.main()
