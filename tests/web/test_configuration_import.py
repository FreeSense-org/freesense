"""Diagnostics > Backup & Restore > Import 1.2 and Firewall > Aliases > URLs in Chromium against a fixture appliance."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import json
import unittest
from pathlib import Path
import tempfile

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

IMPORT = "/diagnostics/backup/import"
API = "/api/v1/diagnostics/backup/import"
URLS = "/firewall/aliases/urls"
LONG = "https://lists.example.org/" + "a" * 200


class Fixture(AdvancedFixture):
    def read(self, path):
        if path == "/api/v1/firewall/aliases/urls":
            return {"revision": self.revision, "aliases": [{"name": "blocklist", "type": "urltable", "urls": [LONG], "days": 3,
                    "entries": 12000, "updated": "2026-11-28 10:00 UTC", "error": ""}]}
        return None

    def do_PUT(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        command = self.headers.get("X-FreeSense-Command")
        self.server.puts.append({"command": command, "body": body})
        if command == "checkConfigurationImport":
            self.reply(200, {"data": {"version": "24.5", "imported": ["system", "interfaces"], "unsupported": ["One setting is not applied."],
                             "required": [], "warnings": ["Reboot."], "notes": [], "blocked": None, "canImport": True, "needsContinue": True,
                             "digest": "a" * 64, "revision": "b" * 64}})
        elif command == "applyConfigurationImport":
            self.reply(200, {"data": {"message": "Imported. Reboot the firewall to put the settings into effect."}})
        else:
            self.fail(400, "command_required", "Unexpected command.")


class ImportBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\Backup\\ImportConfigurationForm", "FreeSense\\Http\\Firewall\\UrlAliasForm"]
    pages = {IMPORT, URLS}
    commands = {}
    permissions = {"configurationImport": True, "aliases": True, "aliasEditor": True}

    def setUp(self):
        self.server.state = {"counter": 1}
        super().setUp()

    def test_import_checks_first_and_needs_an_explicit_continue(self):
        self.sign_in(IMPORT)
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "config.xml"
            file.write_text("<freesense><version>24.5</version></freesense>", encoding="utf-8")
            self.page.get_by_label("FreeSense 1.2 configuration file").set_input_files(str(file))
            self.page.get_by_role("button", name="Check file").click()
            expect(self.page.get_by_text("One setting is not applied.")).to_be_visible()
            self.shot("import-report")
            self.page.get_by_role("button", name="Replace the configuration").click()
            expect(self.page.get_by_text("Confirm that the listed settings may be left out.").first).to_be_visible()
            self.assertEqual([p["command"] for p in self.server.puts], ["checkConfigurationImport"])
            self.page.get_by_label("Continue without the listed settings").check()
            self.page.once("dialog", lambda dialog: dialog.accept())
            self.page.get_by_role("button", name="Replace the configuration").click()
            expect(self.page.get_by_text("Imported. Reboot the firewall")).to_be_visible()
        sent = self.server.puts[-1]
        self.assertEqual(sent["command"], "applyConfigurationImport")
        for part in ("a" * 64, "<version>24.5</version>", 'name="without_unsupported"\r\n\r\ntrue'):
            self.assertIn(part, sent["body"])

    def test_report_lines_are_shown_as_the_server_sends_them(self):
        # The server translates its report lines (ServerMessageTranslationTest.php runs the sample lines of
        # fixtures/import-german-lines.json against de_DE.json); the browser keeps no sentence patterns.
        lines = json.loads((Path(__file__).parents[1] / "fixtures/import-german-lines.json").read_text(encoding="utf-8"))
        self.sign_in(IMPORT)
        shown = self.page.evaluate("""async lines => {
            const language = await import('/assets/shared/language.js');
            await language.setLanguage('de_DE');
            const result = [language.serverMessage === language.message, ...lines.map(([line]) => language.serverMessage(line))];
            await language.setLanguage('en_US');
            return result;
        }""", lines)
        self.assertEqual(shown, [True, *[english for english, _ in lines]])

    def test_url_aliases_list_and_editor_fit_the_page(self):
        for width in (1280, 360):
            self.page.close()
            self.page = self.browser.new_page(viewport={"width": width, "height": 800})
            self.page.set_default_timeout(6000)
            self.sign_in(URLS)
            expect(self.page.get_by_role("cell", name="blocklist")).to_be_visible()
            self.shot(f"urls-{width}")
            self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), width)
        self.page.get_by_label("Saved alias").select_option("blocklist")
        expect(self.page.get_by_role("button", name="Update now")).to_be_visible()


if __name__ == "__main__":
    unittest.main()
