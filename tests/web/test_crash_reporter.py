"""Diagnostics > Crash Reporter in Chromium against a fixture appliance (synthetic data, real PHP command descriptors)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import base64
import hashlib
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

PAGE = "/diagnostics/crash-reporter"
API = "/api/v1" + PAGE
PHP_ID = "0" * 31 + "1"
LIMIT = 450000
EMPTY = "No crash data. The firewall has not recorded any PHP errors or kernel crash dumps."


def ident(name):
    return hashlib.sha256(name.encode()).hexdigest()[:32]


def fresh_state():
    files = {
        "PHP_errors.log": {"id": PHP_ID, "type": "php", "size": 23, "mtime": 1790000000, "data": b"PHP Warning: synthetic\n"},
        "core.txt.0": {"id": ident("core.txt.0"), "type": "crash", "size": 24, "mtime": 1790000100, "data": b"synthetic crash summary\n"},
        "vmcore.0": {"id": ident("vmcore.0"), "type": "crash", "size": LIMIT + 1, "mtime": 1790000200, "data": b""},
    }
    return {"counter": 1, "files": files}


class Fixture(AdvancedFixture):
    def read(self, path):
        s = self.server.state
        if path == API:
            rows = [{"id": f["id"], "type": f["type"], "name": name, "size": f["size"], "mtime": f["mtime"], "readable": f["size"] <= LIMIT}
                    for name, f in s["files"].items()]
            return {"files": rows, "revision": self.revision, "maxDownloadBytes": LIMIT}
        if path.startswith(API + "/file/"):
            wanted = path.rsplit("/", 1)[1]
            for name, f in s["files"].items():
                if f["id"] == wanted:
                    return {"name": name, "size": f["size"], "mtime": f["mtime"], "contentBase64": base64.b64encode(f["data"]).decode()}
        return None

    def write(self, command, path, body):
        s = self.server.state
        if command == "deleteCrashData":
            count = len(s["files"])
            s["files"].clear()
            self.ok({"deleted": count})
            return
        name = next((n for n, f in s["files"].items() if f["id"] == body["id"]), None)
        if name is None:
            self.fail(422, "invalid_fields", "That file cannot be deleted.", {"id": "That file no longer exists. Refresh the list."})
            return
        del s["files"][name]
        self.ok({"deleted": 1})


class CrashReporterBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\System\\CrashReporterForm"]
    pages = {PAGE}
    commands = {API + "/delete": "deleteCrashData", API + "/delete-file": "deleteCrashFile"}
    permissions = {"crashReporter": True}
    name = "crash-reporter"

    def setUp(self):
        self.server.state = fresh_state()
        super().setUp()
        self.page.on("dialog", lambda dialog: dialog.accept())

    def open(self):
        self.sign_in(PAGE)
        expect(self.page.get_by_role("heading", name="Crash Reporter", exact=True)).to_be_visible()

    def test_lists_the_local_files_and_flags_a_huge_one(self):
        self.open()
        # The shell header owns the one breadcrumb; the page no longer repeats it.
        expect(self.page.locator("#page-crumb")).to_contain_text("Crash Reporter")
        expect(self.page.get_by_role("columnheader")).to_have_text(["Type", "File", "Size", "Modified", "Actions"])
        rows = self.page.locator("tbody tr")
        expect(rows).to_have_count(3)
        expect(rows.nth(0)).to_contain_text("PHP errors")
        expect(rows.nth(0)).to_contain_text("PHP_errors.log")
        expect(rows.nth(1)).to_contain_text("Crash dump")
        expect(rows.nth(2)).to_contain_text("Too large to download here")
        expect(self.page.get_by_role("button", name="Download vmcore.0", exact=True)).to_have_count(0)
        expect(self.page.get_by_text("Inspect the contents to ensure this information is acceptable to disclose")).to_be_visible()
        expect(self.page.get_by_text("synthetic crash summary")).to_have_count(0)
        self.shot("list")

    def test_download_saves_the_bytes(self):
        self.open()
        with self.page.expect_download() as info:
            self.page.get_by_role("button", name="Download core.txt.0", exact=True).click()
        download = info.value
        self.assertEqual(download.suggested_filename, "core.txt.0")
        with open(download.path(), "rb") as saved:
            self.assertEqual(saved.read(), b"synthetic crash summary\n")

    def test_delete_one_and_delete_all(self):
        self.open()
        self.page.get_by_role("button", name="Delete core.txt.0", exact=True).click()
        expect(self.page.locator("#feedback")).to_have_text("Crash data deleted.")
        self.assertNotIn("core.txt.0", self.server.state["files"])
        put = self.server.puts[-1]
        self.assertEqual((put["command"], put["body"]["id"], put["csrf"]), ("deleteCrashFile", ident("core.txt.0"), "fixture-form-token"))
        expect(self.page.locator("tbody tr")).to_have_count(2)
        self.page.get_by_role("button", name="Delete crash data", exact=True).click()
        expect(self.page.get_by_text(EMPTY)).to_be_visible()
        self.assertEqual(self.server.puts[-1]["command"], "deleteCrashData")
        self.assertEqual(self.server.state["files"], {})
        self.shot("empty")

    def test_empty_state(self):
        self.server.state["files"].clear()
        self.open()
        expect(self.page.get_by_text(EMPTY)).to_be_visible()
        expect(self.page.locator("table")).to_have_count(0)

    def test_read_only_credential_lists_without_delete(self):
        self.server.writable = False
        self.open()
        expect(self.page.locator("tbody tr")).to_have_count(3)
        expect(self.page.get_by_role("button", name="Delete crash data", exact=True)).to_have_count(0)
        expect(self.page.get_by_role("button", name="Delete core.txt.0", exact=True)).to_have_count(0)
        expect(self.page.get_by_role("button", name="Download core.txt.0", exact=True)).to_be_visible()

    def test_no_menu_entry_but_direct_link(self):
        # The pinned 1.2 menu has no Crash Reporter entry; the page stays reachable by its path.
        self.sign_in("/overview")
        # With no ported page left to show, the Diagnostics group is absent: the entry is missing everywhere in the menu.
        expect(self.page.get_by_role("link", name="Crash Reporter", exact=True)).to_have_count(0)
        self.page.goto(self.url + PAGE)
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        expect(self.page.get_by_role("heading", name="Crash Reporter", exact=True)).to_be_visible()


if __name__ == "__main__":
    unittest.main()
