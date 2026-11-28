"""System > Package Manager in Chromium against a fixture appliance (synthetic data, real PHP command descriptors)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import re
import unittest
from urllib.parse import parse_qs, urlparse

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)
from ui_helpers import pick, sends

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture

BASE = "/system/packages"
API = "/api/v1" + BASE
PAGES = {BASE, BASE + "/available", BASE + "/repositories", BASE + "/install"}
NAME = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")
LOG = ["Updating FreeSense repository catalogue...\n", "Installing tool-3.0...\n", "Extracting tool-3.0: 100%\n"]
FINGERPRINT = "ab" * 32


def fresh_state():
    installed = [
        {"name": "FreeSense-pkg-Avahi", "version": "1.0", "repository": "FreeSense-packages", "comment": "mDNS responder", "status": "update", "available": "1.1", "kind": "optional"},
        {"name": "FreeSense-pkg-WireGuard", "version": "2.0_1", "repository": "FreeSense-packages", "comment": "WireGuard tunnels", "status": "current", "available": None, "kind": "optional"},
        {"name": "FreeSense-system", "version": "2.0.0", "repository": "FreeSense", "comment": "The FreeSense system", "status": "current", "available": None, "kind": "system"},
        {"name": "hello", "version": "1.0", "repository": "acme", "comment": "Say hello", "status": "not_in_repository", "available": None, "kind": "custom"},
    ]
    catalogue = [("FreeSense-pkg-Avahi", "1.1", "FreeSense-packages", "mDNS responder"), ("FreeSense-pkg-WireGuard", "2.0_1", "FreeSense-packages", "WireGuard tunnels"),
                 ("hello", "1.0", "acme", "Say hello"), ("tool", "3.0", "acme", "A tool")]
    catalogue += [(f"pkg{n:03d}", "1", "FreeSense-packages", f"Package number {n}") for n in range(1, 121)]
    return {"counter": 1, "unavailable": False, "installed": installed, "catalogue": catalogue, "freebsd": False,
            "system": [{"name": "FreeSense", "descr": "FreeSense system", "url": "https://pkg.freesense.org/2.0/base", "signed": True, "priority": 100, "enabled": True},
                       {"name": "FreeSense-packages", "descr": "FreeSense optional packages", "url": "https://pkg.freesense.org/2.0/packages", "signed": True, "priority": 50, "enabled": True}],
            "custom": [{"id": "0123456789ab", "name": "acme", "descr": "Acme tools", "url": "https://pkg.example.org/acme", "signatureType": "fingerprints", "fingerprint": FINGERPRINT, "enabled": True},
                       {"id": "ba9876543210", "name": "beta", "descr": "", "url": "https://pkg.example.org/beta", "signatureType": "none", "fingerprint": None, "enabled": False}],
            "job": {"state": "idle", "job": None, "exitCode": None, "gets": 0}}


class Fixture(AdvancedFixture):
    def rows(self):
        s = self.server.state
        result = []
        for row in s["installed"]:
            managed = row["kind"] != "system"
            result.append(row | {"canReinstall": managed and row["status"] != "not_in_repository", "canUpgrade": managed and row["status"] == "update", "canRemove": managed,
                                 "manage": "/packages/avahi" if row["name"] == "FreeSense-pkg-Avahi" else None})
        return result

    def sources(self):
        s = self.server.state
        return [r["name"] for r in s["system"]] + [r["name"] for r in s["custom"] if r["enabled"]] + (["FreeBSD-ports"] if s["freebsd"] else [])

    def status(self):
        job = self.server.state["job"]
        return {"state": job["state"], "job": job["job"], "exitCode": job["exitCode"]}

    def read(self, path):
        s = self.server.state
        url = urlparse(path)
        query = {key: values[0] for key, values in parse_qs(url.query).items()}
        if url.path == API:
            if s["unavailable"]:
                return {"available": False, "rows": [], "job": self.status()}
            if "info" in query:
                return {"name": query["info"], "text": f"Name           : {query['info']}\nDescription    : full text"}
            return {"available": True, "rows": self.rows(), "job": self.status()}
        if url.path == API + "/available":
            if "info" in query:
                return {"name": query["info"], "text": f"Name: {query['info']}\nComment: from {query.get('repository')}"}
            installed = {r["name"]: r for r in s["installed"]}
            rows = []
            for name, version, repository, comment in s["catalogue"]:
                if repository not in self.sources() or query.get("repository", repository) != repository:
                    continue
                have = installed.get(name)
                state = "available" if have is None else "update" if have["status"] == "update" else "installed"
                rows.append({"name": name, "version": version, "repository": repository, "comment": comment, "state": state, "installedVersion": have["version"] if have else None})
            counts = {"all": len(rows), "installed": sum(r["state"] != "available" for r in rows), "updates": sum(r["state"] == "update" for r in rows)}
            term = query.get("q", "").lower()
            rows = [r for r in rows if (not query.get("state") or r["state"] == query["state"]) and (not term or term in (r["name"] + " " + r["comment"]).lower())]
            pages = max(1, -(-len(rows) // 50))
            page = min(int(query.get("page", 1)), pages)
            return {"available": True, "repositories": self.sources(), "rows": rows[(page - 1) * 50:page * 50], "total": len(rows), "page": page, "pages": pages, "counts": counts, "job": self.status()}
        if url.path == API + "/repositories":
            priorities = {r["name"]: 5 - i for i, r in enumerate(s["custom"])}
            return {"revision": self.revision, "system": s["system"], "custom": [r | {"priority": priorities[r["name"]]} for r in s["custom"]],
                    "freebsd": {"name": "FreeBSD-ports", "enabled": s["freebsd"], "priority": 0}, "max": 5, "job": self.status()}
        if url.path == API + "/install":
            return self.install(query)
        return None

    def install(self, query):
        s = self.server.state
        job = s["job"]
        review = None
        if job["state"] == "running":
            job["gets"] += 1
        visible = "".join(LOG[:min(job["gets"] + 1, 3)]) if job["state"] != "idle" else ""
        if job["state"] == "running" and job["gets"] >= 2:
            job["state"], job["exitCode"] = "succeeded", 0
        offset = int(query.get("offset", 0))
        log = {"text": visible[offset:], "offset": len(visible), "size": len(visible)}
        if "operation" in query and job["state"] != "running":
            name, operation = query.get("name", ""), query["operation"]
            if name == "FreeSense-system":
                review = {"operation": operation, "name": name, "repository": "FreeSense", "plan": {"new": [], "changed": [], "removed": ["FreeSense-system"]},
                          "reasons": ["FreeSense-system is part of the FreeSense system and cannot be removed."], "ok": False}
            else:
                plan = {"new": [{"name": name, "version": "3.0", "repository": query.get("repository", "")}], "changed": [], "removed": []} if operation == "install" else \
                    {"new": [], "changed": [{"name": name, "detail": "1.0 -> 1.1", "repository": query.get("repository", "")}], "removed": []} if operation != "remove" else \
                    {"new": [], "changed": [], "removed": [name]}
                review = {"operation": operation, "name": name, "repository": query.get("repository", ""), "plan": plan, "reasons": [], "ok": True}
        return {"status": self.status(), "log": log, "review": review}

    def write(self, command, path, body):
        s = self.server.state
        if command == "startPackageOperation":
            s["job"] = {"state": "running", "job": {"id": "0123456789ab", "operation": body["operation"], "package": body["name"], "repository": body["repository"]}, "exitCode": None, "gets": 0}
            self.ok({"message": "The package operation started.", "job": "0123456789ab"})
        elif command == "refreshPackageRepository":
            s["job"] = {"state": "running", "job": {"id": "0123456789ab", "operation": "refresh", "package": "", "repository": body["repository"]}, "exitCode": None, "gets": 0}
            self.ok({"message": "The package list is being fetched.", "job": "0123456789ab"})
        elif command == "savePackageRepository":
            if not NAME.match(body["name"]) or body["name"].startswith(("freesense", "freebsd")):
                self.fail(422, "invalid_fields", "Check the highlighted fields.", {"name": "The name must be 2-32 lowercase letters, digits, \"-\" or \"_\"."})
                return
            if not body["url"].startswith("https://"):
                self.fail(422, "invalid_fields", "Check the highlighted fields.", {"url": "The URL must be an https:// address."})
                return
            entry = {"id": body["id"] or "aaaaaaaaaaaa", "name": body["name"], "descr": body.get("descr", ""), "url": body["url"], "signatureType": body["signature_type"],
                     "fingerprint": body["key"] if body["signature_type"] == "fingerprints" and body.get("key") else None, "enabled": body.get("enable", False)}
            if body["id"]:
                s["custom"] = [entry if r["id"] == body["id"] else r for r in s["custom"]]
            else:
                s["custom"].append(entry)
            self.ok({"message": f"{body['name']} saved."})
        elif command == "deletePackageRepository":
            s["custom"] = [r for r in s["custom"] if r["id"] != body["id"]]
            self.ok({"message": "Repository deleted."})
        elif command == "togglePackageRepository":
            for r in s["custom"]:
                if r["id"] == body["id"]:
                    r["enabled"] = not r["enabled"]
            self.ok({"message": "Repository changed."})
        elif command == "movePackageRepository":
            items = s["custom"]
            i = next(n for n, r in enumerate(items) if r["id"] == body["id"])
            j = i - 1 if body["direction"] == "up" else i + 1
            items[i], items[j] = items[j], items[i]
            self.ok({"message": "The repository order changed."})
        elif command == "setFreebsdRepository":
            s["freebsd"] = body["enable"]
            self.ok({"message": "The FreeBSD package repository is enabled." if body["enable"] else "The FreeBSD package repository is disabled."})


class PackageBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\Packages\\PackageRepositoryForm", "FreeSense\\Http\\Packages\\PackageInstallForm"]
    pages = set(PAGES)
    commands = {API + "/repositories/save": "savePackageRepository", API + "/repositories/delete": "deletePackageRepository", API + "/repositories/toggle": "togglePackageRepository",
                API + "/repositories/move": "movePackageRepository", API + "/repositories/freebsd": "setFreebsdRepository", API + "/repositories/refresh": "refreshPackageRepository",
                API + "/install/start": "startPackageOperation"}
    permissions = {"packagesInstalled": True, "packagesAvailable": True, "packageRepositories": True, "packageInstall": True}
    name = "packages"

    def setUp(self):
        self.server.state = fresh_state()
        super().setUp()

    def row(self, name):
        return self.page.get_by_role("row", name=re.compile("^" + re.escape(name)))

    def installed(self):
        self.sign_in(BASE)
        expect(self.page.get_by_role("heading", name="Installed Packages", exact=True)).to_be_visible()
        expect(self.page.get_by_role("table")).to_be_visible()

    def test_installed_lists_managed_packages_with_status_and_version(self):
        self.installed()
        expect(self.page.locator("thead th")).to_have_text(["Package", "Source", "Status", "Version", "Description", "Actions"])
        expect(self.page.locator("tbody tr")).to_have_count(3)
        avahi = self.row("FreeSense-pkg-Avahi")
        expect(avahi.locator("[data-badge=warn]")).to_have_text("Update available")
        expect(avahi).to_contain_text("1.0 → 1.1")
        expect(avahi).to_contain_text("Optional package")
        expect(self.row("FreeSense-pkg-WireGuard").locator("[data-badge=pass]")).to_have_text("Up to date")
        expect(self.row("hello").locator("[data-badge=warn]")).to_have_text("Not in repository")
        expect(self.row("hello")).to_contain_text("Custom repository")
        expect(self.page.locator("[data-count]")).to_have_text("3 packages")
        expect(self.page.get_by_text("1 updates available")).to_be_visible()
        self.shot("installed")

    def test_tabs_have_icons_and_mark_the_current_page(self):
        self.installed()
        tabs = self.page.locator("[data-page-tabs=system-packages] > a")
        expect(tabs).to_have_text(["Installed Packages", "Available Packages", "Repositories", "Install"])
        expect(tabs.nth(0)).to_have_attribute("aria-current", "page")
        expect(tabs.locator("i.fa-solid")).to_have_count(4)

    def test_filters_show_system_packages_and_search(self):
        self.installed()
        pick(self.page.get_by_label("Show", exact=True), "system")
        expect(self.page.locator("tbody tr")).to_have_count(1)
        expect(self.row("FreeSense-system")).to_be_visible()
        expect(self.row("FreeSense-system").get_by_role("link")).to_have_count(0)
        pick(self.page.get_by_label("Show", exact=True), "all")
        expect(self.page.locator("tbody tr")).to_have_count(4)
        pick(self.page.get_by_label("Status", exact=True), "update")
        expect(self.page.locator("tbody tr")).to_have_count(1)
        self.assertIn("kind=all", self.page.url)
        pick(self.page.get_by_label("Status", exact=True), "")
        self.page.get_by_label("Search installed packages").fill("wire")
        expect(self.page.locator("tbody tr")).to_have_count(1)
        self.page.get_by_label("Search installed packages").fill("nothing-like-this")
        expect(self.page.get_by_text("No matching packages.")).to_be_visible()

    def test_row_actions_open_the_review_on_the_install_tab(self):
        self.installed()
        expect(self.page.get_by_role("link", name="Manage FreeSense-pkg-Avahi")).to_have_attribute("href", "/packages/avahi")
        self.page.get_by_role("link", name="Update FreeSense-pkg-Avahi").click()
        expect(self.page.get_by_role("heading", name="Update FreeSense-pkg-Avahi")).to_be_visible()
        self.assertTrue(self.page.url.endswith("/system/packages/install?operation=upgrade&name=FreeSense-pkg-Avahi&repository=FreeSense-packages"))
        expect(self.page.locator("tbody tr")).to_have_text([re.compile("Change.*FreeSense-pkg-Avahi.*1.0 -> 1.1.*FreeSense-packages")])

    def test_information_dialog(self):
        self.installed()
        self.page.get_by_role("button", name="Information about hello").click()
        dialog = self.page.get_by_role("dialog")
        expect(dialog.locator("[data-package-info]")).to_contain_text("Description    : full text")
        dialog.get_by_role("button", name="Close").click()
        expect(self.page.get_by_role("dialog")).to_have_count(0)

    def test_installed_without_write_grants_has_no_actions_but_information(self):
        self.server.writable = False
        self.installed()
        expect(self.page.get_by_role("link", name="Update FreeSense-pkg-Avahi")).to_have_count(0)
        expect(self.page.get_by_role("link", name=re.compile("^Remove "))).to_have_count(0)
        expect(self.page.get_by_role("button", name="Information about hello")).to_be_visible()

    def test_a_system_without_pkg_explains_it(self):
        self.server.state["unavailable"] = True
        self.sign_in(BASE)
        expect(self.page.get_by_text("The package tools are not available", exact=True)).to_be_visible()
        expect(self.page.get_by_role("table")).to_have_count(0)

    def test_running_job_is_announced(self):
        self.server.state["job"] = {"state": "running", "job": {"id": "x", "operation": "install", "package": "tool", "repository": "acme"}, "exitCode": None, "gets": 0}
        self.installed()
        expect(self.page.get_by_text("Install tool is running.")).to_be_visible()
        expect(self.page.get_by_role("link", name="Show progress")).to_have_attribute("href", "/system/packages/install")

    def test_available_is_searched_and_paged_on_the_server(self):
        self.sign_in(BASE + "/available")
        expect(self.page.get_by_role("heading", name="Available Packages", exact=True)).to_be_visible()
        expect(self.page.locator("thead th")).to_have_text(["Package", "Source", "Version", "Description", "Status", "Actions"])
        expect(self.page.locator("tbody tr")).to_have_count(50)
        expect(self.page.locator("[data-count]")).to_have_text("124 packages")
        expect(self.page.get_by_text("124 packages offered, 3 installed, 1 with an update.")).to_be_visible()
        expect(self.row("FreeSense-pkg-Avahi").locator("[data-badge=warn]")).to_have_text("Update available")
        expect(self.row("tool")).to_have_count(1)
        self.page.get_by_role("button", name="Next page").click()
        expect(self.page.get_by_text("Page 2 of 3")).to_be_visible()
        self.assertIn("/available?page=2", self.server.reads[-1])
        self.page.get_by_label("Search names and descriptions").fill("number 7")
        expect(self.page.locator("tbody tr")).to_have_count(11)
        self.assertTrue(any("q=number+7" in r or "q=number%207" in r for r in self.server.reads))
        self.page.get_by_label("Search names and descriptions").fill("nothing-like-this")
        expect(self.page.get_by_text("No matching packages.")).to_be_visible()

    def test_available_filters_by_repository_and_status(self):
        self.sign_in(BASE + "/available")
        pick(self.page.get_by_label("Repository", exact=True), "acme")
        expect(self.page.locator("tbody tr")).to_have_count(2)
        pick(self.page.get_by_label("Status", exact=True), "available")
        expect(self.page.locator("tbody tr")).to_have_count(1)
        expect(self.row("tool").locator("[data-badge=neutral]")).to_have_text("Not installed")

    def test_available_install_opens_the_review_and_confirms(self):
        self.sign_in(BASE + "/available")
        self.page.get_by_label("Search names and descriptions").fill("tool")
        expect(self.page.locator("tbody tr")).to_have_count(1)
        self.page.get_by_role("link", name="Install tool").click()
        expect(self.page.get_by_role("heading", name="Install tool")).to_be_visible()
        expect(self.page.get_by_text("Repository: acme")).to_be_visible()
        expect(self.page.locator("tbody tr")).to_have_text([re.compile("Install.*tool.*3.0.*acme")])
        with sends(self.page):
            self.page.get_by_role("button", name="Install", exact=True).click()
        self.assertEqual((self.server.puts[-1]["command"], self.server.puts[-1]["body"]), ("startPackageOperation", {"operation": "install", "name": "tool", "repository": "acme"}))
        expect(self.page.locator("[data-badge=info]")).to_have_text("Running")
        expect(self.page.locator("[data-package-log]")).to_contain_text("Updating FreeSense repository catalogue")
        expect(self.page.locator("[data-badge=pass]")).to_have_text("Finished", timeout=12000)
        expect(self.page.locator("[data-package-log]")).to_contain_text("Extracting tool-3.0: 100%")
        expect(self.page.get_by_text("The package operation finished.")).to_be_visible()
        expect(self.page.get_by_role("link", name="Installed Packages").last).to_be_visible()
        self.shot("progress")

    def test_available_information_names_the_repository(self):
        self.sign_in(BASE + "/available")
        self.page.get_by_label("Search names and descriptions").fill("tool")
        self.page.get_by_role("button", name="Information about tool").click()
        expect(self.page.locator("[data-package-info]")).to_contain_text("Comment: from acme")

    def test_refresh_package_lists_starts_the_job_and_shows_it(self):
        self.sign_in(BASE + "/available")
        with sends(self.page):
            self.page.get_by_role("button", name="Refresh package lists").click()
        self.assertEqual((self.server.puts[-1]["command"], self.server.puts[-1]["body"]), ("refreshPackageRepository", {"repository": ""}))
        expect(self.page.get_by_role("heading", name="Refresh")).to_be_visible()

    def test_the_refused_review_has_no_confirm_button(self):
        self.installed()
        pick(self.page.get_by_label("Show", exact=True), "all")
        self.page.goto(self.url + BASE)
        self.server.pages.add(BASE + "/install?operation=remove&name=FreeSense-system&repository=")
        self.sign_in(BASE + "/install?operation=remove&name=FreeSense-system&repository=")
        expect(self.page.get_by_role("heading", name="Remove FreeSense-system")).to_be_visible()
        expect(self.page.locator("[data-banner=error]")).to_contain_text("part of the FreeSense system")
        expect(self.page.get_by_role("button", name="Remove", exact=True)).to_have_count(0)
        expect(self.page.get_by_role("link", name="Cancel")).to_be_visible()

    def test_remove_asks_before_it_starts(self):
        self.installed()
        self.page.get_by_role("link", name="Remove hello").click()
        expect(self.page.get_by_role("heading", name="Remove hello")).to_be_visible()
        questions = []
        self.page.once("dialog", lambda d: (questions.append(d.message), d.dismiss()))
        self.page.get_by_role("button", name="Remove", exact=True).click()
        self.assertEqual(questions, ["Remove hello and the packages listed?"])
        self.assertEqual([p for p in self.server.puts if p["command"] == "startPackageOperation"], [])
        self.page.once("dialog", lambda d: d.accept())
        with sends(self.page):
            self.page.get_by_role("button", name="Remove", exact=True).click()
        self.assertEqual(self.server.puts[-1]["body"], {"operation": "remove", "name": "hello", "repository": "acme"})
        expect(self.page.locator("[data-package-log]")).to_be_visible()

    def test_install_tab_without_a_job_is_empty(self):
        self.sign_in(BASE + "/install")
        expect(self.page.get_by_text("No package operation has run yet.")).to_be_visible()
        expect(self.page.get_by_role("link", name="Available Packages").last).to_be_visible()

    def test_repositories_list_system_freebsd_and_custom(self):
        self.sign_in(BASE + "/repositories")
        expect(self.page.get_by_role("heading", name="Repositories", exact=True)).to_be_visible()
        expect(self.page.locator("[data-banner=warn]")).to_contain_text("third-party software sources")
        expect(self.page.locator("thead th")).to_have_text(["Repository", "Address", "Verification", "Priority", "Status", "Actions"])
        expect(self.page.locator("tbody tr")).to_have_count(5)
        expect(self.row("FreeSense ")).to_contain_text("Built in")
        expect(self.row("FreeSense-packages")).to_contain_text("50")
        expect(self.row("FreeBSD-ports")).to_contain_text("Disabled")
        acme = self.row("acme")
        expect(acme.locator("[data-badge=pass]").first).to_have_text("Fingerprint")
        expect(acme).to_contain_text("Enabled")
        self.assertIn(FINGERPRINT, acme.locator("[data-badge=pass]").first.get_attribute("title"))
        expect(self.row("beta").locator("[data-badge=warn]")).to_have_text("Unsigned")
        expect(self.page.locator("[data-count]")).to_have_text("5 repositories")
        self.shot("repositories")

    def test_add_repository_validates_and_saves(self):
        self.sign_in(BASE + "/repositories")
        self.page.get_by_role("button", name="Add repository").click()
        dialog = self.page.get_by_role("dialog")
        expect(dialog.get_by_role("heading", name="Add repository")).to_be_visible()
        expect(dialog.get_by_label("Key", exact=True)).to_be_visible()
        expect(dialog.get_by_label("Unsigned", exact=True)).to_be_hidden()
        pick(dialog.get_by_label("Signed with", exact=True), "none")
        expect(dialog.get_by_label("Key", exact=True)).to_be_hidden()
        expect(dialog.get_by_label("Unsigned", exact=True)).to_be_visible()
        pick(dialog.get_by_label("Signed with", exact=True), "fingerprints")
        dialog.get_by_label("Name", exact=True).fill("FreeSense-x")
        dialog.get_by_label("Address", exact=True).fill("https://pkg.example.org/x")
        dialog.get_by_label("Key", exact=True).fill(FINGERPRINT)
        dialog.get_by_role("button", name="Save").click()
        expect(dialog.locator("[data-error-for=name]")).to_contain_text("2-32 lowercase letters")
        dialog.get_by_label("Name", exact=True).fill("gamma")
        dialog.get_by_label("Description", exact=True).fill("Gamma tools")
        dialog.get_by_role("button", name="Save").click()
        expect(self.page.get_by_role("dialog")).to_have_count(0)
        put = self.server.puts[-1]
        self.assertEqual(put["command"], "savePackageRepository")
        self.assertEqual({k: put["body"][k] for k in ("id", "name", "descr", "url", "signature_type", "key", "enable")},
                         {"id": "", "name": "gamma", "descr": "Gamma tools", "url": "https://pkg.example.org/x", "signature_type": "fingerprints", "key": FINGERPRINT, "enable": True})
        expect(self.row("gamma")).to_be_visible()
        expect(self.page.get_by_role("button", name="Add repository")).to_have_count(1)

    def test_edit_keeps_the_key_when_left_blank(self):
        self.sign_in(BASE + "/repositories")
        self.page.get_by_role("button", name="Edit acme").click()
        dialog = self.page.get_by_role("dialog")
        expect(dialog.get_by_label("Name", exact=True)).to_have_value("acme")
        expect(dialog.get_by_label("Key", exact=True)).to_have_value("")
        dialog.get_by_label("Description", exact=True).fill("Renamed")
        dialog.get_by_role("button", name="Save").click()
        expect(self.row("acme")).to_contain_text("Renamed")
        body = self.server.puts[-1]["body"]
        self.assertEqual((body["id"], body["key"], body["signature_type"]), ("0123456789ab", "", "fingerprints"))

    def test_unsigned_repository_needs_the_acknowledgement_field(self):
        self.sign_in(BASE + "/repositories")
        self.page.get_by_role("button", name="Edit beta").click()
        dialog = self.page.get_by_role("dialog")
        expect(dialog.get_by_label("Unsigned", exact=True)).to_be_checked()
        expect(dialog.get_by_text("anyone who can alter it, or the connection to it, can install code on this firewall")).to_be_visible()

    def test_toggle_move_and_delete(self):
        self.sign_in(BASE + "/repositories")
        self.page.on("dialog", lambda d: d.accept())
        self.page.get_by_role("button", name="Enable beta").click()
        expect(self.row("beta")).to_contain_text("Enabled")
        self.page.get_by_role("button", name="Move beta up (higher priority)").click()
        expect(self.page.locator("tbody tr").nth(3)).to_contain_text("beta")
        self.assertEqual(self.server.puts[-1]["body"]["direction"], "up")
        expect(self.row("beta")).to_contain_text("5")
        self.page.get_by_role("button", name="Delete acme").click()
        expect(self.row("acme")).to_have_count(0)
        self.assertEqual(self.server.puts[-1]["command"], "deletePackageRepository")

    def test_delete_asks_first(self):
        self.sign_in(BASE + "/repositories")
        questions = []
        self.page.once("dialog", lambda d: (questions.append(d.message), d.dismiss()))
        self.page.get_by_role("button", name="Delete acme").click()
        self.assertEqual(questions, ["Delete the repository acme? Packages already installed from it stay installed."])
        self.assertEqual(self.server.puts, [])

    def test_the_freebsd_repository_is_off_until_confirmed(self):
        self.sign_in(BASE + "/repositories")
        questions = []
        self.page.once("dialog", lambda d: (questions.append(d.message), d.accept()))
        self.page.get_by_role("button", name="Enable the FreeBSD repository").click()
        expect(self.row("FreeBSD-ports")).to_contain_text("Enabled")
        self.assertEqual(self.server.puts[-1]["body"]["enable"], True)
        self.assertEqual(questions, ["Enable the FreeBSD package repository? Its packages are not tested with FreeSense."])
        expect(self.page.get_by_role("link", name="Browse the packages of FreeBSD-ports")).to_have_attribute("href", "/system/packages/available#repository=FreeBSD-ports")

    def test_repository_refresh_runs_as_a_job(self):
        self.sign_in(BASE + "/repositories")
        with sends(self.page):
            self.page.get_by_role("button", name="Refresh the package list of acme").click()
        self.assertEqual((self.server.puts[-1]["command"], self.server.puts[-1]["body"]), ("refreshPackageRepository", {"repository": "acme"}))
        expect(self.page.get_by_role("heading", name="Refresh")).to_be_visible()

    def test_repositories_without_write_grants_are_read_only(self):
        self.server.writable = False
        self.sign_in(BASE + "/repositories")
        expect(self.page.locator("tbody tr")).to_have_count(5)
        expect(self.page.get_by_role("button", name="Add repository")).to_have_count(0)
        expect(self.page.get_by_role("button", name="Edit acme")).to_have_count(0)
        expect(self.page.get_by_role("button", name="Delete acme")).to_have_count(0)

    def test_the_repository_limit_hides_add(self):
        s = self.server.state
        s["custom"] = [{"id": f"{n:012x}", "name": f"repo{n}", "descr": "", "url": "https://h/r", "signatureType": "none", "fingerprint": None, "enabled": True} for n in range(5)]
        self.sign_in(BASE + "/repositories")
        expect(self.page.get_by_role("button", name="Add repository")).to_have_count(0)

    def test_menu_entry_under_system(self):
        self.sign_in("/overview")
        self.page.locator('.shell-group > summary[title="System"]').click()
        self.page.get_by_role("link", name="Package Manager", exact=True).click()
        expect(self.page.get_by_role("heading", name="Installed Packages", exact=True)).to_be_visible()
        self.assertEqual(self.page.url, self.url + BASE)


if __name__ == "__main__":
    unittest.main()
