"""System > REST API (Settings, Listeners, Guide, API Explorer, All Keys) in Chromium against a fixture appliance (synthetic data, real PHP command descriptors)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import hashlib
import json
import subprocess
import unittest
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)
from ui_helpers import workspace_mount

from advanced_fixture import STAGE, AdvancedBrowserCase, AdvancedFixture

SETTINGS = "/system/rest-api/settings"
KEYS = "/system/rest-api/keys"
LEVELS = ["off", "failures", "changes", "all"]
SECRET = "fixture-credential-9Zq"


def key_revision(identifier):
    return hashlib.sha256(identifier.encode()).hexdigest()


def fresh_keys():
    def row(number, owner, state, readonly, description):
        identifier = f"{number:012x}"
        return {"id": identifier, "current": False, "created": 1700000000 + number, "expires": None, "readonly": readonly, "session": False,
                "state": state, "owner": owner, "restricted": number == 3, "description": description,
                "scopes": ["Status (read)"] if number == 3 else [], "revision": key_revision(identifier)}
    return [row(1, "lead", "active", False, "Ansible on mgmt01"), row(2, "ops", "revoked", False, None), row(3, "ops", "active", True, "Monitoring"),
            row(4, "ops", "expired", False, None)]


class Fixture(AdvancedFixture):
    def read(self, path):
        url = urlsplit(path)
        s = self.server.state
        if url.path == "/api/v1" + SETTINGS:
            return dict(s["settings"]) | {"revision": self.revision, "levels": LEVELS, "limits": {"days": 365, "megabytes": 500}}
        if url.path == "/api/v1/system/rest-api/listeners":
            return {"listeners": [{"id": "webui", "name": "WebUI and REST API", "state": "active", "address": "192.168.1.1", "port": 443,
                                   "url": "https://192.168.1.1/", "source": "192.168.1.0/24", "device": "em1", "note": "The WebUI is enabled."}], "imported": 2}
        if url.path == "/api/v1/system/rest-api/explorer":
            return {"base": "/api/v1", "endpoints": [
                {"id": "system-restapi-settings", "group": "REST API", "method": "GET", "path": "/api/v1" + SETTINGS, "summary": "Settings",
                 "grant": "system.restapi", "tryable": True, "fields": []},
                {"id": "secrets", "group": "System", "method": "GET", "path": "/api/v1/system/secrets", "summary": "Secrets", "grant": "system.settings",
                 "tryable": True, "fields": []},
                {"id": "saveRestApiSettings", "group": "Commands", "method": "PUT", "path": "/api/v1" + SETTINGS, "summary": "saveRestApiSettings",
                 "grant": "system.restapi:write", "tryable": False, "fields": [{"name": "log_days", "type": "integer", "required": True}]}]}
        if url.path == "/api/v1/system/secrets":
            return {"name": "demo", "password": SECRET, "nested": {"apiToken": SECRET, "id": "abc"}}
        if url.path == "/api/v1/system/rest-api/keys":
            query = {k: v[0] for k, v in parse_qs(url.query).items()}
            s["queries"].append(query)
            needle = query.get("q", "").lower()
            rows = [k for k in s["keys"] if (not query.get("state") or k["state"] == query["state"])
                    and (not query.get("access") or ("ro" if k["readonly"] else "rw") == query["access"])
                    and (not needle or needle in (k["id"] + " " + k["owner"] + " " + (k["description"] or "")).lower())]
            return {"page": 1, "pageSize": 20, "total": len(rows), "keys": rows}
        return None

    def write(self, command, path, body):
        s = self.server.state
        if command == "saveRestApiSettings":
            if body["allowednetworks"] == "nope":
                self.fail(422, "invalid_fields", "Check the highlighted fields.", {"allowednetworks": '"nope" is not a valid address or network.'})
                return
            s["settings"] = {k: v for k, v in body.items() if k != "revision"}
            self.ok(dict(s["settings"]) | {"message": "The REST API settings were saved."})
            return
        ids = [item.split(":")[0] for item in body["keys"]]
        for item in body["keys"]:
            identifier, revision = item.split(":")
            assert revision == key_revision(identifier)
        if command == "bulkDeleteSystemApiKeys":
            s["keys"] = [k for k in s["keys"] if k["id"] not in ids]
            self.ok({"deleted": len(ids), "current": False})
        else:
            for k in s["keys"]:
                if k["id"] in ids and k["state"] != "revoked":
                    k["state"] = "revoked"
            self.ok({"revoked": len(ids), "current": False})


def bulk_descriptors():
    code = ('require "/check/freesense/src/usr/local/FreeSense/autoload.php"; use FreeSense\\Http\\Accounts\\ApiKeyBulkForm as B; $o=[];'
            '$o["bulkRevokeSystemApiKeys"]=(new B(true,"revoke"))->schema(); $o["bulkDeleteSystemApiKeys"]=(new B(true,"delete"))->schema(); echo json_encode($o);')
    out = subprocess.run(["docker", "run", "--rm", "--pull=never", "--network", "none", "-v", f"{workspace_mount(STAGE.parent)}:/check:ro", "-w", "/check",
                          "php:8.6.0-cli", "php", "-r", code], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


class RestApiBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\System\\RestApiSettingsForm"]
    pages = {SETTINGS, "/system/rest-api/listeners", "/system/rest-api/guide", "/system/rest-api/explorer", KEYS}
    commands = {"/api/v1" + SETTINGS: "saveRestApiSettings", "/api/v1" + KEYS + "/bulk-delete": "bulkDeleteSystemApiKeys",
                "/api/v1" + KEYS + "/bulk-revoke": "bulkRevokeSystemApiKeys"}
    permissions = {"restApi": True, "allApiKeys": True}
    name = "rest-api"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.descriptors.update(bulk_descriptors())

    def setUp(self):
        self.server.state = {"counter": 1, "queries": [], "keys": fresh_keys(),
                             "settings": {"allowednetworks": "", "log_level": "failures", "log_days": 30, "log_mb": 10}}
        super().setUp()

    def test_settings_show_the_pinned_fields_and_save(self):
        self.sign_in(SETTINGS)
        expect(self.page.get_by_label("Allowed networks", exact=True)).to_be_visible()
        expect(self.page.get_by_label("Log", exact=True)).to_have_value("failures")
        expect(self.page.get_by_label("Keep for (days)", exact=True)).to_have_value("30")
        expect(self.page.get_by_label("Size limit (MB)", exact=True)).to_have_value("10")
        self.assertEqual(self.page.get_by_label("Log", exact=True).locator("option").all_text_contents(),
                         ["Nothing", "Failed requests (4xx and 5xx)", "Changes and failed requests", "Every request"])
        for dropped in ("Enable", "WebGUI port", "Allow HTTP"):
            expect(self.page.get_by_label(dropped, exact=True)).to_have_count(0)
        self.assertEqual(self.page.locator("[data-settings-section]").count(), 2)
        self.page.get_by_label("Allowed networks", exact=True).fill("10.0.0.0/8 2001:db8::/48")
        self.page.get_by_label("Log", exact=True).select_option("all")
        self.page.get_by_label("Keep for (days)", exact=True).fill("7")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.locator("#feedback")).to_have_text("The REST API settings were saved.")
        put = self.server.puts[-1]
        self.assertEqual((put["command"], put["csrf"]), ("saveRestApiSettings", "fixture-form-token"))
        self.assertEqual({k: v for k, v in put["body"].items() if k != "revision"},
                         {"allowednetworks": "10.0.0.0/8 2001:db8::/48", "log_level": "all", "log_days": 7, "log_mb": 10})
        self.assertEqual(self.server.state["settings"]["log_level"], "all")
        self.shot("settings")

    def test_settings_field_error_stays_beside_the_field(self):
        self.sign_in(SETTINGS)
        self.page.get_by_label("Allowed networks", exact=True).fill("nope")
        self.page.get_by_role("button", name="Save", exact=True).click()
        expect(self.page.get_by_text('"nope" is not a valid address or network.')).to_be_visible()
        self.assertEqual(self.server.state["settings"]["allowednetworks"], "")

    def test_settings_help_is_one_line_or_a_popover(self):
        self.sign_in(SETTINGS)
        expect(self.page.get_by_text("Entries older than this are removed.")).to_be_visible()
        self.assertGreaterEqual(self.page.locator("[data-help-popover]").count(), 2)
        self.page.locator("[data-field]", has_text="Allowed networks").locator("[data-help-popover]").click()
        expect(self.page.get_by_text("Empty allows any address that can reach the WebUI.")).to_be_visible()

    def test_read_only_credential_sees_no_form(self):
        self.server.writable = False
        self.sign_in(SETTINGS)
        expect(self.page.get_by_text("Your key does not allow changing the REST API settings.")).to_be_visible()
        expect(self.page.get_by_role("button", name="Save", exact=True)).to_have_count(0)

    def test_tab_strip_lists_the_six_pages(self):
        self.sign_in(SETTINGS)
        for label in ("Settings", "Listeners", "All Keys", "Guide", "API Explorer"):
            expect(self.page.get_by_role("link", name=label, exact=True).first).to_be_visible()
        self.page.get_by_role("link", name="Listeners", exact=True).first.click()
        expect(self.page.locator("[data-rest-api-listeners]")).to_be_visible()

    def test_listeners_are_read_only(self):
        self.sign_in("/system/rest-api/listeners")
        panel = self.page.locator("[data-rest-api-listeners]")
        expect(panel.get_by_text("WebUI and REST API", exact=True)).to_be_visible()
        expect(panel.get_by_text("Running", exact=True)).to_be_visible()
        expect(panel.get_by_text("192.168.1.1:443", exact=True)).to_be_visible()
        expect(panel.get_by_text("192.168.1.0/24", exact=True)).to_be_visible()
        expect(self.page.get_by_text("2 extra API listeners from the imported configuration are kept but not served.")).to_be_visible()
        expect(self.page.get_by_role("button", name="Add listener")).to_have_count(0)
        self.shot("listeners")

    def test_guide_is_an_accordion_of_short_panels(self):
        self.sign_in("/system/rest-api/guide")
        panels = self.page.locator("[data-accordion] > details")
        expect(panels).to_have_count(4)
        expect(panels.first).to_have_attribute("open", "")
        answers = self.page.locator("summary", has_text="Answers")
        answers.click()
        expect(self.page.get_by_role("cell", name="401", exact=True)).to_be_visible()
        expect(self.page.get_by_text("fsk_<id>_<secret>", exact=False)).to_be_visible()
        self.shot("guide")

    def test_explorer_lists_filters_and_tries_a_read(self):
        self.sign_in("/system/rest-api/explorer")
        box = self.page.locator("[data-rest-api-explorer]")
        expect(box.get_by_role("row")).to_have_count(4)
        expect(box.locator("[data-count]")).to_have_text("3 endpoints")
        box.get_by_label("Search", exact=True).fill("secrets")
        expect(box.locator("[data-count]")).to_have_text("1 endpoint")
        box.get_by_label("Search", exact=True).fill("")
        box.get_by_label("Method", exact=True).select_option("PUT")
        expect(box.get_by_role("row")).to_have_count(2)
        expect(box.get_by_role("button", name="Try it")).to_have_count(0)
        expect(box.get_by_text("log_days*", exact=True)).to_be_visible()
        box.get_by_label("Method", exact=True).select_option("")
        box.get_by_label("Search", exact=True).fill("")
        box.get_by_role("button", name="Try it /api/v1/system/secrets").click()
        result = self.page.locator("pre[role=status]")
        expect(result).to_contain_text('"name": "demo"')
        expect(result).to_contain_text('"password": "********"')
        expect(result).to_contain_text('"apiToken": "********"')
        expect(result).to_contain_text('"id": "abc"')
        self.assertNotIn(SECRET, result.inner_text())
        self.assertIn("/api/v1/system/secrets", self.server.reads)
        self.shot("explorer")

    def open_keys(self):
        self.sign_in(KEYS)
        expect(self.page.get_by_role("columnheader", name="Key", exact=True)).to_be_visible()

    def test_keys_search_and_filters_ask_the_server(self):
        self.open_keys()
        expect(self.page.locator("tbody tr:visible")).to_have_count(4)
        self.page.get_by_label("Search key, user or description", exact=True).fill("ansible")
        expect(self.page.locator("tbody tr:visible")).to_have_count(1)
        self.assertEqual(self.server.state["queries"][-1].get("q"), "ansible")
        self.page.get_by_label("Search key, user or description", exact=True).fill("")
        # The row count is already 1 from the search, so wait for the answer to this filter, with the search cleared.
        with self.page.expect_response(lambda response: "state=revoked" in response.url and "q=" not in response.url):
            self.page.get_by_label("Status", exact=True).select_option("revoked")
        expect(self.page.locator("tbody tr:visible")).to_have_count(1)
        self.assertEqual(self.server.state["queries"][-1].get("state"), "revoked")
        self.page.get_by_label("Status", exact=True).select_option("")
        self.page.get_by_label("Access", exact=True).select_option("ro")
        expect(self.page.locator("tbody code", has_text="fsk_000000000003")).to_be_visible()
        expect(self.page.locator("tbody tr:visible")).to_have_count(1)
        self.page.get_by_label("Access", exact=True).select_option("")
        self.page.get_by_label("Search key, user or description", exact=True).fill("nothing-like-this")
        expect(self.page.get_by_text("No key matches these filters.")).to_be_visible()
        expect(self.page.locator("[data-count]")).to_have_text("0 keys")

    def test_key_details(self):
        self.open_keys()
        self.page.get_by_role("button", name="Details of fsk_000000000003").click()
        details = self.page.locator("[data-key-details]:visible")
        expect(details).to_contain_text("Monitoring")
        expect(details).to_contain_text("Status (read)")
        expect(details).to_contain_text("Read-only")
        expect(self.page.get_by_role("button", name="Details of fsk_000000000003")).to_have_attribute("aria-expanded", "true")

    def test_bulk_delete_with_selection(self):
        self.open_keys()
        bar = self.page.locator("[data-bulk-bar]")
        expect(bar).to_be_hidden()
        self.page.get_by_label("Select key fsk_000000000002", exact=True).check()
        self.page.get_by_label("Select key fsk_000000000004", exact=True).check()
        expect(bar).to_be_visible()
        expect(bar.get_by_text("2 selected")).to_be_visible()
        self.page.once("dialog", lambda dialog: dialog.dismiss())
        bar.get_by_role("button", name="Delete selected").click()
        self.assertEqual(len(self.server.state["keys"]), 4)
        self.page.once("dialog", lambda dialog: dialog.accept())
        bar.get_by_role("button", name="Delete selected").click()
        expect(self.page.locator("tbody tr:visible")).to_have_count(2)
        expect(self.page.locator("[role=status]", has_text="2 API keys deleted.")).to_be_visible()
        put = self.server.puts[-1]
        self.assertEqual(put["command"], "bulkDeleteSystemApiKeys")
        self.assertEqual(sorted(put["body"]["keys"]), sorted(f"{i:012x}:{key_revision(f'{i:012x}')}" for i in (2, 4)))
        self.assertEqual(put["body"]["confirmation"], "delete")
        self.assertEqual([k["id"] for k in self.server.state["keys"]], ["000000000001", "000000000003"])
        expect(bar).to_be_hidden()

    def test_bulk_revoke_and_select_all(self):
        self.open_keys()
        self.page.get_by_label("Select all keys shown", exact=True).check()
        expect(self.page.locator("[data-bulk-bar]").get_by_text("4 selected")).to_be_visible()
        self.page.once("dialog", lambda dialog: dialog.accept())
        self.page.locator("[data-bulk-bar]").get_by_role("button", name="Revoke selected").click()
        expect(self.page.locator("[role=status]", has_text="4 API keys revoked.")).to_be_visible()
        self.assertEqual({k["state"] for k in self.server.state["keys"] if k["id"] != "000000000004"}, {"revoked"})
        self.assertEqual(self.server.puts[-1]["command"], "bulkRevokeSystemApiKeys")

    def test_row_delete_sends_one_key(self):
        self.open_keys()
        self.page.once("dialog", lambda dialog: dialog.accept())
        self.page.get_by_role("button", name="Delete fsk_000000000002", exact=True).click()
        expect(self.page.locator("tbody tr:visible")).to_have_count(3)
        put = self.server.puts[-1]
        self.assertEqual((put["command"], len(put["body"]["keys"])), ("bulkDeleteSystemApiKeys", 1))
        expect(self.page.get_by_role("button", name="Revoke fsk_000000000002", exact=True)).to_have_count(0)
        self.shot("keys")

    def test_read_only_credential_sees_no_actions(self):
        self.server.writable = False
        self.open_keys()
        expect(self.page.get_by_role("button", name="Delete selected")).to_have_count(0)
        expect(self.page.get_by_role("button", name="Delete fsk_000000000002", exact=True)).to_have_count(0)
        expect(self.page.get_by_role("button", name="Details of fsk_000000000002")).to_be_visible()


if __name__ == "__main__":
    unittest.main()
