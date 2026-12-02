"""System > User Manager > Settings and Authentication Servers in Chromium against a fixture appliance (synthetic data, real PHP descriptors)."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from advanced_fixture import AdvancedBrowserCase, AdvancedFixture
from ui_helpers import options_of

SETTINGS = "/system/user-manager/settings"
SERVERS = "/system/user-manager/authservers"
SETTINGS_API = "/api/v1" + SETTINGS
SERVERS_API = "/api/v1" + SERVERS
SECRET = "synthetic-typed-marker-5521"

LDAP_VALUES = {"name": "Corp LDAP", "type": "ldap", "refid": "5f3a9c1e2b4d7", "host": "ldap.example.net", "ldap_port": "636", "ldap_urltype": "SSL/TLS Encrypted",
               "ldap_protver": "3", "ldap_scope": "subtree", "ldap_basedn": "DC=example,DC=net", "ldap_authcn": "CN=Users;OU=Staff", "ldap_attr_user": "samAccountName",
               "ldap_attr_group": "cn", "ldap_attr_member": "memberOf", "ldap_attr_groupobj": "posixGroup", "ldap_binddn": "CN=svc,DC=example,DC=net", "ldap_bindpw_set": True,
               "ldap_timeout": "25", "ldap_caref": "global", "ldap_utf8": True}
RADIUS_VALUES = {"name": "Corp RADIUS", "type": "radius", "refid": "6a4b0d2f3c5e8", "host": "radius.example.net", "radius_protocol": "PAP", "radius_secret_set": True,
                 "radius_timeout": "5", "radius_auth_port": "1812", "radius_acct_port": "1813", "radius_nasip_attribute": ""}


def fresh_state():
    def row(values, used=()):
        return {"id": values["refid"], "name": values["name"], "type": values["type"], "host": values["host"], "values": values, "usedBy": list(used), "canDelete": not used}
    return {"counter": 1, "authmode": "Local Database", "session_timeout": 30, "shellauth": False, "refresh": 30,
            "servers": [row(LDAP_VALUES, ["web sign-in (User Manager settings)"]), row(RADIUS_VALUES),
                        row({**LDAP_VALUES, "name": "Branch LDAP", "refid": "7b5c1e3a4d6f9", "host": "ldap2.example.net"})],
            "row": row}


class Fixture(AdvancedFixture):
    def read(self, path):
        s = self.server.state
        if path == SETTINGS_API:
            return {"revision": self.revision, "session_timeout": s["session_timeout"], "authmode": s["authmode"], "shellauth": s["shellauth"], "auth_refresh_time": s["refresh"],
                    "servers": {"Corp LDAP": "Corp LDAP (LDAP)", "Corp RADIUS": "Corp RADIUS (RADIUS)", "Local Database": "Local Database"},
                    "limits": {"timeout": 525600, "refresh": 3600}, "defaults": {"timeout": 30, "refresh": 30}}
        if path == SERVERS_API:
            return {"revision": self.revision, "servers": s["servers"], "options": {
                "urlTypes": {"Standard TCP": 389, "STARTTLS Encrypted": 389, "SSL/TLS Encrypted": 636}, "caChoices": {"global": "Global Root CA List", "5aabbccddeeff": "Corp Root CA"},
                "templates": {"open": {"desc": "OpenLDAP", "user": "cn", "group": "cn", "member": "member", "unauthenticated": True},
                              "msad": {"desc": "Microsoft AD", "user": "samAccountName", "group": "cn", "member": "memberOf", "unauthenticated": False}},
                "nasChoices": {"lan": "LAN - 192.168.1.1"}, "ldapAvailable": s.get("ldap", True)}}
        return None

    def write(self, command, path, body):
        s = self.server.state
        if command == "saveAuthSettings":
            if body["authmode"] == "Corp LDAP" and body["shellauth"]:
                self.fail(422, "invalid_fields", "Check the highlighted fields.", {"shellauth": "Shell authentication with LDAP needs the pam_ldap package."})
                return
            s.update(authmode=body["authmode"], session_timeout=body["session_timeout"], shellauth=body["shellauth"], refresh=body["auth_refresh_time"])
            self.ok({"message": "The user manager settings were saved."})
        elif command == "testAuthServer":
            self.ok({"steps": [{"step": "server", "ok": True, "detail": ""}, {"step": "user", "ok": False, "detail": "The server rejected the user name or password."}],
                     "containers": [], "groups": [], "ok": False})
        elif command in {"saveLdapAuthServer", "saveRadiusAuthServer"}:
            if not body["id"] and any(r["name"] == body["name"] for r in s["servers"]):
                self.fail(422, "invalid_fields", "Check the highlighted fields.", {"name": "An authentication server with this name already exists."})
                return
            values = {"name": body["name"], "type": "ldap" if command == "saveLdapAuthServer" else "radius", "refid": body["id"] or "9d7e3a5c6b8f1",
                      "host": body.get("ldap_host") or body.get("radius_host")}
            s["servers"] = [r for r in s["servers"] if r["id"] != values["refid"]] + [s["row"](values)]
            self.ok({"id": values["refid"], "name": body["name"], "message": "The authentication server was saved."})
        elif command == "deleteAuthServer":
            s["servers"] = [r for r in s["servers"] if r["id"] != body["id"]]
            self.ok({"id": body["id"], "name": "x", "message": "The authentication server was deleted."})
        elif command == "testLdapAuthServer":
            self.ok({"steps": [{"step": "connect", "ok": True, "detail": ""}, {"step": "bind", "ok": True, "detail": ""}, {"step": "containers", "ok": True, "detail": ""}]
                     + ([{"step": "user", "ok": True, "detail": ""}] if body["test_username"] else []),
                     "containers": ["CN=Users,DC=example,DC=net", "OU=Staff,DC=example,DC=net"], "groups": ["Staff"] if body["test_username"] else [], "ok": True})
        elif command == "testRadiusAuthServer":
            self.ok({"steps": [{"step": "server", "ok": True, "detail": ""}, {"step": "user", "ok": True, "detail": ""}], "containers": [], "groups": ["netops"], "ok": True})


class AuthBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\Accounts\\AuthServerForm", "FreeSense\\Http\\Accounts\\AuthSettingsForm"]
    pages = {SETTINGS, SERVERS}
    commands = {SERVERS_API + "/ldap": "saveLdapAuthServer", SERVERS_API + "/radius": "saveRadiusAuthServer", SERVERS_API + "/delete": "deleteAuthServer",
                SERVERS_API + "/test-ldap": "testLdapAuthServer", SERVERS_API + "/test-radius": "testRadiusAuthServer",
                SETTINGS_API: "saveAuthSettings", SETTINGS_API + "/test": "testAuthServer"}
    permissions = {"userManagerSettings": True, "authServers": True}
    name = "auth-servers"

    def setUp(self):
        self.server.state = fresh_state()
        super().setUp()

    def settings(self):
        self.sign_in(SETTINGS)
        expect(self.page.get_by_role("heading", name="Settings", exact=True).first).to_be_visible()
        expect(self.page.get_by_label("Session timeout")).to_be_visible()

    def settings_form(self):
        return self.page.locator("form", has=self.page.get_by_label("Session timeout")).first

    def servers(self):
        self.sign_in(SERVERS)
        expect(self.page.get_by_role("table")).to_be_visible()

    def row(self, name):
        return self.page.get_by_role("row", name=name)

    # ---- Settings -------------------------------------------------------------------------------------------------------
    def test_settings_show_the_saved_values_and_the_choices(self):
        self.settings()
        expect(self.page.get_by_label("Session timeout")).to_have_value("30")
        authmode = self.settings_form().get_by_label("Authentication Server")
        self.assertEqual(options_of(authmode), ["Corp LDAP (LDAP)", "Corp RADIUS (RADIUS)", "Local Database"])
        expect(authmode).to_have_value("Local Database")
        expect(self.page.get_by_label("Shell Authentication")).not_to_be_checked()
        expect(self.page.get_by_label("Auth Refresh Time")).to_have_value("30")
        expect(self.page.get_by_role("button", name="Password Hash Algorithm")).to_have_count(0)
        self.shot("settings")

    def test_settings_save_sends_the_four_fields(self):
        self.settings()
        self.page.get_by_label("Session timeout").fill("45")
        self.settings_form().get_by_label("Authentication Server").select_option("Corp RADIUS")
        self.page.get_by_label("Shell Authentication").check()
        self.page.get_by_label("Auth Refresh Time").fill("90")
        self.page.get_by_role("button", name="Save", exact=True).first.click()
        expect(self.page.locator(".fs-toast[data-kind=success] [data-text]")).to_have_attribute("data-text", "The user manager settings were saved.")
        put = self.server.puts[-1]
        self.assertEqual((put["command"], put["csrf"]), ("saveAuthSettings", "fixture-form-token"))
        self.assertEqual({k: v for k, v in put["body"].items() if k != "revision"},
                         {"session_timeout": 45, "authmode": "Corp RADIUS", "shellauth": True, "auth_refresh_time": 90})
        self.assertEqual(self.server.state["authmode"], "Corp RADIUS")

    def test_settings_show_the_server_error_next_to_the_field(self):
        self.settings()
        self.settings_form().get_by_label("Authentication Server").select_option("Corp LDAP")
        self.page.get_by_label("Shell Authentication").check()
        self.page.get_by_role("button", name="Save", exact=True).first.click()
        expect(self.page.locator("[data-error-for=shellauth]")).to_contain_text("pam_ldap")

    def test_settings_test_panel_reports_the_steps(self):
        self.settings()
        panel = self.page.locator("form", has=self.page.get_by_label("Test user name")).first
        self.assertEqual(options_of(panel.get_by_label("Authentication Server")), ["Corp LDAP (LDAP)", "Corp RADIUS (RADIUS)"])
        panel.get_by_label("Authentication Server").select_option("Corp RADIUS")
        panel.get_by_label("Test user name").fill("alice")
        panel.get_by_label("Test password").fill(SECRET)
        panel.get_by_role("button", name="Test", exact=True).click()
        expect(panel.locator("[data-test-result]")).to_contain_text("The server rejected the user name or password.")
        expect(panel.locator("[data-badge=block]")).to_have_text("Failed")
        put = self.server.puts[-1]
        self.assertEqual((put["command"], put["body"]["authmode"], put["body"]["test_username"]), ("testAuthServer", "Corp RADIUS", "alice"))
        expect(panel.get_by_label("Test password")).to_have_attribute("type", "password")

    def test_settings_have_no_overflow_and_the_help_is_a_popover(self):
        self.settings()
        self.assertGreater(self.page.get_by_role("button", name="Help").count(), 0)
        for width in (360, 1280):
            self.page.set_viewport_size({"width": width, "height": 900})
            self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), width, f"horizontal overflow at {width}")

    # ---- Authentication Servers list ---------------------------------------------------------------------------------
    def test_list_shows_the_servers_with_their_use(self):
        self.servers()
        expect(self.page.locator("thead th")).to_have_text(["Server Name", "Type", "Host Name", "Used by", "Actions"])
        expect(self.page.locator("tbody tr")).to_have_count(3)
        expect(self.row("Corp LDAP")).to_contain_text("ldap.example.net")
        expect(self.row("Corp LDAP").locator("[data-badge=info]")).to_have_text("In use")
        expect(self.row("Corp RADIUS").locator("[data-badge=neutral]")).to_have_text("RADIUS")
        expect(self.page.locator("[data-count]")).to_have_text("3 authentication servers")
        expect(self.page.get_by_role("button", name="Delete Corp LDAP")).to_be_disabled()
        expect(self.page.get_by_role("button", name="Delete Corp RADIUS")).to_be_enabled()
        for name in ("Edit", "Duplicate", "Test"):
            expect(self.page.get_by_role("button", name=name + " Corp RADIUS")).to_be_visible()
        self.shot("list")

    def test_search_and_type_filter_are_kept_in_the_url(self):
        self.servers()
        self.page.get_by_label("Search authentication servers").fill("radius")
        expect(self.page.locator("tbody tr")).to_have_count(1)
        self.assertIn("q=radius", self.page.url)
        self.page.get_by_label("Search authentication servers").fill("")
        self.page.get_by_label("Type", exact=True).select_option("ldap")
        expect(self.page.locator("tbody tr")).to_have_count(2)
        self.assertIn("type=ldap", self.page.url)
        self.page.get_by_label("Search authentication servers").fill("nothing-like-this")
        expect(self.page.get_by_text("No matching authentication servers.")).to_be_visible()

    def test_an_empty_list_has_an_empty_state(self):
        self.server.state["servers"] = []
        self.servers_empty()

    def servers_empty(self):
        self.sign_in(SERVERS)
        expect(self.page.get_by_text("No authentication servers yet.")).to_be_visible()

    def test_missing_ldap_extension_is_explained(self):
        self.server.state["ldap"] = False
        self.servers()
        expect(self.page.get_by_text("The PHP ldap extension is not installed")).to_be_visible()

    # ---- Editors -------------------------------------------------------------------------------------------------------
    def test_add_ldap_uses_the_template_and_toggles_the_dependent_rows(self):
        self.servers()
        self.page.locator("[data-toolbar]").get_by_role("button", name="Add", exact=True).click()
        dialog = self.page.get_by_role("dialog")
        expect(dialog.get_by_role("heading", name="Add LDAP server")).to_be_visible()
        expect(dialog.get_by_label("Type", exact=True)).to_have_value("ldap")
        expect(dialog.get_by_label("Port value")).to_have_value("389")
        dialog.get_by_text("Attributes", exact=True).click()
        expect(dialog.get_by_label("User naming attribute")).to_have_value("cn")
        expect(dialog.get_by_label("Group member attribute")).to_have_value("member")
        dialog.get_by_label("Transport").select_option("SSL/TLS Encrypted")
        expect(dialog.get_by_label("Port value")).to_have_value("636")
        dialog.get_by_label("Initial Template").select_option("msad")
        expect(dialog.get_by_label("User naming attribute")).to_have_value("samAccountName")
        expect(dialog.get_by_label("Group member attribute")).to_have_value("memberOf")
        dialog.get_by_text("Bind credentials", exact=True).click()
        expect(dialog.get_by_label("User DN", exact=True)).to_be_hidden()
        dialog.get_by_label("Bind anonymous").uncheck()
        expect(dialog.get_by_label("User DN", exact=True)).to_be_visible()
        expect(dialog.get_by_label("Password", exact=True)).to_have_attribute("type", "password")
        dialog.get_by_text("Search", exact=True).click()
        expect(dialog.get_by_label("Query", exact=True)).to_be_hidden()
        dialog.get_by_label("Extended query").check()
        expect(dialog.get_by_label("Query", exact=True)).to_be_visible()
        self.shot("add-ldap")

    def test_ldap_panels_are_an_accordion_with_the_first_open(self):
        self.servers()
        self.page.locator("[data-toolbar]").get_by_role("button", name="Add", exact=True).click()
        dialog = self.page.get_by_role("dialog")
        panels = dialog.locator("details[data-form-panel]")
        self.assertEqual(panels.locator("> summary").all_text_contents(), ["Search", "Bind credentials", "Attributes", "Advanced"])
        expect(dialog.get_by_label("Hostname or IP address")).to_be_visible()
        expect(dialog.get_by_label("Base DN", exact=True)).to_be_hidden()
        dialog.get_by_text("Search", exact=True).click()
        expect(dialog.get_by_label("Base DN", exact=True)).to_be_visible()

    def test_save_a_new_ldap_server(self):
        self.servers()
        self.page.locator("[data-toolbar]").get_by_role("button", name="Add", exact=True).click()
        dialog = self.page.get_by_role("dialog")
        dialog.get_by_label("Descriptive name").fill("HQ LDAP")
        dialog.get_by_label("Hostname or IP address").fill("ldap3.example.net")
        dialog.get_by_text("Search", exact=True).click()
        dialog.get_by_label("Authentication containers").fill("CN=Users")
        dialog.get_by_role("button", name="Save").click()
        expect(self.page.get_by_role("dialog")).to_have_count(0)
        put = self.server.puts[-1]
        self.assertEqual(put["command"], "saveLdapAuthServer")
        body = put["body"]
        self.assertEqual((body["id"], body["name"], body["ldap_host"], body["ldapauthcontainers"], body["ldap_anon"], body["ldap_bindpw"], body["ldap_port"], body["ldap_protver"]),
                         ("", "HQ LDAP", "ldap3.example.net", "CN=Users", True, "", 389, "3"))
        expect(self.row("HQ LDAP")).to_be_visible()
        expect(self.page.locator(".fs-toast[data-kind=success] [data-text]")).to_have_attribute("data-text", "The authentication server was saved.")

    def test_a_field_error_keeps_the_dialog_open(self):
        self.servers()
        self.page.locator("[data-toolbar]").get_by_role("button", name="Add", exact=True).click()
        dialog = self.page.get_by_role("dialog")
        dialog.get_by_label("Descriptive name").fill("Corp LDAP")
        dialog.get_by_label("Hostname or IP address").fill("ldap3.example.net")
        dialog.get_by_text("Search", exact=True).click()
        dialog.get_by_label("Authentication containers").fill("CN=Users")
        dialog.get_by_role("button", name="Save").click()
        expect(dialog.locator("[data-error-for=name]")).to_have_text("An authentication server with this name already exists.")
        dialog.get_by_role("button", name="Cancel").click()
        expect(self.page.get_by_role("dialog")).to_have_count(0)

    def test_switching_the_type_shows_the_radius_form(self):
        self.servers()
        self.page.locator("[data-toolbar]").get_by_role("button", name="Add", exact=True).click()
        dialog = self.page.get_by_role("dialog")
        dialog.get_by_label("Type", exact=True).select_option("radius")
        expect(dialog.get_by_role("heading", name="Add RADIUS server")).to_be_visible()
        self.assertEqual(options_of(dialog.get_by_label("Protocol", exact=True)),
                         ["PAP", "MD5-CHAP", "MS-CHAPv1 (not supported yet)", "MS-CHAPv2 (not supported yet)"])
        expect(dialog.get_by_label("Authentication port")).to_have_value("1812")
        dialog.get_by_label("Services offered").select_option("auth")
        expect(dialog.get_by_label("Accounting port")).to_be_hidden()
        dialog.get_by_label("Services offered").select_option("acct")
        expect(dialog.get_by_label("Authentication port")).to_be_hidden()
        dialog.get_by_label("Services offered").select_option("both")
        dialog.get_by_label("Descriptive name").fill("HQ RADIUS")
        dialog.get_by_label("Hostname or IP address").fill("radius2.example.net")
        dialog.get_by_label("Shared Secret").fill(SECRET)
        dialog.get_by_role("button", name="Save").click()
        expect(self.row("HQ RADIUS")).to_be_visible()
        put = self.server.puts[-1]
        self.assertEqual(put["command"], "saveRadiusAuthServer")
        self.assertEqual((put["body"]["radius_secret"], put["body"]["radius_srvcs"], put["body"]["radius_auth_port"]), (SECRET, "both", 1812))

    def test_edit_never_shows_a_secret_and_keeps_the_name(self):
        self.servers()
        self.page.get_by_role("button", name="Edit Corp LDAP").click()
        dialog = self.page.get_by_role("dialog")
        expect(dialog.get_by_role("heading", name="Edit Corp LDAP")).to_be_visible()
        expect(dialog.get_by_label("Descriptive name")).to_have_value("Corp LDAP")
        expect(dialog.get_by_label("Descriptive name")).to_have_js_property("readOnly", True)
        expect(dialog.get_by_label("Type", exact=True)).to_have_count(0)
        expect(dialog.get_by_label("Initial Template")).to_have_count(0)
        expect(dialog.get_by_label("Peer Certificate Authority")).to_have_value("global")
        dialog.get_by_text("Bind credentials", exact=True).click()
        expect(dialog.get_by_label("Bind anonymous")).not_to_be_checked()
        expect(dialog.get_by_label("Password", exact=True)).to_have_value("")
        expect(dialog.get_by_text("Leave empty to keep the stored password.")).to_be_visible()
        self.assertNotIn("synthetic", dialog.inner_html())
        dialog.get_by_role("button", name="Save").click()
        expect(self.page.get_by_role("dialog")).to_have_count(0)
        body = self.server.puts[-1]["body"]
        self.assertEqual((body["id"], body["ldap_bindpw"], body["ldap_anon"], body["ldap_utf8"]), ("5f3a9c1e2b4d7", "", False, True))

    def test_duplicate_starts_a_new_server_without_a_name_or_a_secret(self):
        self.servers()
        self.page.get_by_role("button", name="Duplicate Corp RADIUS").click()
        dialog = self.page.get_by_role("dialog")
        expect(dialog.get_by_label("Descriptive name")).to_have_value("")
        expect(dialog.get_by_label("Hostname or IP address")).to_have_value("radius.example.net")
        expect(dialog.get_by_label("Shared Secret")).to_have_value("")
        dialog.get_by_label("Descriptive name").fill("Copy")
        dialog.get_by_label("Shared Secret").fill(SECRET)
        dialog.get_by_role("button", name="Save").click()
        expect(self.row("Copy")).to_be_visible()
        self.assertEqual(self.server.puts[-1]["body"]["id"], "")

    def test_the_container_picker_fills_the_field(self):
        self.servers()
        self.page.get_by_role("button", name="Edit Corp LDAP").click()
        dialog = self.page.get_by_role("dialog").first
        dialog.get_by_text("Search", exact=True).click()
        dialog.get_by_role("button", name="Select a container").click()
        picker = self.page.get_by_role("dialog", name="Select LDAP containers for authentication")
        expect(picker.get_by_label("CN=Users,DC=example,DC=net")).to_be_checked()
        picker.get_by_label("OU=Staff,DC=example,DC=net").check()
        picker.get_by_label("CN=Users,DC=example,DC=net").uncheck()
        picker.get_by_role("button", name="Save").click()
        expect(dialog.get_by_label("Authentication containers")).to_have_value("OU=Staff,DC=example,DC=net")
        put = self.server.puts[-1]
        self.assertEqual((put["command"], put["body"]["id"], put["body"]["test_username"]), ("testLdapAuthServer", "5f3a9c1e2b4d7", ""))

    # ---- Test and delete -----------------------------------------------------------------------------------------------
    def test_radius_test_needs_a_user_and_shows_the_steps(self):
        self.servers()
        self.page.get_by_role("button", name="Test Corp RADIUS").click()
        dialog = self.page.get_by_role("dialog", name="Test Corp RADIUS")
        dialog.get_by_role("button", name="Test", exact=True).click()
        expect(dialog.get_by_text("Enter a user name to test a RADIUS server.")).to_be_visible()
        self.assertEqual([p for p in self.server.puts if p["command"] == "testRadiusAuthServer"], [])
        dialog.get_by_label("Test user name").fill("alice")
        dialog.get_by_label("Test password").fill(SECRET)
        dialog.get_by_role("button", name="Test", exact=True).click()
        expect(dialog.get_by_text("RADIUS server")).to_be_visible()
        expect(dialog.get_by_text("Groups: netops")).to_be_visible()
        body = self.server.puts[-1]["body"]
        self.assertEqual((body["id"], body["radius_secret"], body["test_username"], body["test_password"]), ("6a4b0d2f3c5e8", "", "alice", SECRET))
        expect(dialog.get_by_label("Test password")).to_have_value("")
        dialog.get_by_role("button", name="Close").click()
        expect(self.page.get_by_role("dialog")).to_have_count(0)

    def test_ldap_test_works_without_a_user(self):
        self.servers()
        self.page.get_by_role("button", name="Test Corp LDAP").click()
        dialog = self.page.get_by_role("dialog", name="Test Corp LDAP")
        dialog.get_by_role("button", name="Test", exact=True).click()
        expect(dialog.get_by_text("Organizational units")).to_be_visible()
        expect(dialog.locator("[data-badge=pass]")).to_have_count(3)

    def test_delete_asks_first_and_removes_the_row(self):
        self.servers()
        questions = []
        self.page.on("dialog", lambda d: (questions.append(d.message), d.accept()))
        self.page.get_by_role("button", name="Delete Corp RADIUS").click()
        expect(self.page.locator("tbody tr")).to_have_count(2)
        self.assertEqual(questions, ["Delete the authentication server Corp RADIUS?"])
        self.assertEqual((self.server.puts[-1]["command"], self.server.puts[-1]["body"]["id"]), ("deleteAuthServer", "6a4b0d2f3c5e8"))

    def test_a_declined_delete_sends_nothing(self):
        self.servers()
        self.page.on("dialog", lambda d: d.dismiss())
        self.page.get_by_role("button", name="Delete Corp RADIUS").click()
        self.assertEqual(self.server.puts, [])

    def test_read_only_credential_sees_the_list_without_actions(self):
        self.server.writable = False
        self.servers()
        expect(self.page.locator("tbody tr")).to_have_count(3)
        expect(self.page.get_by_role("button", name="Add", exact=True)).to_have_count(0)
        expect(self.page.locator("tbody button")).to_have_count(0)

    def test_no_overflow_and_the_dialog_fits_a_phone(self):
        self.servers()
        for width in (360, 1280):
            self.page.set_viewport_size({"width": width, "height": 900})
            self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), width, f"list overflow at {width}")
        self.page.locator("[data-toolbar]").get_by_role("button", name="Add", exact=True).click()
        self.page.set_viewport_size({"width": 360, "height": 800})
        dialog = self.page.get_by_role("dialog")
        self.assertLessEqual(dialog.evaluate("node => node.scrollWidth - node.clientWidth"), 1)

    def test_menu_has_both_entries_and_the_tabs_link_them(self):
        self.sign_in("/overview")
        self.page.locator('.shell-group > summary[title="System"]').click()
        self.page.get_by_role("link", name="User Manager", exact=True).first.click()
        expect(self.page.get_by_role("link", name="Authentication Servers", exact=True)).to_be_visible()
        self.page.get_by_role("link", name="Authentication Servers", exact=True).click()
        expect(self.page.get_by_role("heading", name="Authentication Servers", exact=True)).to_be_visible()
        self.assertEqual(self.page.url, self.url + SERVERS)
        self.page.get_by_role("link", name="Settings", exact=True).first.click()
        self.assertEqual(self.page.url, self.url + SETTINGS)


if __name__ == "__main__":
    unittest.main()
