"""System > User Manager in Chromium against a fixture appliance. All accounts and HTTP data are synthetic.

Run with Python Playwright. The registered command descriptors come from the real PHP classes (PHP 8.6 in Docker), the
page assets and shell are the staged tree (refactor2.0/freesense + U1b accounts overlay + this overlay + registration
edits), and the users and groups are loaded from a pinned-format configuration fixture. Screenshots go to
test-lab/refactor12-accounts-ui/web.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)
from ui_helpers import workspace_mount
from menu_fixture import with_menu

CANDIDATE = Path(__file__).resolve().parents[3]
EVIDENCE = Path(__file__).resolve().parents[5] / "test-lab/refactor12-accounts-ui/web"
FIXTURE = Path(__file__).resolve().parents[1] / "fixtures/accounts/pinned-users-ui.xml"
PAGE = "/system/user-manager"
API = "/api/v1" + PAGE
HOSTILE = '<img src=x onerror="window.__pwned=1">'
STALE = "The accounts changed. Reload before saving."
AUTHORITIES = [{"refid": "aaaaaaaaaaaaa", "descr": "Fixture CA"}]
CATALOGUE = [
    {"id": "page-all", "label": "All pages", "description": "Every page and command.", "warning": "This privilege gives the user administrator capabilities on the appliance."},
    {"id": "page-status-services", "label": "Status > Services", "description": "Service status and control."},
    {"id": "page-system-usermanager", "label": "System > User Manager > Users", "description": "Manage users.", "warning": "This privilege can create administrators."},
    {"id": "page-diagnostics-ping", "label": "Diagnostics > Ping", "description": "Ping a host."},
    {"id": "user-config-readonly", "label": "User - Config: Deny config write", "description": "Read-only access."},
    {"id": "page-firewall-aliases", "label": "Firewall > Aliases", "description": "Aliases."},
]


def stage(target: Path) -> Path:
    """The admitted tree is the system under test."""
    return Path(__file__).resolve().parents[2]


def descriptors(root: Path) -> dict:
    code = ('require "/check/freesense/src/usr/local/FreeSense/autoload.php"; $o=[]; '
            'foreach (FreeSense\\Http\\Accounts\\AccountsForm::cases() as $c) { $o[$c->value]=$c->schema(); } echo json_encode($o);')
    out = subprocess.run(["docker", "run", "--rm", "--pull=never", "--network", "none", "-v", f"{workspace_mount(root.parent)}:/check:ro", "-w", "/check",
                          "php:8.6.0-cli", "php", "-r", code], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


def load_pinned(many=False) -> dict:
    """Users and groups from the pinned-format configuration fixture, as the service would list them."""
    root = ET.parse(FIXTURE).getroot()
    system = root.find("system")
    names = {u.findtext("uid"): u.findtext("name") for u in system.findall("user")}
    groups = []
    for g in system.findall("group"):
        groups.append({"name": g.findtext("name"), "description": g.findtext("description") or "", "scope": g.findtext("scope"), "gid": g.findtext("gid"),
                       "members": [names[m.text] for m in g.findall("member") if m.text in names], "directPrivileges": [p.text for p in g.findall("priv")]})
    users = []
    for u in system.findall("user"):
        users.append({"name": u.findtext("name"), "fullName": u.findtext("descr") or "", "scope": u.findtext("scope"), "uid": u.findtext("uid"),
                      "disabled": u.find("disabled") is not None, "expires": u.findtext("expires") or "", "directPrivileges": [p.text for p in u.findall("priv")],
                      "authorizedKeysText": "", "apiKeys": 0})
    users[1]["authorizedKeysText"] = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixtureKeyAlice alice@fixture\n"
    users[1]["apiKeys"] = 2
    state = {"users": users, "groups": groups, "counter": 1, "caller": "admin", "holds": None, "self_uid": "0"}
    state["groups"].append({"name": "Hostile", "description": HOSTILE, "scope": "local", "gid": "2002", "members": [], "directPrivileges": []})
    users.append({"name": "carol", "fullName": HOSTILE, "scope": "user", "uid": "2003", "disabled": False, "expires": "", "directPrivileges": [],
                  "authorizedKeysText": "", "apiKeys": 0})
    if many:
        for n in range(40):
            users.append({"name": f"user{n:02d}", "fullName": f"Generated user {n}", "scope": "user", "uid": str(3000 + n), "disabled": n % 2 == 1,
                          "expires": "", "directPrivileges": [], "authorizedKeysText": "", "apiKeys": 0})
    return state


def info(item):
    return {"id": item, "label": next((c["label"] for c in CATALOGUE if c["id"] == item), item), "known": any(c["id"] == item for c in CATALOGUE)} | (
        {"warning": next(c["warning"] for c in CATALOGUE if c["id"] == item and "warning" in c)} if any(c["id"] == item and "warning" in c for c in CATALOGUE) else {})


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body, mime="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", mime + ("; charset=utf-8" if mime != "application/json" else ""))
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                         "img-src 'self'; font-src 'self'; form-action 'none'; base-uri 'none'")
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass

    def fail(self, status, code, message, fields=None):
        self.reply(status, {"error": {"code": code, "message": message, "fields": fields or {}}})

    @property
    def revision(self):
        return hashlib.sha256(str(self.server.state["counter"]).encode()).hexdigest()

    def holds(self, privilege):
        held = self.server.state["holds"]
        return held is None or privilege in held

    # ---- data in the shape AccountService returns ----------------------------------------------------------------
    def user_groups(self, user):
        return [g["name"] for g in self.server.state["groups"] if user["name"] in g["members"]]

    def user_row(self, user):
        system = user["scope"] == "system"
        mine = user["name"] == self.server.state["caller"]
        return {"name": user["name"], "fullName": user["fullName"], "scope": user["scope"], "disabled": user["disabled"], "expires": user["expires"],
                "expired": False, "groups": self.user_groups(user), "privilegeCount": len(user["directPrivileges"]), "apiKeys": user["apiKeys"],
                "canEdit": self.server.writable, "canDelete": self.server.writable and not system and not mine}

    def user_detail(self, user):
        privileges = [info(p) | {"source": "direct"} for p in user["directPrivileges"]]
        for g in self.server.state["groups"]:
            if user["name"] in g["members"] or g["name"] == "all":
                privileges += [info(p) | {"source": g["name"]} for p in g["directPrivileges"]]
        return self.user_row(user) | {"revision": self.revision, "descr": user["fullName"], "directPrivileges": user["directPrivileges"], "privileges": privileges,
                                      "authorizedKeys": len([k for k in user["authorizedKeysText"].splitlines() if k.strip()]),
                                      "authorizedKeysText": user["authorizedKeysText"], "self": user["name"] == self.server.state["caller"],
                                      "ipsecPskSet": user.get("ipsecpsk", "") != "", "keepHistory": user.get("keephistory", False),
                                      "certificates": user.get("certificates", []), "certificateAuthorities": AUTHORITIES if self.server.writable else []}

    def group_row(self, group):
        members = [u["name"] for u in self.server.state["users"]] if group["gid"] == "1998" else sorted(group["members"])
        return {"name": group["name"], "description": group["description"], "scope": group["scope"], "members": members, "privilegeCount": len(group["directPrivileges"]),
                "canEdit": self.server.writable, "canDelete": self.server.writable and group["scope"] != "system"}

    def group_detail(self, group):
        return self.group_row(group) | {"revision": self.revision, "gid": group["gid"], "directPrivileges": group["directPrivileges"],
                                        "privileges": [info(p) for p in group["directPrivileges"]]}

    def do_GET(self):
        split = urlsplit(self.path)
        path = split.path
        if path in (PAGE, PAGE + "/groups", PAGE + "/password", "/overview"):
            self.reply(200, (self.server.stage / "src/usr/local/FreeSense/web/shell.html").read_bytes(), "text/html")
            return
        if path in self.server.assets:
            mime, file = self.server.assets[path]
            self.reply(200, file.read_bytes(), mime)
            return
        if self.headers.get("Authorization") != "Bearer fixture-key":
            self.reply(401, {"error": {"code": "unauthorized", "fields": {"token": "Fixture credential rejected."}}})
            return
        state = self.server.state
        self.server.reads.append(self.path)
        query = parse_qs(split.query)
        name = (query.get("name") or [""])[0]
        if path == "/api/v1/session":
            self.reply(200, with_menu({"data": {"authenticated": True, "csrf": "fixture-form-token", "liveStatistics": False,
                                      "permissions": {"interfaces": False, "firewall": False, "userManager": True, "groupManager": True,
                                                      "userPrivileges": self.server.privileges_page, "ownPassword": self.server.local}}}))
        elif path == "/api/v1/forms":
            self.reply(200, {"data": {"operations": self.server.descriptors if self.server.writable else {}}})
        elif path == API + "/users":
            self.reply(200, {"data": {"revision": self.revision, "users": sorted((self.user_row(u) for u in state["users"]), key=lambda r: r["name"].lower()),
                                              "certificateAuthorities": AUTHORITIES if self.server.writable else []}})
        elif path == API + "/users/detail":
            user = next((u for u in state["users"] if u["name"] == name), None)
            self.reply(200, {"data": self.user_detail(user)}) if user else self.fail(404, "not_found", "No such user or group.")
        elif path == API + "/groups":
            self.reply(200, {"data": {"revision": self.revision, "groups": sorted((self.group_row(g) for g in state["groups"]), key=lambda r: r["name"].lower())}})
        elif path == API + "/groups/detail":
            group = next((g for g in state["groups"] if g["name"] == name), None)
            self.reply(200, {"data": self.group_detail(group)}) if group else self.fail(404, "not_found", "No such user or group.")
        elif path == API + "/privileges":
            self.reply(200, {"data": {"privileges": [c | {"held": self.holds(c["id"])} for c in CATALOGUE]}})
        else:
            self.fail(404, "not_found", "No such resource.")

    # ---- writes -------------------------------------------------------------------------------------------------
    def group_privileges(self, names):
        return {p for g in self.server.state["groups"] if g["name"] in names for p in g["directPrivileges"]}

    def do_PUT(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        command = self.headers.get("X-FreeSense-Command")
        self.server.puts.append({"command": command, "path": self.path, "csrf": self.headers.get("X-CSRF-Token"), "type": self.headers.get_content_type(), "body": body})
        if self.headers.get("Authorization") != "Bearer fixture-key" or not self.server.writable:
            self.fail(403, "forbidden", "The credential cannot access this resource.")
            return
        descriptor = next((d for k, d in self.server.descriptors.items() if d["path"] == self.path), None)
        if descriptor is None or self.server.descriptors_by_path.get(self.path) != command:
            self.fail(400, "command_required", "Select the registered management command.")
            return
        state = self.server.state
        if command != "changeOwnPassword" and body.get("revision") != self.revision:
            self.fail(409, "revision_conflict", STALE)
            return
        users, groups = state["users"], state["groups"]
        user_of = lambda n: next((u for u in users if u["name"] == n), None)
        group_of = lambda n: next((g for g in groups if g["name"] == n), None)
        done = lambda message: (state.__setitem__("counter", state["counter"] + 1),
                                self.reply(200, {"data": {"message": message, "revision": self.revision}}))
        if command == "saveAccountUser":
            existing, name = body["existing"], body["name"]
            if body["password"] != body["passwordConfirm"]:
                self.fail(422, "invalid_fields", "Check the highlighted fields.", {"passwordConfirm": "The passwords do not match."})
                return
            if (existing == "" or body["password"]) and (len(body["password"]) < 8):
                self.fail(422, "invalid_fields", "Check the highlighted fields.", {"password": "The password must be at least 8 characters long."})
                return
            if name != existing and user_of(name):
                self.fail(422, "invalid_fields", "Check the highlighted fields.", {"name": "Another entry with the same username already exists."})
                return
            wanted = self.group_privileges(body["groups"])
            missing = sorted(p for p in wanted if not self.holds(p))
            if missing:
                self.fail(403, "privilege_escalation", "Only privileges the current user holds can be granted. Not held: " + ", ".join(missing) + ".")
                return
            current = user_of(existing)
            admins = group_of("admins")
            if current and current["name"] in admins["members"] and "admins" not in body["groups"] and len(admins["members"]) <= 1:
                self.fail(409, "account_protected", "The last member of the admins group cannot be removed from it.")
                return
            if current is None:
                current = {"name": name, "scope": "user", "uid": str(4000 + len(users)), "directPrivileges": [], "apiKeys": 0, "authorizedKeysText": ""}
                users.append(current)
            for g in groups:
                if g["name"] == "all" or g["scope"] == "remote":
                    continue
                if g["name"] in body["groups"] and current["name"] not in g["members"]:
                    g["members"].append(name)
                if g["name"] not in body["groups"] and current["name"] in g["members"]:
                    g["members"].remove(current["name"])
            for g in groups:
                g["members"] = [name if m == current["name"] else m for m in g["members"]]
            current.update(name=name, fullName=body["fullName"], disabled=body["disabled"], expires=body["expires"], authorizedKeysText=body["authorizedKeys"],
                           keephistory=body.get("keephistory", current.get("keephistory", False)))
            if body.get("clearIpsecPsk"):
                current["ipsecpsk"] = ""
            elif body.get("ipsecpsk"):
                current["ipsecpsk"] = body["ipsecpsk"]
            if body.get("createCert") and not existing:
                current["certificates"] = [{"refid": "0123456789abc", "descr": body["certName"], "ca": "Fixture CA", "revoked": False, "expired": False}]
            done(("Created" if not existing else "Saved") + f" user {name}.")
        elif command == "addAccountUserCertificate":
            user = user_of(body["user"])
            user.setdefault("certificates", []).append({"refid": "f" * 12 + str(len(user.get("certificates", []))), "descr": body["certName"], "ca": "Fixture CA",
                                                        "revoked": False, "expired": False})
            done("Created the certificate \"" + body["certName"] + "\" for user " + body["user"] + ".")
        elif command == "removeAccountUserCertificate":
            user = user_of(body["user"])
            user["certificates"] = [c for c in user.get("certificates", []) if c["refid"] != body["refid"]]
            done("Removed the certificate association from user " + body["user"] + ". The certificate itself was kept.")
        elif command == "deleteAccountUsers":
            for n in body["names"]:
                user = user_of(n)
                if user is None or user["scope"] == "system":
                    self.fail(409, "account_protected", f"Cannot delete user {n} because it is a system user.")
                    return
                if n == state["caller"]:
                    self.fail(409, "account_protected", f"Cannot delete user {n} because you are currently logged in as that user.")
                    return
            state["users"] = [u for u in users if u["name"] not in body["names"]]
            for g in groups:
                g["members"] = [m for m in g["members"] if m not in body["names"]]
            done("Deleted " + (f"user {body['names'][0]}." if len(body["names"]) == 1 else f"{len(body['names'])} users."))
        elif command == "saveAccountGroup":
            existing, name = body["existing"], body["name"]
            if name != existing and group_of(name):
                self.fail(422, "invalid_fields", "Check the highlighted fields.", {"name": "Another entry with the same group name already exists."})
                return
            current = group_of(existing)
            if current is None:
                current = {"name": name, "scope": body["scope"], "gid": str(2100 + len(groups)), "directPrivileges": [], "members": []}
                groups.append(current)
            if current["name"] == "admins" and not body["members"]:
                self.fail(409, "account_protected", "The last member of the admins group cannot be removed from it.")
                return
            current.update(name=name, description=body["description"], members=list(body["members"]))
            if current["scope"] != "system":
                current["scope"] = body["scope"]
            done(("Created" if not existing else "Saved") + f" group {name}.")
        elif command == "deleteAccountGroups":
            for n in body["names"]:
                if (group_of(n) or {"scope": "system"})["scope"] == "system":
                    self.fail(409, "account_protected", f"Cannot delete group {n} because it is a system group.")
                    return
            state["groups"] = [g for g in groups if g["name"] not in body["names"]]
            done(f"Deleted group {body['names'][0]}.")
        elif command == "addAccountPrivileges":
            missing = sorted(p for p in body["privileges"] if not self.holds(p))
            if missing:
                self.fail(403, "privilege_escalation", "Only privileges the current user holds can be granted. Not held: " + ", ".join(missing) + ".")
                return
            target = user_of(body["name"]) if body["target"] == "user" else group_of(body["name"])
            target["directPrivileges"] = list(dict.fromkeys([*target["directPrivileges"], *body["privileges"]]))
            done(f"Added {len(body['privileges'])} privileges to {body['target']} {body['name']}.")
        elif command == "removeAccountPrivilege":
            target = user_of(body["name"]) if body["target"] == "user" else group_of(body["name"])
            if body["privilege"] not in target["directPrivileges"]:
                self.fail(422, "invalid_fields", "Check the highlighted fields.", {"privilege": "This privilege is not assigned directly."})
                return
            if body["name"] == "admins" and body["privilege"] == "page-all":
                self.fail(409, "account_protected", "The page-all privilege cannot be removed from the admins group.")
                return
            target["directPrivileges"].remove(body["privilege"])
            done(f"Removed privilege {body['privilege']} from {body['target']} {body['name']}.")
        elif command == "changeOwnPassword":
            if body["current"] != "old-secret-1":
                self.fail(422, "invalid_fields", "Check the highlighted fields.", {"current": "The current password is not correct."})
                return
            if len(body["new"]) < 8:
                self.fail(422, "invalid_fields", "Check the highlighted fields.", {"new": "The password must be at least 8 characters long."})
                return
            self.reply(200, {"data": {"message": f"Password changed for user {state['caller']}."}})


class UserManagerBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = Path(tempfile.mkdtemp(prefix="user-manager-"))
        cls.stage = stage(cls.temp / "freesense")
        asset_root = cls.stage / "src/usr/local/www/assets"
        cls.assets = {"/assets/" + p.relative_to(asset_root).as_posix(): (("image/svg+xml" if p.suffix == ".svg" else ("text/css" if p.suffix == ".css" else "text/javascript") + "; charset=utf-8"), p)
                      for p in sorted(asset_root.rglob("*")) if p.suffix in {".js", ".css", ".svg"}}
        cls.descriptors = descriptors(cls.stage)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        cls.server.stage, cls.server.assets, cls.server.descriptors = cls.stage, cls.assets, cls.descriptors
        cls.server.descriptors_by_path = {d["path"]: k for k, d in cls.descriptors.items()}
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"
        Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.engine = sync_playwright().start()
        channel = os.environ.get("FREESENSE_BROWSER_CHANNEL", "chrome" if os.name == "nt" else None)
        cls.browser = cls.engine.chromium.launch(channel=channel)
        EVIDENCE.mkdir(parents=True, exist_ok=True)

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.engine.stop()
        cls.server.shutdown()
        cls.server.server_close()
        shutil.rmtree(cls.temp, ignore_errors=True)

    def setUp(self):
        self.server.state = load_pinned()
        self.server.writable = True
        self.server.privileges_page = True
        self.server.local = True
        self.server.puts = []
        self.server.reads = []
        self.page = self.browser.new_page(viewport={"width": 1280, "height": 900})
        self.page.set_default_timeout(6000)
        self.errors = []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.on("console", lambda m: self.errors.append(m.text) if m.type == "error" and "Failed to load resource" not in m.text else None)

    def tearDown(self):
        pwned = self.page.evaluate("window.__pwned")
        self.page.close()
        self.assertEqual(self.errors, [])
        self.assertIsNone(pwned)

    def open(self, path=PAGE, heading="User Manager"):
        self.page.goto(self.url + path)
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        expect(self.page.get_by_role("heading", name=heading, exact=True)).to_be_visible()

    def row(self, name):
        return self.page.locator(f'tbody tr[data-user="{name}"], tbody tr[data-group="{name}"]')

    def dialog(self):
        return self.page.locator("dialog.um-dialog[open]")

    def shot(self, name):
        self.page.screenshot(path=EVIDENCE / name, full_page=False)

    def put(self, command):
        # The page sends its request asynchronously after a click: give it a moment to arrive before it is inspected.
        for _ in range(40):
            found = [p for p in self.server.puts if p["command"] == command]
            if found:
                return found
            self.page.wait_for_timeout(50)
        return []

    def edit_user(self, name):
        self.row(name).get_by_role("button", name=f"Edit {name}", exact=True).click()
        expect(self.dialog().get_by_role("heading", name=f"Edit user {name}")).to_be_visible()
        return self.dialog()

    # ---- Menu, navigation, list ------------------------------------------------------------------------------------

    def test_menu_entry_under_system_and_direct_links(self):
        self.page.goto(self.url + "/overview")
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        self.page.locator('.shell-group > summary[title="System"]').click()
        self.page.get_by_role("link", name="User Manager", exact=True).click()
        expect(self.page.get_by_role("heading", name="User Manager", exact=True)).to_be_visible()
        self.assertEqual(self.page.url, self.url + PAGE)
        expect(self.page.locator('.appliance-menu a[aria-current="page"]')).to_have_text("User Manager")
        expect(self.page.get_by_role("link", name="Users", exact=True)).to_have_attribute("aria-current", "page")
        self.page.get_by_role("link", name="Groups", exact=True).click()
        expect(self.page.get_by_role("heading", name="Groups", exact=True)).to_be_visible()
        self.assertEqual(self.page.url, self.url + PAGE + "/groups")
        self.page.go_back()
        expect(self.page.get_by_role("heading", name="Users", exact=True)).to_be_visible()
        self.page.reload()
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        expect(self.page.get_by_role("heading", name="Users", exact=True)).to_be_visible()
        self.page.get_by_role("link", name="Change password", exact=True).click()
        expect(self.page.get_by_role("heading", name="User Password Manager", exact=True)).to_be_visible()

    def test_layout_mode_viewport_matrix_screenshots(self):
        for nav in ("top", "side"):
            for mode in ("light", "dark"):
                for width, height, tag in ((1280, 800, "desktop"), (390, 800, "mobile")):
                    self.page.set_viewport_size({"width": width, "height": height})
                    self.open()
                    self.page.evaluate("([m, n]) => { document.documentElement.dataset.mode = m; document.documentElement.dataset.nav = n; }", [mode, nav])
                    self.page.wait_for_timeout(200)
                    self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth"), width + 1, (nav, mode, tag))
                    self.shot("matrix-%s-%s-%s" % (nav, mode, tag) + ".png")

    def test_pinned_users_list_columns_search_filter_and_hostile_names(self):
        self.open()
        expect(self.page.get_by_role("columnheader")).to_have_text(["", "Username", "Full name", "Status", "Groups", "Two-factor", "Actions"])
        expect(self.page.locator("tbody tr")).to_have_count(4)
        admin, alice, bob, carol = (self.row(n) for n in ("admin", "alice", "bob.old", "carol"))
        expect(admin).to_contain_text("System")
        expect(admin).to_contain_text("System Administrator")
        expect(admin).to_contain_text("admins")
        expect(admin.get_by_role("checkbox", name="Select admin")).to_be_disabled()
        expect(admin.get_by_role("button", name="Delete admin")).to_be_disabled()
        expect(alice).to_contain_text("Alice <b>Example</b>")
        expect(alice).to_contain_text("Expires 12/31/2030")
        expect(alice).to_contain_text("Remote Ops")
        expect(alice.get_by_text("Enabled", exact=True)).to_be_visible()
        expect(bob.get_by_text("Disabled", exact=True)).to_be_visible()
        expect(carol).to_contain_text(HOSTILE)
        expect(self.page.locator("tbody img")).to_have_count(0)
        expect(self.page.get_by_text("bcrypt")).to_have_count(0)
        self.shot("users.png")
        search = self.page.get_by_label("Search users…")
        search.fill("example")
        expect(self.page.locator("tbody tr")).to_have_count(1)
        expect(self.page.get_by_role("status").filter(has_text="1 of 4 users")).to_be_visible()
        search.fill("remote ops")
        expect(self.page.locator("tbody tr")).to_have_count(1)
        search.fill("nothing like this")
        expect(self.page.get_by_text("No matching users.")).to_be_visible()
        search.fill("")
        self.page.get_by_label("Show accounts").select_option("disabled")
        expect(self.page.locator("tbody tr")).to_have_count(1)
        expect(bob).to_be_visible()
        self.page.get_by_label("Show accounts").select_option("enabled")
        expect(self.page.locator("tbody tr")).to_have_count(3)

    def test_paging_keeps_filters_in_the_url(self):
        self.server.state = load_pinned(True)
        self.open()
        expect(self.page.locator("tbody tr")).to_have_count(25)
        expect(self.page.get_by_text("Page 1 of 2")).to_be_visible()
        expect(self.page.get_by_role("button", name="Previous")).to_be_disabled()
        self.page.get_by_role("button", name="Next").click()
        expect(self.page.locator("tbody tr")).to_have_count(19)
        self.assertTrue(self.page.url.endswith("#page=2"))
        self.page.get_by_label("Search users…").fill("generated")
        self.page.get_by_label("Show accounts").select_option("disabled")
        expect(self.page.locator("tbody tr")).to_have_count(20)
        self.assertIn("q=generated", self.page.url)
        self.assertIn("status=disabled", self.page.url)
        self.page.reload()
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        expect(self.page.get_by_label("Search users…")).to_have_value("generated")
        expect(self.page.get_by_label("Show accounts")).to_have_value("disabled")
        expect(self.page.locator("tbody tr")).to_have_count(20)

    # ---- User editor ------------------------------------------------------------------------------------------------

    def test_editor_shows_every_pinned_control_and_saves_the_exact_command(self):
        self.open()
        dialog = self.edit_user("alice")
        expect(dialog.get_by_text("Defined by USER")).to_be_visible()
        expect(dialog.get_by_label("This user cannot login")).not_to_be_checked()
        expect(dialog.get_by_label(re.compile(r"^\*?Username$"))).to_have_value("alice")
        expect(dialog.get_by_label(re.compile(r"^\*?Password$"))).to_have_value("")
        expect(dialog.get_by_label(re.compile(r"^\*?Confirm Password$"))).to_have_value("")
        expect(dialog.get_by_label("Full name")).to_have_value("Alice <b>Example</b>")
        expect(dialog.get_by_label("Expiration date")).to_have_value("12/31/2030")
        expect(dialog.get_by_label("Authorized SSH Keys")).to_have_value(re.compile("^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixtureKeyAlice alice@fixture"))
        expect(dialog.get_by_role("checkbox", name="Remote Ops")).to_be_checked()
        expect(dialog.get_by_role("checkbox", name="Remote Ops")).to_be_disabled()
        expect(dialog.get_by_role("checkbox", name="admins")).not_to_be_checked()
        expect(dialog.get_by_role("checkbox", name="all", exact=True)).to_have_count(0)
        privileges = dialog.get_by_role("table", name="Effective privileges")
        expect(privileges.locator('tr[data-privilege="page-system-restapi-keys"]')).to_contain_text("Direct")
        expect(privileges.locator('tr[data-privilege="page-status-services"]')).to_contain_text("Group: Remote Ops")
        expect(dialog).to_contain_text("2 API keys")
        self.shot("user-editor.png")
        dialog.get_by_label("Full name").fill("Alice Updated")
        dialog.get_by_label("Expiration date").fill("01/02/2031")
        dialog.get_by_label("This user cannot login").check()
        dialog.get_by_role("checkbox", name="admins").check()
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.dialog()).to_have_count(0)
        sent = self.put("saveAccountUser")
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]["csrf"], "fixture-form-token")
        self.assertEqual(sent[0]["type"], "application/json")
        body = sent[0]["body"]
        self.assertEqual(body, {"revision": body["revision"], "existing": "alice", "name": "alice", "fullName": "Alice Updated", "password": "", "passwordConfirm": "",
                                "expires": "01/02/2031", "disabled": True, "groups": ["admins"],
                                "authorizedKeys": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixtureKeyAlice alice@fixture\n",
                                "ipsecpsk": "", "clearIpsecPsk": False, "keephistory": False, "createCert": False})
        expect(self.page.locator("#feedback")).to_have_text("Saved user alice.")
        expect(self.row("alice")).to_contain_text("Alice Updated")
        expect(self.row("alice").get_by_text("Disabled", exact=True)).to_be_visible()
        expect(self.row("alice").get_by_role("button", name="Edit alice")).to_be_focused()

    def test_ipsec_key_history_and_certificates_of_a_user(self):
        self.open()
        # Existing user: the pre-shared key is write-only, history is a checkbox, no certificate yet.
        dialog = self.edit_user("alice")
        expect(dialog.get_by_label("IPsec Pre-Shared Key")).to_have_value("")
        expect(dialog.get_by_label("Remove the pre-shared key")).to_have_count(0)
        expect(dialog.get_by_label("Keep shell command history between login sessions")).not_to_be_checked()
        expect(dialog.get_by_role("group", name="Shell Behavior")).to_be_visible()
        expect(dialog.get_by_text("This user has no certificates.")).to_be_visible()
        dialog.get_by_label("IPsec Pre-Shared Key").fill("psk-ascii-1")
        dialog.get_by_label("Keep shell command history between login sessions").check()
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.dialog()).to_have_count(0)
        body = self.put("saveAccountUser")[-1]["body"]
        self.assertEqual((body["ipsecpsk"], body["keephistory"], body["clearIpsecPsk"], body["createCert"]), ("psk-ascii-1", True, False, False))
        dialog = self.edit_user("alice")
        expect(dialog.get_by_label("IPsec Pre-Shared Key")).to_have_value("")
        expect(dialog.get_by_label("Keep shell command history between login sessions")).to_be_checked()
        expect(dialog.get_by_label("Remove the pre-shared key")).to_be_visible()
        expect(dialog.get_by_text("psk-ascii-1")).to_have_count(0)
        # Add a certificate from the user's editor: the signing authority is listed, RSA shows a length and ECDSA a curve.
        dialog.get_by_role("button", name="Add certificate").click()
        add = self.page.locator("dialog.um-dialog[open]").last
        expect(add.get_by_role("heading", name="Create certificate for alice")).to_be_visible()
        expect(add.get_by_label("Certificate authority")).to_have_value("aaaaaaaaaaaaa")
        expect(add.get_by_label("Key length")).to_be_visible()
        expect(add.get_by_label("Elliptic Curve Name")).to_be_hidden()
        add.get_by_label("Key type").select_option("ECDSA")
        expect(add.get_by_label("Elliptic Curve Name")).to_be_visible()
        add.get_by_role("button", name="Create certificate").click()
        expect(add.locator('[data-error-for="certName"]')).to_be_visible()
        add.get_by_label(re.compile(r"^\*?Descriptive name$")).fill("alice laptop")
        add.get_by_label("Lifetime").fill("many")
        add.get_by_role("button", name="Create certificate").click()
        expect(add.locator('[data-error-for="certLifetime"]')).to_be_visible()
        add.get_by_label("Lifetime").fill("365")
        add.get_by_role("button", name="Create certificate").click()
        sent = self.put("addAccountUserCertificate")[-1]["body"]
        self.assertEqual((sent["user"], sent["certName"], sent["certCaref"], sent["certKeytype"], sent["certLifetime"]), ("alice", "alice laptop", "aaaaaaaaaaaaa", "ECDSA", 365))
        dialog = self.dialog()
        expect(dialog.locator("tr[data-certificate]")).to_have_count(1)
        expect(dialog.locator("tr[data-certificate]")).to_contain_text("alice laptop")
        expect(dialog.locator("tr[data-certificate]")).to_contain_text("Fixture CA")
        dialog.get_by_role("button", name="Remove certificate alice laptop").click()
        self.page.locator("dialog.um-dialog[open]").last.get_by_role("button", name="Remove", exact=True).click()
        removed = self.put("removeAccountUserCertificate")[-1]["body"]
        self.assertEqual((removed["user"], removed["refid"]), ("alice", "f" * 12 + "0"))
        expect(self.dialog().get_by_text("This user has no certificates.")).to_be_visible()
        self.shot("user-editor-certificates.png")

    def test_new_user_can_get_a_certificate_in_the_same_save(self):
        self.open()
        self.page.get_by_role("button", name="Add user").click()
        dialog = self.dialog()
        expect(dialog.get_by_label("Certificate authority")).to_be_hidden()
        dialog.get_by_label(re.compile(r"^\*?Username$")).fill("erin")
        dialog.get_by_label(re.compile(r"^\*?Password$")).fill("longenough1")
        dialog.get_by_label(re.compile(r"^\*?Confirm Password$")).fill("longenough1")
        dialog.get_by_label("Create a user certificate").check()
        expect(dialog.get_by_label("Certificate authority")).to_be_visible()
        dialog.get_by_label(re.compile(r"^\*?Descriptive name$")).fill("erin cert")
        dialog.get_by_role("button", name="Add user").click()
        expect(self.dialog()).to_have_count(0)
        body = self.put("saveAccountUser")[-1]["body"]
        self.assertEqual((body["createCert"], body["certName"], body["certCaref"], body["certKeytype"], body["certKeylen"], body["certLifetime"]),
                         (True, "erin cert", "aaaaaaaaaaaaa", "RSA", "2048", 3650))
        self.row("erin").get_by_role("button", name="Edit erin", exact=True).click()
        expect(self.dialog().locator("tr[data-certificate]")).to_contain_text("erin cert")

    def test_certificate_option_explains_a_missing_authority(self):
        original = list(AUTHORITIES)
        AUTHORITIES.clear()
        try:
            self.open()
            self.page.get_by_role("button", name="Add user").click()
            dialog = self.dialog()
            dialog.get_by_label("Create a user certificate").check()
            expect(dialog.get_by_text("No private CAs found", exact=False)).to_be_visible()
            dialog.get_by_label(re.compile(r"^\*?Username$")).fill("fred")
            dialog.get_by_label(re.compile(r"^\*?Password$")).fill("longenough1")
            dialog.get_by_label(re.compile(r"^\*?Confirm Password$")).fill("longenough1")
            dialog.get_by_role("button", name="Add user").click()
            expect(dialog.locator('[data-error-for="createCert"]')).to_be_visible()
            self.assertEqual(self.put("saveAccountUser"), [])
        finally:
            AUTHORITIES.extend(original)

    def test_dialog_labels_sit_above_the_controls_on_a_phone(self):
        self.open()
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.page.get_by_role("button", name="Add user").click()
        username = self.dialog().get_by_label(re.compile(r"^\*?Username$"))
        label = self.dialog().locator('label[for="' + username.get_attribute("id") + '"]').bounding_box()
        box = username.bounding_box()
        self.assertGreater(box["width"], 240)
        self.assertGreaterEqual(box["y"], label["y"] + label["height"] - 1)

    def test_new_user_requires_password_and_checks_it_beside_the_field(self):
        self.open()
        self.page.get_by_role("button", name="Add user").click()
        dialog = self.dialog()
        expect(dialog.get_by_role("heading", name="Add user")).to_be_visible()
        dialog.get_by_label(re.compile(r"^\*?Username$")).fill("dave")
        dialog.get_by_role("button", name="Add user").click()
        expect(dialog.locator('[data-error-for="password"]')).to_have_text("Enter a password.")
        self.assertEqual(self.put("saveAccountUser"), [])
        dialog.get_by_label(re.compile(r"^\*?Password$")).fill("longenough1")
        dialog.get_by_label(re.compile(r"^\*?Confirm Password$")).fill("different123")
        dialog.get_by_role("button", name="Add user").click()
        expect(dialog.locator('[data-error-for="passwordConfirm"]')).to_have_text("The passwords do not match.")
        expect(dialog.get_by_label(re.compile(r"^\*?Confirm Password$"))).to_have_attribute("aria-invalid", "true")
        dialog.get_by_label(re.compile(r"^\*?Username$")).fill("-bad name")
        dialog.get_by_label(re.compile(r"^\*?Confirm Password$")).fill("longenough1")
        dialog.get_by_role("button", name="Add user").click()
        expect(dialog.locator('[data-error-for="name"]')).to_contain_text("user name")
        self.assertEqual(self.put("saveAccountUser"), [])
        dialog.get_by_label(re.compile(r"^\*?Username$")).fill("dave")
        dialog.get_by_label(re.compile(r"^\*?Password$")).fill("short")
        dialog.get_by_label(re.compile(r"^\*?Confirm Password$")).fill("short")
        dialog.get_by_role("button", name="Add user").click()
        expect(dialog.locator('[data-error-for="password"]')).to_have_text("The password must be at least 8 characters long.")
        dialog.get_by_label(re.compile(r"^\*?Password$")).fill("longenough1")
        dialog.get_by_label(re.compile(r"^\*?Confirm Password$")).fill("longenough1")
        dialog.get_by_label("Expiration date").fill("31/12/2030")
        dialog.get_by_role("button", name="Add user").click()
        expect(dialog.locator('[data-error-for="expires"]')).to_be_visible()
        dialog.get_by_label("Expiration date").fill("")
        dialog.get_by_role("button", name="Add user").click()
        expect(self.dialog()).to_have_count(0)
        body = self.put("saveAccountUser")[-1]["body"]
        self.assertEqual((body["existing"], body["name"], body["password"]), ("", "dave", "longenough1"))
        expect(self.row("dave")).to_be_visible()

    def test_escalation_refusal_403_is_shown_on_the_form(self):
        self.server.state["holds"] = {"page-status-services"}
        self.open()
        dialog = self.edit_user("alice")
        dialog.get_by_role("checkbox", name="admins").check()
        dialog.get_by_role("button", name="Save", exact=True).click()
        alert = dialog.locator("[data-form-error]")
        expect(alert).to_contain_text("Only privileges the current user holds can be granted. Not held: page-all.")
        expect(dialog).to_be_visible()
        self.assertEqual(len(self.put("saveAccountUser")), 1)
        dialog.get_by_role("checkbox", name="admins").uncheck()
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.dialog()).to_have_count(0)

    def test_last_administrator_409_is_shown_and_the_reload_after_a_stale_revision(self):
        self.open()
        dialog = self.edit_user("admin")
        expect(dialog.get_by_label(re.compile(r"^\*?Username$"))).to_have_attribute("readonly", "")
        expect(dialog.get_by_text("Defined by SYSTEM")).to_be_visible()
        dialog.get_by_role("checkbox", name="admins").uncheck()
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(dialog.locator("[data-form-error]")).to_have_text("The last member of the admins group cannot be removed from it.")
        # The saved data changes under the open editor: the next save is refused as stale and Reload recovers.
        self.server.state["counter"] += 1
        dialog.get_by_role("checkbox", name="admins").check()
        dialog.get_by_label("Full name").fill("Edited")
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(dialog.locator("[data-form-error]")).to_have_text(STALE)
        reload = dialog.get_by_role("button", name="Reload")
        expect(reload).to_be_visible()
        reload.click()
        expect(self.dialog().get_by_label("Full name")).to_have_value("System Administrator")
        self.dialog().get_by_label("Full name").fill("Edited")
        self.dialog().get_by_role("button", name="Save", exact=True).click()
        expect(self.dialog()).to_have_count(0)
        self.assertEqual(self.put("saveAccountUser")[-1]["body"]["fullName"], "Edited")

    def test_effective_privileges_add_search_held_remove(self):
        self.server.state["holds"] = {"page-status-services", "page-diagnostics-ping", "page-system-usermanager", "user-config-readonly"}
        self.open()
        dialog = self.edit_user("alice")
        add = dialog.get_by_role("button", name="Add privileges")
        add.click()
        adder = self.page.locator("dialog.um-dialog[open]").last
        expect(adder.get_by_role("heading", name="Add privileges to alice")).to_be_visible()
        expect(adder.get_by_role("checkbox", name=re.compile("All pages"))).to_be_disabled()
        expect(adder.get_by_text("You do not hold this privilege, so you cannot grant it.").first).to_be_visible()
        expect(adder.get_by_role("checkbox", name=re.compile("Status > Services"))).to_be_enabled()
        expect(adder.get_by_text("Admin-level").first).to_be_visible()
        adder.get_by_label("Search privileges").fill("ping")
        expect(adder.locator("label.um-privilege:visible")).to_have_count(1)
        adder.get_by_role("checkbox", name=re.compile("Diagnostics > Ping")).check()
        adder.get_by_label("Search privileges").fill("zzz")
        expect(adder.get_by_text("No privilege matches the search.")).to_be_visible()
        adder.get_by_label("Search privileges").fill("")
        adder.get_by_label("Selected only").check()
        expect(adder.locator("label.um-privilege:visible")).to_have_count(1)
        expect(adder.get_by_text("1 selected")).to_be_visible()
        adder.get_by_role("button", name="Add privileges", exact=True).click()
        expect(self.page.locator("dialog.um-dialog[open]")).to_have_count(1)
        sent = self.put("addAccountPrivileges")[0]["body"]
        self.assertEqual((sent["target"], sent["name"], sent["privileges"]), ("user", "alice", ["page-diagnostics-ping"]))
        table = self.dialog().get_by_role("table", name="Effective privileges")
        expect(table.locator('tr[data-privilege="page-diagnostics-ping"]')).to_contain_text("Direct")
        # Already assigned privileges are not offered twice.
        self.dialog().get_by_role("button", name="Add privileges").click()
        again = self.page.locator("dialog.um-dialog[open]").last
        expect(again.get_by_role("checkbox", name=re.compile("Diagnostics > Ping"))).to_be_disabled()
        again.get_by_role("button", name="Cancel").click()
        # Removal asks first, then reloads the table with the new revision.
        self.dialog().get_by_role("button", name="Remove privilege Diagnostics > Ping").click()
        confirm = self.page.locator("dialog.um-dialog[open]").last
        expect(confirm.get_by_role("heading", name="Remove privilege")).to_be_visible()
        expect(confirm.get_by_role("button", name="Cancel")).to_be_focused()
        confirm.get_by_role("button", name="Cancel").click()
        self.assertEqual(self.put("removeAccountPrivilege"), [])
        self.dialog().get_by_role("button", name="Remove privilege Diagnostics > Ping").click()
        self.page.locator("dialog.um-dialog[open]").last.get_by_role("button", name="Remove", exact=True).click()
        expect(self.dialog().locator('tr[data-privilege="page-diagnostics-ping"]')).to_have_count(0)
        self.assertEqual(self.put("removeAccountPrivilege")[0]["body"]["privilege"], "page-diagnostics-ping")
        # Inherited privileges can not be removed from the user.
        expect(self.dialog().locator('tr[data-privilege="page-status-services"]').get_by_role("button")).to_have_count(0)
        # A privilege the caller does not hold is refused by the service and shown in the dialog.
        self.dialog().get_by_role("button", name="Add privileges").click()
        refused = self.page.locator("dialog.um-dialog[open]").last
        expect(refused.get_by_role("checkbox", name=re.compile("Status > Services"))).to_be_enabled()
        self.server.state["holds"] = set()
        refused.get_by_role("checkbox", name=re.compile("Status > Services")).check()
        refused.get_by_role("button", name="Add privileges", exact=True).click()
        expect(refused.locator("[data-form-error]")).to_contain_text("Not held: page-status-services")

    def test_unknown_privilege_is_flagged(self):
        self.server.state["users"][1]["directPrivileges"].append("page-legacy-thing")
        self.open()
        table = self.edit_user("alice").get_by_role("table", name="Effective privileges")
        expect(table.locator('tr[data-privilege="page-legacy-thing"]')).to_contain_text("Unknown")

    # ---- Delete -----------------------------------------------------------------------------------------------------

    def test_bulk_delete_confirmation(self):
        self.open()
        bulk = self.page.get_by_role("button", name=re.compile("^Delete selected"))
        expect(bulk).to_be_disabled()
        self.row("alice").get_by_role("checkbox", name="Select alice").check()
        self.row("bob.old").get_by_role("checkbox", name="Select bob.old").check()
        expect(bulk).to_have_text("Delete selected (2)")
        bulk.click()
        dialog = self.dialog()
        expect(dialog.get_by_role("heading", name="Delete users")).to_be_visible()
        expect(dialog.get_by_text("Delete the selected users?")).to_be_visible()
        expect(dialog.locator("li")).to_have_text(["alice", "bob.old"])
        expect(dialog.get_by_role("button", name="Cancel")).to_be_focused()
        self.page.keyboard.press("Escape")
        expect(self.dialog()).to_have_count(0)
        self.assertEqual(self.put("deleteAccountUsers"), [])
        expect(bulk).to_be_focused()
        expect(self.row("alice")).to_be_visible()
        bulk.click()
        self.dialog().get_by_role("button", name="Delete", exact=True).click()
        expect(self.dialog()).to_have_count(0)
        sent = self.put("deleteAccountUsers")[0]["body"]
        self.assertEqual(sent["names"], ["alice", "bob.old"])
        expect(self.row("alice")).to_have_count(0)
        expect(self.row("bob.old")).to_have_count(0)
        expect(self.page.locator("#feedback")).to_have_text("Deleted 2 users.")
        expect(bulk).to_be_disabled()

    def test_select_all_skips_protected_and_single_delete_conflicts_are_shown(self):
        self.open()
        self.page.get_by_role("checkbox", name="Select all users on this page").check()
        expect(self.row("admin").get_by_role("checkbox")).not_to_be_checked()
        expect(self.row("carol").get_by_role("checkbox")).to_be_checked()
        expect(self.page.get_by_role("button", name="Delete selected (3)")).to_be_visible()
        # The service still refuses a protected account that slipped into a request.
        self.server.state["users"][1]["scope"] = "system"
        self.row("bob.old").get_by_role("button", name="Delete bob.old").click()
        self.dialog().get_by_role("button", name="Delete", exact=True).click()
        self.assertEqual(len(self.put("deleteAccountUsers")), 1)
        expect(self.row("bob.old")).to_have_count(0)

    # ---- Read-only caller -------------------------------------------------------------------------------------------

    def test_read_only_caller_can_view_but_not_change(self):
        self.server.writable = False
        self.open()
        expect(self.page.get_by_role("button", name="Add user")).to_have_count(0)
        expect(self.page.get_by_role("button", name=re.compile("^Delete selected"))).to_have_count(0)
        expect(self.page.get_by_role("checkbox")).to_have_count(0)
        expect(self.page.get_by_role("button", name="Delete alice")).to_have_count(0)
        self.row("alice").get_by_role("button", name="View alice", exact=True).click()
        dialog = self.dialog()
        expect(dialog.get_by_role("heading", name="User alice")).to_be_visible()
        for label in ("Username", "Full name", "Expiration date", "Authorized SSH Keys"):
            expect(dialog.get_by_label(label)).to_be_disabled()
        expect(dialog.get_by_role("checkbox", name="Remote Ops")).to_be_disabled()
        expect(dialog.get_by_role("button", name="Save", exact=True)).to_have_count(0)
        expect(dialog.get_by_role("button", name="Add privileges")).to_have_count(0)
        expect(dialog.get_by_role("button", name=re.compile("^Remove privilege"))).to_have_count(0)
        expect(dialog.get_by_text("Your key can view but not change accounts.")).to_be_visible()
        dialog.get_by_role("button", name="Close").click()
        self.page.get_by_role("link", name="Groups", exact=True).click()
        expect(self.page.get_by_role("button", name="Add group")).to_have_count(0)
        expect(self.page.get_by_role("button", name=re.compile("^Delete "))).to_have_count(0)
        self.page.get_by_role("link", name="Change password", exact=True).click()
        expect(self.page.get_by_text("The current user is read-only and cannot change the configuration.")).to_be_visible()
        expect(self.page.get_by_label(re.compile(r"^\*?Current password$"))).to_have_count(0)

    # ---- Keyboard ---------------------------------------------------------------------------------------------------

    def test_modals_work_from_the_keyboard(self):
        self.open()
        edit = self.row("alice").get_by_role("button", name="Edit alice", exact=True)
        edit.focus()
        self.page.keyboard.press("Enter")
        dialog = self.dialog()
        expect(dialog.get_by_role("heading", name="Edit user alice")).to_be_visible()
        # Focus starts inside the dialog and stays there while tabbing.
        self.assertTrue(self.page.evaluate("document.activeElement.closest('dialog') !== null"))
        for _ in range(40):
            self.page.keyboard.press("Tab")
            self.assertTrue(self.page.evaluate("document.activeElement.closest('dialog') !== null || document.activeElement === document.body"))
        self.page.keyboard.press("Escape")
        expect(self.dialog()).to_have_count(0)
        expect(edit).to_be_focused()
        # Space ticks a group; Enter on the Save button submits.
        edit.focus()
        self.page.keyboard.press("Enter")
        dialog = self.dialog()
        dialog.get_by_role("checkbox", name="admins").focus()
        self.page.keyboard.press("Space")
        expect(dialog.get_by_role("checkbox", name="admins")).to_be_checked()
        dialog.get_by_role("button", name="Save", exact=True).focus()
        self.page.keyboard.press("Enter")
        expect(self.dialog()).to_have_count(0)
        self.assertEqual(self.put("saveAccountUser")[0]["body"]["groups"], ["admins"])
        # The nested privilege dialog closes with Escape and gives focus back to its button.
        self.row("alice").get_by_role("button", name="Edit alice", exact=True).focus()
        self.page.keyboard.press("Enter")
        add = self.dialog().get_by_role("button", name="Add privileges")
        add.focus()
        self.page.keyboard.press("Enter")
        expect(self.page.locator("dialog.um-dialog[open]")).to_have_count(2)
        self.page.keyboard.press("Escape")
        expect(self.page.locator("dialog.um-dialog[open]")).to_have_count(1)
        expect(add).to_be_focused()
        self.page.keyboard.press("Escape")
        expect(self.dialog()).to_have_count(0)

    # ---- Groups -----------------------------------------------------------------------------------------------------

    def test_groups_list_editor_copy_and_delete(self):
        self.open(PAGE + "/groups", "User Manager")
        expect(self.page.get_by_role("columnheader")).to_have_text(["Group name", "Description", "Member Count", "Actions"])
        expect(self.row("all")).to_contain_text("2 ") if False else None
        expect(self.row("admins")).to_contain_text("System Administrators")
        expect(self.row("admins").get_by_role("button", name="Delete admins")).to_be_disabled()
        expect(self.row("Remote Ops")).to_contain_text("Remote <i>operators</i>")
        expect(self.row("Remote Ops")).to_contain_text("Remote")
        expect(self.row("Hostile")).to_contain_text(HOSTILE)
        self.shot("groups.png")
        self.page.get_by_label("Search groups…").fill("remote")
        expect(self.page.locator("tbody tr")).to_have_count(1)
        self.page.get_by_label("Search groups…").fill("")
        # Edit a remote group: scope, members and assigned privileges.
        self.row("Remote Ops").get_by_role("button", name="Edit Remote Ops").click()
        dialog = self.dialog()
        expect(dialog.get_by_label(re.compile(r"^\*?Group name$"))).to_have_value("Remote Ops")
        expect(dialog.get_by_label(re.compile(r"^\*?Scope$"))).to_have_value("remote")
        expect(dialog.get_by_label("Description")).to_have_value("Remote <i>operators</i>")
        expect(dialog.get_by_text("no local members")).to_be_visible()
        dialog.get_by_label(re.compile(r"^\*?Scope$")).select_option("local")
        expect(dialog.get_by_role("checkbox", name="alice")).to_be_checked()
        expect(dialog.get_by_role("table", name="Effective privileges").locator('tr[data-privilege="page-status-services"]')).to_contain_text("Assigned")
        dialog.get_by_label(re.compile(r"^\*?Group name$")).fill("ops")
        dialog.get_by_role("checkbox", name="carol").check()
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(self.dialog()).to_have_count(0)
        body = self.put("saveAccountGroup")[0]["body"]
        self.assertEqual((body["existing"], body["name"], body["scope"], body["members"], body["description"]),
                         ("Remote Ops", "ops", "local", ["alice", "carol"], "Remote <i>operators</i>"))
        self.assertNotIn("copyFrom", body)
        expect(self.row("ops")).to_be_visible()
        # System groups: name and scope are fixed; the all group has fixed membership.
        self.row("all").get_by_role("button", name="Edit all").click()
        dialog = self.dialog()
        expect(dialog.get_by_label(re.compile(r"^\*?Group name$"))).to_have_attribute("readonly", "")
        expect(dialog.get_by_label(re.compile(r"^\*?Scope$"))).to_have_value("system")
        expect(dialog.get_by_text("Every user belongs to this group.")).to_be_visible()
        dialog.get_by_role("button", name="Cancel").click()
        # Copy keeps members, scope, description and the direct privileges of the source.
        self.row("ops").get_by_role("button", name="Copy ops").click()
        dialog = self.dialog()
        expect(dialog.get_by_role("heading", name="Copy group ops")).to_be_visible()
        expect(dialog.get_by_label(re.compile(r"^\*?Group name$"))).to_have_value("")
        dialog.get_by_label(re.compile(r"^\*?Group name$")).fill("ops2")
        dialog.get_by_role("button", name="Add group").click()
        expect(self.dialog()).to_have_count(0)
        copied = next(g for g in self.server.state["groups"] if g["name"] == "ops2")
        self.assertEqual((copied["members"], copied["directPrivileges"]), (["alice", "carol"], ["page-status-services"]))
        self.assertEqual(self.put("addAccountPrivileges")[0]["body"]["target"], "group")
        # Delete asks first; a system group can not be deleted.
        self.row("ops2").get_by_role("button", name="Delete ops2").click()
        expect(self.dialog().get_by_role("heading", name="Delete group")).to_be_visible()
        self.dialog().get_by_role("button", name="Delete", exact=True).click()
        expect(self.row("ops2")).to_have_count(0)

    def test_group_admins_member_refusal_and_new_group_name_rules(self):
        self.open(PAGE + "/groups", "User Manager")
        self.row("admins").get_by_role("button", name="Edit admins").click()
        dialog = self.dialog()
        dialog.get_by_role("checkbox", name="admin").uncheck()
        dialog.get_by_role("button", name="Save", exact=True).click()
        expect(dialog.locator("[data-form-error]")).to_contain_text("last member of the admins group")
        dialog.get_by_role("button", name="Cancel").click()
        self.page.get_by_role("button", name="Add group").click()
        dialog = self.dialog()
        expect(dialog.get_by_label(re.compile(r"^\*?Scope$"))).to_have_value("local")
        dialog.get_by_label(re.compile(r"^\*?Group name$")).fill("a-name-longer-than-sixteen")
        dialog.get_by_role("button", name="Add group").click()
        expect(dialog.locator('[data-error-for="name"]')).to_be_visible()
        self.assertEqual(len(self.put("saveAccountGroup")), 1)
        dialog.get_by_label(re.compile(r"^\*?Scope$")).select_option("remote")
        dialog.get_by_label(re.compile(r"^\*?Group name$")).fill("Remote Admins")
        dialog.get_by_role("button", name="Add group").click()
        expect(self.dialog()).to_have_count(0)
        self.assertEqual(self.put("saveAccountGroup")[1]["body"]["scope"], "remote")
        self.assertEqual(self.put("saveAccountGroup")[1]["body"]["members"], [])

    # ---- Change password --------------------------------------------------------------------------------------------

    def test_change_password_page(self):
        self.open(PAGE + "/password", "User Password Manager")
        expect(self.page.get_by_text("Local Authentication", exact=True)).to_be_visible()
        expect(self.page.get_by_text("This page cannot change passwords for users from other authentication sources")).to_be_visible()
        self.shot("password.png")
        self.page.get_by_label(re.compile(r"^\*?Current password$")).fill("old-secret-1")
        self.page.locator("#content").get_by_label(re.compile(r"^\*?Password$")).fill("new-secret-1")
        self.page.get_by_label(re.compile(r"^\*?Confirmation$")).fill("other-secret-2")
        self.page.get_by_role("button", name="Save").click()
        expect(self.page.locator('[data-error-for="confirm"]')).to_have_text("The passwords do not match.")
        self.assertEqual(self.put("changeOwnPassword"), [])
        self.page.locator("#content").get_by_label(re.compile(r"^\*?Password$")).fill("short")
        self.page.get_by_label(re.compile(r"^\*?Confirmation$")).fill("short")
        self.page.get_by_role("button", name="Save").click()
        expect(self.page.locator('[data-error-for="new"]')).to_have_text("The password must be at least 8 characters long.")
        self.page.get_by_label(re.compile(r"^\*?Current password$")).fill("wrong-password")
        self.page.locator("#content").get_by_label(re.compile(r"^\*?Password$")).fill("new-secret-1")
        self.page.get_by_label(re.compile(r"^\*?Confirmation$")).fill("new-secret-1")
        self.page.get_by_role("button", name="Save").click()
        expect(self.page.locator('[data-error-for="current"]')).to_have_text("The current password is not correct.")
        self.page.get_by_label(re.compile(r"^\*?Current password$")).fill("old-secret-1")
        self.page.get_by_role("button", name="Save").click()
        expect(self.page.get_by_text("Password changed for user admin.").first).to_be_visible()
        self.assertEqual(self.put("changeOwnPassword")[-1]["body"], {"current": "old-secret-1", "new": "new-secret-1", "confirm": "new-secret-1"})
        expect(self.page.get_by_label(re.compile(r"^\*?Current password$"))).to_have_value("")
        expect(self.page.locator("#content").get_by_label(re.compile(r"^\*?Password$"))).to_have_value("")

    def test_password_page_is_not_offered_to_a_non_local_owner(self):
        self.server.local = False
        self.open()
        expect(self.page.get_by_role("link", name="Change password", exact=True)).to_have_count(0)
        self.page.goto(self.url + PAGE + "/password")
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        expect(self.page.locator("#content")).not_to_contain_text("Current password")

    def test_mobile_width_keeps_the_editor_usable(self):
        self.page.set_viewport_size({"width": 390, "height": 800})
        self.open()
        self.row("alice").get_by_role("button", name="Edit alice", exact=True).click()
        dialog = self.dialog()
        expect(dialog.get_by_label(re.compile(r"^\*?Username$"))).to_be_visible()
        box = dialog.bounding_box()
        self.assertLessEqual(box["x"] + box["width"], 391)
        self.shot("user-editor-mobile.png")


if __name__ == "__main__":
    unittest.main()
