"""Shared fixture appliance for the System > Advanced browser tests (Networking, System Tunables).

The registered command descriptors come from the real PHP classes (PHP 8.6 in Docker); the page assets and shell are the staged
tree. Every record is synthetic. Subclasses provide the page reads and the command handling.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from playwright.sync_api import expect, sync_playwright
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)
from ui_helpers import signed_in, workspace_mount
from language_fixture import bundle, is_bundle
from menu_fixture import with_menu

STAGE = Path(__file__).resolve().parents[2]
EVIDENCE = Path(__file__).resolve().parents[5] / "test-lab/freesense20-system-advanced/web"


def descriptors(enum_classes: list[str]) -> dict:
    classes = ",".join(f"{name}::class" for name in enum_classes)
    code = ('require "/check/freesense/src/usr/local/FreeSense/autoload.php"; $o=[]; foreach ([' + classes + '] as $e) { foreach ($e::cases() as $c) '
            '{ $o[$c->value]=$c->schema(); } } echo json_encode($o);')
    out = subprocess.run(["docker", "run", "--rm", "--pull=never", "--network", "none", "-v", f"{workspace_mount(STAGE.parent)}:/check:ro", "-w", "/check",
                          "php:8.6.0-cli", "php", "-r", code], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


class AdvancedFixture(BaseHTTPRequestHandler):
    """Serves the shell, the assets and the session. `read(path)` and `write(command, path, body)` belong to the page."""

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

    @property
    def revision(self):
        return hashlib.sha256(str(self.server.state["counter"]).encode()).hexdigest()

    def fail(self, status, code, message, fields=None):
        self.reply(status, {"error": {"code": code, "message": message, "fields": fields or {}}})

    def do_GET(self):
        path = self.path
        if path in self.server.pages or path == "/overview":
            self.reply(200, (STAGE / "src/usr/local/FreeSense/web/shell.html").read_bytes(), "text/html")
            return
        if path in self.server.assets:
            mime, file = self.server.assets[path]
            self.reply(200, file.read_bytes(), mime)
            return
        if self.headers.get("Authorization") != "Bearer fixture-key":
            self.reply(401, {"error": {"code": "unauthorized", "fields": {"token": "Fixture credential rejected."}}})
            return
        if is_bundle(path):
            self.reply(200, bundle(path))
            return
        self.server.reads.append(path)
        if path == "/api/v1/session":
            self.reply(200, with_menu({"data": {"authenticated": True, "csrf": "fixture-form-token", "liveStatistics": False,
                                      "permissions": {"interfaces": False, "firewall": False} | self.server.permissions}
                                      | getattr(self.server, "session_extra", {})}))
        elif path == "/api/v1/forms":
            self.reply(200, {"data": {"operations": self.server.descriptors if self.server.writable else {}}})
        elif (data := self.read(path)) is not None:
            self.reply(200, {"data": data})
        else:
            self.reply(404, {"error": {"code": "not_found", "message": "No such resource."}})

    def do_PUT(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        command = self.headers.get("X-FreeSense-Command")
        self.server.puts.append({"command": command, "path": self.path, "csrf": self.headers.get("X-CSRF-Token"), "body": body})
        if self.headers.get("Authorization") != "Bearer fixture-key" or not self.server.writable:
            self.fail(403, "forbidden", "The credential cannot access this resource.")
            return
        if self.server.commands.get(self.path) != command:
            self.fail(400, "command_required", "Select the registered management command.")
            return
        if "revision" in body and body["revision"] != self.revision:
            self.fail(409, "revision_conflict", "The settings changed. Refresh before saving.")
            return
        self.write(command, self.path, body)

    def ok(self, data):
        self.server.state["counter"] += 1
        self.reply(200, {"data": data | {"revision": self.revision}})


class AdvancedBrowserCase(unittest.TestCase):
    handler = AdvancedFixture
    enums: list[str] = []
    pages: set[str] = set()
    commands: dict[str, str] = {}
    permissions: dict[str, bool] = {}
    name = "advanced"

    @classmethod
    def setUpClass(cls):
        asset_root = STAGE / "src/usr/local/www/assets"
        cls.assets = {"/assets/" + p.relative_to(asset_root).as_posix(): ("font/woff2" if p.suffix == ".woff2" else "image/svg+xml" if p.suffix == ".svg" else
                      ("text/css" if p.suffix == ".css" else "text/javascript") + "; charset=utf-8", p)
                      for p in sorted(asset_root.rglob("*")) if p.suffix in {".js", ".css", ".woff2", ".svg"}}
        cls.descriptors = descriptors(cls.enums)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), cls.handler)
        cls.server.assets, cls.server.descriptors, cls.server.pages = cls.assets, cls.descriptors, cls.pages
        cls.server.commands, cls.server.permissions = cls.commands, cls.permissions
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

    def setUp(self):
        self.server.writable = True
        self.server.puts = []
        self.server.reads = []
        self.page = self.browser.new_page(viewport={"width": 1280, "height": 1000})
        self.page.set_default_timeout(6000)
        self.errors = []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.on("console", lambda m: self.errors.append(m.text) if m.type == "error" and "Failed to load resource" not in m.text else None)

    def tearDown(self):
        self.page.close()
        self.assertEqual(self.errors, [])

    def sign_in(self, path):
        self.page.goto(self.url + path)
        self.page.get_by_label("API key", exact=True).fill("fixture-key")
        self.page.get_by_role("button", name="Sign in").click()
        signed_in(self.page)

    def shot(self, name):
        self.page.screenshot(path=EVIDENCE / f"{self.name}-{name}.png", full_page=False)
