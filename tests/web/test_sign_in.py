"""Password sign-in in Chromium against the real management router (PHP 8.6 in Docker) on a synthetic configuration.

The page assets, the shell and every API response come from the staged tree through tests/fixtures/signin/harness.php,
which runs ManagementRouter on a pinned-format configuration (accounts fixture) with the throttle, session keys and
revocation of this capability. All accounts and passwords are synthetic. Screenshots go to test-lab/refactor12-signin/web.
Run with Python Playwright and a local Docker with php:8.6.0-cli.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import json
import os
import subprocess
import tempfile
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock, Thread

from playwright.sync_api import TimeoutError as PlaywrightTimeout, expect, sync_playwright
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)
from ui_helpers import workspace_mount

STAGE = Path(__file__).resolve().parents[2]
EVIDENCE = Path(os.environ.get("SIGNIN_EVIDENCE", Path(tempfile.gettempdir()) / "refactor12-signin-web"))
ADMIN, PASSWORD = "admin", "fixture-admin-pass"
WRONG = "The user name or password is incorrect."
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; "
       "base-uri 'none'; form-action 'none'")


class Harness:
    """One long-lived PHP process answering one JSON request per line."""

    def __init__(self, root: Path):
        self.process = subprocess.Popen(
            ["docker", "run", "--rm", "-i", "--pull=never", "--network", "none", "-v", f"{workspace_mount(root)}:/check:ro", "-w", "/check", "php:8.6.0-cli",
             "php", "/check/freesense/tests/fixtures/signin/harness.php"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open(Path(tempfile.gettempdir()) / f'signin-harness-{os.getpid()}.err', 'w'), text=True, encoding="utf-8", bufsize=1)
        self.lock = Lock()
        self.requests = []

    def ask(self, payload: dict) -> dict:
        with self.lock:
            self.process.stdin.write(json.dumps(payload) + "\n")
            self.process.stdin.flush()
            line = self.process.stdout.readline()
            if not line.strip():
                raise RuntimeError('The PHP harness stopped: exit code %s' % self.process.poll())
            return json.loads(line)

    def close(self):
        self.process.stdin.close()
        self.process.wait(timeout=20)


class Appliance(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def forward(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8") if length else ""
        headers = {name: value for name, value in self.headers.items() if name.lower() in
                   {"authorization", "origin", "x-freesense-command", "x-csrf-token", "content-type", "accept"}}
        self.server.log.append({"method": self.command, "path": self.path, "body": body, "command": headers.get("X-FreeSense-Command")})
        packet = self.server.harness.ask({"method": self.command, "uri": self.path, "headers": headers, "body": body, "port": self.server.server_port})
        data = packet["body"].encode() if isinstance(packet["body"], str) else json.dumps(packet["body"]).encode()
        self.send_response(packet["status"])
        self.send_header("Content-Type", packet["type"] + ("" if packet["type"] == "application/json" else "; charset=utf-8"))
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", CSP)
        for name, value in (packet["headers"] or {}).items():
            self.send_header(name, value)
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass

    do_GET = do_POST = do_PUT = forward


class SignInBrowserTests(unittest.TestCase):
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
        EVIDENCE.mkdir(parents=True, exist_ok=True)

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.engine.stop()
        cls.server.shutdown()
        cls.harness.close()

    def setUp(self):
        self.harness.ask({"control": "reset"})
        self.harness.ask({"control": "settings", "values": {"threshold": 30, "block": 120, "window": 1800, "pass": []}})
        self.context = self.browser.new_context(viewport={"width": 1100, "height": 800})
        self.page = self.context.new_page()
        self.errors = []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.server.log.clear()

    def tearDown(self):
        self.context.close()
        self.assertEqual([], self.errors)

    # ---- helpers ------------------------------------------------------------------------------------------------
    def open(self):
        self.page.goto(self.url + "/overview")
        expect(self.page.locator("#sign-in")).to_be_visible()

    def sign_in(self, user=ADMIN, password=PASSWORD):
        self.page.locator("#sign-in-user").fill(user)
        self.page.locator("#sign-in-password").fill(password)
        self.page.locator("#sign-in-password").press("Enter")

    def signed_in(self):
        expect(self.page.locator("#workspace")).to_be_visible()

    def quiet(self):
        """Stop the dashboard's live polling so only the test's own action can notice an expired session."""
        pause = self.page.get_by_role("button", name="Pause live updates", exact=True)
        pause.wait_for(state="visible")
        pause.click()
        expect(self.page.get_by_role("button", name="Resume live updates", exact=True)).to_be_visible()
        expect(self.page.locator("#sign-in")).to_be_hidden()

    def sessions(self) -> int:
        return self.harness.ask({"control": "sessions"})["count"]

    def stored(self):
        return self.page.evaluate("sessionStorage.getItem('freesense.session')")

    # ---- tests --------------------------------------------------------------------------------------------------
    def test_password_form_is_the_default_with_keyboard_flow(self):
        self.open()
        expect(self.page.locator("#password-sign-in")).to_be_visible()
        expect(self.page.locator("#credentials")).to_be_hidden()
        expect(self.page.locator("#sign-in-mode")).to_be_hidden()
        expect(self.page.get_by_role("button", name="Use an API key")).to_have_count(0)
        expect(self.page.locator("#sign-in-user")).to_be_focused()
        self.assertEqual("password", self.page.locator("#sign-in-password").get_attribute("type"))
        self.assertEqual("username", self.page.locator("#sign-in-user").get_attribute("autocomplete"))
        self.assertEqual("current-password", self.page.locator("#sign-in-password").get_attribute("autocomplete"))
        self.page.keyboard.type(ADMIN)
        self.page.keyboard.press("Tab")
        expect(self.page.locator("#sign-in-password")).to_be_focused()
        self.page.keyboard.type(PASSWORD)
        self.page.keyboard.press("Tab")
        expect(self.page.locator("#password-sign-in button[type=submit]")).to_be_focused()
        self.page.screenshot(path=str(EVIDENCE / "sign-in-password.png"))
        self.page.keyboard.press("Enter")
        self.signed_in()

    def test_successful_sign_in_uses_a_session_key_in_session_storage_only(self):
        self.open()
        before = self.sessions()
        self.sign_in()
        self.signed_in()
        token = self.stored()
        self.assertRegex(token, r"^fsk_[0-9a-f]{12}_[A-Za-z0-9_-]{43}$")
        self.assertEqual(before + 1, self.sessions())
        self.assertEqual(0, self.page.evaluate("localStorage.length"))
        self.assertEqual("", self.page.evaluate("document.cookie"))
        self.assertEqual([], [c for c in self.context.cookies()])
        self.assertEqual("", self.page.locator("#sign-in-password").input_value())
        logins = [r for r in self.server.log if r["path"] == "/api/v1/auth/login"]
        self.assertEqual(1, len(logins))
        self.assertEqual({"username", "password"}, set(json.loads(logins[0]["body"])))
        self.assertEqual("login", logins[0]["command"])
        self.assertNotIn(PASSWORD, self.page.content())
        self.page.screenshot(path=str(EVIDENCE / "signed-in.png"))
        # A reload keeps the session in this tab.
        self.page.reload()
        self.signed_in()
        self.assertEqual(token, self.stored())
        # Sign out ends the session on the appliance and in the tab.
        self.page.locator("#account-toggle").click()
        self.page.locator("#sign-out").click()
        expect(self.page.locator("#sign-in")).to_be_visible()
        self.assertIsNone(self.stored())
        self.page.wait_for_function("true")
        for _ in range(20):
            if self.sessions() == before:
                break
            self.page.wait_for_timeout(100)
        self.assertEqual(before, self.sessions())
        self.page.reload()
        expect(self.page.locator("#sign-in")).to_be_visible()

    def test_wrong_password_and_unknown_user_give_one_answer(self):
        self.open()
        answers = []
        for user, password in ((ADMIN, "not the password"), ("nobody", PASSWORD), (ADMIN, "x")):
            self.sign_in(user, password)
            error = self.page.locator("#password-sign-in [data-form-error]")
            expect(error).to_have_text(WRONG)
            answers.append(error.text_content())
            self.assertEqual("", self.page.locator("#sign-in-password").input_value())
            expect(self.page.locator("#sign-in-password")).to_be_focused()
            self.assertEqual(user, self.page.locator("#sign-in-user").input_value())
            self.assertIsNone(self.stored())
        self.assertEqual({WRONG}, set(answers))
        expect(self.page.locator("#sign-in")).to_be_visible()
        self.page.screenshot(path=str(EVIDENCE / "sign-in-error.png"))

    def test_disabled_account_gets_the_same_answer(self):
        self.open()
        self.harness.ask({"control": "disable-admin"})
        self.sign_in()
        expect(self.page.locator("#password-sign-in [data-form-error]")).to_have_text(WRONG)

    def test_blocked_after_the_threshold(self):
        self.harness.ask({"control": "settings", "values": {"threshold": 3, "block": 120, "window": 600, "pass": []}})
        self.open()
        for _ in range(3):
            self.sign_in(ADMIN, "bad")
            expect(self.page.locator("#password-sign-in [data-form-error]")).to_have_text(WRONG)
        self.sign_in()
        expect(self.page.locator("#password-sign-in [data-form-error]")).to_have_text("Too many failed sign-in attempts. Try again later.")
        expect(self.page.locator("#sign-in")).to_be_visible()
        self.assertIsNone(self.stored())
        self.page.screenshot(path=str(EVIDENCE / "sign-in-blocked.png"))

    def test_api_key_form_is_never_shown_by_default(self):
        self.open()
        expect(self.page.locator("#credentials")).to_be_hidden()
        expect(self.page.locator("#sign-in-mode")).to_be_hidden()
        self.assertIsNone(self.page.locator("#credentials").get_attribute("data-key-sign-in"))
        self.assertIsNotNone(self.page.locator("#credentials").get_attribute("data-local-sign-in"))
        # Keyboard and a failed password never reveal it either.
        self.sign_in(ADMIN, "wrong")
        expect(self.page.locator("#password-sign-in [data-form-error]")).to_have_text(WRONG)
        expect(self.page.locator("#credentials")).to_be_hidden()

    def test_stored_token_without_a_password_sign_in_is_ignored(self):
        self.open()
        token = self.harness.ask({"control": "api-key"})["token"]
        self.page.evaluate("t => sessionStorage.setItem('freesense.session', t)", token)
        self.page.reload()
        expect(self.page.locator("#sign-in")).to_be_visible()
        expect(self.page.locator("#password-sign-in")).to_be_visible()
        expect(self.page.locator("#workspace")).to_be_hidden()
        self.assertEqual(0, len([r for r in self.server.log if r["path"] == "/api/v1/session/sign-in"]))

    def test_api_key_alternative(self):
        self.harness.ask({"control": "key-sign-in", "on": True})
        self.open()
        expect(self.page.locator("#sign-in-mode")).to_have_text("Use an API key")
        token = self.harness.ask({"control": "api-key"})["token"]
        self.page.locator("#sign-in-mode").click()
        expect(self.page.locator("#credentials")).to_be_visible()
        expect(self.page.locator("#password-sign-in")).to_be_hidden()
        expect(self.page.locator("#sign-in-mode")).to_have_text("Use a password")
        expect(self.page.locator("#api-key")).to_be_focused()
        self.page.locator("#api-key").fill("fsk_000000000000_" + "a" * 43)
        self.page.locator("#api-key").press("Enter")
        expect(self.page.locator("#credentials [data-form-error]")).not_to_be_empty()
        expect(self.page.locator("#sign-in")).to_be_visible()
        self.page.locator("#api-key").fill(token)
        self.page.locator("#api-key").press("Enter")
        self.signed_in()
        self.assertIsNone(self.stored())
        self.assertEqual(0, self.page.evaluate("sessionStorage.length"))
        self.page.reload()
        expect(self.page.locator("#sign-in")).to_be_visible()
        # Back to the password form.
        self.page.locator("#sign-in-mode").click()
        self.page.locator("#sign-in-mode").click()
        expect(self.page.locator("#password-sign-in")).to_be_visible()

    def test_turning_the_setting_off_hides_the_key_form_again(self):
        self.harness.ask({"control": "key-sign-in", "on": True})
        self.open()
        expect(self.page.locator("#sign-in-mode")).to_be_visible()
        self.harness.ask({"control": "key-sign-in", "on": False})
        self.page.reload()
        expect(self.page.locator("#sign-in-mode")).to_be_hidden()
        expect(self.page.locator("#credentials")).to_be_hidden()

    def test_expired_session_returns_to_the_sign_in_page(self):
        self.open()
        self.sign_in()
        self.signed_in()
        self.quiet()
        self.harness.ask({"control": "expire-idle"})
        try:
            self.page.locator("#refresh").click(timeout=3000)
        except PlaywrightTimeout:
            pass  # a request from the first dashboard load can notice the expiry first; the outcome must be the same
        expect(self.page.locator("#sign-in")).to_be_visible()
        expect(self.page.locator("#sign-in-notice")).to_have_text("Your session has expired. Sign in again.")
        self.page.wait_for_timeout(300)
        self.assertEqual("sign-in-password", self.page.evaluate("document.activeElement.id"))
        self.assertIsNone(self.stored())
        self.page.screenshot(path=str(EVIDENCE / "session-expired.png"))
        # The same user can sign in again.
        self.sign_in()
        self.signed_in()
        expect(self.page.locator("#sign-in-notice")).to_be_hidden()

    def test_session_past_its_lifetime_is_refused_on_reload(self):
        self.open()
        self.sign_in()
        self.signed_in()
        self.quiet()
        self.harness.ask({"control": "expire-lifetime"})
        self.page.reload()
        expect(self.page.locator("#sign-in")).to_be_visible()
        expect(self.page.locator("#sign-in-notice")).to_have_text("Your session has expired. Sign in again.")
        self.assertIsNone(self.stored())

    def test_security_page_lists_the_session_key(self):
        self.open()
        self.sign_in()
        self.signed_in()
        self.page.goto(self.url + "/account/security")
        expect(self.page.locator("#workspace")).to_be_visible()
        expect(self.page.locator("#content")).to_contain_text("Browser session")
        expect(self.page.locator("#content")).to_contain_text("This key")

    def test_appearance_changes_apply_live_and_revert(self):
        self.page.goto(self.url + "/account/appearance")
        self.sign_in()
        self.signed_in()
        root = self.page.locator("html")
        mode = self.page.get_by_role("combobox", name="Mode", exact=True)
        before = root.get_attribute("data-mode")
        mode.select_option("dark")
        expect(root).to_have_attribute("data-mode", "dark")
        self.page.get_by_role("combobox", name="Density", exact=True).select_option("compact")
        expect(root).to_have_attribute("data-density", "compact")
        self.page.get_by_role("combobox", name="Menu", exact=True).select_option("side")
        expect(root).to_have_attribute("data-nav", "side")
        self.page.get_by_role("button", name="Cancel", exact=True).click()
        self.assertEqual(root.get_attribute("data-mode"), before)
        expect(root).to_have_attribute("data-nav", "top")
        mode.select_option("dark")
        expect(root).to_have_attribute("data-mode", "dark")
        self.page.get_by_role("link", name="Preferences", exact=True).click()
        expect(self.page.get_by_role("heading", name="When you sign in")).to_be_visible()
        self.assertEqual(root.get_attribute("data-mode"), before)


if __name__ == "__main__":
    unittest.main()
