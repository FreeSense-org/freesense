"""Two-factor authentication in Chromium against the real management router (the sign-in harness, PHP 8.6 in Docker).

Enrolment on Account > Security, the code step of the sign-in, forced enrolment, the User Manager column, editor panel
and settings page, on synthetic accounts. Screenshots go to TWO_FACTOR_EVIDENCE (default: a temporary directory).
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import base64
import hashlib
import hmac
import json
import os
import struct
import tempfile
import time
import unittest
from pathlib import Path

from playwright.sync_api import expect

import test_sign_in as base
from test_sign_in import ADMIN, PASSWORD

EVIDENCE = Path(os.environ.get("TWO_FACTOR_EVIDENCE", Path(tempfile.gettempdir()) / "refactor20-two-factor-web"))
SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def code(secret: str, offset: int = 0) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", int(time.time()) // 30 + offset), hashlib.sha1).digest()
    at = digest[-1] & 15
    return "%06d" % ((struct.unpack(">I", digest[at:at + 4])[0] & 0x7FFFFFFF) % 1_000_000)


class TwoFactorBrowserTests(base.SignInBrowserTests):
    def setUp(self):
        super().setUp()
        EVIDENCE.mkdir(parents=True, exist_ok=True)

    def enrolled(self, user=ADMIN):
        self.harness.ask({"control": "two-factor", "user": user, "secret": SECRET})

    def require(self, user=ADMIN):
        self.harness.ask({"control": "two-factor-require", "user": user})

    def go(self, path):
        self.page.evaluate("p => { const a = document.createElement('a'); a.href = p; a.dataset.page = ''; document.querySelector('#content').append(a); a.click(); }", path)

    def views(self, name, target=None):
        """The current page in light and dark, desktop and mobile; nothing may overflow sideways."""
        for width, height, size in ((1280, 800, "desktop"), (360, 780, "mobile")):
            self.page.set_viewport_size({"width": width, "height": height})
            for scheme in ("light", "dark"):
                self.page.emulate_media(color_scheme=scheme)
                self.page.evaluate("m => { const d = document.documentElement.dataset; d.mode = m; d.bsTheme = m; }", scheme)
                self.page.wait_for_timeout(350)
                self.assertLessEqual(self.page.evaluate("document.documentElement.scrollWidth - innerWidth"), 1, (name, size, scheme))
                if target is not None:
                    target.scroll_into_view_if_needed()
                self.page.screenshot(path=str(EVIDENCE / f"{name}-{size}-{scheme}.png"), full_page=target is None)
        self.page.set_viewport_size({"width": 1100, "height": 800})
        self.page.emulate_media(color_scheme="light")

    def test_sign_in_asks_for_the_code_after_the_password(self):
        self.enrolled()
        self.open()
        before = self.sessions()
        self.sign_in()
        field = self.page.locator("#sign-in-code")
        expect(field).to_be_visible()
        expect(field).to_be_focused()
        expect(self.page.locator("#sign-in-password")).to_be_hidden()
        self.assertEqual(before, self.sessions())
        self.assertIsNone(self.stored())
        self.views("sign-in-code", self.page.locator("#password-sign-in button[type=submit]"))
        field.fill("000000" if code(SECRET) != "000000" else "111111")
        field.press("Enter")
        expect(self.page.locator("#password-sign-in [data-form-error]")).to_have_text("The user name, password or code is incorrect.")
        self.assertEqual(before, self.sessions())
        field.fill(code(SECRET))
        field.press("Enter")
        self.signed_in()
        self.assertEqual(before + 1, self.sessions())
        self.assertEqual("", self.page.locator("#sign-in-password").input_value())

    def test_back_returns_to_the_password(self):
        self.enrolled()
        self.open()
        self.sign_in()
        expect(self.page.locator("#sign-in-code")).to_be_visible()
        self.page.locator("#sign-in-back").click()
        expect(self.page.locator("#sign-in-password")).to_be_focused()
        self.assertEqual("", self.page.locator("#sign-in-password").input_value())
        expect(self.page.locator("#sign-in-code")).to_be_hidden()

    def test_a_required_user_enrols_at_sign_in(self):
        self.require()
        self.open()
        before = self.sessions()
        self.sign_in()
        block = self.page.locator("[data-two-factor-enrolment]")
        expect(block.locator("svg")).to_be_visible()
        secret = block.locator("code").inner_text().replace(" ", "")
        self.assertRegex(secret, r"^[A-Z2-7]{32}$")
        self.assertEqual(before, self.sessions())
        self.views("sign-in-enrol", self.page.locator("#password-sign-in button[type=submit]"))
        self.page.locator("#sign-in-code").fill(code(secret))
        self.page.locator("#sign-in-code").press("Enter")
        recovery = self.page.locator("[data-two-factor-recovery]")
        expect(recovery.locator("li")).to_have_count(10)
        expect(self.page.locator("#workspace")).to_be_hidden()
        self.views("sign-in-recovery", self.page.locator("[data-recovery-done]"))
        self.page.locator("[data-recovery-done]").click()
        self.signed_in()
        expect(recovery).to_have_count(0)

    def test_enrolment_on_the_account_page(self):
        self.open()
        self.sign_in()
        self.signed_in()
        self.go("/account/security")
        section = self.page.locator("[data-two-factor]")
        expect(section).to_contain_text("Only your password protects this account.")
        section.locator("input[name=password]").fill("wrong")
        section.get_by_role("button", name="Set up").click()
        expect(section.locator("[data-error-for=password]")).to_have_text("The password is incorrect.")
        section.locator("input[name=password]").fill(PASSWORD)
        section.get_by_role("button", name="Set up").click()
        block = section.locator("[data-two-factor-enrolment]")
        expect(block.locator("svg")).to_be_visible()
        secret = block.locator("code").inner_text().replace(" ", "")
        self.views("account-enrolment", section.get_by_role("button", name="Turn on"))
        section.locator("input[name=code]").fill(code(secret))
        section.get_by_role("button", name="Turn on").click()
        expect(section.locator("[data-two-factor-recovery] li")).to_have_count(10)
        self.views("account-recovery", section.locator("[data-recovery-done]"))
        section.locator("[data-recovery-done]").click()
        expect(section).to_contain_text("Unused recovery codes: 10")
        self.assertNotIn(secret, self.page.content())
        self.views("account-on", section.get_by_role("button", name="Turn off"))
        section.get_by_role("button", name="Turn off").click()
        section.locator("input[name=password]").fill(PASSWORD)
        section.locator("input[name=code]").fill(code(secret, 1))
        section.get_by_role("button", name="Turn off").click()
        expect(section).to_contain_text("Only your password protects this account.")

    def test_user_manager_state_reset_and_settings(self):
        self.enrolled("ops")
        self.require("legacy")
        self.open()
        self.sign_in()
        self.signed_in()
        self.go("/system/user-manager")
        row = self.page.locator("tr[data-user=ops]")
        expect(row).to_contain_text("On")
        self.views("users-list", self.page.locator("tr[data-user=ops]"))
        row.locator("[data-action=edit]").click()
        panel = self.page.locator("[data-two-factor-user]")
        expect(panel).to_contain_text("Unused recovery codes: 2")
        self.views("user-editor", panel.locator("[data-action=reset-two-factor]"))
        panel.locator("[data-action=reset-two-factor]").click()
        dialog = self.page.get_by_role("dialog", name="Reset two-factor authentication")
        expect(dialog).to_be_visible()
        self.views("user-reset-confirm", dialog.get_by_role("button", name="Reset"))
        dialog.get_by_role("button", name="Reset").click()
        expect(panel).to_contain_text("The user sets it up under Account > Security.")
        panel.locator("[data-action=require-two-factor]").click()
        self.page.get_by_role("dialog", name="Require two-factor authentication").get_by_role("button", name="Require").click()
        expect(panel).to_contain_text("Required for this user.")
        self.page.keyboard.press("Escape")
        self.go("/system/user-manager/two-factor")
        settings = self.page.locator("#content form")
        expect(settings).to_contain_text("Required for")
        expect(settings).to_contain_text("Codes and SSH")
        self.views("settings")
        settings.locator("[name=recoveryCodes], [data-computed=recoveryCodes]").fill("8")
        settings.get_by_role("button", name="Save").click()
        expect(self.page.locator("#feedback")).to_contain_text("saved")
        expect(self.page.locator("#content form").locator("[data-computed=recoveryCodes]")).to_have_value("8")

    def test_the_qr_code_matches_the_verified_matrix(self):
        # The encoder's output for versions 1 to 10 was checked with the ZXing decoder; this pins one otpauth URI.
        self.open()
        matrix = self.page.evaluate("""async () => (await import('/assets/shared/qr-code.js')).qrMatrix(
            'otpauth://totp/FreeSense:admin%40fw.home.arpa?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=FreeSense')
            .map(row => row.map(v => v ? '1' : '0').join('')).join('\\n')""")
        self.assertEqual(41, len(matrix.split("\n")))
        self.assertEqual("8b3f7fc099d10fbdafcc0cf0b8d8ef0d3a9e926df81354d428649a4d89fc060a", hashlib.sha256(matrix.encode()).hexdigest())


def load_tests(loader, tests, pattern):
    # Only the tests of this file; the sign-in tests it inherits from run in test_sign_in.py.
    own = [name for name in TwoFactorBrowserTests.__dict__ if name.startswith("test_")]
    return unittest.TestSuite(TwoFactorBrowserTests(name) for name in own)


if __name__ == "__main__":
    unittest.main()
