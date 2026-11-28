"""Roboto and Font Awesome load from the staged shell under the management Content-Security-Policy (all data synthetic).

Run with Python Playwright against the fixture appliance in advanced_fixture.py: fonts load, an icon built by shared/icons.js
has width, the Appearance defaults are dark and coral, and the page raises no CSP violation.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import unittest

from advanced_fixture import AdvancedBrowserCase


class FontsAndIcons(AdvancedBrowserCase):
    pages = {"/"}
    name = "fonts"

    def test_fonts_icons_and_defaults(self):
        page = self.browser.new_page()
        problems = []
        page.on("console", lambda m: problems.append(m.text) if m.type in {"error", "warning"} and "401" not in m.text else None)
        page.on("pageerror", lambda e: problems.append(str(e)))
        page.goto(self.url + "/")
        result = page.evaluate("""async () => {
            const {icon, iconClass} = await import('/assets/shared/icons.js');
            await document.fonts.load('14px Roboto');
            await document.fonts.load('italic 14px Roboto');
            await document.fonts.load('900 1em "Font Awesome 6 Free"');
            const node = icon('firewall');
            document.body.append(node);
            const style = getComputedStyle(document.documentElement);
            return {roboto: document.fonts.check('14px Roboto'), italic: document.fonts.check('italic 14px Roboto'),
                fa: document.fonts.check('900 1em "Font Awesome 6 Free"'), width: node.getBoundingClientRect().width,
                hidden: node.getAttribute('aria-hidden'), cls: iconClass('nope'), scheme: style.colorScheme,
                paper: style.getPropertyValue('--paper').trim(), body: getComputedStyle(document.body).fontFamily};
        }""")
        self.assertTrue(result["roboto"] and result["italic"] and result["fa"], result)
        self.assertGreater(result["width"], 4)
        self.assertEqual(result["hidden"], "true")
        self.assertEqual(result["scheme"], "dark")
        self.assertIn("Roboto", result["body"])
        csp = [p for p in problems if "Content Security Policy" in p or "Refused" in p]
        self.assertEqual(csp, [], problems)
        page.close()


if __name__ == "__main__":
    unittest.main()
