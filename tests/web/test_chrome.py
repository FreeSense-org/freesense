"""Page chrome in Chromium: header, panels, tabs, forms, tables and banners (synthetic fixture appliance, real PHP descriptors).

Structure and computed-style checks run on the Networking form page and the System Tunables list page. Set FREESENSE_CHROME_SWEEP=1 to
also write screenshots (dark and light, top and side navigation, 1440x900 and 390x844) to test-lab/freesense20-ui/chrome/.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import os
import unittest
from pathlib import Path

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

import test_advanced_network as network
import test_system_tunables as tunables
from advanced_fixture import AdvancedBrowserCase

SHOTS = Path(__file__).resolve().parents[5] / "test-lab/freesense20-ui/chrome2"
SWEEP = os.environ.get("FREESENSE_CHROME_SWEEP") == "1"

BANNER = """() => {
	const note = document.createElement('div'); note.dataset.banner = 'warn'; note.append(document.createElement('p'));
	note.firstChild.textContent = 'Sample'; document.querySelector('#content').prepend(note);
	const s = getComputedStyle(note);
	return ['Top', 'Right', 'Bottom', 'Left'].map(side => [parseFloat(s['border' + side + 'Width']), s['border' + side + 'Style']]);
}"""
OVERFLOW = "() => document.documentElement.scrollWidth - document.documentElement.clientWidth"


class ChromeChecks:
    """Mixed into a browser case that provides `open()`."""

    def assert_chrome(self):
        header = self.page.locator("main [data-page-header]")
        expect(header).to_be_visible()
        expect(header.locator("h1#page-title")).to_be_visible()
        self.assertEqual(self.page.evaluate("document.activeElement && document.activeElement.id"), "page-title")

    def test_no_horizontal_overflow_at_390(self):
        self.open()
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.assertLessEqual(self.page.evaluate(OVERFLOW), 0)

    def test_banner_has_no_one_sided_thick_border(self):
        self.open()
        sides = self.page.evaluate(BANNER)
        widths = {width for width, style in sides if style != "none"}
        self.assertEqual(len(sides), 4)
        self.assertEqual(widths, {1.0})

    def test_focus_ring_is_visible(self):
        self.open()
        self.page.keyboard.press("Tab")
        for _ in range(40):
            focused = self.page.evaluate("""() => { const e = document.activeElement; const s = getComputedStyle(e);
				return e === document.body ? null : [s.outlineStyle, parseFloat(s.outlineWidth), s.boxShadow]; }""")
            if focused and focused[0] != "none" and (focused[1] >= 2 or focused[2] != "none"):
                return
            self.page.keyboard.press("Tab")
        self.fail("no focus indicator found while tabbing")

    def sweep(self, name):
        if not SWEEP:
            self.skipTest("set FREESENSE_CHROME_SWEEP=1 to write screenshots")
        SHOTS.mkdir(parents=True, exist_ok=True)
        for mode in ("dark", "light"):
            for nav in ("top", "side"):
                for size, (w, h) in {"desktop": (1440, 900), "mobile": (700, 844)}.items():
                    self.page.set_viewport_size({"width": w, "height": h})
                    self.page.evaluate("([m, n]) => { document.documentElement.dataset.mode = m; document.documentElement.dataset.nav = n; }", [mode, nav])
                    self.page.wait_for_timeout(150)
                    if size == "desktop":
                        self.page.evaluate("() => { for (const d of document.querySelectorAll('.shell-group')) d.open = false; document.querySelector('.shell-group summary').click(); }")
                    else:
                        self.page.evaluate("() => document.getElementById('mobile-navigation').click()")
                    self.page.wait_for_timeout(150)
                    self.page.screenshot(path=SHOTS / f"{name}-{mode}-{nav}-{size}.png")

    def test_rail_and_accents(self):
        self.open()
        page = self.page
        page.set_viewport_size({"width": 1440, "height": 900})
        page.evaluate("() => { document.documentElement.dataset.nav = 'side'; }")
        page.wait_for_timeout(100)
        self.assertAlmostEqual(page.evaluate("document.getElementById('appliance-menu').getBoundingClientRect().width"), 15.5 * 15.2, delta=1)
        self.assertEqual(page.evaluate("getComputedStyle(document.querySelector('.mast')).position"), "fixed")
        self.assertEqual(page.evaluate("document.querySelector('.brand').getBoundingClientRect().left"), 0)
        page.locator("#rail-collapse").click()
        page.wait_for_timeout(100)
        self.assertEqual(page.evaluate("document.documentElement.dataset.rail"), "collapsed")
        self.assertLess(page.evaluate("document.getElementById('appliance-menu').getBoundingClientRect().width"), 80)
        if SWEEP:
            page.screenshot(path=SHOTS / "rail-collapsed-side.png")
        page.locator("#rail-collapse").click()
        self.assertIsNone(page.evaluate("document.documentElement.dataset.rail ?? null"))
        # the breadcrumb is a single element above the title in the top layout
        page.evaluate("() => { document.documentElement.dataset.nav = 'top'; }")
        self.assertEqual(page.locator("#page-crumb").count(), 1)
        self.assertEqual(page.evaluate("getComputedStyle(document.querySelector('.appliance-menu')).backgroundColor"), "rgb(20, 24, 31)")
        accents = {"coral": "234, 79, 45", "blue": "47, 111, 228", "teal": "15, 157, 143", "green": "47, 158, 87", "violet": "124, 77, 255", "amber": "217, 138, 0"}
        for accent, rgb in accents.items():
            page.evaluate("(a) => { document.documentElement.dataset.accent = a; }", accent)
            # Bootstrap 6 has no *-rgb tokens: the primary button and links must follow the account accent (--action, --accent).
            self.assertTrue(page.evaluate("""() => { const b = document.body.appendChild(document.createElement('button')); b.className = 'btn-solid theme-primary';
                const a = document.body.appendChild(document.createElement('a')); a.href = '#'; const p = document.body.appendChild(document.createElement('i'));
                p.style.setProperty('background-color', 'var(--action)'); p.style.setProperty('color', 'var(--accent)');
                const ok = getComputedStyle(b).backgroundColor === getComputedStyle(p).backgroundColor && getComputedStyle(a).color === getComputedStyle(p).color;
                b.remove(); a.remove(); p.remove(); return ok; }"""))
            self.assertEqual(page.evaluate("getComputedStyle(document.documentElement).getPropertyValue('--brand-rgb').trim()"), rgb)
            if SWEEP:
                page.evaluate("() => { document.documentElement.dataset.nav = 'side'; }")
                page.wait_for_timeout(350)
                page.screenshot(path=SHOTS / f"accent-{accent}-side.png")
                page.evaluate("() => { document.documentElement.dataset.nav = 'top'; }")
                page.wait_for_timeout(350)
                page.screenshot(path=SHOTS / f"accent-{accent}-top.png")


class NetworkChrome(ChromeChecks, network.AdvancedNetworkBrowserTests):
    name = "chrome-network"

    def test_panel_and_form_structure(self):
        self.open()
        self.assert_chrome()
        expect(self.page.locator("[data-field]").first).to_be_visible()
        self.assertGreaterEqual(self.page.locator("[data-field]").count(), 5)
        if self.page.viewport_size["width"] >= 900:
            label, control = self.page.evaluate("""() => { const f = document.querySelector('#content [data-field]:not(.form-check)');
				return [f.querySelector('label').getBoundingClientRect().right, (f.querySelector('.fs-select-trigger') ?? f.querySelector('select, input')).getBoundingClientRect().left]; }""")
            self.assertLess(label, control)

    def test_sweep(self):
        self.open()
        self.sweep("network")


class TunablesChrome(ChromeChecks, tunables.SystemTunablesBrowserTests):
    name = "chrome-tunables"

    def test_table_and_header_structure(self):
        self.open()
        self.assert_chrome()
        padding = self.page.evaluate("getComputedStyle(document.querySelector('tbody td')).paddingLeft")
        self.assertGreater(float(padding[:-2]), 8)
        head = self.page.evaluate("getComputedStyle(document.querySelector('thead th')).textTransform")
        self.assertEqual(head, "uppercase")

    def test_sweep(self):
        self.open()
        self.sweep("tunables")


# The inherited browser tests already run in their own modules; run only the chrome checks here.
del network, tunables
for _cls in (NetworkChrome, TunablesChrome):
    for _name in [n for n in dir(_cls) if n.startswith("test_") and n not in vars(ChromeChecks) | vars(_cls)]:
        setattr(_cls, _name, None)

if __name__ == "__main__":
    unittest.main()
