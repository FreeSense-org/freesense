"""Shared help popover (ui.helpNote) in Chromium, mounted on the Update Settings page of the fixture appliance."""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from test_update_settings import API, PAGE, Fixture
from advanced_fixture import AdvancedBrowserCase

LONG = "A long explanation that does not fit one line of helper text and therefore moves into the popover. " * 2


class HelpPopoverBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\Update\\UpdateSettingsForm"]
    pages = {PAGE}
    commands = {API: "saveUpdateSettings"}
    permissions = {"updateSettings": True}
    name = "help-popover"

    def setUp(self):
        self.server.state = {"counter": 1}
        super().setUp()
        self.sign_in(PAGE)
        expect(self.page.get_by_label("Check for updates", exact=True)).to_be_visible()

    def mount(self, text):
        self.page.evaluate("""async text => { const ui = await import('/assets/shared/ui.js');
            const host = document.createElement('div'); host.id = 'harness'; host.append(ui.helpNote(text));
            document.querySelector('#content').append(host); }""", text)

    def test_short_help_stays_visible_text(self):
        self.mount("One line of help.")
        expect(self.page.locator("#harness").get_by_text("One line of help.")).to_be_visible()
        expect(self.page.locator("#harness [data-help-popover]")).to_have_count(0)

    def test_long_help_opens_in_a_popover_and_escape_closes_it(self):
        self.mount(LONG)
        trigger = self.page.locator("#harness [data-help-popover]")
        expect(trigger).to_have_accessible_name("Help")
        expect(self.page.get_by_text("moves into the popover").first).not_to_be_visible()
        trigger.click()
        expect(self.page.locator(".popover")).to_contain_text("moves into the popover")
        trigger.press("Escape")
        expect(self.page.locator(".popover")).to_have_count(0)

    def test_no_csp_violation(self):
        messages = []
        self.page.on("console", lambda m: messages.append(m.text) if "Content Security Policy" in m.text else None)
        self.mount(LONG)
        self.page.locator("#harness [data-help-popover]").click()
        expect(self.page.locator(".popover")).to_be_visible()
        self.assertEqual(messages, [])

    def test_icon_button_has_a_tooltip(self):
        self.page.evaluate("""async () => { const ui = await import('/assets/shared/ui.js');
            const host = document.createElement('div'); host.id = 'harness'; host.append(ui.iconButton('help', 'Explain this', () => {}));
            document.querySelector('#content').append(host); }""")
        button = self.page.get_by_role("button", name="Explain this", exact=True)
        button.hover()
        expect(self.page.locator(".tooltip")).to_contain_text("Explain this")

    def test_reduced_motion_turns_every_transition_off(self):
        self.page.emulate_media(reduced_motion="reduce")
        self.sign_in(PAGE)
        expect(self.page.get_by_label("Check for updates", exact=True)).to_be_visible()
        values = self.page.evaluate("""() => { const css = getComputedStyle(document.documentElement);
            return [css.getPropertyValue('--fs-t-fast').trim(), css.getPropertyValue('--fs-t').trim(), css.getPropertyValue('--fs-t-slow').trim(),
                    getComputedStyle(document.querySelector('#content > *')).animationName]; }""")
        self.assertEqual(values, ["0ms", "0ms", "0ms", "none"])

    def test_motion_is_on_by_default_and_never_slower_than_250ms(self):
        values = self.page.evaluate("""() => { const css = getComputedStyle(document.documentElement);
            return ['--fs-t-fast', '--fs-t', '--fs-t-slow'].map(name => parseFloat(css.getPropertyValue(name))); }""")
        self.assertEqual(values, [120, 180, 240])
        self.assertTrue(all(value <= 250 for value in values))
    def test_accordion_remembers_state_and_expands_all(self):
        self.page.evaluate("""async () => { const ui = await import('/assets/shared/ui.js');
            const host = document.createElement('div'); host.id = 'harness';
            const panels = ['One', 'Two', 'Three', 'Four'].map(t => { const p = ui.panel(t, true); p.append(ui.hint(t + ' body')); return p; });
            host.append(ui.accordion('test-page', panels)); document.querySelector('#content').append(host); }""")
        panels = self.page.locator("#harness details")
        expect(panels.nth(0)).to_have_attribute("open", "")
        expect(panels.nth(1)).not_to_have_attribute("open", "")
        self.page.get_by_role("button", name="Expand all", exact=True).click()
        expect(self.page.locator("#harness details[open]")).to_have_count(4)
        self.page.get_by_role("button", name="Collapse all", exact=True).click()
        expect(self.page.locator("#harness details[open]")).to_have_count(0)
        self.assertEqual(self.page.evaluate("localStorage.getItem('fs-accordion:test-page')"), "[false,false,false,false]")
    def test_toast_screenshots_dark_light_desktop_mobile(self):
        for scheme in ("dark", "light"):
            for width, height, tag in ((1280, 800, "desktop"), (390, 800, "mobile")):
                self.page.emulate_media(color_scheme=scheme)
                self.page.set_viewport_size({"width": width, "height": height})
                self.sign_in(PAGE)
                self.page.get_by_label("Time", exact=True).fill(f"{self.server.state['counter'] % 20:02d}:00")
                self.page.get_by_role("button", name="Save", exact=True).click()
                expect(self.page.locator(".fs-toast")).to_be_visible()
                box = self.page.locator(".fs-toast").bounding_box()
                self.assertGreaterEqual(box["x"], 0)
                self.assertLessEqual(box["x"] + box["width"], width)
                self.shot("toast-%s-%s" % (scheme, tag))
    def test_page_load_has_no_layout_shift_and_the_skeleton_goes_away(self):
        self.page.add_init_script("""window.__cls = 0; new PerformanceObserver(list => { for (const e of list.getEntries()) if (!e.hadRecentInput) window.__cls += e.value; })
            .observe({type: 'layout-shift', buffered: true});""")
        self.sign_in(PAGE)
        expect(self.page.get_by_label("Check for updates", exact=True)).to_be_visible()
        expect(self.page.locator("#content[data-loading]")).to_have_count(0)
        self.page.wait_for_timeout(600)
        self.assertLess(self.page.evaluate("window.__cls"), 0.1)
    def test_the_sweep_catches_stray_controls_in_a_modal(self):
        # The bug a user saw: "Expand all / Collapse all" dropped at the top of a modal. The page sweep must report it.
        problems = self.page.evaluate("""async () => { const ui = await import('/assets/shared/ui.js');
            const dialog = document.createElement('dialog'); const form = document.createElement('form');
            const panels = ['One', 'Two', 'Three', 'Four'].map(t => { const p = ui.panel(t, true); p.append(ui.hint(t)); return p; });
            form.append(ui.accordion('sweep-test', panels)); dialog.append(form); document.body.append(dialog); dialog.showModal();
            const found = window.__fsGrid(); dialog.remove(); localStorage.removeItem('fs-accordion:sweep-test'); return found; }""")
        self.assertTrue(any("Expand/Collapse all inside a modal" in p for p in problems), problems)
        self.page.evaluate("window.__fsGrid = () => []")  # the planted modal is gone; keep teardown's own sweep quiet


if __name__ == "__main__":
    unittest.main()
