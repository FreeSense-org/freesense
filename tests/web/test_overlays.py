"""Shared overlays of shared/ui.js (modal, drawer, popupMenu on Bootstrap 6 Dialog, Drawer and Menu) in Chromium under the production CSP.

Mounted on the Update Settings page of the fixture appliance, like test_help_popover.py. Covers what the wrappers promise every page:
focus moves into a modal and back to its opener (or to the replacement a re-render made), Esc closes, Tab and Shift+Tab stay inside,
aria-modal and the accessible name, the drawer, menu roving focus with the arrow keys, Home and End, Esc, aria-expanded, outside click,
Tab, reduced motion, and no Content Security Policy violation.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the form-grid sweep; see ui_helpers.py)

from test_update_settings import API, PAGE, Fixture
from advanced_fixture import AdvancedBrowserCase

# The harness: an opener button, a modal with a heading, two fields and a Cancel/Save row, a drawer and two menus.
MOUNT = """async () => {
	const ui = await import('/assets/shared/ui.js');
	window.__violations = [];
	document.addEventListener('securitypolicyviolation', event => window.__violations.push(event.violatedDirective + ' ' + event.blockedURI));
	const host = document.createElement('div'); host.id = 'harness';
	document.querySelector('#content').append(host);
	const open = ui.button('Open editor', () => {
		const editor = ui.modal({host, restore: () => document.getElementById('open-again')});
		const heading = editor.labelBy(ui.el('h2', 'Edit thing'));
		const form = ui.el('form');
		ui.labeled(form, 'Name', ui.el('input'));
		ui.labeled(form, 'Note', ui.el('input'));
		form.append(ui.button('Cancel', () => editor.close()), ui.button('Save', () => editor.close(), ''));
		editor.dialog.append(heading, form);
		window.__editor = editor;
		editor.open();
	});
	open.id = 'open-editor';
	const side = ui.button('Open side panel', () => {
		const panel = ui.drawer({host, label: 'Side panel', className: 'fs-drawer'});
		panel.dialog.append(ui.el('h2', 'Side panel'), ui.button('Close side panel', () => panel.close()));
		panel.open();
	});
	const toggle = ui.iconButton('more', 'Options');
	toggle.id = 'menu-toggle';
	const menu = ui.el('div');
	const item = (label, role = 'menuitem') => { const b = ui.el('button', label); b.type = 'button'; b.dataset.unstyled = ''; b.className = 'menu-item'; b.setAttribute('role', role); return b; };
	const group = ui.el('div'); group.setAttribute('role', 'group'); group.setAttribute('aria-label', 'Size');
	const disabled = item('Disabled'); disabled.disabled = true;
	group.append(item('Small', 'menuitemradio'), item('Large', 'menuitemradio'));
	menu.append(group, item('Rename'), disabled, item('Remove'));
	const chosen = ui.el('p'); chosen.id = 'chosen';
	menu.addEventListener('click', event => { chosen.textContent = event.target.closest('.menu-item')?.textContent ?? ''; });
	const box = ui.el('div'); box.append(toggle, menu);
	window.__menu = ui.popupMenu(toggle, menu, {label: 'Options for thing'});
	const links = ui.el('div'), linkToggle = ui.button('Account', () => {}), list = ui.el('div');
	for (const name of ['Profile', 'Preferences']) { const a = ui.el('a', name); a.href = '#' + name.toLowerCase(); a.className = 'menu-item'; list.append(a); }
	links.append(linkToggle, list);
	ui.popupMenu(linkToggle, list, {role: 'none'});
	host.append(open, side, box, links, chosen);
}"""


class OverlayBrowserTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\Update\\UpdateSettingsForm"]
    pages = {PAGE}
    commands = {API: "saveUpdateSettings"}
    permissions = {"updateSettings": True}
    name = "overlays"

    def setUp(self):
        self.server.state = {"counter": 1, "channel": "stable", "disablecheck": False}
        super().setUp()
        self.sign_in(PAGE)
        expect(self.page.get_by_label("Branch", exact=True)).to_be_visible()
        self.page.evaluate(MOUNT)
        self.harness = self.page.locator("#harness")

    def tearDown(self):
        try:
            self.assertEqual(self.page.evaluate("window.__violations ?? []"), [], "Content Security Policy violations")
        finally:
            super().tearDown()

    def focused(self):
        return self.page.evaluate("document.activeElement?.getAttribute('aria-label') || document.activeElement?.textContent.trim() || document.activeElement?.tagName")

    # ---- Modal -------------------------------------------------------------------------------------------------------

    def open_editor(self):
        self.harness.get_by_role("button", name="Open editor").click()
        dialog = self.page.get_by_role("dialog", name="Edit thing")
        expect(dialog).to_be_visible()
        return dialog

    def test_modal_semantics_focus_in_and_back_on_escape(self):
        opener = self.harness.get_by_role("button", name="Open editor")
        dialog = self.open_editor()
        expect(dialog).to_have_attribute("aria-modal", "true")
        heading_id = dialog.get_by_role("heading", name="Edit thing").get_attribute("id")
        expect(dialog).to_have_attribute("aria-labelledby", heading_id)
        self.assertTrue(self.page.evaluate("document.querySelector('dialog[open]').matches(':modal')"))
        expect(dialog.get_by_label("Name", exact=True)).to_be_focused()
        # Once the entry fade is over the modal is fully opaque on an opaque surface (no page text shows through).
        ui_helpers.settle(self.page)
        opacity, background = self.page.evaluate("(() => { const s = getComputedStyle(document.querySelector('#harness dialog')); return [s.opacity, s.backgroundColor]; })()")
        self.assertEqual(opacity, "1")
        self.assertNotRegex(background, r"rgba\(.*,\s*0(\.\d+)?\)$|transparent")
        # The page behind does not scroll while the modal is open (Bootstrap's scroll lock).
        expect(self.page.locator("html")).to_have_class("dialog-open")
        self.page.keyboard.press("Escape")
        expect(self.page.locator("#harness dialog")).to_have_count(0)
        expect(opener).to_be_focused()
        expect(self.page.locator("html")).not_to_have_class("dialog-open")

    def test_tab_and_shift_tab_stay_inside_the_modal(self):
        dialog = self.open_editor()
        name, save = dialog.get_by_label("Name", exact=True), dialog.get_by_role("button", name="Save")
        expect(name).to_be_focused()
        for expected in ("Note", "Cancel", "Save", "Name"):
            self.page.keyboard.press("Tab")
            self.assertEqual(self.page.evaluate("document.activeElement.closest('dialog') !== null"), True)
            if expected in ("Name", "Note"):
                expect(dialog.get_by_label(expected, exact=True)).to_be_focused()
            else:
                expect(dialog.get_by_role("button", name=expected)).to_be_focused()
        self.page.keyboard.press("Shift+Tab")
        expect(save).to_be_focused()

    def test_buttons_close_and_return_the_focus_and_the_backdrop_keeps_a_form_open(self):
        opener = self.harness.get_by_role("button", name="Open editor")
        dialog = self.open_editor()
        dialog.get_by_label("Name", exact=True).fill("typed")
        # A form modal is not dismissed by a click on the backdrop: the input would be lost.
        self.page.mouse.click(5, 5)
        expect(dialog).to_be_visible()
        expect(dialog.get_by_label("Name", exact=True)).to_have_value("typed")
        dialog.get_by_role("button", name="Cancel").click()
        expect(dialog).to_have_count(0)
        expect(opener).to_be_focused()

    def test_focus_goes_to_the_replacement_when_a_re_render_removed_the_opener(self):
        dialog = self.open_editor()
        # A save re-renders the list: the opener is replaced by a new button, which `restore()` names.
        self.page.evaluate("""() => { const old = document.getElementById('open-editor'); const fresh = document.createElement('button');
            fresh.id = 'open-again'; fresh.type = 'button'; fresh.className = 'btn-outline'; fresh.textContent = 'Open editor again'; old.replaceWith(fresh); }""")
        dialog.get_by_role("button", name="Save").click()
        expect(dialog).to_have_count(0)
        expect(self.page.get_by_role("button", name="Open editor again")).to_be_focused()

    def test_a_modal_over_a_modal_closes_alone(self):
        dialog = self.open_editor()
        self.page.evaluate("""async () => { const ui = await import('/assets/shared/ui.js'); const outer = document.querySelector('#harness dialog');
            const inner = ui.modal({host: outer, label: 'Pick one'}); inner.dialog.append(ui.el('h2', 'Pick one'), ui.button('Done', () => inner.close()));
            inner.open(); }""")
        picker = self.page.get_by_role("dialog", name="Pick one")
        expect(picker.get_by_role("button", name="Done")).to_be_focused()
        self.page.keyboard.press("Escape")
        expect(picker).to_have_count(0)
        expect(dialog).to_be_visible()
        expect(dialog.get_by_label("Name", exact=True)).to_be_focused()

    def test_escape_closes_from_a_filled_search_field(self):
        # The command palette: Chromium keeps Esc in a non-empty search field (it clears the text) unless the modal handles the key.
        self.page.keyboard.press("Control+k")
        palette = self.page.get_by_role("dialog", name="Search menus")
        expect(palette).to_be_visible()
        palette.get_by_role("combobox").fill("rules")
        self.page.keyboard.press("Escape")
        expect(palette).to_be_hidden()

    def test_released_after_close(self):
        self.open_editor()
        self.page.keyboard.press("Escape")
        self.open_editor()
        self.page.keyboard.press("Escape")
        expect(self.page.locator("dialog")).to_have_count(1)  # only the shell's own command palette stays

    # ---- Drawer ------------------------------------------------------------------------------------------------------

    def test_drawer_focus_escape_and_backdrop(self):
        opener = self.harness.get_by_role("button", name="Open side panel")
        opener.click()
        panel = self.page.get_by_role("dialog", name="Side panel")
        expect(panel).to_be_visible()
        expect(panel).to_have_attribute("data-modal", "drawer")
        expect(panel.get_by_role("button", name="Close side panel")).to_be_focused()
        box = panel.bounding_box()
        self.assertGreater(box["x"], 600, "the drawer sits on the end side")
        self.page.keyboard.press("Escape")
        expect(panel).to_have_count(0)
        expect(opener).to_be_focused()
        opener.click()
        expect(panel).to_be_visible()
        self.page.mouse.click(10, 400)
        expect(panel).to_have_count(0)

    # ---- Menu --------------------------------------------------------------------------------------------------------

    def test_menu_semantics_and_roving_focus(self):
        toggle = self.page.locator("#menu-toggle")
        menu = self.page.get_by_role("menu", name="Options for thing")
        expect(toggle).to_have_attribute("aria-haspopup", "menu")
        expect(toggle).to_have_attribute("aria-expanded", "false")
        expect(menu).to_be_hidden()
        toggle.focus()
        self.page.keyboard.press("Enter")
        expect(menu).to_be_visible()
        expect(toggle).to_have_attribute("aria-expanded", "true")
        expect(menu.get_by_role("menuitemradio", name="Small")).to_be_focused()
        # Items in a group and items directly in the menu are one list; the disabled item is skipped; the ends wrap.
        for name in ("Large", "Rename", "Remove", "Small"):
            self.page.keyboard.press("ArrowDown")
            self.assertEqual(self.focused(), name)
        self.page.keyboard.press("ArrowUp")
        self.assertEqual(self.focused(), "Remove")
        self.page.keyboard.press("Home")
        self.assertEqual(self.focused(), "Small")
        self.page.keyboard.press("End")
        self.assertEqual(self.focused(), "Remove")
        self.assertEqual(self.page.evaluate("[...document.querySelectorAll('#harness [role=menu] .menu-item')].map(i => i.tabIndex)"), [-1, -1, -1, -1, -1])
        self.page.keyboard.press("Escape")
        expect(menu).to_be_hidden()
        expect(toggle).to_be_focused()
        expect(toggle).to_have_attribute("aria-expanded", "false")
        # ArrowUp on the toggle opens on the last item, ArrowDown on the first.
        toggle.press("ArrowUp")
        self.assertEqual(self.focused(), "Remove")
        self.page.keyboard.press("Escape")
        toggle.press("ArrowDown")
        self.assertEqual(self.focused(), "Small")

    def test_menu_closes_on_outside_click_tab_and_choice(self):
        toggle = self.page.locator("#menu-toggle")
        menu = self.page.get_by_role("menu", name="Options for thing")
        toggle.click()
        expect(menu).to_be_visible()
        self.page.locator("#page-title").click()
        expect(menu).to_be_hidden()
        expect(toggle).to_have_attribute("aria-expanded", "false")
        toggle.click()
        self.page.keyboard.press("Tab")
        expect(menu).to_be_hidden()
        toggle.click()
        menu.get_by_role("menuitem", name="Rename").click()
        expect(self.page.locator("#chosen")).to_have_text("Rename")
        expect(menu).to_be_hidden()
        expect(toggle).to_be_focused()

    def test_disclosure_list_keeps_link_roles(self):
        toggle = self.harness.get_by_role("button", name="Account")
        expect(toggle).not_to_have_attribute("aria-haspopup", "menu")
        toggle.click()
        expect(toggle).to_have_attribute("aria-expanded", "true")
        expect(self.harness.get_by_role("link", name="Profile")).to_be_focused()
        self.page.keyboard.press("ArrowDown")
        expect(self.harness.get_by_role("link", name="Preferences")).to_be_focused()
        self.page.keyboard.press("Escape")
        expect(self.harness.get_by_role("link", name="Profile")).to_be_hidden()
        expect(toggle).to_be_focused()

    def test_menu_is_placed_under_its_toggle_through_cssom(self):
        toggle = self.page.locator("#menu-toggle")
        toggle.click()
        menu = self.page.get_by_role("menu", name="Options for thing")
        expect(menu).to_be_visible()
        self.page.wait_for_timeout(200)
        t, m = toggle.bounding_box(), menu.bounding_box()
        self.assertGreaterEqual(m["y"], t["y"] + t["height"] - 1)
        # End-aligned when there is room; here the toggle sits at the start edge, so Floating UI shifts the menu inside the page.
        self.assertGreaterEqual(m["x"], 0)
        self.assertLess(m["x"], t["x"] + t["width"])
        self.assertEqual(self.page.evaluate("document.querySelector('#harness .menu').style.position"), "absolute")

    def test_violation_capture_works(self):
        # Positive control for the tearDown check: a markup style attribute is a violation the listener reports.
        self.page.evaluate("document.getElementById('chosen').setAttribute('style', 'color: red')")
        self.page.wait_for_timeout(100)
        self.assertTrue(any("style-src" in item for item in self.page.evaluate("window.__violations")))
        self.page.evaluate("window.__violations = []")
        # The harness also fails a test on any console error, which is how Chromium reports a CSP violation; this one was planted.
        self.errors[:] = [text for text in self.errors if "Content Security Policy" not in text]
        self.page.csp_violations.clear()  # and so does the page sweep in ui_helpers.py

    # ---- Motion ------------------------------------------------------------------------------------------------------

    def test_reduced_motion_turns_overlay_motion_off(self):
        durations = lambda: self.page.evaluate("""() => { const d = document.querySelector('dialog[open]'); const m = document.querySelector('#harness .menu');
            return [getComputedStyle(d).transitionDuration, getComputedStyle(m).transitionDuration]; }""")
        self.open_editor()
        animated = durations()
        self.assertNotEqual(animated[0].split(",")[0].strip(), "0s")
        self.page.keyboard.press("Escape")
        self.page.emulate_media(reduced_motion="reduce")
        self.open_editor()
        self.assertTrue(all(part.strip() == "0s" for value in durations() for part in value.split(",")), durations())


if __name__ == "__main__":
    unittest.main()
