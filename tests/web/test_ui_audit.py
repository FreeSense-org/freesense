"""Shared components fixed after the WebUI audit (planning/freesense-2.0/ui-audit.md), in Chromium under the production CSP.

Mounted on the Update Settings page of the fixture appliance, like test_shared_components.py: repeater captions where the column
headings are hidden (S01), the repeater error line (S02), the dialog look and its button row (S03), and the three Apply Changes
states (S12). Uses assets/shared/ui.js, assets/shared/apply-changes.js and assets/shell/theme.css.
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the page sweep; see ui_helpers.py)

from test_shared_components import MOUNT
from test_update_settings import API, PAGE, Fixture
from advanced_fixture import AdvancedBrowserCase

REPEATER = """(ui, forms, host) => {
	const panel = ui.panel('DNS Servers');
	const repeat = ui.repeater('DNS Servers', {columns: ['Address', 'Hostname', 'Gateway']});
	panel.append(repeat.group);
	const error = ui.errorOutput('dnsservers');
	error.textContent = 'Enter a different address for every DNS server; 192.0.2.1 is listed twice in this list.';
	panel.append(error);
	host.append(panel);
	for (const row of [1, 2]) {
		const cells = ['Address', 'Hostname', 'Gateway'].map(name => {
			const holder = document.createElement('div');
			ui.labeled(holder, name + ' ' + row, document.createElement('input'));
			holder.firstElementChild.querySelector('label').classList.add('visually-hidden');
			return holder.firstElementChild;
		});
		repeat.list.append(ui.repeatRow(cells, ui.iconButton('delete', 'Remove ' + row, () => {}, 'danger')));
	}
}"""


class AuditComponentTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\Update\\UpdateSettingsForm"]
    pages = {PAGE}
    commands = {API: "saveUpdateSettings"}
    permissions = {"updateSettings": True}
    name = "ui-audit"

    def setUp(self):
        self.server.state = {"counter": 1, "channel": "stable", "disablecheck": False}
        super().setUp()
        self.sign_in(PAGE)
        expect(self.page.get_by_label("Branch", exact=True)).to_be_visible()
        self.harness = self.page.locator("#harness")

    def mount(self, code):
        return self.page.evaluate(MOUNT.replace("BUILD", code))

    def caption(self, index):
        return self.harness.locator("[data-repeat-row] > [data-field]").nth(index).evaluate(
            "node => getComputedStyle(node, '::before').content")

    def test_repeater_cells_are_named_where_the_headings_are_hidden(self):
        self.mount(REPEATER)
        for width in (390, 768):
            self.page.set_viewport_size({"width": width, "height": 900})
            expect(self.harness.locator("[data-repeat-head]")).to_be_hidden()
            self.assertEqual([self.caption(i).split(" /")[0] for i in range(6)], ['"Address"', '"Hostname"', '"Gateway"'] * 2)
        self.page.set_viewport_size({"width": 1280, "height": 900})
        expect(self.harness.locator("[data-repeat-head]")).to_be_visible()
        self.assertEqual(self.caption(0), "none")

    def test_panel_heading_sits_inside_the_frame(self):
        self.mount(REPEATER)
        panel = self.harness.locator("[data-form-panel]").bounding_box()
        header = self.harness.locator("[data-panel-header]").bounding_box()
        body = self.harness.locator("[data-repeat]").bounding_box()
        self.assertAlmostEqual(header["y"], panel["y"] + 1, delta=1)
        self.assertGreaterEqual(body["y"], header["y"] + header["height"] - 1)

    def test_repeater_error_stays_inside_the_panel(self):
        self.mount(REPEATER)
        for width, limit in ((390, 24), (768, 24)):
            self.page.set_viewport_size({"width": width, "height": 900})
            panel = self.harness.locator("[data-form-panel]").bounding_box()
            error = self.harness.locator("[data-error-for]").bounding_box()
            self.assertLessEqual(error["x"] - panel["x"], limit, width)
            self.assertLessEqual(error["x"] + error["width"], panel["x"] + panel["width"], width)

    def test_dialog_look_and_button_row(self):
        self.mount("""(ui, forms, host) => {
            const dialog = ui.modal({host, className: 'is-wide'});
            forms.settingsForm(dialog.dialog, {operation: 'saveUpdateSettings', title: 'Edit entry', submit: 'Save', values: {descr: 'x'},
                descriptor: {path: '/api/v1/none', method: 'PUT', fields: {descr: {type: 'string', required: true, label: 'Description'}}},
                api: {}, signal: new AbortController().signal, saved: () => {}});
            ui.formCancel(dialog.dialog.querySelector('form'), () => dialog.close());
            dialog.open(); }""")
        dialog = self.page.get_by_role("dialog", name="Edit entry")
        look = dialog.evaluate("""node => { const s = getComputedStyle(node);
            return {border: s.borderTopWidth, radius: parseFloat(s.borderTopLeftRadius), width: node.getBoundingClientRect().width}; }""")
        self.assertEqual(look["border"], "1px")
        self.assertGreater(look["radius"], 6)
        self.assertGreater(look["width"], 700)
        # One reading of all three boxes: the dialog is still sliding in.
        box, cancel, save = dialog.evaluate("""node => [node, ...node.querySelectorAll('[data-form-actions] > button')]
            .map(item => item.getBoundingClientRect().toJSON())""")
        self.assertLess(cancel["x"], save["x"])
        self.assertAlmostEqual(cancel["y"], save["y"], delta=2)
        self.assertLess(box["x"] + box["width"] - (save["x"] + save["width"]), 28)
        self.page.set_viewport_size({"width": 390, "height": 844})
        self.assertLessEqual(dialog.bounding_box()["width"], 390 - 24)
        dialog.get_by_role("button", name="Cancel").click()
        expect(dialog).to_have_count(0)

    def test_apply_changes_states_differ(self):
        self.mount("""async (ui, forms, host) => {
            const {applyChanges} = await import('/assets/shared/apply-changes.js');
            const operations = {apply: {path: '/x', method: 'POST'}};
            const make = async (id, status, apply) => {
                const box = document.createElement('div'); box.id = id; host.append(box);
                await applyChanges(box, {operations, operation: 'apply', signal: new AbortController().signal,
                    api: {request: async (path, options) => options.body.action === 'status' ? status : apply()}});
            };
            await make('pending', {changed: true, sha: 'a'}, () => ({message: 'The changes have been applied.'}));
            await make('applied', {changed: true, sha: 'a'}, () => ({message: 'The changes have been applied.'}));
            await make('failed', {changed: true, error: 'a rule names a missing alias'}, () => ({})); }""")
        self.page.locator("#applied").get_by_role("button", name="Apply Changes").click()
        looks = {}
        for name, state in (("pending", "warning"), ("applied", "success"), ("failed", "danger")):
            box = self.page.locator("#" + name + " .fs-apply-changes")
            expect(box).to_have_attribute("data-state", state)
            expect(box.locator("> i")).to_have_count(1)
            looks[name] = box.evaluate("node => getComputedStyle(node).backgroundColor + getComputedStyle(node).borderTopColor")
            self.assertGreaterEqual(box.evaluate("node => parseFloat(getComputedStyle(node).marginBottom)"), 12)
        self.assertEqual(len(set(looks.values())), 3, looks)

    def test_link_tabs_are_separate_labelled_tabs(self):
        self.mount("""(ui, forms, host) => host.append(ui.linkTabs('WireGuard', [{title: 'Tunnels', href: '/a', current: true, icon: 'vpn'},
            {title: 'Peers', href: '/b', icon: 'users'}]))""")
        first, second = (self.harness.get_by_role("link", name=name).bounding_box() for name in ("Tunnels", "Peers"))
        self.assertGreaterEqual(second["x"] - (first["x"] + first["width"]), 2)
        expect(self.harness.locator("a > i")).to_have_count(2)
        expect(self.harness.get_by_role("link", name="Tunnels")).to_have_attribute("aria-current", "page")

    def test_gateway_history_line_is_visible_in_dark(self):
        self.mount("""async (ui, forms, host) => { document.documentElement.dataset.mode = 'dark'; document.documentElement.dataset.bsTheme = 'dark';
            const {gatewaySparklines} = await import('/assets/status/gateways.js');
            host.append(gatewaySparklines({t: [1, 2, 3, 4], gateways: {WAN: {delay: [4, 6, 5, 7]}}})); }""")
        expect(self.harness.locator("canvas").first).to_be_visible()
        red, green, blue = self.harness.locator("canvas").evaluate("""canvas => { const data = canvas.getContext('2d').getImageData(0, 0, canvas.width, canvas.height).data;
            for (let i = 0; i < data.length; i += 4) if (data[i + 3] > 200) return [data[i], data[i + 1], data[i + 2]];
            return [0, 0, 0]; }""")
        self.assertGreater(max(red, green, blue), 120, (red, green, blue))

    def test_a_refused_row_action_explains_itself_in_a_toast(self):
        self.mount("""async (ui, forms, host) => {
            const {registerForm} = await import('/assets/shared/commands.js');
            const table = document.createElement('table'); const cell = table.insertRow().insertCell();
            const form = document.createElement('form'); const submit = document.createElement('button');
            submit.type = 'submit'; submit.textContent = 'Delete'; ui.asIconButton(submit, 'delete', 'danger');
            form.append(submit, ui.errorOutput()); cell.append(ui.rowActions(form)); host.append(table);
            registerForm(form, {descriptor: {encoding: 'json', fields: {}}, signal: new AbortController().signal,
                async execute() { throw new Error('This entry is still used by a firewall rule.'); }}); }""")
        self.harness.get_by_role("button", name="Delete").click()
        expect(self.page.locator(".fs-toast[data-kind=error] [data-text]")).to_have_attribute("data-text", "This entry is still used by a firewall rule.")
        line = self.harness.locator("[data-form-error]")
        expect(line).to_have_text("This entry is still used by a firewall rule.")
        self.assertLessEqual(line.bounding_box()["height"], 2)

    def contrast(self, locator):
        return locator.evaluate("""node => {
            const paint = (color, under) => { const canvas = document.createElement('canvas'); canvas.width = canvas.height = 1;
                const ctx = canvas.getContext('2d'); for (const layer of [under, color]) { ctx.fillStyle = layer; ctx.fillRect(0, 0, 1, 1); }
                return [...ctx.getImageData(0, 0, 1, 1).data].slice(0, 3); };
            const light = rgb => { const [r, g, b] = rgb.map(v => { v /= 255; return v <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4; });
                return .2126 * r + .7152 * g + .0722 * b; };
            const style = getComputedStyle(node), back = paint(style.backgroundColor, '#fff');
            const a = light(paint(style.color, 'rgb(' + back + ')')), b = light(back);
            return (Math.max(a, b) + .05) / (Math.min(a, b) + .05); }""")

    def test_solid_buttons_meet_aa_in_every_accent(self):
        self.mount("(ui, forms, host) => host.append(ui.button('Save changes', () => {}, ''))")
        button = self.harness.get_by_role("button", name="Save changes")
        for mode in ("dark", "light"):
            for accent in ("coral", "blue", "teal", "green", "violet", "amber"):
                self.page.evaluate("""([mode, accent]) => { const root = document.documentElement; root.dataset.mode = root.dataset.bsTheme = mode;
                    if (accent === 'coral') delete root.dataset.accent; else root.dataset.accent = accent; }""", [mode, accent])
                self.page.wait_for_function("() => !document.getAnimations().some(a => a.playState === 'running' && a.transitionProperty)")
                self.assertGreaterEqual(self.contrast(button), 4.5, (mode, accent))

    def test_cards_take_icon_names_and_button_only_forms_are_not_cards(self):
        self.mount("""(ui, forms, host) => {
            host.append(ui.card('Remote access', {icon: 'users'}), ui.card('Service status'));
            forms.settingsForm(host, {operation: 'saveUpdateSettings', title: 'Apply saved settings', submit: 'Apply', values: {},
                descriptor: {path: '/api/v1/none', method: 'PUT', fields: {}}, api: {}, signal: new AbortController().signal, saved: () => {}}); }""")
        expect(self.harness.locator("[data-card-header] i")).to_have_count(2)
        expect(self.harness.locator("[data-card-header]").first).to_have_text("Remote access")
        bar = self.harness.locator("[data-form-actions]")
        self.assertEqual(bar.evaluate("node => getComputedStyle(node).borderTopWidth"), "0px")

    def test_filter_bar_lines_up_and_keeps_the_button_narrow(self):
        self.mount("""(ui, forms, host) => { const form = document.createElement('form'); form.dataset.diagnosticFilters = 'arp';
            const set = document.createElement('fieldset');
            ui.labeled(set, 'Search', document.createElement('input'));
            const box = document.createElement('input'); box.type = 'checkbox'; ui.labeled(set, 'Resolve names', box);
            set.append(ui.button('Filter', () => {}, '')); form.append(set); host.append(form); }""")
        search = self.harness.get_by_label("Search").bounding_box()
        button = self.harness.get_by_role("button", name="Filter").bounding_box()
        box = self.harness.get_by_label("Resolve names").bounding_box()
        label = self.harness.get_by_text("Resolve names").bounding_box()
        self.assertAlmostEqual(button["y"] + button["height"], search["y"] + search["height"], delta=4)
        self.assertLess(button["width"], 140)
        self.assertGreaterEqual(label["x"] - (box["x"] + box["width"]), 4)

    def test_long_settings_forms_open_one_section_and_offer_all(self):
        self.mount("""(ui, forms, host) => {
            localStorage.clear();
            const names = ['first', 'second', 'third', 'fourth'];
            forms.settingsForm(host, {operation: 'saveUpdateSettings', title: 'Long form', submit: 'Save', values: {}, accordion: 'audit-long', collapse: true,
                sections: names.map(name => ({title: name, fields: [name]})), api: {}, signal: new AbortController().signal, saved: () => {},
                descriptor: {path: '/api/v1/none', method: 'PUT', fields: Object.fromEntries(names.map(name => [name, {type: 'string', required: true, label: name}]))}}); }""")
        panels = self.harness.locator("details[data-settings-section]")
        expect(panels).to_have_count(4)
        self.assertEqual(panels.evaluate_all("items => items.map(item => item.open)"), [True, False, False, False])
        self.harness.get_by_role("button", name="Expand all").click()
        self.assertEqual(panels.evaluate_all("items => items.map(item => item.open)"), [True] * 4)

    def test_sticky_save_bar_ends_after_the_form_and_never_hides_the_focused_field(self):
        self.mount("""(ui, forms, host) => {
            const names = Array.from({length: 24}, (_, index) => 'field' + index);
            forms.settingsForm(host, {operation: 'saveUpdateSettings', title: 'Tall form', submit: 'Save', values: {}, api: {},
                signal: new AbortController().signal, saved: () => {}, descriptor: {path: '/api/v1/none', method: 'PUT',
                    fields: Object.fromEntries(names.map(name => [name, {type: 'string', required: true, label: name}]))}}); }""")
        self.page.set_viewport_size({"width": 1280, "height": 600})
        bar = self.harness.locator("form > [data-form-actions]")
        panel = self.harness.locator("[data-form-panel]")
        # Mid-scroll the bar lies over the page by design; a field reached by keyboard is scrolled clear of it.
        self.harness.get_by_label("field0", exact=True).focus()
        for _ in range(14):
            self.page.keyboard.press("Tab")
            box = self.page.evaluate("document.activeElement.getBoundingClientRect().bottom")
            self.assertLessEqual(box, bar.bounding_box()["y"] + 1)
        # At the end it stands under the last panel and covers nothing.
        self.page.evaluate("window.scrollTo(0, document.documentElement.scrollHeight)")
        self.assertGreaterEqual(bar.bounding_box()["y"], panel.bounding_box()["y"] + panel.bounding_box()["height"])


if __name__ == "__main__":
    unittest.main()
