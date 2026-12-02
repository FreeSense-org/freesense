"""Shared components of shared/ui.js and their settingsForm hooks, in Chromium under the production CSP.

Mounted on the Update Settings page of the fixture appliance, like test_overlays.py: multiselect (filter, select all, clear, count,
unavailable saved values, read order), certificatePicker (groups, expired/revoked marks, None, manager link, unavailable value),
nestedTable (disclosure, aria-expanded/controls, open state kept across update), liveTable (polling, in-place update keeps the focus,
pause/resume, error line with backoff, stops on abort), tabbedPanels (roving keys, invalid field opens its tab, error dot, URL
fragment), showWhen (rows follow the predicate), settingsForm hooks (multiselectField, certificateField, textareas, enum labels in
list and record fields). Written 2026-11-27; not yet run (owner order: no test runs until the integrated run).
"""
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
import unittest

from playwright.sync_api import expect
import ui_helpers  # noqa: F401  (installs the page sweep; see ui_helpers.py)

from test_update_settings import API, PAGE, Fixture
from advanced_fixture import AdvancedBrowserCase

# The component code is spliced into this function: page.evaluate runs it over CDP, so it needs no eval in the page, and everything
# the components then do is still governed by the page's own Content Security Policy.
MOUNT = """async () => {
	const ui = await import('/assets/shared/ui.js');
	const forms = await import('/assets/shared/settings-form.js');
	document.getElementById('harness')?.remove();
	const host = document.createElement('div'); host.id = 'harness';
	document.querySelector('#content').append(host);
	return (BUILD)(ui, forms, host);
}"""


class SharedComponentTests(AdvancedBrowserCase):
    handler = Fixture
    enums = ["FreeSense\\Http\\Update\\UpdateSettingsForm"]
    pages = {PAGE}
    commands = {API: "saveUpdateSettings"}
    permissions = {"updateSettings": True}
    name = "shared-components"

    def setUp(self):
        self.server.state = {"counter": 1, "channel": "stable", "disablecheck": False}
        super().setUp()
        self.sign_in(PAGE)
        expect(self.page.get_by_label("Branch", exact=True)).to_be_visible()
        self.harness = self.page.locator("#harness")

    def mount(self, code):
        return self.page.evaluate(MOUNT.replace("BUILD", code))

    # ---- multiselect ------------------------------------------------------------------------------------------------------

    def test_multiselect_filter_select_all_clear_and_order(self):
        self.mount("""(ui, forms, host) => {
            const panel = ui.panel('Ciphers', false);
            const choices = Object.fromEntries(['AES-256-GCM', 'AES-128-GCM', 'CHACHA20-POLY1305', 'AES-256-CBC', 'AES-128-CBC', 'BF-CBC',
                'DES-CBC', 'CAMELLIA-256-CBC', 'SEED-CBC'].map(name => [name, name]));
            window.__ms = ui.multiselect('Data ciphers', choices, ['AES-128-GCM', 'OLD-CIPHER'], {name: 'ciphers'});
            panel.append(window.__ms.group); host.append(panel); }""")
        group = self.page.get_by_role("group", name="Data ciphers")
        expect(group).to_have_attribute("data-repeat", "")
        expect(group.get_by_role("checkbox", name="AES-128-GCM")).to_be_checked()
        # A saved value that is no longer offered stays visible and chosen.
        expect(group.get_by_role("checkbox", name="OLD-CIPHER (unavailable)")).to_be_checked()
        expect(group.locator("[data-multiselect-count]")).to_have_text("2 of 10 selected")
        # Nine or more choices add a filter; Select all acts on the visible entries only.
        group.get_by_role("searchbox", name="Filter Data ciphers").fill("gcm")
        expect(group.locator("[data-multiselect-item]:visible")).to_have_count(2)
        group.get_by_role("button", name="Select all Data ciphers").click()
        group.get_by_role("searchbox", name="Filter Data ciphers").fill("")
        self.assertEqual(self.page.evaluate("window.__ms.read()"), ["AES-256-GCM", "AES-128-GCM", "OLD-CIPHER"])
        group.get_by_role("button", name="Clear Data ciphers").click()
        self.assertEqual(self.page.evaluate("window.__ms.read()"), [])
        expect(group.locator("[data-multiselect-count]")).to_have_text("0 of 10 selected")
        # Enter in the filter does not submit anything.
        group.get_by_role("searchbox", name="Filter Data ciphers").press("Enter")
        self.assertEqual(self.server.puts, [])

    def test_multiselect_keeps_the_shared_row_grid(self):
        self.mount("""(ui, forms, host) => { const panel = ui.panel('Interfaces', false);
            const field = document.createElement('div'); ui.labeled(field, 'Name', document.createElement('input'));
            panel.append(field.firstElementChild, ui.multiselect('Interfaces', [['lan', 'LAN'], ['opt1', 'OPT1']], ['lan']).group); host.append(panel); }""")
        lefts = self.page.evaluate("""() => { const panel = document.querySelector('#harness [data-form-panel]');
            return [panel.querySelector('[data-field] > :not(label)').getBoundingClientRect().left,
                    panel.querySelector('[data-multiselect] [data-repeat-body]').getBoundingClientRect().left]; }""")
        self.assertAlmostEqual(lefts[0], lefts[1], delta=1.5)

    # ---- certificate picker -----------------------------------------------------------------------------------------------

    def test_certificate_picker_groups_marks_and_unavailable(self):
        self.mount("""(ui, forms, host) => { const panel = ui.panel('Endpoint', false);
            const now = Math.floor(Date.now() / 1000);
            window.__cp = ui.certificatePicker('Server certificate', [
                {refid: 'ca1', descr: 'Lab CA', kind: 'ca', expires: now + 86400 * 365},
                {refid: 'c1', descr: 'vpn.example.test', subject: 'CN=vpn.example.test', kind: 'cert', expires: now + 86400 * 30},
                {refid: 'c2', descr: 'old.example.test', kind: 'cert', expires: now - 86400},
                {refid: 'c3', descr: 'gone.example.test', kind: 'cert', revoked: true}],
                'missing-ref', {none: 'None', manage: '/system/certificates/certificates'});
            panel.append(window.__cp.group); host.append(panel); }""")
        labels = self.page.evaluate("[...document.querySelectorAll('#harness select option')].map(o => [o.parentElement.tagName === 'OPTGROUP' ? o.parentElement.label : '', o.textContent])")
        self.assertEqual(labels[0], ["", "None"])
        self.assertIn("Certificate authorities", [group for group, _ in labels])
        self.assertTrue(any(text.startswith("vpn.example.test (CN=vpn.example.test, until ") for _, text in labels))
        self.assertTrue(any(text.startswith("old.example.test") and text.endswith("- expired") for _, text in labels))
        self.assertTrue(any(text == "gone.example.test - revoked" for _, text in labels))
        self.assertEqual(labels[-1], ["", "missing-ref (unavailable)"])
        self.assertEqual(self.page.evaluate("window.__cp.read()"), "missing-ref")
        expect(self.harness.get_by_role("link", name="Manage certificates")).to_have_attribute("href", "/system/certificates/certificates")

    # ---- nested table -----------------------------------------------------------------------------------------------------

    def test_nested_table_disclosure_and_kept_state(self):
        self.mount("""(ui, forms, host) => {
            const rows = [{id: 'p1', name: 'Branch office', kids: [{name: 'LAN to LAN'}, {name: 'Guests'}]}, {id: 'p2', name: 'Mobile', kids: []}];
            window.__nt = ui.nestedTable({label: 'Tunnels', columns: [{title: 'Name', cell: row => row.name}], children: row => row.kids});
            window.__nt.update(rows); window.__rows = rows; host.append(window.__nt.wrap); }""")
        toggle = self.harness.get_by_role("button", name="Show 2 entries")
        expect(toggle).to_have_attribute("aria-expanded", "false")
        expect(self.harness.get_by_role("cell", name="LAN to LAN")).to_be_hidden()
        controls = toggle.get_attribute("aria-controls").split()
        self.assertEqual(len(controls), 2)
        toggle.click()
        expect(self.harness.get_by_role("button", name="Hide 2 entries")).to_have_attribute("aria-expanded", "true")
        expect(self.harness.get_by_role("cell", name="LAN to LAN")).to_be_visible()
        # A parent without children has no toggle; a refresh keeps the open state.
        expect(self.harness.locator("tr[data-parent-row='p2'] [data-nested-toggle]")).to_have_count(0)
        self.page.evaluate("window.__nt.update(window.__rows)")
        expect(self.harness.get_by_role("cell", name="Guests")).to_be_visible()

    # ---- live table -------------------------------------------------------------------------------------------------------

    def test_live_table_polls_updates_in_place_pauses_and_stops(self):
        self.mount("""(ui, forms, host) => {
            window.__calls = 0; window.__fail = false; const controller = new AbortController(); window.__stop = () => controller.abort();
            const action = row => { const b = ui.button('Kill ' + row.name, () => {}); b.dataset.kill = row.id; return b; };
            window.__lt = ui.liveTable({label: 'Clients', interval: 0.2, signal: controller.signal, key: row => row.id,
                columns: [{title: 'Name', cell: row => row.name}, {title: 'Bytes', cell: row => String(row.bytes), numeric: true}, {title: 'Actions', cell: action}],
                load: async () => { window.__calls++; if (window.__fail) throw new Error('offline'); return [{id: 'a', name: 'alice', bytes: window.__calls}]; }});
            host.append(window.__lt.element); }""")
        expect(self.harness.get_by_role("cell", name="alice", exact=True)).to_be_visible()
        expect(self.harness.locator("[data-live-status]")).to_contain_text("Updated")
        kill = self.harness.get_by_role("button", name="Kill alice")
        kill.focus()
        self.page.wait_for_timeout(700)
        # Several refreshes later the unchanged action cell still holds the focus; the bytes cell changed.
        self.assertGreater(self.page.evaluate("window.__calls"), 2)
        expect(kill).to_be_focused()
        self.harness.get_by_role("button", name="Pause").click()
        paused = self.page.evaluate("window.__calls")
        self.page.wait_for_timeout(600)
        self.assertEqual(self.page.evaluate("window.__calls"), paused)
        expect(self.harness.get_by_role("button", name="Resume")).to_have_attribute("aria-pressed", "true")
        self.page.evaluate("window.__fail = true")
        self.harness.get_by_role("button", name="Resume").click()
        expect(self.harness.locator("[data-live-status][data-error]")).to_contain_text("offline")
        self.page.evaluate("window.__stop()")
        stopped = self.page.evaluate("window.__calls")
        self.page.wait_for_timeout(1200)
        self.assertEqual(self.page.evaluate("window.__calls"), stopped)

    # ---- tabbed panels ----------------------------------------------------------------------------------------------------

    def test_mobile_form_tabs_scroll_the_selected_label_into_view(self):
        self.page.set_viewport_size({"width": 360, "height": 800})
        self.mount("""(ui, forms, host) => {
            const form = document.createElement('form'); host.append(form);
            const tabs = ['General settings', 'Authentication servers', 'Address assignments', 'Advanced options'].map((title, i) => {
                const panel = ui.panel(title, false); form.append(panel);
                return {title, key: 'tab' + i, panels: [panel]};
            });
            ui.tabbedPanels(form, {label: 'Settings', tabs});
        }""")
        strip = self.harness.get_by_role("tablist", name="Settings")
        strip.get_by_role("tab").first.press("End")
        expect(strip.get_by_role("tab").last).to_be_focused()
        self.assertTrue(strip.evaluate("""el => {
            const tabs = [...el.children], last = tabs.at(-1).getBoundingClientRect();
            return tabs.every(tab => tab.offsetTop === tabs[0].offsetTop) && el.scrollLeft > 0
                && last.right <= el.getBoundingClientRect().right + 1
                && document.documentElement.scrollWidth <= innerWidth;
        }"""))

    def test_tabbed_panels_keys_invalid_field_and_fragment(self):
        self.mount("""(ui, forms, host) => {
            const form = document.createElement('form'); form.noValidate = false;
            const general = ui.panel('General Information', false); ui.labeled(general, 'Description', document.createElement('input'));
            const auth = ui.panel('Authentication', false); const key = document.createElement('input'); key.required = true; key.name = 'psk';
            ui.labeled(auth, 'Pre-shared key', key);
            form.append(general, auth); host.append(form);
            window.__tabs = ui.tabbedPanels(form, {label: 'Phase 1', hash: true, tabs: [
                {key: 'general', title: 'General', panels: [general]}, {key: 'auth', title: 'Authentication', panels: [auth]}]});
            window.__key = key; }""")
        tabs = self.harness.get_by_role("tablist", name="Phase 1")
        general, auth = tabs.get_by_role("tab", name="General"), tabs.get_by_role("tab", name="Authentication")
        expect(general).to_have_attribute("aria-selected", "true")
        expect(self.harness.get_by_label("Pre-shared key")).to_be_hidden()
        general.focus()
        self.page.keyboard.press("ArrowRight")
        expect(auth).to_be_focused()
        expect(auth).to_have_attribute("aria-selected", "true")
        self.assertTrue(self.page.url.endswith("#auth"))
        self.page.keyboard.press("Home")
        expect(general).to_have_attribute("aria-selected", "true")
        # The shared client marks a field invalid: its tab opens, the field takes the focus, the tab shows a dot.
        self.page.evaluate("window.__key.setAttribute('aria-invalid', 'true')")
        expect(auth).to_have_attribute("aria-selected", "true")
        expect(self.harness.get_by_label("Pre-shared key")).to_be_focused()
        expect(auth.locator("[data-tab-error]")).to_be_visible()
        expect(general.locator("[data-tab-error]")).to_be_hidden()

    # ---- showWhen and settingsForm hooks ----------------------------------------------------------------------------------

    def test_show_when_follows_the_predicate(self):
        self.mount("""(ui, forms, host) => { const form = document.createElement('form'); const panel = ui.panel('Authentication', false);
            const method = ui.choices({choices: ['psk', 'cert']}, 'psk'); method.name = 'method'; ui.labeled(panel, 'Method', method);
            const psk = document.createElement('input'); psk.name = 'psk'; ui.labeled(panel, 'Pre-shared key', psk);
            const cert = document.createElement('select'); cert.name = 'cert'; ui.labeled(panel, 'Certificate', cert);
            form.append(panel); host.append(form);
            ui.showWhen(form, ['psk'], values => values.method === 'psk'); ui.showWhen(form, ['cert'], values => values.method === 'cert'); }""")
        expect(self.harness.get_by_label("Pre-shared key")).to_be_visible()
        expect(self.harness.get_by_label("Certificate")).to_be_hidden()
        self.harness.get_by_label("Method").select_option("cert")
        expect(self.harness.get_by_label("Pre-shared key")).to_be_hidden()
        expect(self.harness.get_by_label("Certificate")).to_be_visible()

    def test_settings_form_hooks(self):
        self.mount("""(ui, forms, host) => {
            const descriptor = {path: '/api/v1/test', method: 'PUT', fields: {
                revision: {type: 'revision', required: true},
                ciphers: {type: 'list', required: true, label: 'Data ciphers', minItems: 0, maxItems: 4, items: {type: 'enum', choices: ['gcm', 'cbc']}},
                cert: {type: 'string', required: true, label: 'Server certificate'},
                custom: {type: 'string', required: true, label: 'Custom options'},
                levels: {type: 'list', required: true, label: 'Log levels', minItems: 0, maxItems: 4, items: {type: 'record', fields: {
                    area: {type: 'enum', required: true, label: 'Area', choices: ['ike', 'net']}}}}},
                choiceLabels: {ciphers: {gcm: 'AES-256-GCM', cbc: 'AES-256-CBC'}, levels: {area: {ike: 'IKE SA', net: 'Networking'}}}};
            forms.settingsForm(host, {operation: 'testHooks', descriptor, title: 'Hooks', submit: 'Save', signal: new AbortController().signal,
                values: {revision: '1', ciphers: ['gcm'], cert: 'c1', custom: 'push "route 10.0.0.0"', levels: [{area: 'net'}]},
                textareas: ['custom'], api: {request: async () => ({})}, saved: async () => {},
                fieldEditors: {byName: {ciphers: forms.multiselectField(), cert: forms.certificateField([{refid: 'c1', descr: 'vpn', kind: 'cert'}])}}}); }""")
        expect(self.page.get_by_role("group", name="Data ciphers").get_by_role("checkbox", name="AES-256-GCM")).to_be_checked()
        expect(self.harness.get_by_label("Server certificate")).to_have_value("c1")
        self.assertEqual(self.page.evaluate("document.querySelector('#harness textarea')?.value"), 'push "route 10.0.0.0"')
        options = self.page.evaluate("[...document.querySelectorAll('#harness [data-repeat-row] select option')].map(o => o.textContent)")
        self.assertEqual(options, ["IKE SA", "Networking"])

    def test_feedback_line_wears_the_notice_look(self):
        self.page.evaluate("document.getElementById('feedback').textContent = 'Settings saved.'")
        look = self.page.evaluate("""() => { const s = getComputedStyle(document.getElementById('feedback'));
            return [s.borderTopWidth, s.borderLeftWidth, s.borderRadius]; }""")
        self.assertEqual(look[0], look[1])  # an even border, not the old thick left bar
        self.assertNotEqual(look[2], "0px")


if __name__ == "__main__":
    unittest.main()
