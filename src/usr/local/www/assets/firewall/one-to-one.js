/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {applyChanges} from '../shared/apply-changes.js';
import {settingsForm} from '../shared/settings-form.js';
import {el, labeled} from '../shared/ui.js';

export async function oneToOnePage(content, api, signal, permissions, selected, saved, table) {
	const [forms, draft] = await Promise.all([api.request('/api/v1/forms', {signal}),
		permissions.oneToOne ? api.request('/api/v1/firewall/nat/one-to-one', {signal}) : null]);
	if (signal.aborted) return;
	const ops = forms.operations;
	await applyChanges(content, {operations: ops, operation: 'applyNat', api, signal});
	if (signal.aborted) return;
	const revision = draft?.revision ?? ops.createOneToOne?.currentRevision;
	const rows = draft?.mappings ?? [];
	content.append(
		el(
		'p',
		'1:1 NAT maps IPv4 addresses in both directions on WAN. Route the external addresses to this firewall. Permit incoming traffic with a WAN rule for the translated internal address.'));
	if (draft) {
		content.append(el('h2', 'Mappings'));
		if (rows.length) content.append(table(['Interface', 'External subnet IP', 'Internal IP', 'Destination', 'Enabled', 'Description'],
			rows.map(row => ['WAN', row.external + (row.internal.includes('/') ? '/' + row.internal.split('/')[1] : ''),
				row.internal, row.destination, row.enabled ? 'Yes' : 'No', row.description ?? ''])));
		else content.append(el('p', 'No 1:1 mappings are saved.'));
	}
	if (!ops.createOneToOne && (!rows.length || !ops.manageOneToOne)) return;
	const select = el('select');
	if (ops.createOneToOne) select.add(new Option('New mapping', ''));
	if (!draft && ops.editOneToOne) select.add(new Option('Edit by ID', 'known'));
	for (const [index, row] of rows.entries()) select.add(new Option((index + 1) + '. ' + (row.description || row.external + ' → ' + row.internal), row.id));
	if (rows.some(row => row.id === selected)) select.value = selected;
	labeled(content, 'Select 1:1 mapping', select);
	const panel = el('div');
	content.append(panel);
	function render() {
		panel.replaceChildren();
		const row = rows.find(entry => entry.id === select.value);
		const operation = select.value ? 'editOneToOne' : 'createOneToOne';
		if (ops[operation]) {
			settingsForm(panel, {operation, descriptor: ops[operation], values: {revision, enabled: true, destination: 'any', ...row},
				title: select.value ? 'Edit NAT 1:1 Entry' : 'Add NAT 1:1 Entry', submit: row || select.value === 'known' ? 'Save mapping' : 'Create mapping',
				api, signal, saved: receipt => saved(draft ? '1:1 mapping saved.' : '1:1 mapping saved. ID ' + receipt.id, receipt.id)});
		}
		if (row && ops.manageOneToOne) {
			settingsForm(panel, {operation: 'manageOneToOne', descriptor: {...ops.manageOneToOne, confirmation: 'Update this saved 1:1 mapping?'},
				values: {revision, id: row.id, operation: row.enabled ? 'disable' : 'enable'}, title: 'Manage mapping', submit: 'Update mapping',
				api, signal, saved: receipt => saved('1:1 mappings updated.', receipt.id)});
		}
		if (row) for (const field of panel.querySelectorAll('input[name="id"]')) field.readOnly = true;
	}
	select.addEventListener('change', render);
	render();
	content.append(el('p', 'Review and apply the saved firewall generation from the console.'));
}
