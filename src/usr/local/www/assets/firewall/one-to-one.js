/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {applyChanges} from '../shared/apply-changes.js';
import {editorDialog, listToolbar, rowCommand, settingsForm} from '../shared/settings-form.js';
import {message as t} from '../shared/language.js';
import {button, el, emptyState, hint, iconButton, rowActions} from '../shared/ui.js';

export async function oneToOnePage(content, api, signal, permissions, selected, saved, table) {
	const [forms, draft] = await Promise.all([api.request('/api/v1/forms', {signal}),
		permissions.oneToOne ? api.request('/api/v1/firewall/nat/one-to-one', {signal}) : null]);
	if (signal.aborted) return;
	const ops = forms.operations;
	await applyChanges(content, {operations: ops, operation: 'applyNat', api, signal});
	if (signal.aborted) return;
	const revision = draft?.revision ?? ops.createOneToOne?.currentRevision;
	const rows = draft?.mappings ?? [];
	content.append(hint(
		'1:1 NAT maps IPv4 addresses in both directions on WAN. Route the external addresses to this firewall. Permit incoming traffic with a WAN rule for the translated internal address.'));
	const manage = ops.manageOneToOne, writable = Boolean(manage || ops.editOneToOne);
	const name = row => row.description || row.external + ' \u2192 ' + row.internal;
	const actions = (row, index) => {
		const box = rowActions();
		box.dataset.record = row.id;
		const command = (icon, label, operation, options = {}) => {
			if (manage) box.append(rowCommand({icon, label: t(label + ' {name}', {name: name(row)}), command: 'manageOneToOne', descriptor: manage, values: {revision, id: row.id, operation},
				confirmation: 'Update this saved 1:1 mapping?', api, signal, done: receipt => saved('1:1 mappings updated.', receipt.id), ...options}));
		};
		command('arrow-up', 'Move up', 'move up', {disabled: index === 0});
		command('arrow-down', 'Move down', 'move down', {disabled: index + 1 === rows.length});
		if (ops.editOneToOne) box.append(iconButton('edit', t('Edit mapping {name}', {name: name(row)}), () => open(row.id)));
		command(row.enabled ? 'stop' : 'play', row.enabled ? 'Disable mapping' : 'Enable mapping', row.enabled ? 'disable' : 'enable');
		command('delete', 'Remove mapping', 'remove', {danger: true});
		return box;
	};
	const add = [];
	if (ops.createOneToOne) add.push(button(t('Add mapping'), () => open(''), ''));
	if (!draft && ops.editOneToOne) add.push(button(t('Edit by ID'), () => open('known')));
	if (add.length) content.append(listToolbar(...add));
	if (draft) {
		content.append(el('h2', 'Mappings'));
		if (rows.length) content.append(table(['Interface', 'External subnet IP', 'Internal IP', 'Destination', 'Enabled', 'Description', ...(writable ? ['Actions'] : [])],
			rows.map((row, index) => ['WAN', row.external + (row.internal.includes('/') ? '/' + row.internal.split('/')[1] : ''),
				row.internal, row.destination, row.enabled ? 'Yes' : 'No', row.description ?? '', ...(writable ? [actions(row, index)] : [])])));
		else content.append(emptyState('No 1:1 mappings are saved.'));
	}
	if (!add.length && !writable) return;
	content.append(hint('Review and apply the saved firewall generation from the console.'));

	function open(value) {
		const row = rows.find(entry => entry.id === value);
		const operation = value ? 'editOneToOne' : 'createOneToOne';
		editorDialog({host: content, signal}, panel => {
			settingsForm(panel, {operation, descriptor: ops[operation], values: {revision, enabled: true, destination: 'any', ...row},
				title: value ? 'Edit NAT 1:1 Entry' : 'Add NAT 1:1 Entry', submit: row || value === 'known' ? 'Save mapping' : 'Create mapping',
				api, signal, saved: receipt => saved(draft ? '1:1 mapping saved.' : '1:1 mapping saved. ID ' + receipt.id, receipt.id)});
			if (row) for (const field of panel.querySelectorAll('input[name="id"]')) field.readOnly = true;
		});
	}
}
