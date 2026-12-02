/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {applyChanges} from '../shared/apply-changes.js';
import {editorDialog, listToolbar, rowCommand, settingsForm} from '../shared/settings-form.js';
import {message as t} from '../shared/language.js';
import {addButton, button, el, hint, iconButton, rowActions} from '../shared/ui.js';
import {commonFilters, hideField, natList, stacked, statusBadge, suggest} from './nat-list.js';

function external(row) {
	return row.external.startsWith('track:') ? t('Delegated Prefix') + ': ' + row.external.slice(6).toUpperCase() : row.external;
}

export async function nptPage(content, api, signal, permissions, saved) {
	const [forms, draft] = await Promise.all([api.request('/api/v1/forms', {signal}),
		permissions.npt ? api.request('/api/v1/firewall/nat/npt', {signal}) : null]);
	if (signal.aborted) return;
	const ops = forms.operations;
	await applyChanges(content, {operations: ops, operation: 'applyNat', api, signal});
	if (signal.aborted) return;
	const revision = draft?.revision ?? ops.createNpt?.currentRevision;
	const rows = draft?.mappings ?? [];
	content.append(hint(t('NPt exchanges an internal IPv6 prefix for an external one of the same size. A firewall rule still has to permit the traffic.')));
	const manage = ops.manageNpt, writable = Boolean(manage || ops.editNpt);
	const name = row => row.description || row.internal + ' → ' + external(row);
	const actions = (row, index) => {
		const box = rowActions();
		box.dataset.record = row.id;
		const command = (icon, label, operation, options = {}) => {
			if (manage) box.append(rowCommand({icon, label: t(label + ' {name}', {name: name(row)}), command: 'manageNpt', descriptor: manage, values: {revision, id: row.id, operation},
				confirmation: 'Update this saved NPt mapping?', api, signal, done: receipt => saved('NPt mappings updated.', receipt.id), ...options}));
		};
		command('arrow-up', 'Move up', 'move up', {disabled: index === 0});
		command('arrow-down', 'Move down', 'move down', {disabled: index + 1 === rows.length});
		if (ops.editNpt) box.append(iconButton('edit', t('Edit mapping {name}', {name: name(row)}), () => open(row.id)));
		if (ops.createNpt) box.append(iconButton('copy', t('Copy mapping {name}', {name: name(row)}), () => open('', row)));
		command(row.enabled ? 'stop' : 'play', row.enabled ? 'Disable mapping' : 'Enable mapping', row.enabled ? 'disable' : 'enable');
		command('delete', 'Remove mapping', 'remove', {danger: true});
		return box;
	};
	const add = [];
	if (ops.createNpt) add.push(addButton(t('Add mapping'), () => open('')), addButton(t('Add to the top'), () => open('', null, true), 'secondary'));
	if (!draft && ops.editNpt) add.push(button(t('Edit by ID'), () => open('known')));
	if (add.length) content.append(listToolbar(...add));
	if (draft) {
		content.append(el('h2', t('Mappings')));
		natList(content, {rows, api, signal, saved, empty: t('No NPt mappings are saved.'),
			columns: [t('Interface'), t('Internal prefix'), t('External Prefix'), t('Description'), ...(writable ? [t('Actions')] : [])],
			cells: (row, index) => {
				const described = stacked(row.description ?? '');
				described.append(statusBadge(row));
				return [(row.interface ?? 'wan').toUpperCase(), row.internal, external(row), described, ...(writable ? [actions(row, index)] : [])];
			},
			text: row => [name(row), row.internal, row.external, row.interface ?? 'wan'].join(' '),
			name, filters: commonFilters(rows, false),
			bulk: ops.bulkNpt ? {operation: 'bulkNpt', descriptor: ops.bulkNpt, revision} : null});
	}
	if (add.length || writable) content.append(hint(t('Saved changes take effect after Apply Changes.')));

	function open(id, copy = null, top = false) {
		const row = rows.find(entry => entry.id === id);
		const operation = id ? 'editNpt' : 'createNpt';
		editorDialog({host: content, signal}, panel => {
			const from = copy ? (({id: ignored, ...rest}) => rest)(copy) : row;
			settingsForm(panel, {operation, descriptor: ops[operation], alwaysSubmit: ['interface', 'description', 'no_sync', ...(id ? [] : ['add_top'])],
				values: {revision, enabled: true, interface: 'wan', description: '', no_sync: false, ...(from ?? {}), ...(id ? {} : {add_top: top})},
				title: id ? t('Edit NAT NPt Entry') : t('Add NAT NPt Entry'), submit: row || id === 'known' ? t('Save mapping') : t('Create mapping'),
				api, signal, saved: receipt => saved(draft ? 'NPt mapping saved.' : 'NPt mapping saved. ID ' + receipt.id, receipt.id)});
			const form = panel.querySelector('form');
			hideField(form, 'add_top');
			suggest(form, 'external', Object.entries(ops[operation].suggestions?.external ?? {}));
			if (row) for (const field of panel.querySelectorAll('input[name="id"]')) field.readOnly = true;
		});
	}
}
