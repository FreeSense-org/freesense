/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {applyChanges} from '../shared/apply-changes.js';
import {editorDialog, listToolbar, rowCommand, settingsForm} from '../shared/settings-form.js';
import {message as t} from '../shared/language.js';
import {addButton, button, el, hint, iconButton, rowActions} from '../shared/ui.js';
import {addressSuggestions, commonFilters, familyLabel, hideField, natList, showFields, stacked, statusBadge, suggest, value} from './nat-list.js';

function external(row) {
	if (!row.external) return '';
	const prefix = row.internal.includes('/') && !row.external.startsWith('address:') ? '/' + row.internal.split('/')[1] : '';
	return row.external + prefix;
}

export async function oneToOnePage(content, api, signal, permissions, selected, saved) {
	const [forms, draft, addresses] = await Promise.all([api.request('/api/v1/forms', {signal}),
		permissions.oneToOne ? api.request('/api/v1/firewall/nat/one-to-one', {signal}) : null,
		permissions.aliases ? api.request('/api/v1/firewall/aliases', {signal}) : null]);
	if (signal.aborted) return;
	const ops = forms.operations;
	await applyChanges(content, {operations: ops, operation: 'applyNat', api, signal});
	if (signal.aborted) return;
	const revision = draft?.revision ?? ops.createOneToOne?.currentRevision;
	const rows = draft?.mappings ?? [];
	const roles = (ops.createOneToOne ?? ops.editOneToOne)?.fields.interface?.choices ?? ['wan'];
	content.append(hint(t('1:1 NAT maps addresses in both directions. Route the external addresses here and permit incoming traffic with a rule for the internal address.')));
	const manage = ops.manageOneToOne, writable = Boolean(manage || ops.editOneToOne);
	const name = row => row.description || (row.external ?? t('No BINAT')) + ' → ' + row.internal;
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
		if (ops.createOneToOne) box.append(iconButton('copy', t('Copy mapping {name}', {name: name(row)}), () => open('', row)));
		command(row.enabled ? 'stop' : 'play', row.enabled ? 'Disable mapping' : 'Enable mapping', row.enabled ? 'disable' : 'enable');
		command('delete', 'Remove mapping', 'remove', {danger: true});
		return box;
	};
	const add = [];
	if (ops.createOneToOne) add.push(addButton(t('Add mapping'), () => open('')), addButton(t('Add to the top'), () => open('', null, true), 'secondary'));
	if (!draft && ops.editOneToOne) add.push(button(t('Edit by ID'), () => open('known')));
	if (add.length) content.append(listToolbar(...add));
	if (draft) {
		content.append(el('h2', t('Mappings')));
		natList(content, {rows, api, signal, saved, empty: t('No 1:1 mappings are saved.'),
			columns: [t('Interface'), t('External subnet IP'), t('Internal IP'), t('Destination'), t('Description'), ...(writable ? [t('Actions')] : [])],
			cells: (row, index) => {
				const described = stacked(row.description ?? '', row.reflection === 'enable' ? t('NAT reflection on') : row.reflection === 'disable' ? t('NAT reflection off') : '');
				const status = el('div');
				status.append(statusBadge(row));
				described.append(status);
				return [stacked((row.interface ?? 'wan').toUpperCase(), familyLabel(row.family)),
					stacked(row.no_binat ? t('No BINAT') : external(row), row.no_binat ? external(row) : ''), (row.internal_not ? '! ' : '') + row.internal,
					(row.destination_not ? '! ' : '') + row.destination, described, ...(writable ? [actions(row, index)] : [])];
			},
			text: row => [name(row), row.external, row.internal, row.destination, row.interface ?? 'wan'].join(' '),
			name, filters: commonFilters(rows),
			bulk: ops.bulkOneToOne ? {operation: 'bulkOneToOne', descriptor: ops.bulkOneToOne, revision} : null});
	}
	if (add.length || writable) content.append(hint(t('Saved changes take effect after Apply Changes.')));

	function open(id, copy = null, top = false) {
		const row = rows.find(entry => entry.id === id);
		const operation = id ? 'editOneToOne' : 'createOneToOne';
		editorDialog({host: content, signal}, panel => {
			const from = copy ? (({id: ignored, ...rest}) => rest)(copy) : row;
			const choices = {no_binat: false, interface: 'wan', family: 'inet', external: '', internal_not: false, destination_not: false,
				description: '', reflection: 'default'};
			settingsForm(panel, {operation, descriptor: ops[operation], alwaysSubmit: id === 'known' ? [] : [...Object.keys(choices), ...(id ? [] : ['add_top'])],
				values: {revision, enabled: true, destination: 'any', ...(id === 'known' ? {} : choices), ...(from ?? {}), ...(id ? {} : {add_top: top})},
				title: id ? t('Edit NAT 1:1 Entry') : t('Add NAT 1:1 Entry'), submit: row || id === 'known' ? t('Save mapping') : t('Create mapping'),
				api, signal, saved: receipt => saved(draft ? '1:1 mapping saved.' : '1:1 mapping saved. ID ' + receipt.id, receipt.id)});
			const form = panel.querySelector('form');
			hideField(form, 'add_top');
			const aliasNames = addresses?.aliases?.map(item => item.name);
			suggest(form, 'external', [...Object.entries(ops[operation].suggestions?.external ?? {}), ...addressSuggestions([], roles, ['address'])]);
			suggest(form, 'internal', addressSuggestions([], roles, ['any', 'network', 'address']));
			suggest(form, 'destination', addressSuggestions(aliasNames, roles, ['any', 'network', 'address']));
			if (row) for (const field of panel.querySelectorAll('input[name="id"]')) field.readOnly = true;
			if (id !== 'known') showFields(form, ['reflection'], () => !value(form, 'no_binat'));
		});
	}
}
