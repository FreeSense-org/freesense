/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {applyChanges} from '../shared/apply-changes.js';
import {button, emptyState, hint, iconButton, rowActions} from '../shared/ui.js';
import {editorDialog, listToolbar, rowCommand, settingsForm} from '../shared/settings-form.js';
import {message as t} from '../shared/language.js';

function element(tag, text) {
	const node = document.createElement(tag);
	if (text !== undefined) node.textContent = text;
	return node;
}

function range(first, last) {
	return last == null || first === last ? String(first) : first + '–' + last;
}

function publicPorts(row) {
	return row.public_port_alias ?? range(row.public_port, row.public_port_end);
}

function sourcePorts(row) {
	return row.source_port_alias ?? (row.source_port ? range(row.source_port, row.source_port_end) : 'Any');
}

function targetPorts(row) {
	if (row.public_port_alias) return row.target_port === undefined ? 'Keep WAN ports' : String(row.target_port);
	return range(row.target_port, row.target_port + (row.public_port_end ?? row.public_port) - row.public_port);
}

function describe(row) {
	const source = row.source || row.source_port || row.source_port_alias ? ' from ' + (row.source ?? 'Any') + ':' + sourcePorts(row) : '';
	return row.protocol.toUpperCase() + source + ' ' + publicPorts(row) + ' \u2192 ' + row.target + ':' +
		targetPorts(row) + (row.enabled ? '' : ' (disabled)');
}

function forwardCells(row, destinations) {
	const details = element('details');
	details.append(element('summary', 'Show ID'), element('code', row.id));
	return [row.protocol.toUpperCase(), row.source ?? 'Any', sourcePorts(row),
		row.public_vip ? destinations[row.public_vip] ?? row.public_vip : 'WAN address', publicPorts(row), row.target, targetPorts(row),
		row.enabled ? 'Enabled' : 'Disabled', details];
}

function suggestAliases(editor, field, names) {
	const input = editor.querySelector('input[name="' + field + '"]');
	if (!input || !names?.length) return;
	const list = element('datalist');
	list.id = 'forward-' + field;
	for (const value of names) list.append(new Option(value, value));
	input.setAttribute('list', list.id);
	input.closest('label, [data-field]').after(list);
}

export async function portForwardPage(content, api, signal, permissions, selected, saved, table) {
	const readable = permissions.portForwards;
	const [registry, draft, addresses, ports] = await Promise.all([api.request('/api/v1/forms', {signal}),
		readable ? api.request('/api/v1/firewall/nat/port-forwards', {signal}) : null,
		permissions.aliases ? api.request('/api/v1/firewall/aliases', {signal}) : null,
		permissions.aliases ? api.request('/api/v1/firewall/aliases/ports', {signal}) : null]);
	if (signal.aborted) return;
	const ops = registry.operations;
	await applyChanges(content, {operations: ops, operation: 'applyNat', api, signal});
	if (signal.aborted) return;
	const revision = draft?.revision ?? ops.createPortForward?.currentRevision;
	if (typeof revision !== 'string' || (readable && !Array.isArray(draft?.forwards))) throw new Error('Port-forward draft unavailable.');
	const rows = draft?.forwards ?? [];
	const manage = Boolean(ops.setPortForwardEnabled || ops.movePortForward || ops.removePortForward || ops.editPortForward);
	const actions = (row, index) => {
		const box = rowActions();
		box.dataset.record = row.id;
		const command = (icon, label, name, fields, message, options = {}) => {
			if (ops[name]) box.append(rowCommand({icon, label, command: name, descriptor: ops[name], values: {id: row.id, revision, ...fields}, api, signal,
				done: () => saved(message, row.id), ...options}));
		};
		command('arrow-up', t('Move up {name}', {name: describe(row)}), 'movePortForward', {direction: 'up'}, 'Forward order saved.', {disabled: index === 0});
		command('arrow-down', t('Move down {name}', {name: describe(row)}), 'movePortForward', {direction: 'down'}, 'Forward order saved.', {disabled: index + 1 === rows.length});
		if (ops.editPortForward) box.append(iconButton('edit', t('Edit forward {name}', {name: describe(row)}), () => open(row.id)));
		command(row.enabled ? 'stop' : 'play', t(row.enabled ? 'Disable forward {name}' : 'Enable forward {name}', {name: describe(row)}), 'setPortForwardEnabled',
			{enabled: !row.enabled}, 'Port forward updated.');
		command('delete', t('Remove forward {name}', {name: describe(row)}), 'removePortForward', {}, 'Port forward removed.',
			{confirmation: 'Remove ' + describe(row) + '?', danger: true});
		return box;
	};
	const add = [];
	if (ops.createPortForward) add.push(button(t('Add forward'), () => open(''), ''));
	if (!readable && ops.editPortForward) add.push(button(t('Edit by ID'), () => open('known')));
	if (add.length) content.append(listToolbar(...add));
	if (readable) {
		content.append(element('h2', 'Saved WAN forwards'));
		content.append(rows.length ? table(['Protocol', 'Source address', 'Source ports', 'Destination address', 'WAN ports', 'Redirect target', 'Target ports', 'Status',
			'Forward ID', ...(manage ? ['Actions'] : [])], rows.map((row, index) => [...forwardCells(row, draft.public_vips ?? {}), ...(manage ? [actions(row, index)] : [])]))
			: emptyState(t('No WAN port forwards are saved.')));
	}
	if (add.length || manage) content.append(hint('Saved changes take effect after Apply Changes.'));

	function open(value) {
		const row = rows.find(item => item.id === value);
		const editing = Boolean(row) || value === 'known';
		const operation = editing ? 'editPortForward' : 'createPortForward';
		editorDialog({host: content, signal}, editor => {
			const descriptor = {...ops[operation]};
			if (value === 'known') descriptor.confirmation = 'Replace the settings of this forward ID?';
			settingsForm(editor, {operation, descriptor, values: {revision, enabled: true, protocol: 'tcp',
				...(value === 'known' ? {} : {public_vip:'primary'}), ...(row ?? {public_port: '', target_port: ''})},
				advanced: {label: 'Source', fields: ['source', 'source_port', 'source_port_end', 'source_port_alias'], replace: 'replace_source'},
				title: editing ? 'Edit port forward' : 'New port forward', submit: editing ? 'Save forward' : 'Create forward',
				api, signal, saved: receipt => saved(readable ? 'Port forward saved.' : 'Port forward saved. ID ' + receipt.id, receipt.id)});
			editor.querySelector('h2').after(hint('Use a WAN port range or an alias. For a WAN alias, omit the target port to keep each WAN port, or enter one target port for all of them.'));
			suggestAliases(editor, 'source', addresses?.aliases?.map(item => '@' + item.name));
			for (const name of ['source_port_alias', 'public_port_alias']) suggestAliases(editor, name, ports?.aliases?.map(item => item.name));
			if (row) editor.querySelector('input[name="id"]').readOnly = true;
		});
	}
}
