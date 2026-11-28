/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {applyChanges} from '../shared/apply-changes.js';
import {style, labeled} from '../shared/ui.js';
import {registerForm} from '../shared/commands.js';
import {settingsForm} from '../shared/settings-form.js';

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
	return row.protocol.toUpperCase() + source + ' ' + publicPorts(row) + ' ? ' + row.target + ':' +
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
	if (readable) {
		content.append(element('h2', 'Saved WAN forwards'));
		content.append(rows.length ? table(['Protocol', 'Source address', 'Source ports', 'Destination address', 'WAN ports', 'Redirect target', 'Target ports', 'Status', 'Forward ID'],
			rows.map(row => forwardCells(row, draft.public_vips ?? {}))) : element('p', 'No WAN port forwards are saved.'));
	}
	if (!ops.createPortForward && (!ops.removePortForward || !rows.length)) return;
	content.append(element('p', 'Saved changes take effect after Apply Changes.'));
	const picker = element('div');
	const select = element('select');
	if (ops.createPortForward) select.add(new Option('New forward', ''));
	for (const row of rows) select.add(new Option(describe(row), row.id));
	if (!readable && ops.editPortForward) select.add(new Option('Edit by ID', 'known'));
	if (rows.some(row => row.id === selected)) select.value = selected;
	labeled(picker, 'Select forward', select);
	const editor = element('div');
	content.append(picker, editor);

	function render() {
		editor.replaceChildren();
		const index = rows.findIndex(row => row.id === select.value);
		const row = rows[index];
		const editing = Boolean(row) || select.value === 'known';
		const operation = editing ? 'editPortForward' : 'createPortForward';
		if (ops[operation]) {
			const descriptor = {...ops[operation]};
			editor.append(element('p', 'Use a WAN port range or an alias. For a WAN alias, omit the target port to keep each WAN port, or enter one target port for all of them.'));
			if (select.value === 'known') descriptor.confirmation = 'Replace the settings of this forward ID?';
			settingsForm(editor, {operation, descriptor, values: {revision, enabled: true, protocol: 'tcp',
				...(select.value === 'known' ? {} : {public_vip:'primary'}), ...(row ?? {public_port: '', target_port: ''})},
				advanced: {label: 'Source', fields: ['source', 'source_port', 'source_port_end', 'source_port_alias'], replace: 'replace_source'},
				title: editing ? 'Edit port forward' : 'New port forward', submit: editing ? 'Save forward' : 'Create forward',
				api, signal, saved: receipt => saved(readable ? 'Port forward saved.' : 'Port forward saved. ID ' + receipt.id, receipt.id)});
			suggestAliases(editor, 'source', addresses?.aliases?.map(item => '@' + item.name));
			for (const name of ['source_port_alias', 'public_port_alias']) suggestAliases(editor, name, ports?.aliases?.map(item => item.name));
			if (row) editor.querySelector('input[name="id"]').readOnly = true;
		}
		if (!row || !ops.removePortForward) return;
		const group = element('div');
		style(group, 'actions');
		editor.append(group);
		function action(command, title, fields, message, confirmation = '') {
			const descriptor = ops[command];
			const form = element('form');
			const button = element('button', title);
			style(button, 'button.secondary'); button.type = 'submit'; button.disabled = true;
			const error = element('p'); style(error, 'error'); error.dataset.formError = ''; error.setAttribute('role', 'alert');
			form.append(button, error);
			group.append(form);
			const values = {id: row.id, revision, ...fields};
			const computed = Object.fromEntries(Object.keys(values).map(key => [key, () => values[key]]));
			registerForm(form, {descriptor, signal, computed, confirmation: () => confirmation, async execute(body) {
				await api.request(descriptor.path, {method: descriptor.method, command, body, signal});
				if (!signal.aborted) await saved(message, row.id);
			}});
		}
		action('setPortForwardEnabled', row.enabled ? 'Disable forward' : 'Enable forward', {enabled: !row.enabled}, 'Port forward updated.');
		if (index > 0) action('movePortForward', 'Move up', {direction: 'up'}, 'Forward order saved.');
		if (index + 1 < rows.length) action('movePortForward', 'Move down', {direction: 'down'}, 'Forward order saved.');
		action('removePortForward', 'Remove forward', {}, 'Port forward removed.', 'Remove ' + describe(row) + '?');
	}
	select.addEventListener('change', render);
	render();
}
