/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {applyChanges} from '../shared/apply-changes.js';
import {addButton, button, el, hint, iconButton, rowActions} from '../shared/ui.js';
import {editorDialog, listToolbar, rowCommand, settingsForm} from '../shared/settings-form.js';
import {message as t} from '../shared/language.js';
import {PORT_PROTOCOLS, PROTOCOL_LABELS, addressSuggestions, commonFilters, familyLabel, hideField, listCommand, natList, range, showFields,
	stacked, statusBadge, suggest, suggestPorts, value} from './nat-list.js';

const PORT_FIELDS = ['public_port', 'public_port_end', 'public_port_alias', 'target_port', 'target_port_alias', 'source_port',
	'source_port_end', 'source_port_alias'];
const SOURCE_FIELDS = ['source', 'source_not', 'source_port', 'source_port_end', 'source_port_alias'];

function publicPorts(row) {
	if (!PORT_PROTOCOLS.includes(row.protocol)) return '*';
	return row.public_port_alias ?? range(row.public_port, row.public_port_end);
}

function sourcePorts(row) {
	return row.source_port_alias ?? (row.source_port ? range(row.source_port, row.source_port_end) : '');
}

function targetPorts(row) {
	if (row.no_redirect || !PORT_PROTOCOLS.includes(row.protocol)) return '*';
	if (row.target_port_alias) return row.target_port_alias;
	if (row.public_port_alias) return row.target_port === undefined ? t('Keep WAN ports') : String(row.target_port);
	return range(row.target_port, row.target_port + (row.public_port_end ?? row.public_port) - row.public_port);
}

function target(row) {
	if (row.no_redirect) return t('No redirect');
	return row.target;
}

function describe(row) {
	const source = row.source || row.source_port || row.source_port_alias ? ' from ' + (row.source ?? 'Any') + ':' + (sourcePorts(row) || 'Any') : '';
	return PROTOCOL_LABELS[row.protocol] + source + ' ' + publicPorts(row) + ' → ' + (row.no_redirect ? t('No redirect') : row.target + ':'
		+ targetPorts(row)) + (row.enabled ? '' : ' (disabled)');
}

function destination(row, vips) {
	if (row.destination) return (row.destination_not ? '! ' : '') + row.destination;
	return row.public_vip ? vips[row.public_vip] ?? row.public_vip : (row.interface ?? 'wan').toUpperCase() + ' ' + t('address');
}

function association(row) {
	if (row.filter !== 'rules') return t('Pass');
	return row.rule ? t('Linked filter rule') : t('Firewall rules decide');
}

export async function portForwardPage(content, api, signal, permissions, selected, saved) {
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
	const roles = (ops.createPortForward ?? ops.editPortForward)?.fields.interface?.choices ?? ['wan'];
	const separatorRows = draft?.separators ?? [];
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
		if (ops.createPortForward) box.append(iconButton('copy', t('Copy forward {name}', {name: describe(row)}), () => open('', row)));
		command(row.enabled ? 'stop' : 'play', t(row.enabled ? 'Disable forward {name}' : 'Enable forward {name}', {name: describe(row)}), 'setPortForwardEnabled',
			{enabled: !row.enabled}, 'Port forward updated.');
		command('delete', t('Remove forward {name}', {name: describe(row)}), 'removePortForward', {}, 'Port forward removed.',
			{confirmation: 'Remove ' + describe(row) + '?', danger: true});
		return box;
	};

	const add = [];
	if (ops.createPortForward) add.push(addButton(t('Add forward'), () => open('')), addButton(t('Add to the top'), () => open('', null, true), 'secondary'));
	if (!readable && ops.editPortForward) add.push(button(t('Edit by ID'), () => open('known')));
	if (ops.createForwardSeparator) add.push(addButton(t('Add separator'), () => separator(null), 'secondary'));
	if (add.length) content.append(listToolbar(...add));
	if (readable) {
		content.append(el('h2', t('Saved port forwards')));
		const separatorActions = mark => {
			const index = separatorRows.indexOf(mark);
			const move = (icon, label, position, disabled) => {
				const item = listCommand({icon, label, name: 'saveForwardSeparator', descriptor: ops.saveForwardSeparator, api, signal,
					values: () => ({revision: draft.separator_revision, id: mark.id, text: mark.text, color: mark.color, position}),
					done: () => saved(t('Separator saved.'))});
				item.submit.disabled = disabled;
				return item.form;
			};
			const buttons = [];
			if (ops.saveForwardSeparator) {
				buttons.push(move('arrow-up', t('Move separator {name} up', {name: mark.text}), Math.max(0, mark.position - 1), mark.position === 0),
					move('arrow-down', t('Move separator {name} down', {name: mark.text}), Math.min(rows.length, mark.position + 1), mark.position >= rows.length),
					iconButton('edit', t('Edit separator {name}', {name: mark.text}), () => separator(separatorRows[index])));
			}
			if (ops.removeForwardSeparator) {
				buttons.push(listCommand({icon: 'delete', danger: true, label: t('Remove separator {name}', {name: mark.text}), name: 'removeForwardSeparator',
					descriptor: ops.removeForwardSeparator, api, signal, values: () => ({revision: draft.separator_revision, id: mark.id}),
					done: () => saved(t('Separator removed.'))}).form);
			}
			return buttons;
		};
		natList(content, {rows, api, signal, saved, empty: t('No port forwards are saved.'),
			columns: [t('Interface'), t('Source'), t('Destination'), t('NAT target'), t('Description'), ...(manage ? [t('Actions')] : [])],
			cells: (row, index) => [
				stacked((row.interface ?? 'wan').toUpperCase(), familyLabel(row.family) + ' ' + PROTOCOL_LABELS[row.protocol]),
				stacked((row.source_not ? '! ' : '') + (row.source ?? t('Any')), sourcePorts(row) && t('Port') + ' ' + sourcePorts(row)),
				stacked(destination(row, draft.public_vips ?? {}), t('Port') + ' ' + publicPorts(row)),
				stacked(target(row), row.no_redirect ? '' : t('Port') + ' ' + targetPorts(row)),
				described(row), ...(manage ? [actions(row, index)] : [])],
			text: row => [describe(row), row.description, row.target, row.interface ?? 'wan', destination(row, draft.public_vips ?? {})].join(' '),
			name: describe, filters: commonFilters(rows),
			bulk: ops.bulkPortForwards ? {operation: 'bulkPortForwards', descriptor: ops.bulkPortForwards, revision} : null,
			separators: {rows: separatorRows, actions: separatorActions}});
	}
	if (add.length || manage) content.append(hint(t('Saved changes take effect after Apply Changes.')));

	function described(row) {
		const box = stacked(row.description ?? '', association(row), row.reflection === 'proxy' ? t('NAT + Proxy reflection')
			: row.reflection === 'purenat' ? t('Pure NAT reflection') : '');
		const status = el('div');
		status.append(statusBadge(row));
		box.append(status);
		const details = el('details');
		details.append(el('summary', t('Show ID')), el('code', row.id));
		box.append(details);
		return box;
	}

	function separator(mark) {
		const operation = mark ? 'saveForwardSeparator' : 'createForwardSeparator';
		editorDialog({host: content, signal}, editor => {
			settingsForm(editor, {operation, descriptor: ops[operation],
				values: {revision: draft?.separator_revision ?? ops[operation].currentRevision, color: 'info', position: rows.length, ...(mark ?? {})},
				title: mark ? t('Edit separator') : t('Add separator'), submit: t('Save separator'), api, signal, saved: () => saved(t('Separator saved.'))});
			const id = editor.querySelector('input[name="id"]');
			if (id) id.closest('[data-field]').hidden = true;
		});
	}

	// `copy` fills a new forward from an existing one; `top` adds it above the others.
	function open(id, copy = null, top = false) {
		const row = rows.find(item => item.id === id);
		const editing = Boolean(row) || id === 'known';
		const operation = editing ? 'editPortForward' : 'createPortForward';
		editorDialog({host: content, signal}, editor => {
			const descriptor = {...ops[operation]};
			if (id === 'known') descriptor.confirmation = 'Replace the settings of this forward ID?';
			// A saved forward that is edited by ID alone keeps its settings: they are not submitted unless chosen.
			const choices = id === 'known' ? {} : {filter: editing ? 'permit' : 'associated', interface: 'wan', reflection: 'default', family: 'inet',
				destination: '', destination_not: false, no_redirect: false, public_vip: 'primary', description: '', no_sync: false};
			const from = copy ? (({id: ignored, rule, ...rest}) => rest)(copy) : row;
			// The stored association: none is the translation only forward, a linked rule keeps following it.
			const stored = from ? {filter: from.rule ? 'associated' : from.filter ?? (copy && from.filter === undefined ? 'permit' : from.filter ?? 'permit')} : {};
			if (copy && from.filter === 'rules') stored.filter = copy.rule ? 'associated' : 'rules';
			const values = {revision, enabled: true, protocol: 'tcp', target: '', ...choices, ...(from ?? {public_port: '', target_port: ''}), ...stored,
				...(editing ? {} : {add_top: top})};
			const sections = [
				{title: t('Destination'), fields: ['public_vip', 'destination', 'destination_not', 'public_port', 'public_port_end', 'public_port_alias']},
				{title: t('Redirect target'), fields: ['target', 'target_port', 'target_port_alias']},
				{title: t('Extra Options'), fields: ['description', 'no_sync', 'reflection', 'filter', 'add_top']}];
			settingsForm(editor, {operation, descriptor, sections, alwaysSubmit: Object.keys(choices).concat('target', ...(editing ? [] : ['add_top'])),
				values, advanced: {label: t('Source'), fields: SOURCE_FIELDS, replace: 'replace_source'},
				title: editing ? t('Edit port forward') : t('New port forward'), submit: editing ? t('Save forward') : t('Create forward'),
				api, signal, saved: receipt => saved(readable ? 'Port forward saved.' : 'Port forward saved. ID ' + receipt.id, receipt.id)});
			enhance(editor, descriptor, id === 'known');
			hideField(editor.querySelector('form'), 'add_top');
			if (row) editor.querySelector('input[name="id"]').readOnly = true;
		});
	}

	// Conditional rows, suggestions and the IPv6 guidance of the editor.
	function enhance(editor, descriptor, blind) {
		const form = editor.querySelector('form');
		const guide = hint('');
		editor.querySelector('h2').after(guide);
		const aliasNames = addresses?.aliases?.map(item => item.name);
		suggest(form, 'source', addressSuggestions(aliasNames, roles, ['network', 'address']));
		suggest(form, 'destination', addressSuggestions(aliasNames, roles, ['any', 'self', 'network', 'address']));
		suggest(form, 'target', addressSuggestions(aliasNames, roles, ['address']));
		suggestPorts(form, ['public_port', 'public_port_end', 'target_port', 'source_port', 'source_port_end']);
		const portNames = ports?.aliases?.map(item => [item.name]) ?? [];
		for (const field of ['source_port_alias', 'public_port_alias', 'target_port_alias']) suggest(form, field, portNames);
		if (blind) return;
		showFields(form, PORT_FIELDS, () => PORT_PROTOCOLS.includes(value(form, 'protocol')));
		showFields(form, ['target', 'target_port', 'target_port_alias', 'filter'], () => !value(form, 'no_redirect'));
		const labels = descriptor.choiceLabels?.public_vip ?? {};
		const family = () => {
			const six = value(form, 'family') === 'inet6';
			for (const option of form.querySelectorAll('select[name="public_vip"] option')) {
				option.disabled = option.value !== 'primary' && Boolean(labels[option.value]?.split(' ')[0].includes(':')) !== six;
			}
			for (const option of form.querySelectorAll('select[name="reflection"] option[value="proxy"]')) option.disabled = six;
			const target = form.querySelector('input[name="target"]');
			if (target) target.placeholder = six ? '2001:db8::10' : '192.0.2.10';
			guide.textContent = six ? t('IPv6 targets are global or unique local. Hosts with public IPv6 addresses often need only a firewall rule; NPt maps whole prefixes.')
				: t('Another interface, destination or exception needs "None" or a filter rule instead of Pass.');
		};
		form.addEventListener('change', family);
		family();
	}
}
