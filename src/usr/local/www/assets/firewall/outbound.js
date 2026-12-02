/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {applyChanges} from '../shared/apply-changes.js';
import {editorDialog, listToolbar, rowCommand, settingsForm} from '../shared/settings-form.js';
import {message as t} from '../shared/language.js';
import {addButton, button, el, emptyState, hint, iconButton, rowActions, tableWrap} from '../shared/ui.js';
import {PORT_PROTOCOLS, PROTOCOL_LABELS, addressSuggestions, commonFilters, familyLabel, hideField, natList, range, showFields, stacked, statusBadge, suggest,
	suggestPorts, value} from './nat-list.js';

const MODES = {automatic: 'Automatic', hybrid: 'Hybrid', manual: 'Manual', disabled: 'Disabled'};

function ports(row, side) {
	const alias = row[side + '_port_alias'];
	const port = row[side + '_port'];
	return alias ?? (port == null ? '' : range(port, row[side + '_port_end']));
}

function selector(row, side) {
	const port = ports(row, side);
	return (row[side + '_not'] ? '! ' : '') + row[side] + (port ? ' port ' + port : '');
}

function natAddress(row) {
	if (row.action === 'no_nat') return t('No NAT');
	return row.target ?? (row.interface ?? 'wan').toUpperCase() + ' ' + t('address');
}

function natPort(row) {
	if (row.action === 'no_nat') return '';
	if (row.static_port) return t('Static');
	return row.nat_port ? range(row.nat_port, row.nat_port_end) : t('Random');
}

function table(headings, rows) {
	const grid = el('table');
	const head = grid.createTHead().insertRow();
	for (const title of headings) {
		const th = el('th', title);
		th.scope = 'col';
		head.append(th);
	}
	const body = grid.createTBody();
	for (const cells of rows) {
		const line = body.insertRow();
		for (const cell of cells) line.insertCell().append(cell);
	}
	return tableWrap(grid);
}

export async function outboundPage(content, api, signal, permissions, selected, saved) {
	const [registry, draft, addresses, portAliases] = await Promise.all([api.request('/api/v1/forms', {signal}),
		permissions.nat ? api.request('/api/v1/firewall/nat/outbound', {signal}) : null,
		permissions.aliases ? api.request('/api/v1/firewall/aliases', {signal}) : null,
		permissions.aliases ? api.request('/api/v1/firewall/aliases/ports', {signal}) : null]);
	if (signal.aborted) return;
	const ops = registry.operations;
	await applyChanges(content, {operations: ops, operation: 'applyNat', api, signal});
	if (signal.aborted) return;
	content.append(el('p', t('Saved changes take effect after Apply Changes.')));
	const revision = draft?.revision ?? ops.createOutboundMapping?.currentRevision;
	if (!revision) throw new Error('Outbound mappings unavailable.');
	const rows = draft?.mappings ?? [];
	const roles = (ops.createOutboundMapping ?? ops.editOutboundMapping)?.fields.interface?.choices ?? ['wan'];
	const manage = ops.manageOutboundMapping, writable = Boolean(manage || ops.editOutboundMapping);
	const name = row => row.description ?? selector(row, 'source') + ' → ' + selector(row, 'destination');
	const actions = (row, index) => {
		const box = rowActions();
		box.dataset.record = row.id;
		const command = (icon, label, operation, options = {}) => {
			if (manage) box.append(rowCommand({icon, label: t(label + ' {name}', {name: name(row)}), command: 'manageOutboundMapping', descriptor: manage, values: {revision, id: row.id, operation},
				confirmation: 'Change this saved outbound mapping?', api, signal, done: receipt => saved('Outbound mappings updated.', receipt.id), ...options}));
		};
		command('arrow-up', 'Move up', 'move up', {disabled: index === 0});
		command('arrow-down', 'Move down', 'move down', {disabled: index + 1 === rows.length});
		if (ops.editOutboundMapping) box.append(iconButton('edit', t('Edit mapping {name}', {name: name(row)}), () => open(row.id)));
		if (ops.createOutboundMapping) box.append(iconButton('copy', t('Copy mapping {name}', {name: name(row)}), () => open('', row)));
		command(row.enabled ? 'stop' : 'play', row.enabled ? 'Disable mapping' : 'Enable mapping', row.enabled ? 'disable' : 'enable');
		command('delete', 'Remove mapping', 'remove', {danger: true});
		return box;
	};
	function nameChoices(scope) {
		for (const option of scope.querySelectorAll('select[name="mode"] option')) if (MODES[option.value]) option.textContent = t(MODES[option.value]);
	}
	const add = [];
	if (ops.createOutboundMapping) add.push(addButton(t('Add mapping'), () => open('')), addButton(t('Add to the top'), () => open('', null, true), 'secondary'));
	if (!draft && ops.editOutboundMapping) add.push(button(t('Edit by ID'), () => open('known')));
	if (draft) {
		if (ops.natMode) settingsForm(content, {operation: 'natMode', descriptor: ops.natMode, values: {revision, mode: draft.mode},
			title: t('Outbound NAT mode'), submit: t('Save mode'), api, signal, saved: () => saved('Outbound NAT mode saved.')});
		else content.append(el('p', t('Outbound NAT mode') + ': ' + t(MODES[draft.mode])));
		const help = {automatic: 'Automatic translation uses the interface address for the internal subnets on every WAN.',
			hybrid: 'Enabled mappings run in order before the automatic rules.',
			manual: 'Only enabled mappings are evaluated. The first matching mapping wins.',
			disabled: 'Outbound translation is disabled. Saved mappings remain available for editing.'};
		content.append(el('p', t(help[draft.mode])));
		if (add.length) content.append(listToolbar(...add));
		content.append(el('h2', t('Mappings')));
		natList(content, {rows, api, signal, saved, empty: t('No outbound mappings are saved.'),
			columns: [t('Interface'), t('Source'), t('Destination'), t('NAT address'), t('Description'), ...(writable ? [t('Actions')] : [])],
			cells: (row, index) => {
				const described = stacked(row.description ?? '', row.pool_options);
				const status = el('div');
				status.append(statusBadge(row));
				described.append(status);
				return [stacked((row.interface ?? 'wan').toUpperCase(), familyLabel(row.family) + ' ' + PROTOCOL_LABELS[row.protocol]),
					stacked((row.source_not ? '! ' : '') + row.source, ports(row, 'source') && t('Port') + ' ' + ports(row, 'source')),
					stacked((row.destination_not ? '! ' : '') + row.destination, ports(row, 'destination') && t('Port') + ' ' + ports(row, 'destination')),
					stacked(natAddress(row), natPort(row) && t('Port') + ' ' + natPort(row), row.endpoint_independent ? t('Endpoint-independent') : ''),
					described, ...(writable ? [actions(row, index)] : [])];
			},
			text: row => [name(row), row.source, row.destination, row.target, row.interface ?? 'wan'].join(' '),
			name, filters: commonFilters(rows),
			bulk: ops.bulkOutboundMappings ? {operation: 'bulkOutboundMappings', descriptor: ops.bulkOutboundMappings, revision} : null});
		if (draft.mode === 'automatic' || draft.mode === 'hybrid') {
			const heading = el('h2', t('Automatic rules'));
			heading.className = 'mt-7';
			content.append(heading);
			const rule = draft.automatic_mapping;
			// The LAN to the WAN, then every other internal network and uplink (1.2 automatic outbound NAT).
			const generated = rule ? [...(rule.base === false ? [] : [[rule.device, rule.network]]), ...(rule.extra ?? [])] : [];
			if (generated.length) content.append(table([t('Interface'), t('Source'), t('Destination'), t('Translation'), t('Source ports')],
				generated.map(([device, network]) => [device === rule.device ? 'WAN (' + device + ')' : device, network, t('Any'), t('Interface address'), '1024–65535'])));
			else content.append(emptyState(t('Assign an enabled WAN and a static LAN network to generate the automatic rule.')));
		}
	} else if (add.length) content.append(listToolbar(...add));
	nameChoices(content);
	if (add.length || writable) content.append(hint(t('A translation address other than the interface address may also need a virtual IP.')));

	function open(id, copy = null, top = false) {
		const row = rows.find(item => item.id === id);
		const editing = Boolean(row) || id === 'known';
		const operation = editing ? 'editOutboundMapping' : 'createOutboundMapping';
		editorDialog({host: content, signal}, editor => {
			const descriptor = {...ops[operation]};
			if (id === 'known') descriptor.confirmation = 'Replace every selector for this mapping ID?';
			const from = copy ? (({id: ignored, ...rest}) => rest)(copy) : row;
			const choices = {interface: 'wan', source_not: false, destination_not: false, target: '', family: 'inet', pool_options: 'default', source_hash_key: '',
				static_port: false, endpoint_independent: false, no_sync: false, description: ''};
			const side = name => [name, name + '_not', name + '_port', name + '_port_end', name + '_port_alias'];
			// The 1.2 sections of the edit page.
			const sections = [{title: t('Source'), fields: side('source')}, {title: t('Destination'), fields: side('destination')},
				{title: t('Translation'), fields: ['target', 'pool_options', 'source_hash_key', 'nat_port', 'nat_port_end', 'static_port', 'endpoint_independent']},
				{title: t('Misc'), fields: ['no_sync', 'description', 'add_top']}];
			settingsForm(editor, {operation, descriptor, sections, alwaysSubmit: id === 'known' ? ['source_not', 'destination_not', 'target'] : [...Object.keys(choices), ...(id ? [] : ['add_top'])],
				values: {revision, enabled: true, protocol: 'any', action: 'nat', source: 'any', destination: 'any',
					...(id === 'known' ? {source_not: false, destination_not: false, target: ''} : choices),
					...(row ? {replace_selectors: true} : {}), ...(from ?? {}), ...(id ? {} : {add_top: top})},
				title: editing ? t('Edit outbound mapping') : t('New outbound mapping'), submit: editing ? t('Save mapping') : t('Create mapping'),
				api, signal, saved: receipt => saved(draft ? 'Outbound mapping saved.' : 'Outbound mapping saved. ID ' + receipt.id, receipt.id)});
			const form = editor.querySelector('form');
			hideField(form, 'add_top');
			const aliasNames = addresses?.aliases?.map(item => item.name);
			suggest(form, 'source', addressSuggestions(aliasNames, roles, ['any', 'self', 'network']));
			suggest(form, 'destination', addressSuggestions(aliasNames, roles, ['any', 'network']));
			suggest(form, 'target', [...Object.entries(descriptor.suggestions?.target ?? {}), ...addressSuggestions(aliasNames, roles, ['address'])]);
			suggestPorts(form, ['source_port', 'destination_port', 'nat_port']);
			for (const field of ['source_port_alias', 'destination_port_alias']) suggest(form, field, portAliases?.aliases?.map(item => [item.name]) ?? []);
			if (row) for (const field of editor.querySelectorAll('input[name="id"]')) field.readOnly = true;
			if (id === 'known') return;
			const translating = () => value(form, 'action') === 'nat';
			const protocol = () => value(form, 'protocol');
			const pool = () => {
				const target = value(form, 'target') ?? '';
				return translating() && (target.startsWith('@') || /\/(?!32$|128$)\d+$/.test(target));
			};
			showFields(form, ['source_port', 'source_port_end', 'source_port_alias', 'destination_port', 'destination_port_end', 'destination_port_alias'],
				() => PORT_PROTOCOLS.includes(protocol()));
			showFields(form, ['target'], translating);
			showFields(form, ['static_port'], () => translating() && ['any', ...PORT_PROTOCOLS].includes(protocol()));
			showFields(form, ['nat_port', 'nat_port_end'], () => translating() && !value(form, 'static_port') && ['any', ...PORT_PROTOCOLS].includes(protocol()));
			showFields(form, ['endpoint_independent'], () => translating() && ['udp', 'tcp/udp'].includes(protocol()));
			showFields(form, ['pool_options'], pool);
			showFields(form, ['source_hash_key'], () => pool() && value(form, 'pool_options') === 'source-hash');
			form.addEventListener('input', event => {
				if (event.target.name === 'target') event.target.dispatchEvent(new Event('change', {bubbles: true}));
			});
		});
	}
}
