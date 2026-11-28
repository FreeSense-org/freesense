/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {applyChanges} from '../shared/apply-changes.js';
import {settingsForm} from '../shared/settings-form.js';
import {el, labeled} from '../shared/ui.js';

function selector(row, side) {
	const alias = row[side + '_port_alias'];
	const port = row[side + '_port'];
	const end = row[side + '_port_end'];
	const ports = alias ?? (port == null ? '' : end == null ? String(port) : port + '–' + end);
	return row[side] + (ports ? ' port ' + ports : '');
}

export async function outboundPage(content, api, signal, permissions, selected, saved, table) {
	const [registry, draft] = await Promise.all([api.request('/api/v1/forms', {signal}),
		permissions.nat ? api.request('/api/v1/firewall/nat/outbound', {signal}) : null]);
	if (signal.aborted) return;
	const ops = registry.operations;
	await applyChanges(content, {operations: ops, operation: 'applyNat', api, signal});
	if (signal.aborted) return;
	content.append(el('p', 'Saved changes take effect after Apply Changes.'));
	const revision = draft?.revision ?? ops.createOutboundMapping?.currentRevision;
	if (!revision) throw new Error('Outbound mappings unavailable.');
	function nameChoices(scope) {
		const labels = {automatic: 'Automatic', hybrid: 'Hybrid', manual: 'Manual', disabled: 'Disabled', any: 'Any', nat: 'Translate to WAN address',
			no_nat: 'Do not translate', icmp: 'ICMP', tcp: 'TCP', udp: 'UDP', 'tcp/udp': 'TCP/UDP'};
		for (const option of scope.querySelectorAll('select[name="mode"] option, select[name="action"] option, select[name="protocol"] option')) {
			if (labels[option.value]) option.textContent = labels[option.value];
		}
	}
	if (draft) {
		if (ops.natMode) settingsForm(content, {operation: 'natMode', descriptor: ops.natMode, values: {revision, mode: draft.mode},
			title: 'Outbound NAT mode', submit: 'Save mode', api, signal, saved: () => saved('Outbound NAT mode saved.')});
		else content.append(el('p', 'Outbound NAT mode: ' + draft.mode));
		const help = {automatic: 'Automatic translation uses the WAN address for the LAN subnet.',
			hybrid: 'Enabled mappings run in order before automatic LAN translation.',
			manual: 'Only enabled mappings are evaluated. The first matching mapping wins.',
			disabled: 'Outbound translation is disabled. Saved mappings remain available for editing.'};
		content.append(el('p', help[draft.mode]), el('h2', 'Mappings'));
		if (draft.mappings.length) content.append(table(['Interface', 'Protocol', 'Source', 'Destination', 'Translation', 'Source port', 'Enabled', 'Description'],
			draft.mappings.map(row => [(row.interface ?? 'wan').toUpperCase(), row.protocol.toUpperCase(), selector(row, 'source'), selector(row, 'destination'),
				row.action === 'no_nat' ? 'No NAT' : (row.interface ?? 'wan').toUpperCase() + ' address', row.action === 'no_nat' ? 'Unchanged' : row.static_port ? 'Preserve' : 'Remap',
				row.enabled ? 'Yes' : 'No', row.description ?? ''])));
		else content.append(el('p', 'No outbound mappings are saved.'));
		if (draft.mode === 'automatic' || draft.mode === 'hybrid') {
			content.append(el('h2', 'Automatic rules'));
			const rule = draft.automatic_mapping;
			// The LAN to the WAN, then every other internal network and uplink (1.2 automatic outbound NAT).
			const rules = rule ? [...(rule.base === false ? [] : [[rule.device, rule.network]]), ...(rule.extra ?? [])] : [];
			if (rules.length) content.append(table(['Interface', 'Source', 'Destination', 'Translation', 'Source ports'],
				rules.map(([device, network]) => [device === rule.device ? 'WAN (' + device + ')' : device, network, 'Any', 'Interface address', '1024–65535'])));
			else content.append(el('p', 'Assign an enabled WAN and a static LAN network to generate the automatic rule.'));
		}
	}
	nameChoices(content);
	const rows = draft?.mappings ?? [];
	if (!ops.createOutboundMapping && (!ops.manageOutboundMapping || !rows.length)) return;
	const select = el('select');
	if (ops.createOutboundMapping) select.add(new Option('New mapping', ''));
	for (const [index, row] of rows.entries()) select.add(new Option(
		(index + 1) + '. ' + (row.description ?? selector(row, 'source') + ' → ' + selector(row, 'destination')), row.id));
	if (!draft && ops.editOutboundMapping) select.add(new Option('Edit by ID', 'known'));
	labeled(content, 'Select outbound mapping', select);
	if (rows.some(row => row.id === selected)) select.value = selected;
	const editor = el('div');
	content.append(editor);
	function render() {
		editor.replaceChildren();
		const row = rows.find(item => item.id === select.value);
		const editing = row || select.value === 'known';
		const operation = editing ? 'editOutboundMapping' : 'createOutboundMapping';
		if (ops[operation]) {
			const descriptor = {...ops[operation]};
			if (select.value === 'known') descriptor.confirmation = 'Replace every selector for this mapping ID?';
			settingsForm(editor, {operation, descriptor, values: {revision, enabled: true, protocol: 'any', action: 'nat', source: 'any',
				destination: 'any', ...(row ? {replace_selectors: true, ...row} : {})},
				title: editing ? 'Edit outbound mapping' : 'New outbound mapping', submit: editing ? 'Save mapping' : 'Create mapping',
				api, signal, saved: receipt => saved(draft ? 'Outbound mapping saved.' : 'Outbound mapping saved. ID ' + receipt.id, receipt.id)});
		}
		if (row && ops.manageOutboundMapping) {
			settingsForm(editor, {operation: 'manageOutboundMapping', descriptor: {...ops.manageOutboundMapping, confirmation: 'Change this saved outbound mapping?'},
				values: {revision, id: row.id, operation: row.enabled ? 'disable' : 'enable'}, title: 'Manage mapping', submit: 'Update mapping',
				api, signal, saved: receipt => saved('Outbound mappings updated.', receipt.id)});
		}
		nameChoices(editor);
		if (row) for (const field of editor.querySelectorAll('input[name="id"]')) field.readOnly = true;
	}
	select.addEventListener('change', render);
	render();
}
