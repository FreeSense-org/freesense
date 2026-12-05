/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {emptyState, errorOutput, toolbar, toolbarFill} from '../shared/ui.js';
import {diagnosticPage, node} from '../shared/diagnostic-filters.js';
import {registerForm} from '../shared/commands.js';
import {notify} from '../shared/notify.js';
import {message as translated} from '../shared/language.js';
import {rowCommand} from '../shared/settings-form.js';

// The address of a state endpoint: `192.0.2.1:443`, `[2001:db8::1]:443` or a bare address.
export function endpointHost(endpoint) {
	if (endpoint.startsWith('[')) return endpoint.slice(1, endpoint.indexOf(']'));
	return endpoint.split(':').length === 2 ? endpoint.split(':')[0] : endpoint;
}

// A filter expression that is one address or network can end all of its states (the 1.2 "Kill states" button).
export const killable = text => /^[0-9a-f:.]+(\/[0-9]{1,3})?$/i.test(text) && (text.includes('.') || text.includes(':'));

function killFilteredForm(descriptor, address, {api, signal, reload}) {
	const form = node('form'), submit = node('button', translated('Kill states for {address}', {address: address}));
	submit.type = 'submit';
	submit.className = 'btn btn-outline theme-danger';
	form.append(submit, errorOutput());
	registerForm(form, {descriptor, signal, computed: {source: () => address, destination: () => undefined}, included: {destination: () => false},
		confirmation: () => translated('End all states of {address}? Open connections that use them are interrupted.', {address}),
		async execute(values) {
			const receipt = await api.request(descriptor.path, {method: descriptor.method, command: 'killStates', body: values, signal});
			if (signal.aborted) return;
			notify(receipt.message);
			reload();
		}});
	return form;
}

function endpoints(row) {
	const cell = node('div', row.source + ' → ' + row.destination);
	if (row.original_source !== null || row.original_destination !== null) {
		cell.append(node('div', 'Original: ' + (row.original_source ?? row.source) + ' → ' +
			(row.original_destination ?? row.destination), 'quiet'));
	}
	return cell;
}

function recordCells(row, devices, kill) {
	const scope = device => device === 'all' ? 'Floating' : devices.get(device) ?? device;
	const link = node('div', scope(row.interface));
	link.append(node('div', row.direction === 'in' ? 'Inbound' : 'Outbound', 'quiet'));
	if (row.original_interface && row.original_interface !== row.interface) {
		link.append(node('div', 'Origin: ' + scope(row.original_interface), 'quiet'));
	}
	const state = node('div', row.state);
	if (row.rule !== null) state.append(node('div', 'Rule ' + row.rule, 'quiet'));
	const cells = [link, row.protocol.toUpperCase() + (row.family === 'inet6' ? ' · IPv6' : ' · IPv4'), endpoints(row), state,
		row.packets_in + ' / ' + row.packets_out, row.bytes_in + ' / ' + row.bytes_out];
	if (kill) {
		const source = endpointHost(row.source), destination = endpointHost(row.destination);
		cells.push(rowCommand({icon: 'stop', label: translated('Kill states between {source} and {destination}', {source, destination}), command: 'killStates',
			descriptor: kill.descriptor, values: {source, destination}, api: kill.api, signal: kill.signal, danger: true,
			confirmation: translated('End the states between {source} and {destination}?', {source, destination}), done: receipt => { notify(receipt.message); kill.reload(); }}));
	}
	return cells;
}

const reasonLabels = {rows: 'display limit', records: 'record limit', bytes: 'scan byte limit',
	time: 'time limit', response: 'response size limit'};

export async function stateTablePage(content, api, signal, table, facts) {
	const options = {key: 'states', page: '/diagnostics/states', legend: 'Filter states', loading: 'Reading firewall states…',
		labels: {interface: 'Interface', filter: 'Filter expression', ruleid: 'Rule IDs', limit: 'Limit'}};
	await diagnosticPage(content, api, signal, options, (result, devices, summary, results, progress, query, registry, reload) => {
		const descriptor = registry.operations?.killStates;
		const kill = descriptor ? {descriptor, api, signal, reload} : null;
		summary.replaceChildren(facts([['States in table', result.total ?? 'Unknown'], ['Shown', result.shown],
			['Established (shown)', result.established], ['Interfaces (shown)', result.interfaces]]));
		results.replaceChildren();
		const filter = (query.get('filter') ?? '').trim();
		if (kill && killable(filter)) results.append(toolbar(toolbarFill(), killFilteredForm(descriptor, filter, kill)));
		if (result.rows.length) {
			results.append(table(['Interface', 'Protocol', 'Source → Destination', 'State', 'Packets in / out', 'Bytes in / out', ...(kill ? ['Actions'] : [])],
				result.rows.map(row => recordCells(row, devices, kill))));
		} else results.append(emptyState(result.total === null ? 'No matching states in the records inspected.' : 'No matching firewall states.'));
		progress.textContent = result.truncated ? 'Partial results · ' + result.reasons.map(r => reasonLabels[r] ?? r).join(', ') +
			' · ' + result.scanned + ' records inspected.' : '';
	});
}
