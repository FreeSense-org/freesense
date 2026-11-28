/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {emptyState} from '../shared/ui.js';
import {diagnosticPage, node} from '../shared/diagnostic-filters.js';

function endpoints(row) {
	const cell = node('div', row.source + ' → ' + row.destination);
	if (row.original_source !== null || row.original_destination !== null) {
		cell.append(node('div', 'Original: ' + (row.original_source ?? row.source) + ' → ' +
			(row.original_destination ?? row.destination), 'quiet'));
	}
	return cell;
}

function recordCells(row, devices) {
	const scope = device => device === 'all' ? 'Floating' : devices.get(device) ?? device;
	const link = node('div', scope(row.interface));
	link.append(node('div', row.direction === 'in' ? 'Inbound' : 'Outbound', 'quiet'));
	if (row.original_interface && row.original_interface !== row.interface) {
		link.append(node('div', 'Origin: ' + scope(row.original_interface), 'quiet'));
	}
	const state = node('div', row.state);
	if (row.rule !== null) state.append(node('div', 'Rule ' + row.rule, 'quiet'));
	return [link, row.protocol.toUpperCase() + (row.family === 'inet6' ? ' · IPv6' : ' · IPv4'), endpoints(row), state,
		row.packets_in + ' / ' + row.packets_out, row.bytes_in + ' / ' + row.bytes_out];
}

const reasonLabels = {rows: 'display limit', records: 'record limit', bytes: 'scan byte limit',
	time: 'time limit', response: 'response size limit'};

export async function stateTablePage(content, api, signal, table, facts) {
	const options = {key: 'states', page: '/diagnostics/states', legend: 'Filter states', loading: 'Reading firewall states…',
		labels: {interface: 'Interface', filter: 'Filter expression', ruleid: 'Rule IDs', limit: 'Limit'}};
	await diagnosticPage(content, api, signal, options, (result, devices, summary, results, progress) => {
		summary.replaceChildren(facts([['States in table', result.total ?? 'Unknown'], ['Shown', result.shown],
			['Established (shown)', result.established], ['Interfaces (shown)', result.interfaces]]));
		results.replaceChildren();
		if (result.rows.length) {
			results.append(table(['Interface', 'Protocol', 'Source → Destination', 'State', 'Packets in / out', 'Bytes in / out'],
				result.rows.map(row => recordCells(row, devices))));
		} else results.append(emptyState(result.total === null ? 'No matching states in the records inspected.' : 'No matching firewall states.'));
		progress.textContent = result.truncated ? 'Partial results · ' + result.reasons.map(r => reasonLabels[r] ?? r).join(', ') +
			' · ' + result.scanned + ' records inspected.' : '';
	});
}
