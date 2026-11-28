/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {asIconButton, emptyState} from '../shared/ui.js';
import {registerForm} from '../shared/commands.js';
import {diagnosticPage, node, sortableHeaders} from '../shared/diagnostic-filters.js';
import {ipv6Bytes} from '../shared/formats.js';

const numeric = new Intl.Collator(undefined, {numeric: true});
const stateOrder = {dynamic: 0, permanent: 1, incomplete: 2, expired: 3};
const stateLabels = {dynamic: 'Dynamic', permanent: 'Permanent', incomplete: 'Incomplete', expired: 'Expired'};

const kinds = {
	arp: {
		key: 'arp', page: '/diagnostics/arp', noun: 'entries', title: 'ARP table', heading: 'Entries',
		legend: 'Filter ARP entries', loading: 'Reading the kernel ARP table…', search: 'Search IP, MAC, hostname…',
		columns: [['state', 'Status'], ['ip', 'IP address'], ['mac', 'MAC address'], ['host', 'Hostname'], ['device', 'Interface'], ['type', 'Link type']],
		counts: [['dynamic', 'Dynamic'], ['permanent', 'Permanent'], ['incomplete', 'Incomplete']],
		deleteOperation: 'deleteArpEntry', clearOperation: 'clearArpTable', detail: 'The host is learned again as soon as it sends traffic.',
		clearDetail: 'All entries are removed. Hosts are learned again as soon as they send traffic.',
		help: 'Dynamic entries expire and are then checked again. Permanent entries belong to local interfaces or static ARP mappings. Incomplete entries are hosts that have not replied to an ARP request yet.',
		other: ['Local IPv6 peers use the ', 'NDP table', '/diagnostics/ndp', ' instead of ARP.'],
		empty: 'The ARP table is empty.', none: 'No matching entries.',
	},
	ndp: {
		key: 'ndp', page: '/diagnostics/ndp', noun: 'neighbors', title: 'NDP table', heading: 'Neighbors',
		legend: 'Filter NDP neighbors', loading: 'Reading the kernel NDP table…', search: 'Search IPv6, MAC, hostname…',
		columns: [['state', 'Status'], ['ip', 'IPv6 address'], ['mac', 'MAC address'], ['host', 'Hostname'], ['device', 'Interface']],
		counts: [['dynamic', 'Dynamic'], ['permanent', 'Permanent'], ['other', 'Incomplete or expired']],
		deleteOperation: 'deleteNdpEntry', clearOperation: 'clearNdpTable', detail: 'The neighbor is discovered again as soon as it sends traffic.',
		clearDetail: 'All neighbor entries are removed. Neighbors are discovered again as soon as they send traffic.',
		help: 'The Neighbor Discovery Protocol (NDP) table lists IPv6 neighbors, the IPv6 counterpart of the ARP table.',
		other: ['IPv4 hosts are listed in the ', 'ARP table', '/diagnostics/arp', '.'],
		empty: 'The NDP table is empty.', none: 'No matching neighbors.',
	},
};

function addressKey(value) {
	const address = value.split('%')[0];
	return address.includes(':') ? ipv6Bytes(address) : address.split('.').map(Number);
}

function compare(column, a, b) {
	if (a === b) return 0;
	if (a === null || a === undefined || b === null || b === undefined) return a === null || a === undefined ? 1 : -1;
	if (column === 'state') return stateOrder[a] - stateOrder[b];
	if (column === 'ip') {
		const first = addressKey(a), second = addressKey(b);
		if (first && second) {
			if (first.length !== second.length) return first.length - second.length;
			for (const [index, byte] of first.entries()) if (byte !== second[index]) return byte - second[index];
		}
	}
	return numeric.compare(a, b);
}

export function duration(seconds) {
	if (seconds >= 3600) return Math.floor(seconds / 3600) + 'h ' + Math.floor(seconds % 3600 / 60) + 'm';
	return Math.floor(seconds / 60) + ':' + String(seconds % 60).padStart(2, '0');
}

function stateCell(row) {
	const view = node('div');
	view.append(node('div', stateLabels[row.state], 'neighbor-state'));
	view.firstChild.dataset.state = row.state;
	if (row.state === 'dynamic' && row.expires !== null) view.append(node('div', 'expires in ' + duration(row.expires), 'neighbor-expiry'));
	return view;
}

function cell(row, key, devices) {
	if (key === 'state') return stateCell(row);
	if (key === 'mac') {
		const view = node('div');
		view.append(node('span', row.mac ?? '(Incomplete)', 'neighbor-address'));
		if (row.vendor) view.append(node('div', row.vendor, 'neighbor-vendor'));
		return view;
	}
	if (key === 'device') {
		const title = devices.get(row.device);
		if (!title) return row.device;
		const view = node('div');
		view.append(node('span', title));
		return view;
	}
	return row[key] ?? '';
}

function action(descriptor, signal, label, name, message, computed, run) {
	const form = node('form');
	form.dataset.neighborAction = name;
	const button = node('button', label);
	button.type = 'submit';
	button.disabled = true;
	button.setAttribute('aria-label', name);
	if (label === 'Delete') asIconButton(button, 'delete', 'danger');
	const error = node('p', '', 'error');
	error.dataset.formError = '';
	error.setAttribute('role', 'alert');
	form.append(button, error);
	registerForm(form, {descriptor, signal, computed, confirmation: () => message, execute: run});
	return form;
}

async function neighborTablePage(kind, content, api, signal, table, facts) {
	const view = kinds[kind];
	const options = {key: view.key, page: view.page, legend: view.legend, loading: view.loading,
		labels: {interface: 'Interface', state: 'State', filter: view.search, limit: 'Row limit', resolve: 'Resolve names'},
		choiceLabels: {state: {all: 'All states', ...stateLabels}}, suggestions: {interface: true}, rowLimits: {count: 'limit', all: 'allRows'}};
	const sort = {key: null, direction: 1};
	let notice = '';
	await diagnosticPage(content, api, signal, options, (result, devices, summary, results, progress, query, registry, reload) => {
		const counts = result.counts;
		const tiles = [[view.heading, result.total], ...view.counts.map(([name, label]) =>
			[label, name === 'other' ? counts.incomplete + counts.expired : counts[name]])];
		summary.replaceChildren(facts(tiles));
		const operations = registry.operations ?? {};
		const refreshed = async message => {
			notice = message;
			await reload();
		};
		if (operations[view.clearOperation] && result.total > 0) {
			const clear = action(operations[view.clearOperation], signal, 'Clear ' + view.title, 'Clear ' + view.title,
				'Clear the ' + view.title + '? ' + view.clearDetail, {}, async body => {
					const done = await api.request(operations[view.clearOperation].path, {method: 'PUT', command: view.clearOperation, body, signal});
					if (!signal.aborted) await refreshed(done.message);
				});
			summary.append(clear);
		}
		const suggestions = content.querySelector('#' + view.key + '-interface-choices');
		suggestions.replaceChildren(new Option('All interfaces', 'all'));
		for (const device of [...new Set([...devices.keys(), ...result.devices])]) suggestions.append(new Option(devices.get(device) ?? device, device));
		results.replaceChildren();
		if (!result.rows.length) {
			results.append(emptyState(result.total ? view.none : view.empty));
		} else {
			const withActions = Boolean(operations[view.deleteOperation]);
			const block = table([...view.columns.map(([, label]) => label), ...(withActions ? ['Actions'] : [])], []);
			const body = block.querySelector('tbody');
			const draw = () => {
				const visible = sort.key ? result.rows.toSorted((a, b) => compare(sort.key, a[sort.key], b[sort.key]) * sort.direction) : result.rows;
				const fragment = document.createDocumentFragment();
				for (const row of visible) {
					const line = node('tr');
					line.dataset.state = row.state;
					for (const [key] of view.columns) line.insertCell().append(cell(row, key, devices));
					if (withActions) {
						const descriptor = operations[view.deleteOperation];
						line.insertCell().append(action(descriptor, signal, 'Delete', 'Delete ' + view.key.toUpperCase() + ' entry for ' + row.ip,
							'Delete the ' + view.key.toUpperCase() + ' entry for ' + row.ip + '? ' + view.detail, {ip: () => row.ip}, async values => {
								const done = await api.request(descriptor.path, {method: 'PUT', command: view.deleteOperation, body: values, signal});
								if (!signal.aborted) await refreshed(done.message);
							}));
					}
					fragment.append(line);
				}
				body.replaceChildren(fragment);
			};
			sortableHeaders(block, view.columns, sort, draw);
			draw();
			results.append(block);
		}
		const help = node('p', view.help + ' ' + view.other[0], 'neighbor-help');
		const link = node('a', view.other[1]);
		link.href = view.other[2];
		link.dataset.page = '';
		help.append(link, view.other[3]);
		results.append(help);
		const notes = [];
		if (notice) notes.push(notice);
		notice = '';
		if (result.truncated) notes.push('Showing ' + result.rows.length + ' of ' + result.matched + ' matching ' + view.noun + '.');
		if (result.resolutionLimited) notes.push('Some addresses were left without a name to keep this request responsive.');
		progress.textContent = notes.join(' ');
	});
}

export const arpTablePage = (content, api, signal, table, facts) => neighborTablePage('arp', content, api, signal, table, facts);
export const ndpTablePage = (content, api, signal, table, facts) => neighborTablePage('ndp', content, api, signal, table, facts);
