/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {emptyState} from '../shared/ui.js';
import {diagnosticPage, node, sortableHeaders} from '../shared/diagnostic-filters.js';

const columns = [['command', 'Command'], ['user', 'User'], ['pid', 'PID'], ['fd', 'FD'], ['proto', 'Protocol'], ['local', 'Local address'], ['foreign', 'Foreign address']];
const numeric = new Intl.Collator(undefined, {numeric: true});

function compare(a, b) {
	return a === b ? 0 : numeric.compare(a, b);
}

function cell(row, key) {
	if (key === 'command') return node('strong', row.command);
	if (key === 'foreign' && row.extra) {
		const view = node('span', row.foreign);
		view.append(' ', node('small', row.extra));
		return view;
	}
	return row[key];
}

export async function socketsPage(content, api, signal, table, facts) {
	const options = {key: 'sockets', page: '/diagnostics/sockets', legend: 'Filter sockets', loading: 'Reading the open sockets…',
		labels: {family: 'Address family', showAll: 'Show all socket connections', protocol: 'Protocol', filter: 'Search command, address, port…', limit: 'Row limit'},
		choiceLabels: {family: {ipv4: 'IPv4', ipv6: 'IPv6'}}, suggestions: {protocol: true}, rowLimits: {count: 'limit', all: 'allRows'}};
	const sort = {key: null, direction: 1};
	await diagnosticPage(content, api, signal, options, (result, devices, summary, results, progress) => {
		summary.replaceChildren(facts([[result.showAll ? 'Sockets' : 'Listening sockets', result.total], ['TCP', result.counts.tcp], ['UDP', result.counts.udp]]));
		const suggestions = content.querySelector('#sockets-protocol-choices');
		suggestions.replaceChildren(new Option('All protocols', 'all'));
		for (const protocol of result.protocols) suggestions.append(new Option(protocol, protocol));
		results.replaceChildren();
		if (!result.rows.length) {
			results.append(emptyState(result.total ? 'No matching sockets.' : 'No sockets were found.'));
		} else {
			const block = table(columns.map(([, label]) => label), []);
			const body = block.querySelector('tbody');
			const draw = () => {
				const visible = sort.key ? result.rows.toSorted((a, b) => compare(a[sort.key], b[sort.key]) * sort.direction) : result.rows;
				const fragment = document.createDocumentFragment();
				for (const row of visible) {
					const line = node('tr');
					for (const [key] of columns) line.insertCell().append(cell(row, key));
					fragment.append(line);
				}
				body.replaceChildren(fragment);
			};
			sortableHeaders(block, columns, sort, draw);
			draw();
			results.append(block);
		}
		results.append(
			node(
			'p',
			'By default only listening sockets are shown. "Show all socket connections" adds outbound and established connections. A foreign address of *:* means the socket is not connected.',
			'socket-help'));
		progress.textContent = result.truncated ? 'Showing ' + result.rows.length + ' of ' + result.matched + ' matching sockets.' : '';
	});
}
