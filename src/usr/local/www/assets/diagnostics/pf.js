/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {registerForm} from '../shared/commands.js';
import {diagnosticPage, node, sortableHeaders} from '../shared/diagnostic-filters.js';
import {message as translated, formatNumber} from '../shared/language.js';

const numeric = new Intl.Collator(undefined, {numeric: true});
const reasonLabels = {rows: 'row limit', records: 'record limit', bytes: 'scan byte limit', time: 'time limit', response: 'response size limit'};
const FOLLOW = 2500;

function count(value) {
	return typeof value === 'string' && /^[0-9]+$/.test(value) ? formatNumber(BigInt(value)) : value === null || value === undefined ? '—' : String(value);
}

function duration(seconds) {
	if (seconds === null || seconds === undefined) return '—';
	const pad = number => String(number).padStart(2, '0');
	return pad(Math.floor(seconds / 3600)) + ':' + pad(Math.floor(seconds / 60) % 60) + ':' + pad(seconds % 60);
}

function compare(a, b) {
	if (a === b) return 0;
	if (a === null || a === undefined || b === null || b === undefined) return a === null || a === undefined ? 1 : -1;
	if (typeof a === 'number' && typeof b === 'number') return a - b;
	return numeric.compare(String(a), String(b));
}

/** A table whose headers sort the rows that were read. `cells` maps a row to its cell values (nodes or text). */
function sortedTable(table, columns, rows, cells, sort) {
	const block = table(columns.map(([, label]) => label), []);
	const body = block.querySelector('tbody');
	function redraw() {
		const visible = sort.key ? rows.toSorted((a, b) => compare(sort.value(a, sort.key), sort.value(b, sort.key)) * sort.direction) : rows;
		const fragment = document.createDocumentFragment();
		for (const row of visible) {
			const line = node('tr');
			for (const value of cells(row)) line.insertCell().append(value);
			fragment.append(line);
		}
		body.replaceChildren(fragment);
	}
	sortableHeaders(block, columns, sort, redraw);
	redraw();
	return block;
}

function newSort(value) {
	return {key: null, direction: 1, value};
}

function notes(result, scannedLine) {
	const text = [];
	if (result.truncated) {
		const reasons = (result.reasons ?? []).map(reason => reasonLabels[reason] ?? reason);
		text.push('Partial results' + (reasons.length ? ' · ' + reasons.join(', ') : '') + '.');
	}
	if (scannedLine) text.push(scannedLine);
	return text.join(' ');
}

function showOnly(content, key, names, visible) {
	for (const name of names) {
		const control = content.querySelector('#' + key + '-' + name);
		if (control) control.closest('div').hidden = !visible.includes(name);
	}
}

export async function pfInfoPage(content, api, signal, table, facts) {
	const options = {key: 'pfInfo', page: '/diagnostics/pf-info', legend: 'Filter pfInfo', loading: 'Reading packet filter statistics…',
		labels: {view: 'View', filter: 'Search', section: 'Section', family: 'Address family', limit: 'Row limit'},
		choiceLabels: {view: {counters: 'Counters', interfaces: 'Interfaces', limits: 'Limits and timeouts'},
			family: {all: 'IPv4 and IPv6', ipv4: 'IPv4', ipv6: 'IPv6'}},
		suggestions: {section: true}, rowLimits: {count: 'limit', all: 'allRows'}, followInterval: FOLLOW};
	const sort = newSort((row, key) => row[key]);
	let view;
	await diagnosticPage(content, api, signal, options, (result, devices, summary, results, progress, query) => {
		const info = result.summary;
		summary.replaceChildren(facts([
			['Status', info.status + (info.since ? ' for ' + info.since : '')],
			['State entries', count(info.stateEntries) + (info.stateLimit ? ' of ' + count(info.stateLimit) : '')],
			['State searches', info.searchRate ? info.searchRate : '—'],
			['Rule matches', count(info.matches) + (info.matchRate ? ' (' + info.matchRate + ')' : '')]]));
		const choices = content.querySelector('#pfInfo-section-choices');
		choices.replaceChildren(...result.sections.map(section => new Option(section, section)));
		showOnly(content, 'pfInfo', ['filter', 'section', 'family', 'limit'],
			result.view === 'counters' ? ['filter', 'section', 'limit'] : result.view === 'interfaces' ? ['filter', 'family', 'limit'] : []);
		if (view !== result.view) { sort.key = null; view = result.view; }
		results.replaceChildren();
		if (result.view === 'counters') {
			if (!result.rows.length) results.append(node('p', 'No counters are available.'));
			else results.append(sortedTable(table, [['name', 'Counter'], ['section', 'Section'], ['value', 'Total'], ['rate', 'Rate']], result.rows,
				row => [row.name, row.section, row.value, row.rate], sort));
			if (result.facts.length) results.append(node('p', result.facts.map(([name, value]) => name + ': ' + value).join(' · '), 'quiet'));
		} else if (result.view === 'interfaces') {
			const pair = value => {
				const cell = node('div', value ? count(value[0]) : '—');
				if (value) cell.append(node('div', count(value[1]) + ' bytes', 'quiet'));
				return cell;
			};
			if (!result.rows.length) results.append(node('p', 'No interfaces are known to the packet filter.'));
			else {
				sort.value = (row, key) => Array.isArray(row[key]) ? Number(row[key][0]) : row[key];
				results.append(sortedTable(table, [['name', 'Interface'], ['family', 'Family'], ['inpass', 'In passed'], ['inblock', 'In blocked'],
					['outpass', 'Out passed'], ['outblock', 'Out blocked'], ['references', 'References']], result.rows,
				row => [row.name, 'IPv' + row.family, pair(row.inpass), pair(row.inblock), pair(row.outpass), pair(row.outblock), row.references], sort));
				results.append(node('p', 'Packets, with bytes below. Interface groups such as "all" add up their members.', 'quiet'));
			}
		} else {
			for (const [title, rows, label] of [['Memory limits', result.limits, 'Hard limit'], ['Timeouts', result.timeouts, 'Value']]) {
				const section = node('section');
				section.append(node('h2', title));
				if (!rows.length) section.append(node('p', 'None are available.'));
				else section.append(table([title === 'Timeouts' ? 'Timeout' : 'Pool', label], rows.map(row => [row.name, row.value])));
				results.append(section);
			}
		}
		progress.textContent = result.view !== 'limits' && result.truncated
			? 'Showing ' + result.rows.length + ' of ' + result.matched + ' matching rows.' : '';
	});
}

const syntax = ['[proto <ip|ip6|ah|carp|esp|icmp|ipv6-icmp|pfsync|tcp|udp>]', '[src|dst] [host|net|port] <host, network or port>', '[in|out]',
	'Combine expressions with "and" / "or"; use "not" and parentheses to group.'];
const whole = ['queue', 'label', 'rules'];
const pairColumns = new Set(['source', 'destination']);

function topCell(row, key) {
	const value = row[key];
	if (key === 'age' || key === 'expires') return duration(value);
	if (key === 'dir') return value === 'in' ? 'In' : 'Out';
	if (key === 'proto') return value.toUpperCase();
	if (['packets', 'bytes', 'rate', 'average', 'evaluations', 'states', 'packets_in', 'bytes_in', 'packets_out', 'bytes_out', 'creations'].includes(key)) {
		return count(typeof value === 'number' ? String(value) : value);
	}
	return value ?? '—';
}

export async function pfTopPage(content, api, signal, table) {
	const options = {key: 'pfTop', page: '/diagnostics/pf-top', legend: 'pfTop options', loading: 'Gathering pfTop activity…',
		labels: {view: 'View', filter: 'Filter expression', sort: 'Sort by', states: 'Maximum states'},
		choiceLabels: {view: {default: 'Default', label: 'Label', long: 'Long', queue: 'Queue', rules: 'Rules', size: 'Size', speed: 'Speed', state: 'State', time: 'Time'},
			sort: {none: 'None', age: 'Age', bytes: 'Bytes', dest: 'Destination address', dport: 'Destination port', exp: 'Expiry', pkt: 'Packets',
				sport: 'Source port', src: 'Source address'},
			states: {all: 'All'}},
		followInterval: FOLLOW};
	const sort = newSort((row, key) => key === 'bytes' || key === 'packets' ? Number(row[key]) : row[key]);
	let view;
	await diagnosticPage(content, api, signal, options, (result, devices, summary, results, progress) => {
		const syntaxHost = content.querySelector('#pfTop-filter')?.closest('div');
		if (syntaxHost && !syntaxHost.querySelector('details')) {
			const details = node('details');
			details.append(node('summary', 'Filter syntax'), ...syntax.map(line => node('div', line, 'quiet')));
			syntaxHost.append(details);
		}
		showOnly(content, 'pfTop', ['filter', 'sort', 'states'], whole.includes(result.view) ? [] : ['filter', 'sort', 'states']);
		if (view !== result.view) { sort.key = null; view = result.view; }
		summary.replaceChildren();
		results.replaceChildren();
		if (result.view === 'queue') {
			results.append(result.text ? node('pre', result.text) : node('p', 'No queues are configured.'));
			progress.textContent = notes(result);
			return;
		}
		const columns = result.columns;
		const copy = node('button', 'Copy');
		copy.type = 'button';
		copy.addEventListener('click', () => navigator.clipboard?.writeText([columns.map(([, label]) => label).join('\t'),
			...result.rows.map(row => columns.map(([key]) => topCell(row, key)).join('\t'))].join('\n')).catch(() => {}), {signal});
		if (!result.rows.length) results.append(node('p', result.total === null ? 'No matching states in the records inspected.' : 'No matching entries.'));
		else {
			results.append(copy, sortedTable(table, columns, result.rows, row => columns.map(([key]) => {
				const cell = topCell(row, key);
				return pairColumns.has(key) ? node('code', cell) : cell;
			}), sort));
		}
		progress.textContent = notes(result, result.scanned + ' records inspected, ' + result.matched + ' matching, ' + result.shown + ' shown.');
	});
}

function portTitle(side, protocol) {
	return side.map(item => protocol + '/' + item.port + (item.service ? ' (' + item.service + ')' : '') + ': ' + item.count).join(', ');
}

export async function statesSummaryPage(content, api, signal, table, facts) {
	const options = {key: 'statesSummary', page: '/diagnostics/states-summary', legend: 'Filter state summary', loading: 'Reading firewall states…',
		labels: {view: 'View', filter: 'Search', sort: 'Order', limit: 'Row limit'},
		choiceLabels: {view: {source: 'By source IP', destination: 'By destination IP', total: 'Total per IP', pair: 'By IP pair'},
			sort: {address: 'IP address', states: 'Most states'}},
		rowLimits: {count: 'limit', all: 'allRows'}};
	const sort = newSort((row, key) => key === 'address' ? row.address : row.states);
	await diagnosticPage(content, api, signal, options, (result, devices, summary, results, progress) => {
		summary.replaceChildren(facts([['States', result.states], ['Source IPs', result.sources], ['Destination IPs', result.destinations],
			['IP pairs', result.pairs]]));
		results.replaceChildren();
		if (!result.rows.length) results.append(node('p', result.states === 0 ? 'There are no states.' : 'No matching addresses.'));
		else {
			const stack = (items, fill) => {
				const box = node('div', undefined, 'protocols');
				for (const item of items) box.append(fill(item));
				return box;
			};
			const ports = (row, side) => stack(row.protocols, item => {
				const line = node('div', undefined, 'protocol');
				const distinct = item[side + 'Distinct'];
				const number = node('span', String(distinct), distinct ? 'ports' : undefined);
				if (distinct) number.title = portTitle(item[side + 'Ports'], item.protocol);
				line.append(number);
				return line;
			});
			results.append(sortedTable(table, [['address', result.view === 'pair' ? 'Source → destination' : 'IP address'], ['states', 'States'],
				['protocols', 'Protocols'], ['source', 'Source ports'], ['destination', 'Destination ports']], result.rows,
			row => [row.address, String(row.states), stack(row.protocols, item => {
				const line = node('div', undefined, 'protocol');
				line.append(node('b', item.protocol), ' ' + item.states);
				return line;
			}), ports(row, 'source'), ports(row, 'destination')], sort));
			results.append(
				node(
				'p',
				'Port columns count the distinct ports per protocol. Point at a number to see the ports and how many states use each. NAT states are counted by their internal address.',
				'quiet'));
		}
		progress.textContent = notes(result, result.states + ' states inspected.');
	});
}

export async function sourceTrackingPage(content, api, signal, table, facts, permissions) {
	const options = {key: 'sourceTracking', page: '/diagnostics/states/sources', legend: 'Filter source tracking', loading: 'Reading source tracking…',
		labels: {filter: 'Filter expression', limit: 'Row limit'}, rowLimits: {count: 'limit', all: 'allRows'}};
	const sort = newSort((row, key) => row[key]);
	const states = node('a', 'States');
	states.href = '/diagnostics/states'; states.dataset.page = '';
	const tabs = node('p');
	tabs.append(states, ' · ', node('strong', 'Source Tracking'));
	if (permissions.states) content.append(tabs);
	await diagnosticPage(content, api, signal, options, (result, devices, summary, results, progress, query, registry, reload) => {
		const remove = registry.operations?.removeSourceTracking;
		const filtered = query.has('filter');
		summary.replaceChildren(facts([['Sticky connections', result.sticky ? 'On' : 'Off'], ['Entries', result.matched + (filtered ? ' (filtered)' : '')],
			['States', result.states]]));
		results.replaceChildren();
		if (!result.rows.length) {
			results.append(node('p', filtered ? 'No source tracking entries match the filter.' : 'No source tracking entries were found.'));
			if (!filtered && !result.sticky) {
				results.append(node('p', 'Sticky connections are off, so only rules with source tracking options add entries here.'));
				if (permissions.gatewayLoadBalancing) {
					const link = node('a', 'Sticky connection settings');
					link.href = '/system/advanced/miscellaneous'; link.dataset.page = '';
					results.append(link);
				}
			}
		} else {
			const columns = [['source', 'Source'], ['destination', 'Destination'], ['states', 'States'], ['connections', 'Connections'], ['rate', 'Rate']];
			if (remove) columns.push(['actions', 'Actions']);
			results.append(sortedTable(table, columns, result.rows, row => {
				const cells = [row.source, row.destination, String(row.states), String(row.connections), row.rate];
				if (remove) cells.push(row.removable ? removeForm(row, remove, api, signal, reload) : '');
				return cells;
			}, sort));
		}
		const text = [];
		if (result.truncated) text.push('Showing ' + result.rows.length + ' of ' + result.matched + ' entries. Use a filter to narrow the list.');
		if (result.unparsed) text.push(result.unparsed + ' lines were not recognized.');
		progress.textContent = text.join(' ');
	});
}

function removeForm(row, descriptor, api, signal, reload) {
	const form = node('form');
	const button = node('button', 'Remove', 'secondary');
	button.type = 'submit'; button.disabled = true;
	button.setAttribute('aria-label', translated('Remove all source tracking entries from ') + row.source + ' to ' + row.destination);
	const error = node('p', '', 'error');
	error.dataset.formError = ''; error.setAttribute('role', 'alert');
	form.append(button, error);
	registerForm(form, {descriptor, signal, computed: {source: () => row.source, destination: () => row.destination},
		confirmation: () => 'Remove the source tracking entries from ' + row.source + ' to ' + row.destination + '? The sticky association is forgotten; the next connection may go to another destination.',
		async execute(body) {
			await api.request(descriptor.path, {method: descriptor.method, command: 'removeSourceTracking', body, signal});
			if (!signal.aborted) await reload();
		}});
	return form;
}
