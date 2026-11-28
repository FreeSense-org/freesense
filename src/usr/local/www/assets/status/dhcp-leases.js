/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {diagnosticPage, node, sortableHeaders} from '../shared/diagnostic-filters.js';
import {badge, emptyState, iconLink, toolbar as bar} from '../shared/ui.js';

const stateBadge = state => badge(labels[state] ?? state, {active: 'pass', expired: 'neutral', declined: 'block', reclaimed: 'neutral', released: 'neutral'}[state] ?? 'neutral');

const route = '/status/dhcp-leases';
const time = value => new Date(value * 1000).toLocaleString();
const columns = [['address','IP address'], ['mac','MAC address'], ['hostname','Hostname'], ['reserved','Type'],
	['state','State'], ['starts','Start'], ['expires','Expires']];
const collator = new Intl.Collator(undefined, {numeric:true, sensitivity:'base'});
const labels = {active: 'Active', expired: 'Expired', declined: 'Declined', reclaimed: 'Reclaimed', released: 'Released', unknown: 'Unknown'};

function pageLink(title, params) {
	const link = node('a', title);
	link.href = route + (params.size ? '?' + params : '');
	link.dataset.page = '';
	return link;
}

export async function dhcpLeasesPage(content, api, signal, table) {
	let searchText = '', stateFilter = 'all';
	const sort = {key:'address', direction:1};
	const options = {key: 'dhcpLeases', page: route, legend: 'Lease page', loading: 'Reading leases...',
		labels: {after: 'Start after IPv4 address', limit: 'Rows per page'}};
	await diagnosticPage(content, api, signal, options, (data, devices, summary, results, progress, query, registry) => {
		progress.textContent = '';
		if (data.state === 'stopped') {
			results.replaceChildren(emptyState('The DHCPv4 server is stopped.'));
			return;
		}
		const canMap = Boolean(registry.operations?.createDhcpMapping);
		const rows = data.leases.map(lease => {
			const row = [lease.address, lease.mac ?? '', lease.hostname ?? '', lease.reserved ? 'Reserved' : 'Dynamic',
				stateBadge(lease.state), time(lease.starts), lease.expires === null ? 'Never' : time(lease.expires)];
			if (canMap) {
				const action = lease.reserved ? 'Edit static mapping' : 'Add static mapping';
				const link = lease.reserved || lease.mac ? iconLink(lease.reserved ? 'edit' : 'add', action, '#') : null;
				if (link) {
					link.href = '/services/dhcp/lan/mappings/edit?' + new URLSearchParams({[lease.reserved ? 'reservation' : 'lease']:lease.address});
					link.setAttribute('aria-label',action + ' for ' + lease.address);
					link.title = action + ' for ' + lease.address;
				}
				row.push(link ?? '');
			}
			return row;
		});
		results.replaceChildren();
		if (rows.length) {
			const toolbar = bar();
			const search = node('input');
			search.type = 'search';
			search.maxLength = 253;
			search.value = searchText;
			const state = node('select');
			state.add(new Option('All states', 'all'));
			for (const [key, title] of Object.entries(labels)) state.add(new Option(title, key));
			state.value = stateFilter;
			const label = (text, input) => {
				const item = node('label', text);
				item.append(input);
				return item;
			};
			toolbar.append(label('Search this page by IP, MAC or hostname', search), label('Lease state', state));
			const grid = table([...columns.map(([,title]) => title),...(canMap?['Actions']:[])], rows);
			const body = grid.querySelector('tbody');
			const entries = Array.from(body.rows).map((row, index) => [data.leases[index], row]);
			const updateOrder = () => {
				const ordered = entries.toSorted(([first], [second]) => {
					const a = first[sort.key], b = second[sort.key];
					const result = a === b ? 0 : a == null ? 1 : b == null ? -1
						: typeof a === 'number' ? a - b
						: typeof a === 'boolean' ? Number(a) - Number(b)
						: collator.compare(sort.key === 'state' ? labels[a] : a, sort.key === 'state' ? labels[b] : b);
					return result * sort.direction;
				});
				body.append(...ordered.map(([,row]) => row));
			};
			sortableHeaders(grid, columns, sort, updateOrder);
			updateOrder();
			const count = node('p');
			count.setAttribute('role', 'status');
			const filter = () => {
				searchText = search.value;
				stateFilter = state.value;
				const needle = searchText.trim().toLowerCase();
				let visible = 0;
				entries.forEach(([lease, row]) => {
					const matches = (stateFilter === 'all' || lease.state === stateFilter)
						&& [lease.address, lease.mac, lease.hostname].some(value => value?.toLowerCase().includes(needle));
					row.hidden = !matches;
					if (matches) visible++;
				});
				grid.hidden = visible === 0;
				count.textContent = visible ? visible + ' of ' + rows.length + ' leases on this page' : 'No matching leases on this page.';
			};
			search.addEventListener('input', filter);
			state.addEventListener('change', filter);
			results.append(toolbar, count, grid);
			filter();
		} else {
			results.append(emptyState('No leases on this page.'));
		}
		const nav = node('nav');
		nav.setAttribute('aria-label', 'Lease pages');
		if (query.has('after')) {
			const first = new URLSearchParams(query);
			first.delete('after');
			nav.append(pageLink('First page', first));
		}
		if (data.next) {
			const next = new URLSearchParams(query);
			next.set('after', data.next);
			nav.append(pageLink('Next page', next));
		}
		if (nav.childElementCount) results.append(nav);
	});
}
