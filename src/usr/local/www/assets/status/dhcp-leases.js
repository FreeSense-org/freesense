/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {diagnosticPage, node, sortableHeaders} from '../shared/diagnostic-filters.js';
import {asIconButton, badge, emptyState, errorOutput, iconLink, panel, rowActions, toolbar as bar, toolbarFill} from '../shared/ui.js';
import {registerForm} from '../shared/commands.js';
import {notify} from '../shared/notify.js';
import {rowCommand} from '../shared/settings-form.js';
import {message as translated, formatDateTime, formatNumber} from '../shared/language.js';

const stateBadge = state => badge(labels[state] ?? state, {active: 'pass', expired: 'neutral', declined: 'block', reclaimed: 'neutral', released: 'neutral'}[state] ?? 'neutral');

// 1.2 showed an online/offline mark from the ARP cache; unknown (null) is left empty rather than guessed.
const onlineBadge = online => online === null || online === undefined ? '' : badge(translated(online ? 'Online' : 'Offline'), online ? 'pass' : 'neutral');

const route = '/status/dhcp-leases';
const time = value => formatDateTime(value);
const columns = [['interface','Interface'], ['address','IP address'], ['mac','MAC address'], ['clientId','Client ID'], ['hostname','Hostname'], ['description','Description'], ['reserved','Type'],
	['state','State'], ['online','Online'], ['starts','Start'], ['expires','Expires']];
const collator = new Intl.Collator(undefined, {numeric:true, sensitivity:'base'});
const labels = {active: 'Active', expired: 'Expired', declined: 'Declined', reclaimed: 'Reclaimed', released: 'Released', unknown: 'Unknown'};

function pageLink(title, params) {
	const link = node('a', title);
	link.href = route + (params.size ? '?' + params : '');
	link.dataset.page = '';
	return link;
}

export async function dhcpLeasesPage(content, api, signal, table) {
	// One button that runs a lease command after a confirmation, then reads the page again.
	function leaseForm({operation, descriptor, body, label, question, done, text = false}) {
		const form = node('form');
		const submit = node('button', text ? label : 'Delete');
		submit.type = 'submit';
		if (text) submit.className = 'btn btn-outline theme-danger';
		else { submit.setAttribute('aria-label', label); asIconButton(submit, 'delete', 'danger'); }
		form.append(submit, errorOutput());
		registerForm(form, {descriptor, signal, computed: Object.fromEntries(Object.entries(body).map(([key, value]) => [key, () => value])),
			confirmation: () => question,
			async execute(values) {
				await api.request(descriptor.path, {method: descriptor.method, command: operation, body: values, signal});
				if (signal.aborted) return;
				notify(done);
				content.replaceChildren();
				await dhcpLeasesPage(content, api, signal, table);
			}});
		return form;
	}
	let searchText = '', stateFilter = 'all';
	const sort = {key:'address', direction:1};
	const options = {key: 'dhcpLeases', page: route, legend: 'Lease page', loading: 'Reading leases...',
		labels: {after: 'Start after IPv4 address', limit: 'Rows per page'}};
	await diagnosticPage(content, api, signal, options, (data, devices, summary, results, progress, query, registry) => {
		progress.textContent = '';
		if (data.state === 'stopped') {
			results.replaceChildren(emptyState(translated('The DHCPv4 server is stopped.')));
			return;
		}
		const canMap = Boolean(registry.operations?.createDhcpMapping);
		const remove = registry.operations?.deleteDhcpLease;
		// The 1.2 Wake-on-LAN shortcuts of a lease with a hardware address.
		const wake = registry.operations?.wakeDevice;
		const saveDevice = Boolean(registry.operations?.saveWakeDevice);
		const hasActions = canMap || Boolean(remove) || Boolean(wake) || saveDevice;
		const rows = data.leases.map(lease => {
			const row = [(lease.interface ?? '').toUpperCase(), lease.address, lease.mac ?? '', lease.clientId ?? '', lease.hostname ?? '', lease.description ?? '', lease.reserved ? 'Reserved' : 'Dynamic',
				stateBadge(lease.state), onlineBadge(lease.online), time(lease.starts), lease.expires === null ? 'Never' : time(lease.expires)];
			const actions = rowActions();
			if (canMap) {
				const action = lease.reserved ? 'Edit static mapping' : 'Add static mapping';
				const link = lease.reserved || lease.mac ? iconLink(lease.reserved ? 'edit' : 'add', action, '#') : null;
				if (link) {
					link.href = '/services/dhcp/' + (lease.interface ?? 'lan') + '/mappings/edit?' + new URLSearchParams({[lease.reserved ? 'reservation' : 'lease']:lease.address});
					link.setAttribute('aria-label',action + ' for ' + lease.address);
					link.title = action + ' for ' + lease.address;
				}
				if (link) actions.append(link);
			}
			if (saveDevice && lease.mac && lease.interface) {
				const link = iconLink('add', translated('Add Wake-on-LAN mapping for {address}', {address: lease.address}), '#');
				link.href = '/services/wake-on-lan?' + new URLSearchParams({add: '1', interface: lease.interface, mac: lease.mac, descr: lease.hostname ?? ''});
				link.dataset.page = '';
				actions.append(link);
			}
			if (wake && lease.mac && lease.interface) {
				actions.append(rowCommand({icon: 'power', label: translated('Send Wake-on-LAN packet to {address}', {address: lease.address}), command: 'wakeDevice', descriptor: wake,
					values: {interface: lease.interface, mac: lease.mac.toLowerCase()}, api, signal, done: receipt => notify(receipt.message)}));
			}
			if (remove) actions.append(leaseForm({operation: 'deleteDhcpLease', descriptor: remove, body: {address: lease.address},
				label: 'Delete lease ' + lease.address, question: 'Delete the lease of ' + lease.address + '?', done: 'Lease deleted.'}));
			if (hasActions) row.push(actions);
			return row;
		});
		results.replaceChildren();
		const clear = registry.operations?.clearDhcpLeases;
		if (rows.length && clear) results.append(bar(toolbarFill(), leaseForm({operation: 'clearDhcpLeases', descriptor: clear, body: {}, label: 'Clear all leases',
			question: 'Clear all DHCP leases? Clients ask for a new lease when they renew.', done: 'All leases were removed.', text: true})));
		if (rows.length) {
			const toolbar = bar();
			const search = node('input');
			search.type = 'search';
			search.maxLength = 253;
			search.value = searchText;
			const state = node('select');
			state.add(new Option(translated('All states'), 'all'));
			for (const [key, title] of Object.entries(labels)) state.add(new Option(title, key));
			state.value = stateFilter;
			const label = (text, input) => {
				const item = node('label', text);
				item.append(input);
				return item;
			};
			toolbar.append(label('Search this page by IP, MAC, hostname or description', search), label('Lease state', state));
			const grid = table([...columns.map(([,title]) => title),...(hasActions ? ['Actions'] : [])], rows);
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
						&& [lease.address, lease.mac, lease.hostname, lease.description].some(value => value?.toLowerCase().includes(needle));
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
			results.append(emptyState(translated('No leases on this page.')));
		}
		const nav = node('nav');
		nav.setAttribute('aria-label', translated('Lease pages'));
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
		if (data.pools?.length) results.append(poolPanel(data.pools, table));
		if (data.ha?.length) results.append(haPanel(data.ha, table));
	});
}

// The 1.2 Pools view: addresses leased out of each dynamic range, with a meter that turns amber above 75% and red above 90%.
function poolPanel(pools, table) {
	const box = panel('Lease utilization', true);
	box.open = true;
	const rows = pools.map(pool => {
		const meter = node('progress');
		meter.max = Math.max(1, pool.capacity);
		meter.value = pool.used;
		meter.setAttribute('aria-label', translated('{used} of {capacity} addresses in use', {used: pool.used, capacity: pool.capacity}));
		const cell = node('span');
		cell.append(meter, node('span', ' ' + pool.percent + '%'));
		cell.dataset.level = pool.percent > 90 ? 'full' : pool.percent > 75 ? 'warn' : 'ok';
		return [(pool.interface ?? '').toUpperCase(), pool.from, pool.to, formatNumber(pool.used), formatNumber(pool.capacity), cell];
	});
	box.append(table(['Interface', 'Pool start', 'Pool end', 'Used', 'Capacity', 'Utilization'].map(title => translated(title)), rows));
	return box;
}

// The Kea high availability state: the local node is always online; the remote one is offline when out of touch.
function haPanel(nodes, table) {
	const box = panel('High availability', true);
	box.open = true;
	const tones = {online: 'pass', degraded: 'warn', offline: 'block'};
	const titles = {online: 'Online', degraded: 'Interrupted', offline: 'Offline'};
	const rows = nodes.map(item => [badge(titles[item.status], tones[item.status]), item.name ?? '', item.type, item.role ?? '',
		item.age === null ? '' : translated('{seconds} s ago', {seconds: formatNumber(item.age)}), item.state ?? '']);
	box.append(table(['Status', 'Node name', 'Node type', 'Node role', 'Latest heartbeat', 'Node state'].map(title => translated(title)), rows));
	return box;
}
