/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > DHCPv6 Leases (pinned status_dhcpv6_leases.php): leases and delegated prefixes in one list with a type filter, search,
// a state filter and server-side paging; every filter and the page are kept in the URL. A lease can be deleted from the server.
import {registerForm} from '../shared/commands.js';
import {table} from '../shared/page-parts.js';
import {asIconButton, badge, button, countLabel, el, emptyState, errorOutput, pager, rowActions, toolbar, toolbarFill} from '../shared/ui.js';
import {message as translated} from '../shared/language.js';

const endpoint = '/api/v1/status/dhcpv6-leases';
const states = {all: 'All states', active: 'Active', expired: 'Expired', declined: 'Declined', reclaimed: 'Reclaimed', released: 'Released'};
const types = {all: 'Leases and prefixes', na: 'Leases', pd: 'Delegated prefixes'};
const tones = {active: 'pass', expired: 'neutral', declined: 'warn', reclaimed: 'neutral', released: 'neutral'};
const time = value => value === null ? 'Never' : new Date(value * 1000).toLocaleString();

function deleteForm(row, descriptor, api, signal, reload) {
	const form = el('form');
	const submit = el('button', translated('Delete'));
	submit.type = 'submit';
	submit.setAttribute('aria-label', translated('Delete lease ') + row.address);
	asIconButton(submit, 'delete', 'danger');
	form.append(submit, errorOutput());
	registerForm(form, {descriptor, signal, computed: {address: () => row.address.split('/')[0], type: () => row.type},
		confirmation: () => 'Delete the lease ' + row.address + ' from the DHCPv6 server?',
		async execute(body) {
			await api.request(descriptor.path, {method: descriptor.method, command: 'deleteDhcp6Lease', body, signal});
			if (!signal.aborted) reload('Lease deleted.');
		}});
	return form;
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const query = new URLSearchParams(location.search);
	const params = new URLSearchParams();
	for (const key of ['q', 'state', 'type', 'page']) if (query.get(key)) params.set(key, query.get(key));
	const [data, registry] = await Promise.all([api.request(endpoint, params.size ? {signal, query: params} : {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const remove = registry.operations.deleteDhcp6Lease;
	const go = changes => {
		const next = new URLSearchParams(location.search);
		for (const [key, value] of Object.entries(changes)) {
			if (value === '' || value === 'all' || value === 1) next.delete(key); else next.set(key, String(value));
		}
		ctx.navigate(location.pathname + (next.size ? '?' + next : ''));
	};
	const search = el('input');
	search.type = 'search'; search.maxLength = 64; search.value = query.get('q') ?? '';
	search.setAttribute('aria-label', translated('Search leases'));
	search.placeholder = translated('Search address, DUID, hostname…');
	const state = el('select');
	state.setAttribute('aria-label', translated('Lease state'));
	for (const [key, label] of Object.entries(states)) state.add(new Option(label, key));
	state.value = Object.hasOwn(states, query.get('state') ?? '') ? query.get('state') : 'all';
	const type = el('select');
	type.setAttribute('aria-label', translated('Lease type'));
	for (const [key, label] of Object.entries(types)) type.add(new Option(label, key));
	type.value = Object.hasOwn(types, query.get('type') ?? '') ? query.get('type') : 'all';
	const apply = button(translated('Search'), () => go({q: search.value.trim(), state: state.value, type: type.value, page: 1}));
	search.addEventListener('keydown', event => { if (event.key === 'Enter') { event.preventDefault(); apply.click(); } }, {signal});
	state.addEventListener('change', () => apply.click(), {signal});
	type.addEventListener('change', () => apply.click(), {signal});
	const count = countLabel('lease');
	count.update(data.total);
	target.append(toolbar(search, state, type, apply, toolbarFill(), count));
	if (data.service !== 'running') {
		target.append(emptyState(data.service === 'stopped' ? 'The DHCPv6 server is stopped.' : 'The DHCPv6 lease list is unavailable.'));
		return;
	}
	if (!data.leases.length) {
		target.append(emptyState(translated('No leases match the filter.')));
		return;
	}
	target.append(table(['IPv6 address', 'Type', 'Interface', 'DUID', 'Hostname', 'Expires', 'State', 'Actions'], data.leases.map(row => {
		const actions = rowActions();
		if (remove && row.state === 'active') actions.append(deleteForm(row, remove, api, signal, ctx.reload));
		const host = el('div');
		host.append(row.hostname || '');
		if (row.reserved) host.append(' ', badge('Static', 'info'));
		return [row.address, row.type === 'pd' ? 'Prefix' : 'Lease', row.interface ?? '', row.duid ?? '', host, time(row.expires),
			badge(states[row.state] ?? row.state, tones[row.state] ?? 'neutral'), actions];
	}), {sortable: [0, 4]}));
	target.append(pager(data.page, data.pages, page => go({page})));
}
