/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > UPnP IGD & PCP (pinned status_upnp.php): counts, the live port maps with search, a protocol filter and paging (kept in
// the URL) and "Delete all port maps" (the page header refreshes). Source address and port share one column to stay within seven.
import {registerForm} from '../shared/commands.js';
import {message} from '../shared/language.js';
import {icon} from '../shared/icons.js';
import {table} from '../shared/page-parts.js';
import {actionLink, banner, countLabel, el, emptyState, errorOutput, pager, statTile, style, toolbar, toolbarFill} from '../shared/ui.js';

const endpoint = '/api/v1/status/upnp';
const perPage = 50;

function deleteAll(descriptor, api, signal, done) {
	const form = el('form');
	const submit = el('button', message('Delete all port maps'));
	submit.type = 'submit';
	style(submit, 'button.danger', 'button.small');
	form.append(submit, errorOutput());
	registerForm(form, {descriptor, signal, computed: {},
		confirmation: () => message('Delete all UPnP and PCP port maps? The service restarts. Clients add their port maps again when they need them.'),
		async execute(body) {
			const receipt = await api.request(descriptor.path, {method: descriptor.method, command: 'deleteUpnpMappings', body, signal});
			if (!signal.aborted) await done(receipt.message);
		}});
	return form;
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [data, registry] = await Promise.all([api.request(endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	if (!data.enabled) {
		const configure = ctx.permissions?.upnp === false ? undefined : actionLink(message('Configure UPnP'), '/services/upnp', 'settings');
		if (configure) configure.dataset.page = '';
		target.append(emptyState(message('UPnP IGD and PCP is turned off, so no port maps are active.'), undefined, configure));
		return;
	}
	if (!data.running) target.append(banner(message('The UPnP service is not running.'), undefined, 'warn'));
	if (data.error) target.append(banner(message(data.error), undefined, 'error'));

	const tiles = el('div');
	tiles.className = 'fs-kpis';
	tiles.append(statTile(message('Port maps'), String(data.maps.length), {icon: icon('network'), tone: 'info'}),
		statTile(message('Clients'), String(new Set(data.maps.map(map => map.internal_address)).size), {icon: icon('users'), tone: 'neutral'}));

	const query = new URLSearchParams(location.search);
	const search = el('input');
	search.type = 'search'; search.maxLength = 64; search.value = query.get('q') ?? '';
	search.setAttribute('aria-label', message('Search port maps'));
	search.placeholder = message('Search…');
	const protocol = el('select');
	protocol.setAttribute('aria-label', message('Protocol'));
	protocol.add(new Option(message('All protocols'), 'all'));
	protocol.add(new Option('TCP', 'tcp'));
	protocol.add(new Option('UDP', 'udp'));
	protocol.value = ['tcp', 'udp'].includes(query.get('proto')) ? query.get('proto') : 'all';
	const count = countLabel(message('port map'), message('port maps'));
	const bar = toolbar(search, protocol, toolbarFill(), count);
	if (registry.operations?.deleteUpnpMappings) {
		bar.append(deleteAll(registry.operations.deleteUpnpMappings, api, signal, text => ctx.reload(message(text))));
	}
	const results = el('div');
	let page = 1;
	const draw = () => {
		const term = search.value.trim().toLowerCase();
		const rows = data.maps.filter(map => (protocol.value === 'all' || map.protocol.toLowerCase() === protocol.value)
			&& (!term || [map.interface, map.external_port, map.internal_address, map.internal_port, map.source_address, map.description]
				.some(value => String(value).toLowerCase().includes(term))));
		const last = Math.max(1, Math.ceil(rows.length / perPage));
		page = Math.min(page, last);
		count.update(rows.length);
		results.replaceChildren(table(['External interface', 'External port', 'Internal IP', 'Internal port', 'Protocol', 'Source', 'Description'].map(name => message(name)),
			rows.slice((page - 1) * perPage, page * perPage).map(map => [map.interface, map.external_port, map.internal_address, map.internal_port, map.protocol,
				map.source_address + ':' + (map.source_port || message('any')), map.description || '–']),
			{sortable: true, empty: message(data.maps.length ? 'No port maps match the filter.' : 'No active port maps.')}),
			pager(page, last, next => { page = next; draw(); }));
		const params = new URLSearchParams(location.search);
		search.value ? params.set('q', search.value) : params.delete('q');
		protocol.value !== 'all' ? params.set('proto', protocol.value) : params.delete('proto');
		const next = location.pathname + (params.size ? '?' + params : '');
		if (next !== location.pathname + location.search) history.replaceState(history.state, '', next);
	};
	search.addEventListener('input', () => { page = 1; draw(); }, {signal});
	protocol.addEventListener('change', () => { page = 1; draw(); }, {signal});
	target.append(tiles, bar, results);
	draw();
}
