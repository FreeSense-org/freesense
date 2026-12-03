/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > IPsec > Overview (pinned status_ipsec.php): one row per IKE SA and per configured phase 1 that is down, child SAs and
// phase 2 entries that are down as nested rows, Connect/Disconnect per IKE SA and child SA, a state filter and search kept in the
// URL, and an HTTP snapshot refreshed every 10 seconds (the shared live status table over WebSocket is requested from bootstrap).
// Also exports the dashboard IPsec widget renderer.
import {registerForm} from '../shared/commands.js';
import {table} from '../shared/page-parts.js';
import {asIconButton, badge, banner, countLabel, el, emptyState, errorOutput, iconLink, labeled, rowActions, statTile, toolbar, toolbarFill} from '../shared/ui.js';
import {message} from '../shared/language.js';

export const endpoint = '/api/v1/status/ipsec';
const REFRESH_MS = 10000;
const tones = {connected: 'pass', connecting: 'warn', other: 'warn', down: 'block', waiting: 'neutral'};
const labels = {connected: 'Connected', connecting: 'Connecting', other: 'Other', down: 'Disconnected', waiting: 'Waiting'};

export function duration(seconds) {
	const s = Math.max(0, Number(seconds) || 0);
	const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
	return (d ? d + 'd ' : '') + String(h).padStart(2, '0') + ':' + String(m).padStart(2, '0') + ':' + String(Math.floor(s % 60)).padStart(2, '0');
}

export function bytes(value) {
	const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
	let n = Number(value) || 0, i = 0;
	while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
	return (i ? n.toFixed(1) : String(n)) + ' ' + units[i];
}

function controlForm(descriptor, values, label, iconName, kind, confirmation, api, signal, done) {
	const form = el('form');
	const submit = el('button', label);
	submit.type = 'submit';
	submit.setAttribute('aria-label', label);
	asIconButton(submit, iconName, kind);
	form.append(submit, errorOutput());
	registerForm(form, {descriptor, signal, computed: Object.fromEntries(Object.entries(values).map(([k, v]) => [k, () => v])),
		confirmation: confirmation ? () => confirmation : undefined,
		async execute(body) {
			const receipt = await api.request(descriptor.path, {method: descriptor.method, command: 'controlIpsec', body, signal});
			if (!signal.aborted) done(receipt.message);
		}});
	return form;
}

function endpointCell(side) {
	const cell = el('div');
	cell.append(side.id ?? '');
	if (side.user) cell.append(el('br'), side.user);
	cell.append(el('br'), el('small', side.host + (side.nat ? ' · NAT-T' : '')));
	if (side.spi) cell.append(el('br'), el('small', message('SPI {spi}', {spi: side.spi})));
	if (side.vips?.length) cell.append(el('br'), el('small', message('Virtual IP: {list}', {list: side.vips.join(', ')})));
	return cell;
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const registry = await api.request('/api/v1/forms', {signal});
	const control = registry.operations?.controlIpsec;
	const params = new URLSearchParams(location.search);
	const bar = toolbar();
	const search = labeled(bar, message('Search tunnels'), el('input'));
	search.type = 'search';
	search.value = params.get('q') ?? '';
	const filter = el('select');
	filter.setAttribute('aria-label', message('State'));
	for (const [key, label] of Object.entries({all: 'All states', connected: 'Connected', down: 'Disconnected', waiting: 'Waiting'})) filter.add(new Option(message(label), key));
	filter.value = Object.hasOwn(labels, params.get('state') ?? '') ? params.get('state') : 'all';
	const count = countLabel('tunnel');
	bar.append(filter, toolbarFill(), count);
	const notice = el('div');
	const results = el('section');
	target.append(notice, bar, results);
	const expanded = new Set();
	let data = null;
	const refresh = async text => {
		try {
			data = await api.request(endpoint, {signal});
		} catch (error) {
			if (signal.aborted) return;
			notice.replaceChildren(banner(error.message ?? message('The IPsec status could not be read.'), null, 'error'));
			return;
		}
		if (signal.aborted) return;
		notice.replaceChildren();
		if (!data.installed) notice.append(banner(message('The strongSwan package is not installed.'), null, 'warning'));
		else if (data.enabled && !data.running) notice.append(banner(message('The IPsec daemon is not running. Apply the IPsec settings to start it.'), null, 'warning'));
		if (text) notice.append(banner(text, null, 'info'));
		display();
	};
	const done = text => { void refresh(text); };
	const display = () => {
		const term = search.value.toLowerCase().trim();
		const keep = new URLSearchParams(location.search);
		if (term) keep.set('q', term); else keep.delete('q');
		if (filter.value !== 'all') keep.set('state', filter.value); else keep.delete('state');
		history.replaceState(history.state, '', location.pathname + (keep.size ? '?' + keep : ''));
		const body = [];
		let shown = 0;
		for (const row of data.rows) {
			const status = row.status === 'other' ? 'connecting' : row.status;
			if (filter.value !== 'all' && status !== filter.value) continue;
			const text = [row.descr, row.conid, row.local.id, row.local.host, row.remote.id, row.remote.host, row.remote.user ?? ''].join(' ').toLowerCase();
			if (term && !text.includes(term)) continue;
			shown++;
			const key = row.conid + '#' + (row.uniqueid ?? '');
			const name = el('div');
			name.append(el('strong', row.descr || row.conid), el('br'), el('small', row.conid + (row.uniqueid ? ' #' + row.uniqueid : '')));
			const nested = row.children.length + row.down.length;
			if (nested) {
				const toggle = el('button', message('{count} child SAs', {count: row.children.length}) + (row.down.length ? ', ' + message('{count} down', {count: row.down.length}) : ''));
				toggle.type = 'button';
				toggle.className = 'btn btn-link btn-sm';
				toggle.setAttribute('aria-expanded', String(expanded.has(key)));
				toggle.addEventListener('click', () => { if (expanded.has(key)) expanded.delete(key); else expanded.add(key); display(); });
				name.append(el('br'), toggle);
			}
			const actions = rowActions();
			if (row.ikeid) actions.append(iconLink('edit', message('Edit phase 1 of {name}', {name: row.descr || row.conid}), '/vpn/ipsec/phase1/edit/' + row.ikeid));
			if (control) {
				if (row.kind === 'config') {
					if (!row.mobile) {
						actions.append(controlForm(control, {action: 'connect', type: 'ike', conid: row.conid}, message('Connect phase 1 only'), 'connect', 'secondary', null, api, signal, done));
						actions.append(controlForm(control, {action: 'connect', type: 'all', conid: row.conid}, message('Connect phase 1 and 2'), 'play', 'secondary', null, api, signal, done));
					}
				} else {
					if (row.status !== 'connected' && row.status !== 'connecting' || (!row.children.length && row.status === 'connected')) {
						actions.append(controlForm(control, {action: 'connect', type: 'all', conid: row.conid}, message('Connect child SAs'), 'play', 'secondary', null, api, signal, done));
					}
					actions.append(controlForm(control, {action: 'disconnect', type: 'ike', conid: row.conid, uniqueid: row.uniqueid}, message('Disconnect'), 'disconnect', 'danger',
						message('Disconnect “{name}”? The tunnel and all of its child SAs go down until they are connected again.', {name: row.descr || row.conid}), api, signal, done));
				}
			}
			const timers = row.kind === 'sa'
				? (row.version === '2' ? message('Rekey: {t}', {t: row.rekey ? duration(row.rekey) : message('Disabled')}) + ' · ' : '')
					+ message('Reauth: {t}', {t: row.reauth ? duration(row.reauth) : message('Disabled')}) + (
						row.status === 'connected' ? ' · ' + message('Up {t}', {t: duration(row.established)}) : '')
				: '';
			body.push([badge(message(labels[row.status] ?? row.status), tones[row.status] ?? 'neutral'), name, endpointCell(row.local), endpointCell(row.remote),
				(row.version ? 'IKEv' + String(row.version).replace(/^IKEv/, '') : '') + (row.role ? ' · ' + message(row.role) : ''), timers, (row.algorithms ?? []).join(', '), actions]);
			if (!expanded.has(key)) continue;
			for (const child of row.children) {
				const label = el('div');
				label.style.paddingInlineStart = '1.5rem';
				label.append('↳ ', child.descr || child.name, el('br'), el('small', child.name + ' #' + child.uniqueid));
				const childActions = rowActions();
				if (child.uniqid && child.descr !== 'Multiple') childActions.append(
					iconLink('edit', message('Edit phase 2 of {name}', {name: child.descr || child.name}), '/vpn/ipsec/phase2/edit/' + child.uniqid));
				if (control) childActions.append(controlForm(control, {action: 'disconnect', type: 'child', conid: child.name,
					uniqueid: child.uniqueid}, message('Disconnect child SA'), 'disconnect', 'danger',
					message('Disconnect child SA “{name}”? Traffic for these networks stops until it is connected again.', {name: child.descr || child.name}), api, signal, done));
				body.push([badge(child.state === 'INSTALLED' ? message('Installed') : child.state, child.state === 'INSTALLED' ? 'pass' : 'warn'), label,
					child.local.join(', '), child.remote.join(', '),
					message('SPI in {a} / out {b}', {a: child.spiIn, b: child.spiOut}),
					message('Rekey {a} · Life {b} · Install {c}', {a: duration(child.rekey), b: duration(child.life), c: duration(child.install)}),
					child.algorithms.join(', ') + ' · ↓ ' + bytes(child.bytesIn) + ' (' + child.packetsIn + ') ↑ ' + bytes(child.bytesOut) + ' (' + child.packetsOut + ')', childActions]);
			}
			for (const down of row.down) {
				const label = el('div');
				label.style.paddingInlineStart = '1.5rem';
				label.append('↳ ', down.descr || down.conid, el('br'), el('small', down.conid));
				const downActions = rowActions();
				if (down.uniqid) downActions.append(iconLink('edit', message('Edit phase 2 of {name}', {name: down.descr || down.conid}), '/vpn/ipsec/phase2/edit/' + down.uniqid));
				if (control) downActions.append(controlForm(control, {action: 'connect', type: 'child', conid: down.conid},
					message('Connect child SA'), 'connect', 'secondary', null, api, signal, done));
				body.push([badge(message('Disconnected'), 'block'), label, down.local, down.remote, '', '', '', downActions]);
			}
		}
		results.replaceChildren(body.length ? table(['Status', 'Tunnel', 'Local', 'Remote', 'Role', 'Timers', 'Algorithms', 'Actions'], body)
			: emptyState(data.rows.length ? message('No matching tunnels.') : message('No IPsec tunnels are configured.')));
		count.update(shown);
	};
	search.addEventListener('input', () => data && display(), {signal});
	filter.addEventListener('change', () => data && display(), {signal});
	await refresh();
	const timer = setInterval(() => { if (!document.hidden) void refresh(); }, REFRESH_MS);
	signal.addEventListener('abort', () => clearInterval(timer));
}

/** Dashboard IPsec widget (pinned ipsec.widget.php): totals and the tunnel list. */
export function ipsecWidget(data) {
	const box = el('div');
	const s = data.summary ?? {};
	const tiles = el('div');
	tiles.dataset.widgetTiles = '';
	tiles.append(statTile(message('Active tunnels'), String(s.up ?? 0), {icon: 'connect', tone: s.up ? 'pass' : 'neutral'}),
		statTile(message('Inactive tunnels'), String((s.down ?? 0) + (s.connecting ?? 0)), {icon: 'disconnect', tone: s.down ? 'warn' : 'neutral'}),
		statTile(message('Child SAs'), String(s.children ?? 0), {icon: 'phase2'}));
	box.append(tiles);
	const rows = (data.rows ?? []).filter(row => !row.mobile || row.kind === 'sa').slice(0, 12).map(row => [row.descr || row.conid,
		row.remote?.host ?? '', badge(message(labels[row.status] ?? row.status), tones[row.status] ?? 'neutral')]);
	box.append(rows.length ? table(['Tunnel', 'Remote', 'Status'], rows) : emptyState(message('No IPsec tunnels are configured.')));
	return box;
}
