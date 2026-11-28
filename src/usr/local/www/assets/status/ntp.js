/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > NTP (pinned status_ntpd.php): summary tiles, the peer table with search and a state filter (kept in the URL), and the
// GPS fix when a serial GPS is configured. Refreshes every 10 seconds while the page is open (1.2 polled the same way).
import {message} from '../shared/language.js';
import {icon} from '../shared/icons.js';
import {facts, table} from '../shared/page-parts.js';
import {badge, banner, card, countLabel, el, emptyState, statTile, toolbar, toolbarFill} from '../shared/ui.js';

const endpoint = '/api/v1/status/ntp';
const tones = {online: 'pass', info: 'info', idle: 'neutral', pending: 'neutral', warn: 'warn', error: 'block', unknown: 'neutral'};
const filters = {all: 'All peers', active: 'Active Peer', pps: 'PPS Peer', candidate: 'Candidate', selected: 'Selected', excess: 'Excess Peer',
	pool: 'Pool', pending: 'Unreach/Pending', outlier: 'Outlier', falseticker: 'False Ticker'};
const columns = ['Status', 'Server', 'Ref ID', 'Stratum', 'Type', 'When', 'Poll', 'Reach', 'Delay', 'Offset', 'Jitter'];

function tiles(summary) {
	const box = el('div');
	box.className = 'fs-kpis';
	box.append(statTile(message(summary.synced ? 'Synced' : 'Not synced'), summary.server ?? '–', {
		icon: icon(summary.synced ? 'check' : 'warning'), tone: summary.synced ? 'pass' : 'warn'}),
		statTile(message('Stratum of this server'), summary.stratum ?? '–', {icon: icon('gauge'), tone: 'info'}),
		statTile(message('Reachable of configured peers'), summary.reachable + ' / ' + summary.configured, {icon: icon('network'), tone: 'neutral'}));
	return box;
}

function peersCard(data, query, signal) {
	const panel = card(message('Peers'), {icon: icon('time')});
	if (!data.enabled) { panel.append(emptyState(message('NTP Server is disabled'))); return panel; }
	if (!data.queryAllowed) { panel.append(emptyState(message('Statistics unavailable because ntpq queries are disabled in the NTP service settings.'))); return panel; }
	if (!data.installed) { panel.append(emptyState(message('The NTP daemon is not installed on this system.'))); return panel; }
	if (!data.peers.length) { panel.append(emptyState(message('No peers found, is the ntp service running?'))); return panel; }
	const search = el('input');
	search.type = 'search'; search.maxLength = 64; search.value = query.get('q') ?? '';
	search.setAttribute('aria-label', message('Search peers'));
	search.placeholder = message('Search peers…');
	const state = el('select');
	state.setAttribute('aria-label', message('Peer state'));
	for (const [key, label] of Object.entries(filters)) state.add(new Option(message(label), key));
	state.value = Object.hasOwn(filters, query.get('state') ?? '') ? query.get('state') : 'all';
	const count = countLabel(message('peer'), message('peers'));
	const holder = el('div');
	const draw = () => {
		const text = search.value.trim().toLowerCase();
		const rows = data.peers.filter(peer => (state.value === 'all' || peer.state === state.value)
			&& (!text || [peer.server, peer.refid, peer.status].some(value => String(value).toLowerCase().includes(text))));
		count.update(rows.length);
		holder.replaceChildren(table(columns.map(name => message(name)),
			rows.map(peer => [badge(message(peer.status === 'Pool Placeholder' ? 'Pool' : peer.status), tones[peer.tone] ?? 'neutral'),
			peer.server, peer.refid, peer.stratum, peer.type, peer.when, peer.poll, peer.reach, peer.delay, peer.offset, peer.jitter]),
		{sortable: true, numeric: [3, 5, 6, 8, 9, 10], empty: message('No peers match the filter.')}));
		const params = new URLSearchParams(location.search);
		search.value ? params.set('q', search.value) : params.delete('q');
		state.value !== 'all' ? params.set('state', state.value) : params.delete('state');
		const next = location.pathname + (params.size ? '?' + params : '');
		if (next !== location.pathname + location.search) history.replaceState(null, '', next);
	};
	search.addEventListener('input', draw, {signal});
	state.addEventListener('change', draw, {signal});
	panel.append(toolbar(search, state, toolbarFill(), count), holder);
	draw();
	const note = el('p', message('Delay, offset and jitter are in milliseconds; when and poll in seconds; reach is the octal register of the last eight polls.'));
	note.dataset.panelDescription = '';
	panel.append(note);
	return panel;
}

function gpsCard(gps) {
	const panel = card(message('GPS Information'), {icon: icon('time')});
	if (!gps || gps.latitude === null || gps.longitude === null) { panel.append(emptyState(message('No GPS position has been received yet.'))); return panel; }
	const rows = [[message('Fix'), message(gps.ok ? 'Valid' : 'No fix')],
		[message('Latitude'), gps.latitude.toFixed(5)], [message('Longitude'), gps.longitude.toFixed(5)]];
	if (gps.altitude) rows.push([message('Altitude'), gps.altitude]);
	if (gps.satellites !== null) rows.push([message('Satellites in use'), String(gps.satellites)]);
	panel.append(facts(rows));
	const link = el('a', message('Map link (OpenStreetMap)'));
	link.href = 'https://www.openstreetmap.org/?mlat=' + encodeURIComponent(gps.latitude) + '&mlon=' + encodeURIComponent(gps.longitude) + '#map=14/'
		+ encodeURIComponent(gps.latitude) + '/' + encodeURIComponent(gps.longitude);
	link.target = '_blank'; link.rel = 'noopener noreferrer';
	panel.append(link);
	return panel;
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	let timer = null;
	const draw = async () => {
		const data = await api.request(endpoint, {signal});
		if (signal.aborted) return;
		const focused = document.activeElement?.closest?.('[data-card]') !== null && target.contains(document.activeElement);
		if (focused && timer !== null) return; // keep the operator's search box and focus; the next tick tries again
		const body = el('div');
		if (data.enabled && !data.summary.synced && data.peers.length) body.append(banner(message('The system clock is not synchronized to any peer yet.'), undefined, 'warn'));
		body.append(tiles(data.summary), peersCard(data, new URLSearchParams(location.search), signal));
		if (data.gps !== null) body.append(gpsCard(data.gps));
		target.replaceChildren(body);
	};
	await draw();
	timer = setInterval(() => { draw().catch(() => {}); }, 10000);
	signal.addEventListener('abort', () => clearInterval(timer));
}

// Dashboard widget "NTP Status" (1.2 widgets/ntp_status.widget.php): sync state, the synced peer, this server's stratum and the
// offset of the synced peer, from the Status > NTP snapshot.
export function ntpWidget(data, size) {
	const box = el('div');
	if (!data.enabled) { box.append(el('p', message('NTP Server is disabled'))); return box; }
	if (!data.installed) { box.append(el('p', message('The NTP daemon is not installed on this system.'))); return box; }
	const active = data.peers.find(peer => peer.state === 'active' || peer.state === 'pps');
	const rows = [[message('Sync source'), active ? active.server : message('Not synced')], [message('Stratum'), String(data.summary.stratum ?? '–')]];
	if (active && size !== 'sm') rows.push([message('Offset'), active.offset + ' ms'], [message('Peers'), data.summary.reachable + ' / ' + data.summary.configured]);
	box.append(badge(message(data.summary.synced ? 'Synced' : 'Not synced'), data.summary.synced ? 'pass' : 'warn'), facts(rows));
	const link = el('a', message('Status > NTP'));
	link.href = '/status/ntp';
	link.dataset.page = '';
	box.append(link);
	return box;
}
