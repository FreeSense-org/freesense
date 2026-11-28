/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > DNS Resolver (pinned status_unbound.php): the infrastructure cache in its two views (speed, stats) with tiles, search,
// a cached/expired filter and paging, all kept in the URL; plus the resolver's query counters (an addition, from stats_noreset).
import {message} from '../shared/language.js';
import {icon} from '../shared/icons.js';
import {facts, table} from '../shared/page-parts.js';
import {badge, banner, card, countLabel, el, emptyState, pager, pillTabs, statTile, tab, toolbar, toolbarFill} from '../shared/ui.js';

const endpoint = '/api/v1/status/dns-resolver';
const route = '/status/dns-resolver';
const pageSize = 50;
const views = {
	speed: ['Infrastructure speed', [['ttl', 'TTL'], ['ping', 'Ping'], ['var', 'Var'], ['rtt', 'RTT'], ['rto', 'RTO'], ['timeoutA', 'Timeout A'],
		['timeoutAAAA', 'Timeout AAAA'], ['timeoutOther', 'Timeout other']]],
	stats: ['Infrastructure stats', [['ednsKnown', 'eDNS lame known'], ['ednsVersion', 'eDNS version'], ['probeDelay', 'Probe delay'],
		['lameDnssec', 'Lame DNSSEC'], ['lameRec', 'Lame rec'], ['lameA', 'Lame A'], ['lameOther', 'Lame other']]],
};
const counterLabels = {queries: 'Queries', cacheHits: 'Cache hits', cacheMisses: 'Cache misses', prefetch: 'Prefetches', servedExpired: 'Served expired',
	recursionAverage: 'Average recursion time (s)', recursionMedian: 'Median recursion time (s)', secure: 'Secure answers', bogus: 'Bogus answers', uptime: 'Uptime (s)'};

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const data = await api.request(endpoint, {signal});
	if (signal.aborted) return;
	const query = new URLSearchParams(location.search);
	const view = Object.hasOwn(views, query.get('view') ?? '') ? query.get('view') : 'speed';
	const body = el('div');
	if (!data.running) body.append(banner(message('The DNS Resolver is disabled or stopped.'), undefined, 'warn'));
	const switcher = pillTabs(message('View'));
	for (const [key, [label]] of Object.entries(views)) {
		const link = tab(message(label), route + (key === 'speed' ? '' : '?view=' + key));
		link.dataset.page = '';
		if (key === view) link.setAttribute('aria-current', 'page');
		switcher.append(link);
	}
	const s = data.summary;
	const kpis = el('div');
	kpis.className = 'fs-kpis';
	kpis.append(statTile(message('Servers'), s.servers, {icon: icon('resolver'), tone: 'info'}), statTile(message('Zones'), s.zones, {icon: icon('network')}),
		statTile(message('Average RTT'), s.averageRtt === null ? '–' : s.averageRtt + ' ms', {icon: icon('gauge'), tone: 'info'}),
		statTile(message('Expired'), s.expired, {icon: icon('clock'), tone: s.expired ? 'warn' : 'neutral'}));
	body.append(switcher, kpis);

	const [title, columns] = views[view];
	const panel = card(message(title === 'Infrastructure speed' ? 'Infrastructure cache speed' : 'Infrastructure cache stats'), {icon: icon('resolver')});
	if (!data.entries.length) {
		panel.append(emptyState(message(data.running ? 'The infrastructure cache is empty.' : 'No data while the DNS Resolver is stopped.')));
	} else {
		const search = el('input');
		search.type = 'search'; search.maxLength = 255; search.value = query.get('q') ?? '';
		search.placeholder = message('Search servers, zones…'); search.setAttribute('aria-label', message('Search servers, zones…'));
		const state = el('select');
		state.setAttribute('aria-label', message('Entry state'));
		for (const [key, label] of [['all', 'All entries'], ['valid', 'Cached'], ['expired', 'Expired']]) state.add(new Option(message(label), key));
		state.value = ['valid', 'expired'].includes(query.get('state')) ? query.get('state') : 'all';
		const count = countLabel(message('server'), message('servers'));
		const holder = el('div');
		let page = Math.max(1, Number.parseInt(query.get('page') ?? '1', 10) || 1);
		const draw = () => {
			const text = search.value.trim().toLowerCase();
			const rows = data.entries.filter(entry => (state.value === 'all' || (state.value === 'expired') === entry.expired)
				&& (!text || entry.server.toLowerCase().includes(text) || entry.zone.toLowerCase().includes(text)));
			const last = Math.max(1, Math.ceil(rows.length / pageSize));
			page = Math.min(page, last);
			count.update(rows.length);
			holder.replaceChildren(table([message('Status'), message('Server'), message('Zone'), ...columns.map(([, label]) => message(label))],
				rows.slice((page - 1) * pageSize, page * pageSize).map(entry => [badge(message(entry.expired ? 'Expired' : 'Cached'), entry.expired ? 'neutral' : 'pass'),
					entry.server, entry.zone, ...columns.map(([key]) => entry[key] ?? '–')]),
				{sortable: true, numeric: columns.map((_, index) => index + 3), empty: message('No entries match the filter.')}),
			pager(page, last, next => { page = next; draw(); }));
			const params = new URLSearchParams(location.search);
			for (const [key, value, unset] of [['q', search.value, ''], ['state', state.value, 'all'], ['page', String(page), '1']]) {
				value !== unset ? params.set(key, value) : params.delete(key);
			}
			history.replaceState(null, '', location.pathname + (params.size ? '?' + params : ''));
		};
		search.addEventListener('input', () => { page = 1; draw(); }, {signal});
		state.addEventListener('change', () => { page = 1; draw(); }, {signal});
		panel.append(toolbar(search, state, toolbarFill(), count), holder);
		draw();
		const note = el('p', message('TTL is in seconds, all other times in milliseconds. RTO is the retransmit timeout the resolver uses for the server.'));
		note.dataset.panelDescription = '';
		panel.append(note);
	}
	body.append(panel);
	if (data.counters) {
		const stats = card(message('Query statistics'), {icon: icon('gauge')});
		stats.append(facts(Object.entries(counterLabels).filter(([key]) => data.counters[key] !== undefined).map(([key, label]) => [message(label), data.counters[key]])));
		body.append(stats);
	}
	target.replaceChildren(body);
}
