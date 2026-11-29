/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > REST API (pinned status_restapi.php): tiles, requests per hour of the last 24 hours, the busiest keys and clients, the
// listeners, and the request log with search, filters, Live, Show older, Download and Clear log.
import {registerForm} from '../shared/commands.js';
import {message} from '../shared/language.js';
import {icon} from '../shared/icons.js';
import {table} from '../shared/page-parts.js';
import {actionLink, badge, banner, button, card, countLabel, el, errorOutput, hint, pageActions, statTile, toolbar, toolbarFill} from '../shared/ui.js';

const endpoint = '/api/v1/status/rest-api';
const stateTones = {running: 'pass', no_address: 'warn', no_certificate: 'block', error: 'block', stopped: 'block', webui_off: 'warn'};
const levels = {off: 'Logging is off', failures: 'Logging failed requests', changes: 'Logging changes and failed requests', all: 'Logging every request'};
const methodTones = {GET: 'info', POST: 'pass', PUT: 'warn', PATCH: 'warn', DELETE: 'block'};
const filterChoices = {
	status: ['Status', {'': 'Any status', ok: 'Successful', failed: 'Failed', '4xx': '4xx', '5xx': '5xx', '401': '401 Unauthorized', '403': '403 Forbidden', '429': '429 Rate limited'}],
	method: ['Method', {'': 'Any method', get: 'GET', post: 'POST', put: 'PUT', patch: 'PATCH', delete: 'DELETE'}],
	kind: ['Reads or changes', {'': 'Reads and changes', read: 'Reads', write: 'Changes'}],
	range: ['Time range', {'1h': 'Last hour', '24h': 'Last 24 hours', '7d': 'Last 7 days', all: 'Everything kept'}],
};
const columns = ['Time', 'Status', 'Request', 'Key / user', 'Client', 'Via', 'Time taken'];
const bytes = size => size >= 1048576 ? (size / 1048576).toFixed(1) + ' MiB' : size >= 1024 ? (size / 1024).toFixed(1) + ' KiB' : size + ' B';
const pad = number => String(number).padStart(2, '0');

// Firewall local time, like the rest of the WebUI.
function when(time, offset, short = false) {
	const date = new Date((time + offset) * 1000);
	const clock = pad(date.getUTCHours()) + ':' + pad(date.getUTCMinutes());
	return short ? clock : date.getUTCFullYear() + '-' + pad(date.getUTCMonth() + 1) + '-' + pad(date.getUTCDate()) + ' ' + clock + ':' + pad(date.getUTCSeconds());
}

const stack = (first, ...lines) => {
	const box = el('div');
	box.append(first);
	for (const line of lines) if (line) box.append(hint(line));
	return box;
};

function tiles(data) {
	const {total, failed, clients, averageMs} = data.summary;
	const box = el('div');
	box.className = 'fs-kpis';
	box.dataset.restApiTiles = '';
	const tile = (label, value, detail, glyph, tone = 'neutral') => {
		const item = statTile(label, value, {icon: icon(glyph), tone});
		const line = el('span', detail);
		line.className = 'd-block text-break';
		item.lastElementChild.append(line);
		return item;
	};
	const running = data.listeners.filter(item => item.enable && item.state === 'running').length;
	box.append(
		tile(message('Requests (24 h)'), String(total), message(levels[data.level] ?? ''), 'api', 'info'),
		tile(message('Failed (24 h)'), String(failed), total ? message('{percent}% of requests', {percent: Math.round(1000 * failed / total) / 10}) : message('No requests'),
			'warning', failed ? 'warn' : 'neutral'),
		tile(message('Clients (24 h)'), String(clients), message('Distinct addresses'), 'users'),
		tile(message('Avg. response'), averageMs + ' ms', message('Server time per request'), 'time'),
		tile(message('Listeners'), data.listeners.length ? message('{running} of {total}', {running, total: data.listeners.length}) : message('None'),
			message(data.guiapi ? 'Running, plus the WebGUI port' : 'Running (not on the WebGUI port)'), 'listeners'));
	return box;
}

// Stacked bars (successful, failed) per hour. Colours go through the CSSOM: the content security policy allows no style attributes.
function chart(data) {
	const svg = (name, attributes = {}) => {
		const node = document.createElementNS('http://www.w3.org/2000/svg', name);
		for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, String(value));
		return node;
	};
	const {buckets, total, failed} = data.summary;
	const highest = Math.max(4, ...buckets.map(item => item.ok + item.failed));
	const width = 720, height = 200, left = 40, bottom = 22, top = 8, slot = (width - left) / buckets.length;
	const y = value => height - bottom - (height - bottom - top) * value / highest;
	const root = svg('svg', {viewBox: '0 0 ' + width + ' ' + height, width: '100%', role: 'img', 'data-rest-api-chart': '',
		'aria-label': message('{total} requests in the last 24 hours, {failed} failed. The request log below lists them.', {total, failed})});
	const text = (x, line, value, anchor) => {
		const node = svg('text', {x, y: line, 'text-anchor': anchor, 'font-size': 11});
		node.style.fill = 'var(--muted)';
		node.textContent = value;
		return node;
	};
	for (const tick of [0, Math.round(highest / 2), highest]) {
		const line = svg('line', {x1: left, x2: width, y1: y(tick), y2: y(tick)});
		line.style.stroke = 'var(--line)';
		root.append(line, text(left - 6, y(tick) + 4, tick, 'end'));
	}
	buckets.forEach((item, index) => {
		const x = left + index * slot + slot * 0.2, wide = slot * 0.6;
		const group = svg('g');
		const title = svg('title');
		title.textContent = message('{time}: {total} requests, {failed} failed', {time: when(item.t, data.offset, true), total: item.ok + item.failed, failed: item.failed});
		group.append(title, svg('rect', {x: left + index * slot, y: top, width: slot, height: height - bottom - top, 'fill-opacity': 0}));
		for (const [from, amount, colour] of [[0, item.ok, 'var(--fs-series-1)'], [item.ok, item.failed, 'var(--fs-block)']]) {
			if (!amount) continue;
			const bar = svg('rect', {x, y: y(from + amount), width: wide, height: y(from) - y(from + amount), rx: 2});
			bar.style.fill = colour;
			group.append(bar);
		}
		root.append(group);
		if (index % 4 === 0) root.append(text(x + wide / 2, height - 6, when(item.t, data.offset, true), 'middle'));
	});
	return root;
}

function activity(data) {
	const row = el('div');
	row.className = 'row g-5 mb-5';
	const column = (classes, panel) => {
		const box = el('div');
		box.className = classes;
		box.append(panel);
		row.append(box);
	};
	const hours = card(message('Requests per hour, last 24 hours'), {icon: icon('gauge')});
	const legend = el('div');
	legend.className = 'd-flex flex-wrap gap-3';
	legend.append(badge(message('Successful'), 'info'), badge(message('Failed'), 'block'));
	hours.append(chart(data), legend);
	column('col-12 lg:col-8', hours);
	const tops = card(message('Last 24 hours'), {icon: icon('users')});
	for (const [title, items, label] of [['Busiest keys', data.summary.topKeys, item => 'fsk_' + item.id + ' · ' + item.user],
		['Busiest clients', data.summary.topClients, item => item.address], ['Most failures', data.summary.topFailing, item => item.address]]) {
		const heading = el('h3', message(title));
		heading.className = 'fs-md fw-semibold';
		tops.append(heading);
		if (!items.length) { tops.append(hint(message('None'))); continue; }
		const list = el('ul');
		list.className = 'list-unstyled';
		for (const item of items) {
			const line = el('li');
			line.className = 'd-flex justify-content-between gap-3';
			const name = el('span', label(item));
			name.className = 'text-truncate';
			line.append(name, el('span', String(item.count)));
			list.append(line);
		}
		tops.append(list);
	}
	column('col-12 lg:col-4', tops);
	return row;
}

function listeners(data) {
	const panel = card(message('Listeners'), {icon: icon('listeners')});
	if (data.manage) panel.tools.append(actionLink(message('Manage'), '/system/rest-api/listeners', 'settings'));
	panel.append(table([message('State'), message('Listener'), message('Listens on'), message('Access')], data.listeners.map(item => [
		stack(badge(message(data.states[item.state] ?? 'Not started'), stateTones[item.state] ?? 'neutral'), item.error),
		item.name, item.listening.join(', ') || '—', badge(message(item.readonly ? 'Read-only' : 'Read/write'), item.readonly ? 'neutral' : 'warn')])));
	return panel;
}

// One request: method and path; the error code, kind and user agent open below it.
function request(entry) {
	const box = el('details');
	const summary = el('summary');
	summary.append(badge(entry.m, methodTones[entry.m] ?? 'neutral'), ' ', el('code', entry.p));
	const list = el('dl');
	for (const [label, value] of [['Error code', entry.c || '—'], ['Kind', message(entry.w ? 'change' : 'read')], ['User agent', entry.ua || '—']]) {
		list.append(el('dt', message(label)), el('dd', value));
	}
	box.append(summary, list);
	return box;
}

function log(ctx, first) {
	const {api, signal} = ctx;
	const filters = new URLSearchParams(location.search);
	let data = first, limit = first.step, generation = 0, timer, live;
	const panel = card(message('Request log'), {icon: icon('logs')});
	panel.dataset.restApiLog = '';
	const search = el('input');
	search.type = 'search'; search.maxLength = 200; search.value = filters.get('q') ?? '';
	search.placeholder = message('Search path, key, user, address or error…');
	search.setAttribute('aria-label', message('Search the log'));
	const select = (name, label, options) => {
		const control = el('select');
		control.setAttribute('aria-label', message(label));
		for (const [value, text] of Object.entries(options)) control.add(new Option(message(text), value));
		control.value = filters.get(name) ?? (name === 'range' ? '24h' : '');
		return control;
	};
	const controls = {q: search};
	for (const [name, [label, options]] of Object.entries(filterChoices)) controls[name] = select(name, label, options);
	controls.listener = select('listener', 'Received on', {'': 'Any port', ...first.names});
	const count = countLabel(message('entry'), message('entries'));
	const liveButton = button(message('Live'), () => {
		const on = liveButton.getAttribute('aria-pressed') !== 'true';
		liveButton.setAttribute('aria-pressed', String(on));
		liveButton.classList.toggle('active', on);
		clearInterval(live);
		if (on) live = setInterval(load, 10000);
	});
	liveButton.setAttribute('aria-pressed', 'false');
	liveButton.title = message('Refresh the log every 10 seconds');
	const holder = el('div'), shown = hint(''), more = button(message('Show older'), () => { limit += data.step; load(); });
	function query() {
		const params = new URLSearchParams();
		for (const [name, control] of Object.entries(controls)) if (control.value !== '' && !(name === 'range' && control.value === '24h')) params.set(name, control.value);
		return params;
	}
	function draw() {
		count.update(data.total);
		holder.replaceChildren(table(columns.map(name => message(name)), data.entries.map(entry => [
			when(entry.t, data.offset), badge(String(entry.s), entry.s >= 500 ? 'block' : entry.s >= 400 ? 'warn' : 'pass'), request(entry),
			entry.k ? stack(el('code', 'fsk_' + entry.k), entry.u) : '—', entry.ip, data.names[entry.l || 'gui'] ?? entry.l, entry.ms + ' ms']),
		{empty: message('No request matches the filters.')}));
		shown.textContent = message('Showing {shown} of {total}', {shown: data.entries.length, total: data.total}) + ' · '
			+ message('{size} · kept {days} days, up to {megabytes} MB', {size: bytes(data.bytes), days: data.days, megabytes: data.megabytes});
		more.hidden = data.entries.length >= data.total;
	}
	async function load() {
		const now = ++generation;
		const params = query();
		history.replaceState(history.state, '', location.pathname + (params.size ? '?' + params : ''));
		params.set('limit', String(limit));
		try {
			const next = await api.request(endpoint, {query: params, signal});
			if (signal.aborted || now !== generation) return;
			data = next;
			draw();
		} catch (error) {
			if (!signal.aborted && now === generation) shown.textContent = error.message;
		}
	}
	search.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => { limit = data.step; load(); }, 250); });
	for (const control of Object.values(controls).slice(1)) control.addEventListener('change', () => { clearTimeout(timer); limit = data.step; load(); });
	signal.addEventListener('abort', () => { clearInterval(live); clearTimeout(timer); }, {once: true});
	panel.append(toolbar(search, controls.status, controls.method, controls.kind, controls.listener, controls.range, toolbarFill(), count, liveButton),
		holder, toolbar(shown, toolbarFill(), more));
	draw();
	// The matching entries as a download (JSON lines, newest first).
	const download = button(message('Download'), async () => {
		const params = query();
		params.set('limit', '10000');
		const all = await api.request(endpoint, {query: params, signal});
		const link = el('a');
		link.href = URL.createObjectURL(new Blob(all.entries.map(entry => JSON.stringify(entry) + '\n'), {type: 'application/x-ndjson'}));
		link.download = 'restapi-log.jsonl';
		link.click();
		URL.revokeObjectURL(link.href);
	});
	download.title = message('Download the matching entries (JSON lines)');
	return {panel, download};
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const query = new URLSearchParams(location.search);
	const [data, registry] = await Promise.all([api.request(endpoint, {query, signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const settings = () => {
		if (!data.manage) return undefined;
		const link = el('a', message('Settings'));
		link.href = '/system/rest-api/settings';
		link.dataset.page = '';
		return link;
	};
	if (!data.enabled) target.append(banner(message('The REST API is disabled.'), settings(), 'warn'));
	if (data.level === 'off') target.append(banner(message('Request logging is off, so only entries written earlier are shown.'), settings()));
	const entries = log(ctx, data);
	const actions = [entries.download];
	const clear = registry.operations.clearRestApiLog;
	if (clear) {
		const form = el('form'), submit = el('button', message('Clear log'));
		submit.type = 'submit';
		submit.className = 'btn-outline theme-danger btn-sm';
		form.append(submit, errorOutput());
		registerForm(form, {descriptor: clear, signal, computed: {confirmation: () => 'clear'},
			confirmation: () => message('Clear the REST API request log? Every entry is removed. Failed authentications stay in the authentication log.'),
			async execute(body) {
				const receipt = await api.request(clear.path, {method: clear.method, command: 'clearRestApiLog', body, signal});
				if (!signal.aborted) await ctx.reload(receipt.message);
			}});
		actions.push(form);
	}
	if (data.manage) actions.push(actionLink(message('Log settings'), '/system/rest-api/settings', 'settings'));
	pageActions(signal, ...actions);
	target.append(tiles(data), activity(data));
	if (data.listeners.length) target.append(listeners(data));
	target.append(entries.panel);
}
