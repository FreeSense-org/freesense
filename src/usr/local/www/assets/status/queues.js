/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > Queues (1.2 status_queues.php): every running ALTQ queue with its rates and counters, refreshed in place.
import {icon} from '../shared/icons.js';
import {message as t} from '../shared/language.js';
import {actionLink, el, emptyState, labeled, statTile, tableWrap, toolbar, toolbarFill} from '../shared/ui.js';

const ENDPOINT = '/api/v1/status/queues';
const SPEEDS = [['500', '0.5 s'], ['1000', '1 s'], ['2000', '2 s'], ['5000', '5 s']];

export function bits(bytesPerSecond) {
	const value = bytesPerSecond * 8;
	if (value < 1000000) return Math.round(value / 1000) + ' Kbit/s';
	if (value < 1000000000) return (value / 1000000).toFixed(2) + ' Mbit/s';
	return (value / 1000000000).toFixed(2) + ' Gbit/s';
}

function select(options, value) {
	const input = el('select');
	for (const [key, label] of options) input.add(new Option(label, key));
	input.value = value;
	return input;
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	let data = await api.request(ENDPOINT, {signal});
	if (signal.aborted) return;
	if (!data.configured) {
		target.append(emptyState(t('Traffic shaping is not configured.'),
			t('This page shows the live traffic of each shaper queue once queues exist on an interface.'),
			actionLink(t('Configure the shaper'), '/firewall/shaper', 'shaper')));
		return;
	}
	const bar = select([['pps', t('Packets/s')], ['bps', t('Bandwidth')]], 'pps');
	const speed = select(SPEEDS, '1000');
	const filters = el('div');
	filters.className = 'd-flex flex-wrap gap-5';
	labeled(filters, t('Bar shows'), bar);
	labeled(filters, t('Refresh'), speed);
	const tiles = el('div');
	tiles.className = 'd-flex flex-wrap gap-5 mb-5';
	const note = el('p');
	note.setAttribute('role', 'status');
	const grid = el('table');
	const headings = grid.createTHead().insertRow();
	for (const title of ['Queue', 'Activity', 'PPS', 'Bandwidth', 'Borrows / Suspends', 'Drops', 'Length']) {
		const cell = el('th', t(title));
		cell.scope = 'col';
		headings.append(cell);
	}
	const body = grid.createTBody();
	target.append(tiles, toolbar(toolbarFill(), filters), note, tableWrap(grid));

	let previous = new Map(), time = null, scale = 0;
	const draw = () => {
		note.textContent = data.error ? t(data.error) : data.queues.length ? '' : t('No queue data available. Apply the shaper changes to load the queues.');
		const elapsed = time === null ? 0 : data.time - time;
		const current = new Map();
		const rows = data.queues.map(queue => {
			const key = queue.interface + ' ' + queue.name;
			const before = previous.get(key);
			current.set(key, queue);
			const rates = before && elapsed > 0 ? {pps: Math.max(0, queue.packets - before.packets) / elapsed,
				bps: Math.max(0, queue.bytes - before.bytes) / elapsed} : null;
			return {queue, rates};
		});
		const largest = Math.max(0, ...rows.map(row => row.rates?.[bar.value] ?? 0));
		scale = scale < largest ? largest * 1.1 : (scale * 20 + largest * 1.5) / 21;
		// The interface line counts everything of its queues; the totals are those of the interface lines.
		const roots = rows.filter(row => row.queue.name === '');
		tiles.replaceChildren(statTile(t('Interfaces'), String(roots.length), {icon: icon('network')}),
			statTile(t('Queues'), String(rows.filter(row => row.queue.name !== '' && !row.queue.name.startsWith('root_')).length), {icon: icon('shaper')}),
			statTile(t('Total bandwidth'), roots.some(row => row.rates) ? bits(roots.reduce((sum, row) => sum + (row.rates?.bps ?? 0), 0)) : '–', {icon: icon('gauge')}),
			statTile(t('Drops'), String(roots.reduce((sum, row) => sum + row.queue.dropped_packets, 0)), {icon: icon('warning')}));
		const parents = new Map();
		for (const {queue} of rows) for (const child of queue.children) parents.set(queue.interface + ' ' + child, queue.name);
		const depth = queue => {
			let level = 0, name = queue.name;
			while (level < 6 && parents.has(queue.interface + ' ' + name)) {
				name = parents.get(queue.interface + ' ' + name);
				level++;
			}
			return level;
		};
		body.replaceChildren();
		let shown = '';
		for (const {queue, rates} of rows) {
			const device = queue.interface;
			const assigned = data.interfaces[device];
			if (device !== shown) {
				shown = device;
				const title = el('th', t('Interface {name}', {name: assigned ? assigned.name + ' (' + device + ')' : device}));
				title.colSpan = 7;
				title.scope = 'colgroup';
				body.insertRow().append(title);
			}
			const line = body.insertRow();
			line.dataset.queue = device + ' ' + queue.name;
			const name = line.insertCell();
			const root = queue.name === '' || queue.name.startsWith('root_');
			const label = root ? t(queue.name === '' ? 'Interface total' : 'Root queue') : queue.name;
			name.style.paddingInlineStart = (0.5 + depth(queue)) + 'rem';
			if (assigned && !root) {
				const link = el('a', label);
				link.href = '/firewall/shaper?' + new URLSearchParams({if: assigned.role, queue: queue.name});
				link.dataset.page = '';
				name.append(link);
			} else name.textContent = label;
			const meter = el('meter');
			meter.min = 0;
			meter.max = scale || 1;
			meter.value = rates?.[bar.value] ?? 0;
			meter.setAttribute('aria-label', t('Activity of {name}', {name: label}));
			line.insertCell().append(meter);
			line.insertCell().textContent = rates ? rates.pps.toFixed(1) : '';
			line.insertCell().textContent = rates ? bits(rates.bps) : queue.bandwidth;
			line.insertCell().textContent = queue.borrows === null ? '' : queue.borrows + ' / ' + (queue.suspends ?? 0);
			line.insertCell().textContent = String(queue.dropped_packets);
			line.insertCell().textContent = queue.length + '/' + queue.limit;
		}
		previous = current;
		time = data.time;
	};
	bar.addEventListener('change', () => { scale = 0; draw(); }, {signal});
	let timer;
	const poll = async () => {
		try {
			if (!document.hidden) {
				data = await api.request(ENDPOINT, {signal});
				if (!signal.aborted) draw();
			}
		} catch (error) {
			if (signal.aborted) return;
			note.textContent = t('The queue statistics could not be read.');
		}
		if (!signal.aborted) timer = setTimeout(poll, Number(speed.value));
	};
	signal.addEventListener('abort', () => clearTimeout(timer));
	draw();
	timer = setTimeout(poll, Number(speed.value));
}
