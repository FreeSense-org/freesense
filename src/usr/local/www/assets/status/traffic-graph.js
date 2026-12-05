/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > Traffic Graph (1.2 status_graph.php with bandwidth_by_ip.php): the busiest hosts of an interface with their live
// download and upload rates, and a graph of what the listed hosts receive and send over the last two minutes.
import {icon} from '../shared/icons.js';
import {message as t, formatNumber} from '../shared/language.js';
import {el, labeled, statTile, tableWrap, toolbar, toolbarFill} from '../shared/ui.js';

const ENDPOINT = '/api/v1/status/traffic-graph';
const SPEEDS = [['2000', '2 s'], ['5000', '5 s'], ['10000', '10 s']];
const COUNTS = ['10', '20', '50', '100'];
const HISTORY = 60;
const NS = 'http://www.w3.org/2000/svg';

/** A rate in bytes per second as bits per second, the unit the 1.2 page used. */
export function bits(bytesPerSecond) {
	const value = bytesPerSecond * 8;
	if (value < 1000) return Math.round(value) + ' bit/s';
	if (value < 1000000) return (value / 1000).toFixed(1) + ' Kbit/s';
	if (value < 1000000000) return (value / 1000000).toFixed(2) + ' Mbit/s';
	return (value / 1000000000).toFixed(2) + ' Gbit/s';
}

function select(options, value) {
	const input = el('select');
	for (const [key, label] of options) input.add(new Option(label, key));
	input.value = value;
	return input;
}

function svg(name, attributes = {}) {
	const node = document.createElementNS(NS, name);
	for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, String(value));
	return node;
}

/** The graph: two lines, received and sent, scaled to the largest value seen in the window. */
export function drawGraph(history) {
	const width = 600, height = 160;
	const graph = svg('svg', {viewBox: `0 0 ${width} ${height}`, role: 'img', 'aria-label': t('Download and upload of the listed hosts')});
	graph.dataset.trafficGraph = '';
	const largest = Math.max(1, ...history.flatMap(point => [point.in, point.out]));
	for (const [key, label] of [['in', 'Download'], ['out', 'Upload']]) {
		const points = history.map((point, index) => (history.length < 2 ? 0 : index * width / (HISTORY - 1)).toFixed(1) + ',' + (height - 4 - point[key] / largest * (height - 8)).toFixed(1));
		const line = svg('polyline', {points: points.join(' '), fill: 'none', 'stroke-width': 2, 'vector-effect': 'non-scaling-stroke'});
		line.dataset.series = key;
		line.append(svg('title'));
		line.firstChild.textContent = t(label);
		graph.append(line);
	}
	return graph;
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const initial = new URLSearchParams(location.search);
	let data = await api.request(ENDPOINT, {signal, query: initial});
	if (signal.aborted) return;
	const interfaceSelect = select([['all', t('All interfaces')], ...Object.keys(data.interfaces).filter(role => role !== 'floating')
		.map(role => [role, role.toUpperCase() + ' (' + data.interfaces[role] + ')'])], initial.get('interface') ?? 'all');
	const filter = select([['local', t('Local hosts')], ['all', t('All hosts')]], initial.get('filter') ?? 'local');
	const sort = select([['in', t('Download')], ['out', t('Upload')]], initial.get('sort') ?? 'in');
	const count = select(COUNTS.map(value => [value, value]), COUNTS.includes(initial.get('count')) ? initial.get('count') : '10');
	const speed = select(SPEEDS, '2000');
	const controls = el('div');
	controls.className = 'd-flex flex-wrap gap-5';
	labeled(controls, t('Interface'), interfaceSelect);
	labeled(controls, t('Show'), filter);
	labeled(controls, t('Sort by'), sort);
	labeled(controls, t('Hosts'), count);
	labeled(controls, t('Refresh'), speed);
	const tiles = el('div');
	tiles.className = 'd-flex flex-wrap gap-5 mb-5';
	const chart = el('div');
	const note = el('p');
	note.setAttribute('role', 'status');
	const grid = el('table');
	const headings = grid.createTHead().insertRow();
	for (const title of ['Host', 'Download', 'Upload', 'Activity']) {
		const cell = el('th', t(title));
		cell.scope = 'col';
		headings.append(cell);
	}
	const body = grid.createTBody();
	target.append(tiles, toolbar(toolbarFill(), controls), chart, note, tableWrap(grid));

	let history = [], scale = 1;
	const query = () => new URLSearchParams({interface: interfaceSelect.value, filter: filter.value, sort: sort.value, count: count.value});
	const draw = () => {
		note.textContent = data.warming ? t('Measuring the first interval. The rates appear after the next refresh.')
			: data.truncated ? t('The state table is larger than the part read, so the rates of the busiest hosts can be low.')
			: data.hosts.length ? '' : t('No host traffic in the last interval.');
		if (!data.warming) history = [...history, {in: data.totals.in, out: data.totals.out}].slice(-HISTORY);
		tiles.replaceChildren(
			statTile(t('Download'), data.warming ? '–' : bits(data.totals.in), {icon: icon('download')}),
			statTile(t('Upload'), data.warming ? '–' : bits(data.totals.out), {icon: icon('upload')}),
			statTile(t('Hosts'), formatNumber(data.matched), {icon: icon('network')}));
		chart.replaceChildren(drawGraph(history));
		const largest = Math.max(1, ...data.hosts.map(host => host[sort.value]));
		scale = scale < largest ? largest * 1.1 : (scale * 20 + largest * 1.5) / 21;
		body.replaceChildren();
		for (const host of data.hosts) {
			const line = body.insertRow();
			line.dataset.host = host.address;
			line.insertCell().textContent = host.address;
			line.insertCell().textContent = bits(host.in);
			line.insertCell().textContent = bits(host.out);
			const meter = el('meter');
			meter.min = 0;
			meter.max = scale;
			meter.value = host[sort.value];
			meter.setAttribute('aria-label', t('Activity of {name}', {name: host.address}));
			line.insertCell().append(meter);
		}
		grid.hidden = data.hosts.length === 0;
	};
	let timer;
	const poll = async () => {
		clearTimeout(timer);
		try {
			if (!document.hidden) {
				data = await api.request(ENDPOINT, {signal, query: query()});
				if (!signal.aborted) draw();
			}
		} catch (error) {
			if (signal.aborted) return;
			note.textContent = t('The host traffic could not be read.');
		}
		if (!signal.aborted) timer = setTimeout(poll, Number(speed.value));
	};
	for (const input of [interfaceSelect, filter, sort, count]) {
		input.addEventListener('change', () => { history = []; scale = 1; poll(); }, {signal});
	}
	speed.addEventListener('change', poll, {signal});
	signal.addEventListener('abort', () => clearTimeout(timer));
	draw();
	timer = setTimeout(poll, Number(speed.value));
}
