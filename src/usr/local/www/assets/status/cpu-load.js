/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > Graphs > CPU Load (1.2 status_graph_cpu.php): the CPU usage of the last two minutes, one sample a second, with the
// current, average and peak value and the number of cores.
import {icon} from '../shared/icons.js';
import {message as t, formatNumber} from '../shared/language.js';
import {el, statTile} from '../shared/ui.js';

const ENDPOINT = '/api/v1/status/cpu-load';
const POINTS = 120;
const INTERVAL = 1000;
const NS = 'http://www.w3.org/2000/svg';

function svg(name, attributes = {}) {
	const node = document.createElementNS(NS, name);
	for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, String(value));
	return node;
}

const percent = value => formatNumber(Math.round(value)) + ' %';

/** The graph of the samples (0 to 100 percent, oldest first); the newest sample is at the right edge. */
export function drawGraph(samples) {
	const width = 600, height = 200, right = 44, plot = width - right;
	const graph = svg('svg', {viewBox: `0 0 ${width} ${height}`, role: 'img', 'aria-label': t('CPU usage over the last 2 minutes')});
	graph.dataset.cpuGraph = '';
	for (const mark of [0, 25, 50, 75, 100]) {
		const y = height - mark / 100 * height;
		graph.append(svg('line', {x1: 0, x2: plot, y1: y, y2: y, 'data-grid': ''}));
		const label = svg('text', {x: plot + 6, y: Math.min(height - 2, Math.max(10, y + 4)), 'data-tick': ''});
		label.textContent = mark + ' %';
		graph.append(label);
	}
	if (samples.length > 1) {
		const step = plot / (POINTS - 1), start = plot - (samples.length - 1) * step;
		const points = samples.map((value, index) => (start + index * step).toFixed(1) + ',' + (height - value / 100 * height).toFixed(1));
		graph.append(svg('polygon', {points: `${start.toFixed(1)},${height} ${points.join(' ')} ${plot.toFixed(1)},${height}`, 'data-area': ''}),
			svg('polyline', {points: points.join(' '), fill: 'none', 'data-line': ''}));
	}
	return graph;
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const tiles = el('div');
	tiles.className = 'd-flex flex-wrap gap-5 mb-5';
	const chart = el('div');
	const note = el('p');
	note.setAttribute('role', 'status');
	target.append(tiles, chart, note);
	let samples = [], cores = null;
	const draw = () => {
		const sum = samples.reduce((total, value) => total + value, 0);
		tiles.replaceChildren(
			statTile(t('Current'), samples.length ? percent(samples.at(-1)) : '–', {icon: icon('gauge')}),
			statTile(t('Average'), samples.length ? percent(sum / samples.length) : '–', {icon: icon('gauge')}),
			statTile(t('Peak'), samples.length ? percent(Math.max(...samples)) : '–', {icon: icon('warning')}),
			statTile(t('CPU cores'), cores === null ? '–' : formatNumber(cores), {icon: icon('system')}));
		chart.replaceChildren(drawGraph(samples));
	};
	let timer;
	const poll = async () => {
		try {
			if (!document.hidden) {
				const data = await api.request(ENDPOINT, {signal});
				if (signal.aborted) return;
				if (data.cores > 0) cores = data.cores;
				// The first sample after a restart has nothing to compare with; it is skipped, not drawn as zero.
				if (typeof data.usage === 'number') samples = [...samples, Math.min(100, Math.max(0, data.usage))].slice(-POINTS);
				note.textContent = samples.length ? t('Updated every second. The graph shows the last 2 minutes.') : t('Collecting the first CPU samples.');
				draw();
			}
		} catch (error) {
			if (signal.aborted) return;
			note.textContent = t('The CPU load could not be read.');
		}
		if (!signal.aborted) timer = setTimeout(poll, INTERVAL);
	};
	signal.addEventListener('abort', () => clearTimeout(timer));
	note.textContent = t('Collecting the first CPU samples.');
	draw();
	poll();
}
