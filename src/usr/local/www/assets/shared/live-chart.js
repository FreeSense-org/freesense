/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// A rolling live chart for widgets: liveChart({series, window, max, stacked}) returns {element, push, destroy, ready}.
// A thin wrapper that configures uPlot (assets/third-party/uplot, MIT). Colours are theme tokens resolved at draw time, so a
// theme, accent or colour-mode change restyles the chart without touching its data. Copy and sizes never move the page.
import uPlot from '../third-party/uplot/uPlot.esm.js';
import {message as translated} from './language.js';

const STYLES = ['/assets/third-party/uplot/uPlot.min.css', '/assets/shared/live-chart.css'];
const SPLINE = uPlot.paths.spline();

function whenStyled() {
	return Promise.all(STYLES.map(href => {
		let link = document.querySelector(`link[data-live-chart="${href}"]`);
		if (!link) {
			link = document.createElement('link');
			link.rel = 'stylesheet';
			link.href = href;
			link.dataset.liveChart = href;
			document.head.append(link);
		}
		if (link.sheet) return null;
		return new Promise(resolve => {
			link.addEventListener('load', resolve, {once: true});
			link.addEventListener('error', resolve, {once: true});
		});
	}));
}

function tag(name, className, text) {
	const element = document.createElement(name);
	if (className) element.className = className;
	if (text !== undefined) element.textContent = text;
	return element;
}

const number = (value) => (typeof value === 'number' && Number.isFinite(value) ? value : 0);

/**
 * @param {{series: {key: string, label: string, colorVar: string}[], window?: number, max?: number, stacked?: boolean,
 *   unit?: string, label?: string, height?: number}} options colorVar is a CSS custom property such as '--fs-series-1'.
 * Samples are {at?: seconds, [key]: number}; the first series is drawn at the bottom of the stack.
 */
export function liveChart({series, window: span = 30, max = 100, stacked = true, unit = '%', label = 'Live chart', height = 140}) {
	const count = series.length;
	const element = tag('div', 'fs-live-chart');
	element.tabIndex = 0;
	element.setAttribute('role', 'img');
	element.style.setProperty('--fs-chart-height', height + 'px');
	const plot = tag('div', 'fs-live-chart-plot');
	const tip = tag('div', 'fs-live-chart-tip');
	tip.hidden = true;
	const legend = tag('ul', 'fs-live-chart-legend');
	const values = series.map(() => tag('span', 'fs-live-chart-value', '–'));
	for (const [index, item] of series.entries()) {
		const entry = tag('li');
		const swatch = tag('span', 'fs-live-chart-swatch');
		swatch.style.background = `var(${item.colorVar})`;
		swatch.setAttribute('aria-hidden', 'true');
		entry.append(swatch, tag('span', 'fs-live-chart-name', item.label), values[index]);
		legend.append(entry);
	}
	element.append(plot, legend);
	plot.append(tip);
	const probe = tag('span');
	probe.style.display = 'none';
	element.append(probe);

	const xs = [];
	const raw = series.map(() => []);
	const view = {right: 0};
	let arrival = 0;
	let chart = null;
	let frame = 0;
	let destroyed = false;
	let styled = false;
	let keyboard = null;
	let colours = {stroke: [], fill: [], muted: '#888', line: '#8884'};
	const motion = matchMedia('(prefers-reduced-motion: reduce)');
	const scheme = matchMedia('(prefers-color-scheme: dark)');

	const resolve = (expression) => { probe.style.color = ''; probe.style.color = expression; return getComputedStyle(probe).color; };
	function refreshColours() {
		colours = {
			stroke: series.map(item => resolve(`var(${item.colorVar})`)),
			fill: series.map(item => resolve(`color-mix(in srgb, var(${item.colorVar}) 88%, var(--surface, canvas))`)),
			muted: resolve('var(--muted, GrayText)'), line: resolve('color-mix(in srgb, var(--line, GrayText) 70%, transparent)'),
		};
	}

	const format = (value) => (typeof value === 'number' ? value.toFixed(1) + unit : '–');
	const stackOrder = series.map((_, index) => count - 1 - index);
	function dataset() {
		const stack = series.map(() => []);
		for (let at = 0; at < xs.length; at++) {
			let total = 0;
			for (let key = 0; key < count; key++) {
				total += stacked ? number(raw[key][at]) : 0;
				stack[key].push(stacked ? total : raw[key][at]);
			}
		}
		return [xs, ...(stacked ? stackOrder.map(key => stack[key]) : stack)];
	}

	function summary() {
		const last = xs.length - 1;
		return translated(label) + ': ' + series.map((item, index) => translated(item.label) + ' ' + format(raw[index][last])).join(', ');
	}

	function show(index, left) {
		const last = xs.length - 1;
		if (index === null || index < 0 || index > last) {
			tip.hidden = true;
			series.forEach((_, key) => { values[key].textContent = format(raw[key][last]); });
			return;
		}
		series.forEach((_, key) => { values[key].textContent = format(raw[key][index]); });
		const ago = Math.round(xs[last] - xs[index]);
		const heading = tag('b', '', ago === 0 ? translated('now') : translated('{seconds} s ago', {seconds: ago}));
		const rows = series.map((item, key) => {
			const row = tag('span');
			const swatch = tag('i', 'fs-live-chart-swatch');
			swatch.style.background = `var(${item.colorVar})`;
			const name = tag('em', '', translated(item.label));
			name.style.fontStyle = 'normal';
			const title = tag('span');
			title.append(swatch, ' ', name);
			row.append(title, format(raw[key][index]));
			return row;
		}).reverse();
		tip.replaceChildren(heading, ...rows);
		tip.hidden = false;
		const box = tip.getBoundingClientRect();
		const room = plot.clientWidth;
		const x = Math.max(0, Math.min(room - box.width, left + 12 > room - box.width ? left - box.width - 12 : left + 12));
		tip.style.transform = `translate(${Math.round(x)}px, 6px)`;
	}

	function build() {
		if (destroyed || chart || !styled || plot.clientWidth === 0) return;
		refreshColours();
		const ordered = stacked ? stackOrder : series.map((_, key) => key);
		chart = new uPlot({
			width: plot.clientWidth, height: plot.clientHeight, legend: {show: false}, padding: [8, 4, 10, 0],
			cursor: {drag: {x: false, y: false, setScale: false}, y: false, points: {size: 6}, lock: false},
			scales: {x: {time: false, range: () => [view.right - span, view.right]}, y: {range: () => [0, max]}},
			axes: [{show: false}, {size: 38, stroke: () => colours.muted, font: '11px ' + getComputedStyle(element).fontFamily,
				grid: {stroke: () => colours.line, width: 1}, ticks: {show: false}, splits: () => [0, max / 2, max],
				values: (_, ticks) => ticks.map(tick => tick + unit)}],
			series: [{}, ...ordered.map(key => ({
				label: series[key].label, width: 1.5, points: {show: false}, paths: SPLINE,
				stroke: () => colours.stroke[key], fill: stacked ? () => colours.fill[key] : undefined,
			}))],
			hooks: {setCursor: [(u) => { if (keyboard === null) show(u.cursor.idx ?? null, u.cursor.left ?? 0); }]},
		}, dataset(), plot);
		chart.over.addEventListener('mouseleave', () => show(null, 0));
		layout();
		if (!motion.matches) frame = requestAnimationFrame(animate);
	}

	function layout() {
		if (!chart) return;
		const last = xs.length - 1;
		const progress = motion.matches || last < 1 ? 1 : Math.min(1, (performance.now() - arrival) / 1000);
		view.right = last < 0 ? 0 : (last < 1 ? xs[0] : xs[last] - 1 + progress);
		chart.setScale('x', {min: view.right - span, max: view.right});
	}

	function animate() {
		frame = 0;
		if (destroyed) return;
		if (!motion.matches) { layout(); frame = requestAnimationFrame(animate); }
	}

	function push(sample) {
		if (destroyed) return;
		const last = xs.length ? xs[xs.length - 1] : null;
		const at = typeof sample.at === 'number' ? sample.at : (last === null ? 0 : last + 1);
		if (last !== null && at <= last) return;
		xs.push(at);
		series.forEach((item, key) => raw[key].push(typeof sample[item.key] === 'number' ? sample[item.key] : null));
		while (xs.length > span + 3) { xs.shift(); raw.forEach(column => column.shift()); }
		arrival = performance.now();
		chart?.setData(dataset(), false);
		layout();
		if (keyboard === null) show(null, 0);
		const text = summary();
		if (element.getAttribute('aria-label') !== text) element.setAttribute('aria-label', text);
		if (!chart) build();
	}

	element.addEventListener('keydown', (event) => {
		if (!['ArrowLeft', 'ArrowRight', 'Home', 'End', 'Escape'].includes(event.key) || xs.length === 0) return;
		event.preventDefault();
		const last = xs.length - 1;
		if (event.key === 'Escape') { keyboard = null; show(null, 0); return; }
		const from = keyboard ?? last;
		keyboard = Math.max(0, Math.min(last, event.key === 'Home' ? 0 : event.key === 'End' ? last : from + (event.key === 'ArrowLeft' ? -1 : 1)));
		show(keyboard, chart ? chart.valToPos(xs[keyboard], 'x') : 0);
	});
	element.addEventListener('blur', () => { keyboard = null; show(null, 0); });

	const resizer = new ResizeObserver(() => {
		if (!chart) { build(); return; }
		chart.setSize({width: plot.clientWidth, height: plot.clientHeight});
	});
	resizer.observe(plot);
	const restyle = () => { refreshColours(); chart?.redraw(false, false); };
	const themes = new MutationObserver(restyle);
	themes.observe(document.documentElement, {attributes: true, attributeFilter: ['data-mode', 'data-accent', 'data-theme', 'class', 'style']});
	scheme.addEventListener('change', restyle);
	const moved = () => {
		if (motion.matches) { cancelAnimationFrame(frame); frame = 0; layout(); }
		else if (chart && !frame) frame = requestAnimationFrame(animate);
	};
	motion.addEventListener('change', moved);
	element.setAttribute('aria-label', translated(label));

	const ready = whenStyled().then(() => { styled = true; build(); });

	return {
		element, push, ready,
		destroy() {
			destroyed = true;
			cancelAnimationFrame(frame);
			resizer.disconnect();
			themes.disconnect();
			scheme.removeEventListener('change', restyle);
			motion.removeEventListener('change', moved);
			chart?.destroy();
			chart = null;
			element.replaceChildren();
		},
	};
}
