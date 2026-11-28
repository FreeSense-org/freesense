/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Demo harness for assets/shared/live-chart.js and live.js: synthetic samples (window.demo.push) or the live channel
// (window.demo.follow). It shows how a widget wires the two: one chart, one subscription, push on each system message.
import {liveChart} from '/assets/shared/live-chart.js';
import {configureLive, subscribe} from '/assets/shared/live.js';

const SERIES = [
	{key: 'user', label: 'User', colorVar: '--fs-series-1'},
	{key: 'system', label: 'System', colorVar: '--fs-series-2'},
	{key: 'interrupt', label: 'Interrupt', colorVar: '--fs-series-5'},
	{key: 'other', label: 'Other', colorVar: '--fs-series-other'},
];
const chart = liveChart({series: SERIES, window: 30, max: 100, stacked: true, label: 'CPU usage'});
document.querySelector('#chart').append(chart.element);
const narrow = liveChart({series: SERIES, window: 30, max: 100, stacked: true, label: 'CPU usage', height: 100});
document.querySelector('#narrow').append(narrow.element);

const demo = {chart, narrow, subscribe, messages: [], states: [], stop: null};
function cpuSample(message) {
	const cpu = message.data.cpu;
	return cpu && {at: message.at, user: cpu.user, system: cpu.system, interrupt: cpu.interrupt, other: cpu.nice};
}
configureLive({
	ticket: async () => (await (await fetch('/api/v1/status/live-ticket', {method: 'POST'})).json()).data,
	address: (info) => info.url,
	read: async (path) => (await fetch(path)).json(),
	pollMs: 300,
});
demo.follow = (types = ['system']) => {
	demo.stop?.();
	demo.stop = subscribe(types, (message) => {
		demo.messages.push(message);
		const sample = message.type === 'system' ? cpuSample(message) : null;
		if (sample) { chart.push(sample); narrow.push(sample); }
	}, {onState: (state) => { demo.states.push(state); document.querySelector('#state').textContent = state; }});
	return true;
};
demo.unfollow = () => { demo.stop?.(); demo.stop = null; };
demo.push = (sample) => { chart.push(sample); narrow.push(sample); };
window.demo = demo;
document.documentElement.dataset.ready = '';
