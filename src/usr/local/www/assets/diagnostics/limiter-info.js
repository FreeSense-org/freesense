/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Diagnostics > Limiter Info (1.2 diag_limiter_info.php): what dummynet runs, refreshed in place and copyable.
import {message as t} from '../shared/language.js';
import {el, iconButton, labeled, panel} from '../shared/ui.js';

const ENDPOINT = '/api/v1/diagnostics/limiter-info';
const SECTIONS = [['limiters', 'Limiters', 'No limiters were found on this system.'], ['schedulers', 'Schedulers', 'No schedulers are active.'],
	['queues', 'Queues', 'No queues are active.']];

export async function render(ctx) {
	const {target, api, signal} = ctx;
	let data = await api.request(ENDPOINT, {signal});
	if (signal.aborted) return;
	const refresh = el('input');
	refresh.type = 'checkbox';
	refresh.checked = true;
	const filters = el('div');
	filters.className = 'mb-5';
	labeled(filters, t('Refresh automatically'), refresh);
	target.append(filters);
	const outputs = SECTIONS.map(([key, title, empty]) => {
		const box = panel(t(title), false, {icon: 'shaper'});
		const copy = iconButton('copy', t('Copy {name}', {name: t(title)}), () => navigator.clipboard?.writeText(data[key] ?? ''));
		const output = el('pre');
		output.tabIndex = 0;
		output.setAttribute('aria-label', t(title));
		const tools = el('div');
		tools.className = 'd-flex justify-content-end';
		tools.append(copy);
		box.append(tools, output);
		target.append(box);
		return [key, output, empty];
	});
	const draw = () => {
		for (const [key, output, empty] of outputs) {
			output.textContent = data[key] === null ? t('The limiter module is not loaded.') : data[key].trim() === '' ? t(empty) : data[key];
		}
	};
	let timer;
	const poll = async () => {
		try {
			if (refresh.checked && !document.hidden) {
				data = await api.request(ENDPOINT, {signal});
				if (!signal.aborted) draw();
			}
		} catch {
			if (signal.aborted) return;
		}
		if (!signal.aborted) timer = setTimeout(poll, 2500);
	};
	signal.addEventListener('abort', () => clearTimeout(timer));
	draw();
	timer = setTimeout(poll, 2500);
}
