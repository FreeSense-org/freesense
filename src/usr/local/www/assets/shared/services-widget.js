/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Dashboard widget "Services Status" (1.2 widgets/services_status.widget.php): each service with its state and the
// start, stop and restart buttons. Stopped or degraded services come first; unavailable owners are not listed as problems.
import {badge, el, statTile} from './ui.js';
import {message} from './language.js';
import {icon} from './icons.js';
import {table} from './page-parts.js';
import {serviceActions} from './service-actions.js';

const tones = {running: 'pass', stopped: 'block', degraded: 'warn', disabled: 'neutral', unavailable: 'neutral'};
const names = {running: 'Running', stopped: 'Stopped', degraded: 'Degraded', disabled: 'Disabled', unavailable: 'Unavailable'};
const rank = {stopped: 0, degraded: 1, running: 2, disabled: 3, unavailable: 4};

export function servicesWidget(rows, size, {api, operations, signal, reload}) {
	const box = el('div');
	const descriptor = operations?.controlService;
	const shown = rows.filter(row => row.state !== 'disabled' && row.state !== 'unavailable' || row.state === 'unavailable' && size !== 'sm')
		.sort((a, b) => rank[a.state] - rank[b.state]);
	const running = rows.filter(row => row.state === 'running').length;
	const problems = rows.filter(row => row.state === 'stopped' || row.state === 'degraded').length;
	const kpis = el('div');
	kpis.className = 'fs-kpis';
	kpis.append(statTile(message('Running'), String(running), {icon: icon('check'), tone: 'pass'}),
		statTile(message('Stopped'), String(problems), {icon: icon('stop'), tone: problems ? 'warn' : 'neutral'}));
	box.append(kpis);
	if (!shown.length) {
		box.append(el('p', message('No services to show.')));
	} else {
		const withActions = size !== 'sm' && descriptor;
		box.append(table(withActions ? [message('Service'), message('Status'), message('Actions')] : [message('Service'), message('Status')],
			shown.map(row => {
				const cells = [row.name, badge(message(names[row.state] ?? names.unavailable), tones[row.state] ?? 'neutral')];
				if (withActions) cells.push(serviceActions(row, {descriptor, api, signal, done: () => reload()}));
				return cells;
			})));
	}
	const link = el('a', message('Status > Services'));
	link.href = '/status/services';
	link.dataset.page = '';
	box.append(link);
	return box;
}
