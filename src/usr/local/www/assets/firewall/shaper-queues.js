/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Firewall > Traffic Shaper > By Queue (1.2 firewall_shaper_queues.php): one queue name across the interfaces, where it can
// be edited, deleted or cloned to an interface that does not have it.
import {message as t} from '../shared/language.js';
import {rowCommand} from '../shared/settings-form.js';
import {actionLink, badge, el, emptyState, hint, iconLink, labeled, rowActions, tableWrap} from '../shared/ui.js';
import {head, load, rate, selectInput, writeQuery} from './shaper-common.js';

const PAGE = '/firewall/shaper/queues';
const TREE = '/firewall/shaper';

function find(queues, name) {
	for (const queue of queues ?? []) {
		if (queue.name === name) return queue;
		const child = find(queue.queues, name);
		if (child) return child;
	}
	return null;
}

function names(queues, into) {
	for (const queue of queues ?? []) {
		into.add(queue.name);
		names(queue.queues, into);
	}
	return into;
}

export async function render(ctx) {
	const view = await load(ctx, PAGE);
	if (!view) return;
	const {target, api, signal} = ctx;
	const {data, operations} = view;
	const all = new Set();
	for (const entry of data.interfaces) names(entry.shaper?.queues, all);
	if (!all.size) {
		target.append(emptyState(t('No queues yet.'),
			t('Queues are created on the By Interface tab or by a wizard. This view then lists each queue name across all interfaces.'),
			actionLink(t('Run a wizard'), TREE + '/wizards', 'settings')));
		return;
	}
	const wanted = new URLSearchParams(location.search).get('queue');
	const choice = selectInput([...all].map(name => [name, name]), all.has(wanted) ? wanted : [...all][0]);
	const filters = el('div');
	filters.className = 'col-12 md:col-4 mb-5';
	labeled(filters, t('Queue'), choice);
	const results = el('div');
	target.append(filters, results, hint(t('Clone copies the queue and its settings to an interface that does not have it yet.')));
	const saved = message => ctx.navigate(PAGE + location.search, t(message));

	const draw = () => {
		const name = choice.value;
		const grid = el('table');
		head(grid, ['Interface', 'Scheduler', 'Bandwidth', 'Priority', 'Status', 'Actions']);
		const body = grid.createTBody();
		for (const entry of data.interfaces) {
			if (!entry.shaper && !entry.capable) continue;
			const queue = find(entry.shaper?.queues, name);
			const line = body.insertRow();
			line.dataset.interface = entry.role;
			line.insertCell().textContent = entry.name;
			line.insertCell().textContent = entry.shaper?.scheduler ?? t('No shaper');
			line.insertCell().textContent = queue ? rate(queue.bandwidth, queue.bandwidthtype) : '';
			line.insertCell().textContent = queue ? (queue.priority ?? '') + (queue.default ? ' (' + t('Default') + ')' : '') : '';
			line.insertCell().append(queue ? badge(t(queue.enabled ? 'Enabled' : 'Disabled'), queue.enabled ? 'pass' : 'neutral')
				: badge(t('Not on this interface'), 'neutral'));
			const actions = rowActions();
			if (queue) {
				actions.append(iconLink('edit', t('Edit queue {name} on {interface}', {name, interface: entry.name}),
					TREE + '?' + new URLSearchParams({if: entry.role, queue: name})));
				if (operations.removeShaperQueue) {
					actions.append(rowCommand({icon: 'delete', label: t('Delete queue {name} on {interface}', {name, interface: entry.name}),
						command: 'removeShaperQueue', descriptor: operations.removeShaperQueue,
						values: {revision: data.revision, interface: entry.role, name}, danger: true, api, signal, done: () => saved('Queue deleted.')}));
				}
			} else if (operations.cloneShaperQueue) {
				actions.append(rowCommand({icon: 'copy', label: t('Clone the queue to {name}', {name: entry.name}), command: 'cloneShaperQueue',
					descriptor: operations.cloneShaperQueue, values: {revision: data.revision, name, interface: entry.role}, api, signal,
					done: () => saved('Queue cloned.')}));
			}
			line.insertCell().append(actions);
		}
		results.replaceChildren(tableWrap(grid));
	};
	choice.addEventListener('change', () => {
		writeQuery({queue: choice.value});
		draw();
	}, {signal});
	draw();
}
