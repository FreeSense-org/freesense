/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {settingsForm} from '../shared/settings-form.js';
import {button, el, labeled} from '../shared/ui.js';
import {message as translated} from '../shared/language.js';

const labels = {running: 'Running', stopped: 'Stopped', disabled: 'Disabled', degraded: 'Degraded', unavailable: 'Unavailable'};

export async function servicesPage(content, api, signal, table, facts) {
	if (signal.aborted) return;
	const search = el('input');
	search.type = 'search';
	const filter = el('select');
	filter.append(new Option('All states', ''));
	for (const [state, label] of Object.entries(labels)) filter.append(new Option(label, state));
	const controls = el('div');
	labeled(controls, translated('Search services'), search);
	labeled(controls, translated('Status'), filter);
	const refresh = button(translated('Refresh services'), () => void load());
	controls.append(refresh);
	const results = el('section');
	results.setAttribute('aria-live', 'polite');
	let rows = [];
	let failure;
	const render = () => {
		if (failure) {
			results.replaceChildren(el('p', failure));
			return;
		}
		const totals = Object.entries(labels).map(([state, label]) => [label, rows.filter(row => row.state === state).length]);
		const term = search.value.trim().toLowerCase();
		const selected = rows.filter(row => (!filter.value || row.state === filter.value) &&
			(row.name + ' ' + row.description).toLowerCase().includes(term));
		const list = selected.length ? table(['Service', 'Description', 'Status'],
			selected.map(row => [row.name, row.description, labels[row.state] ?? labels.unavailable]))
			: el('p', translated('No matching services.'));
		results.replaceChildren(facts(totals), list);
	};
	async function load() {
		refresh.disabled = true;
		results.setAttribute('aria-busy', 'true');
		try {
			rows = await api.request('/api/v1/status/services', {signal});
			failure = undefined;
		} catch (error) {
			failure = error.message;
		} finally {
			refresh.disabled = false;
			results.removeAttribute('aria-busy');
			if (!signal.aborted) render();
		}
	}
	search.addEventListener('input', render);
	filter.addEventListener('change', render);
	content.append(controls, results);
	await load();
	if (signal.aborted) return;
	const registry = await api.request('/api/v1/forms', {signal});
	const descriptor = registry.operations?.controlService;
	if (descriptor && !signal.aborted) {
		settingsForm(content, {operation: 'controlService', descriptor, values: {service: 'filterlog'},
			title: 'Firewall log collector controls', submit: 'Perform action', api, signal, saved: load});
	}
}
