/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {serviceActions} from '../shared/service-actions.js';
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
	let descriptor;
	const outcome = el('p');
	outcome.setAttribute('role', 'status');
	const finish = async text => {
		outcome.textContent = text ?? translated('The service action completed.');
		await load();
	};
	const render = () => {
		if (failure) {
			results.replaceChildren(el('p', failure));
			return;
		}
		const totals = Object.entries(labels).map(([state, label]) => [label, rows.filter(row => row.state === state).length]);
		const term = search.value.trim().toLowerCase();
		const selected = rows.filter(row => (!filter.value || row.state === filter.value) &&
			(row.name + ' ' + row.description).toLowerCase().includes(term));
		const list = selected.length ? table(['Service', 'Description', 'Status', 'Actions'],
			selected.map(row => [row.name, row.description, labels[row.state] ?? labels.unavailable,
				serviceActions(row, {descriptor, api, signal, done: text => void finish(text)})]))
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
	content.append(controls, outcome, results);
	const registry = await api.request('/api/v1/forms', {signal});
	descriptor = registry.operations?.controlService;
	if (signal.aborted) return;
	await load();
}
