/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {style, el, errorOutput, labeled} from '../shared/ui.js';
import {registerForm} from '../shared/commands.js';

const operation = 'resetStates';
const choose = 'Please select at least one reset option';

function option(name, title, detail) {
	const group = el('div');
	const box = el('input');
	box.type = 'checkbox';
	box.dataset.computed = name;
	box.setAttribute('aria-describedby', 'reset-' + name + '-detail');
	labeled(group, title, box);
	const text = el('p', detail);
	text.id = 'reset-' + name + '-detail';
	style(text, 'quiet');
	group.append(text);
	return {label: group, box};
}

export async function resetStatesPage(content, api, signal, announce) {
	const [data, {operations}] = await Promise.all([api.request('/api/v1/diagnostics/states/reset', {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted || !operations[operation]) return;
	const descriptor = operations[operation];
	const section = el('section');
	section.append(el('h2', 'Reset firewall states'),
		el(
			'p',
			'The firewall normally keeps its state tables when rules change. A reset is only needed after larger rule or NAT changes, for example when connections with protocol mappings (PPTP, IPv6) are still open.'));
	const form = el('form');
	form.setAttribute('aria-label', 'Reset states');
	const states = option('statetable', 'Firewall state table',
		'Removes every state: all open connections break and must be set up again. The browser may seem to hang after the reset; reload the page to continue.');
	const sources = data.sourceTracking ? option('sourcetracking', 'Source tracking table',
		'Clears every sticky source/destination association. Active connection states stay as they are.') : null;
	const summary = errorOutput();
	const submit = el('button', 'Reset');
	submit.type = 'submit';
	const cancel = el('a', 'Cancel');
	cancel.href = '/diagnostics/states';
	cancel.dataset.page = '';
	const actions = el('div');
	style(actions, 'actions');
	actions.append(cancel, submit);
	form.append(states.label, errorOutput('statetable'));
	if (sources) form.append(sources.label, errorOutput('sourcetracking'));
	form.append(errorOutput('confirm'), summary, actions);
	section.append(form);
	content.append(section);
	registerForm(form, {descriptor, signal,
		computed: {statetable: () => states.box.checked, sourcetracking: () => Boolean(sources?.box.checked), confirm: () => true},
		confirmation(values) {
			if (!values.statetable && !values.sourcetracking) throw {message: choose, fields: {statetable: choose}};
			return descriptor.confirmation;
		},
		async execute(body) {
			announce('');
			try {
				const receipt = await api.request(descriptor.path, {method: descriptor.method, command: operation, body, signal});
				if (signal.aborted) return;
				announce(receipt.message);
				states.box.checked = false;
				if (sources) sources.box.checked = false;
			} catch (error) {
				// Flushing the states can cut the connection that carries this very answer.
				if (typeof error?.status === 'number' || error?.fields) throw error;
				announce('The connection was interrupted, which can happen when the states are reset. Reload the page to continue.');
			}
		}});
}
