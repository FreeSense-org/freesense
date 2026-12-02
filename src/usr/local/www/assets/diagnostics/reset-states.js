/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {actionLink, el, errorOutput, formActions, hint, labeled, panel} from '../shared/ui.js';
import {registerForm} from '../shared/commands.js';
import {message as translated} from '../shared/language.js';

const operation = 'resetStates';
const choose = 'Please select at least one reset option';

function option(box, name, title, detail) {
	const input = el('input');
	input.type = 'checkbox';
	input.dataset.computed = name;
	input.setAttribute('aria-describedby', 'reset-' + name + '-detail');
	labeled(box, title, input, {pick: true});
	const text = hint(detail);
	text.id = 'reset-' + name + '-detail';
	input.closest('[data-field]').append(text);
	return input;
}

export async function resetStatesPage(content, api, signal, announce) {
	const [data, {operations}] = await Promise.all([api.request('/api/v1/diagnostics/states/reset', {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted || !operations[operation]) return;
	const descriptor = operations[operation];
	const form = el('form');
	form.setAttribute('aria-label', translated('Reset states'));
	const box = panel('Reset firewall states', false, {icon: 'refresh', help:
		'The firewall normally keeps its state tables when rules change. A reset is only needed after larger rule or NAT changes, for example when connections with protocol mappings (PPTP, IPv6) are still open.'});
	const states = {box: option(box, 'statetable', 'Firewall state table',
		'Removes every state: all open connections break and must be set up again. The browser may seem to hang after the reset; reload the page to continue.')};
	box.append(errorOutput('statetable'));
	const sources = data.sourceTracking ? {box: option(box, 'sourcetracking', 'Source tracking table',
		'Clears every sticky source/destination association. Active connection states stay as they are.')} : null;
	if (sources) box.append(errorOutput('sourcetracking'));
	const submit = el('button', translated('Reset'));
	submit.type = 'submit';
	form.append(box, errorOutput('confirm'), formActions(actionLink(translated('Cancel'), '/diagnostics/states', 'close'), submit));
	content.append(form);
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
