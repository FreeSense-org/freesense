/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > REST API > Settings. Which networks may use the API, and what the request log records. The pinned enable, WebGUI port and
// HTTP switches are gone: the WebUI and the API share one TLS listener (planning/system-menu-gaps.md, package B).
import {settingsForm} from '../shared/settings-form.js';
import {message} from '../shared/language.js';
import {el, fieldHelp, helpNote, hint} from '../shared/ui.js';

const operation = 'saveRestApiSettings';
const sections = [
	{title: 'Access', fields: ['allowednetworks']},
	{title: 'Request Log', fields: ['log_level', 'log_days', 'log_mb']},
];

// One-line helpers stay visible; longer text moves into a popover next to the field.
function annotate(form) {
	const help = {
		allowednetworks: 'Addresses or networks (for example 192.168.1.0/24 or 2001:db8::/48), separated by spaces. Empty allows any address ' +
			'that can reach the WebUI. The firewall rules still apply.',
		log_level: 'Each entry has the time, client address, method, path, status and duration; never a request body, a query value or a key secret.',
		log_days: 'Entries older than this are removed.',
		log_mb: 'When the log reaches this size, the oldest entries are removed.',
	};
	for (const [name, text] of Object.entries(help)) {
		const control = form.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');
		const row = control?.closest('[data-field]');
		if (row) fieldHelp(row, message(text));
	}
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request('/api/v1/system/rest-api/settings', {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const descriptor = registry.operations[operation];
	if (!descriptor) {
		target.append(el('h2', message('Settings')), hint(message('Your key does not allow changing the REST API settings.')));
		return;
	}
	settingsForm(target, {operation, descriptor, values: state, title: message('Settings'), submit: 'Save', api, signal, sections,
		saved: receipt => ctx.reload(receipt.message)});
	annotate(target.querySelector('form'));
}
