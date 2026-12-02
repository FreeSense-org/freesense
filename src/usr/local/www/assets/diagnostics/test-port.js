/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {style, button, el} from '../shared/ui.js';
import {settingsForm} from '../shared/settings-form.js';
import {message as translated} from '../shared/language.js';

const operation = 'runTestPort';

export async function testPortPage(content, api, signal) {
	const [{values, sources}, {operations}] = await Promise.all([
		api.request('/api/v1/diagnostics/test-port', {signal}), api.request('/api/v1/forms', {signal}),
	]);
	if (signal.aborted || !operations[operation]) return;
	const descriptor = operations[operation];
	const choices = {auto: 'Any', ...sources.ipv4, ...sources.ipv6};
	const output = el('section');
	output.setAttribute('aria-live', 'polite');
	const query = new URLSearchParams(location.search);
	const target = query.get('host');
	const initial = {};
	if (target && new TextEncoder().encode(target).length <= descriptor.fields.host.maxBytes) {
		initial.host = target;
		if (target.includes(':')) initial.family = 'ipv6';
	}
	if (/^[1-9][0-9]{0,4}$/.test(query.get('port') ?? '') && Number(query.get('port')) <= descriptor.fields.port.max) initial.port = Number(query.get('port'));
	settingsForm(content, {operation, api, signal, values: {...values, ...initial, source: 'auto'},
		descriptor: {...descriptor, fields: {...descriptor.fields, source: {...descriptor.fields.source, type: 'enum', choices: Object.keys(choices)}},
			choiceLabels: {family: {ipv4: 'IPv4', ipv6: 'IPv6'}, source: choices}},
		alwaysSubmit: ['source'], title: 'Test Port settings', submit: 'Test port',
		saved(result) {
			const host = content.querySelector('[name=host]').value, port = content.querySelector('[data-computed=port]').value;
			const text = result.ok ? 'Port test to host: ' + host + ' Port: ' + port + ' successful.'
				: result.timed_out ? 'The connection attempt timed out.'
				: content.querySelector('[data-computed=showtext]').checked
					? 'No output received, or connection failed. Try with "Show remote text" unchecked first.' : 'Connection failed.';
			output.replaceChildren(el('h2', translated('Test Port results')), el('p', text));
			if (result.oversized) output.append(el('p', translated('The server sent more text than can be shown.')));
			if (result.output) {
				const pre = el('pre', result.output);
				output.append(pre, button(translated('Copy'), () => navigator.clipboard?.writeText(result.output)));
			}
		}});
	const note = el(
		'p',
		translated('Tests whether a host accepts TCP connections on a port. UDP cannot be tested this way, because there is no reliable way to tell whether a UDP port accepts connections. Showing the remote text takes 10 seconds or more.'));
	style(note, 'quiet');
	const family = content.querySelector('[name=family]'), source = content.querySelector('[name=source]');
	const updateSources = () => {
		const selected = source.value;
		const current = {auto: 'Any', ...sources[family.value]};
		source.replaceChildren(...Object.entries(current).map(([key, label]) => new Option(label, key)));
		source.value = Object.hasOwn(current, selected) ? selected : 'auto';
	};
	family.addEventListener('change', updateSources, {signal});
	updateSources();
	content.append(note, output);
}
