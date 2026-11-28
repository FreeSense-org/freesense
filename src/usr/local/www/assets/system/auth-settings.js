/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > User Manager > Settings. How long an idle web session lasts, which server signs users in (the Local Database or a
// configured LDAP or RADIUS server) and whether console and SSH logins use it too. A second panel tests the chosen server
// (the pinned "Save & Test"). The pinned password hash choice is gone: 2.0 hashes with bcrypt only (planning/system-menu-gaps.md, package D).
import {settingsForm} from '../shared/settings-form.js';
import {message} from '../shared/language.js';
import {badge, el, fieldHelp, helpNote, hint} from '../shared/ui.js';

const stepLabels = {connect: 'Connection', bind: 'Bind', containers: 'Organizational units', server: 'RADIUS server', user: 'User check'};

function annotate(form, state) {
	const help = {
		session_timeout: 'Minutes of inactivity before a web session ends. 0 never ends an idle session (the 8 hour limit still applies). NOTE: 0 is a security risk!',
		authmode: 'Users sign in against this server first; the Local Database is the fallback. Privileged local accounts always use their local password.',
		shellauth: 'If a RADIUS server is selected it is used for console and SSH logins; otherwise the Local Database is. Equivalent local users with the expected privileges must exist first.',
		auth_refresh_time: 'Seconds to cache authentication results. Shorter times query the servers more often.',
	};
	for (const [name, text] of Object.entries(help)) {
		const row = form.querySelector('[name="' + name + '"], [data-computed="' + name + '"]')?.closest('[data-field]');
		if (row) fieldHelp(row, message(text));
	}
}

function showResult(box, report) {
	const list = el('ul');
	for (const step of report.steps) {
		const item = el('li');
		item.append(badge(step.ok ? message('OK') : message('Failed'), step.ok ? 'pass' : 'block'), ' ', message(stepLabels[step.step] ?? step.step));
		if (step.detail) item.append(' - ', step.detail);
		list.append(item);
	}
	box.replaceChildren(list);
	if (report.containers.length) {
		const found = el('p', message('Organizational units found') + ': ' + report.containers.slice(0, 20).join('; ') + (report.containers.length > 20 ? ' ...' : ''));
		box.append(found);
	}
	if (report.groups.length) box.append(el('p', message('Groups') + ': ' + report.groups.join(', ')));
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request('/api/v1/system/user-manager/settings', {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const descriptor = registry.operations.saveAuthSettings;
	if (!descriptor) {
		target.append(el('h2', message('Settings')), hint(message('Your key does not allow changing the user manager settings.')));
		return;
	}
	const names = Object.keys(state.servers);
	const shown = {...descriptor, fields: {...descriptor.fields, authmode: {type: 'enum', required: true, label: descriptor.fields.authmode.label, choices: names}},
		choiceLabels: {authmode: state.servers}};
	settingsForm(target, {operation: 'saveAuthSettings', descriptor: shown, values: state, title: message('Settings'), submit: 'Save', api, signal,
		saved: receipt => ctx.reload(receipt.message), sections: [{title: 'Settings', fields: ['session_timeout', 'authmode', 'shellauth', 'auth_refresh_time']}]});
	annotate(target.querySelector('form'), state);

	const testDescriptor = registry.operations.testAuthServer;
	if (!testDescriptor || names.length < 2) return;
	const external = names.filter(name => name !== 'Local Database');
	const test = {...testDescriptor, fields: {...testDescriptor.fields, authmode: {type: 'enum', required: true, label: testDescriptor.fields.authmode.label, choices: external}},
		choiceLabels: {authmode: Object.fromEntries(external.map(name => [name, state.servers[name]]))}};
	const result = el('div');
	result.setAttribute('role', 'status');
	result.dataset.testResult = '';
	settingsForm(target, {operation: 'testAuthServer', descriptor: test, values: {
		authmode: external.includes(state.authmode) ? state.authmode : external[0], test_username: '', test_password: ''},
		title: message('Test'), submit: 'Test', api, signal, saved: receipt => showResult(result, receipt),
		sections: [{title: 'Test', fields: ['authmode', 'test_username', 'test_password']}]});
	const form = target.querySelectorAll('form')[1];
	form.append(result);
	const user = form.querySelector('[name="test_username"]')?.closest('[data-field]');
	if (user) user.append(
		helpNote(
		message(
		'RADIUS needs a user name and password to test. For LDAP they are optional: without them only the connection, bind and containers are checked.')));
}
