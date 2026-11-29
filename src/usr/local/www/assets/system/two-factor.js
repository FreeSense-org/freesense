/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > User Manager > Two-Factor: who has to use a second factor, how codes are checked, and the state of the clock
// and of secure shell. A user sets it up under Account > Security; the Users tab shows each account's state and resets it.
import {settingsForm, multiselectField} from '../shared/settings-form.js';
import {message} from '../shared/language.js';
import {badge, banner, el, fieldHelp, hint, panel} from '../shared/ui.js';
import {CLOCK_WARNING} from '../shell/two-factor-enrolment.js';

const HELP = {
	users: 'A required user without it sets it up at the next sign-in.',
	groups: 'Applies to every member, also members added later.',
	sshAfterKey: 'Without this, an SSH key signs in on its own.',
	window: 'Accepted clock difference in 30 second steps, before and after.',
	recoveryCodes: 'Codes created at setup. Existing codes stay as they are.',
	failures: 'Wrong codes within 15 minutes that lock the codes of an account.',
	lockMinutes: 'Minutes the codes of a locked account are refused.',
};

function sshState(state) {
	if (!state.ssh.enabled) return message('Secure shell is off');
	return message(state.ssh.authentication === 'enabled' ? 'On, public keys only'
		: state.ssh.authentication === 'both' ? 'On, public key and password' : 'On, public key or password');
}

function statusPanel(state) {
	const box = panel(message('Status'), false, {icon: 'info', description: message('What codes depend on, and how many accounts use them.')});
	const enrolled = state.users.filter(user => user.enrolled).length;
	const pending = state.users.filter(user => user.required && !user.enrolled).length;
	const clock = state.clockSynchronised === null ? badge(message('Unknown'), 'neutral')
		: badge(message(state.clockSynchronised ? 'Synchronized' : 'Not synchronized'), state.clockSynchronised ? 'pass' : 'warn');
	const users = el('a', message('{n} of {total} accounts', {n: enrolled, total: state.users.length}));
	users.href = '/system/user-manager';
	users.dataset.page = '';
	const list = el('dl');
	list.dataset.twoFactorStatus = '';
	for (const [label, value] of [['Clock', clock], ['Secure shell', sshState(state)],
		['SSH code module', badge(message(state.ssh.moduleInstalled ? 'Installed' : 'Not installed'), state.ssh.moduleInstalled ? 'pass' : 'warn')],
		['Using two-factor authentication', users], ['Required, not yet set up', String(pending)]]) {
		const pair = el('div'), detail = el('dd');
		detail.append(value);
		pair.append(el('dt', message(label)), detail);
		list.append(pair);
	}
	box.append(list);
	return box;
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request('/api/v1/system/user-manager/two-factor', {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	if (state.clockSynchronised === false) target.append(banner(message(CLOCK_WARNING), undefined, 'warn'));
	if (!state.ssh.moduleInstalled && state.users.some(user => user.enrolled || user.required)) {
		target.append(banner(message('The SSH code module is not installed: these users cannot sign in to SSH with a password.'), undefined, 'warn'));
	}
	if (state.ssh.applied === false) target.append(banner(message('The SSH two-factor settings are not applied. SSH may not ask for a code, or may refuse these accounts.'), undefined, 'warn'));
	const descriptor = registry.operations.saveTwoFactorSettings;
	const section = el('section');
	section.dataset.twoFactorSettings = '';
	if (!descriptor || !state.canEdit) {
		section.append(el('h2', message('Two-Factor')), hint(message('Your key does not allow changing the two-factor settings.')), statusPanel(state));
		target.append(section);
		return;
	}
	const values = {revision: state.revision, ...state.settings,
		users: state.users.filter(user => user.marked).map(user => user.name),
		groups: state.groups.filter(group => group.marked).map(group => group.name)};
	const userNames = state.users.map(user => [user.name, user.name + (user.enrolled ? ' (' + message('set up') + ')' : '')]);
	const groupNames = state.groups.map(group => [group.name, group.name]);
	settingsForm(target, {operation: 'saveTwoFactorSettings', descriptor, values, title: message('Two-Factor'), submit: 'Save', api, signal,
		saved: receipt => ctx.reload([receipt.message, ...(receipt.warnings ?? [])].join(' ')),
		fieldEditors: {byName: {users: multiselectField(userNames), groups: multiselectField(groupNames)}},
		sections: [
			{title: message('Required for'), icon: 'users', description: message('Anyone may turn it on; these accounts must.'), fields: ['users', 'groups']},
			{title: message('Codes and SSH'), icon: 'key', description: message('How codes are checked, at sign-in and for secure shell.'),
				fields: ['sshAfterKey', 'window', 'recoveryCodes', 'failures', 'lockMinutes']},
		]});
	const form = target.querySelector('form');
	for (const [name, text] of Object.entries(HELP)) {
		const control = form.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');
		const row = control?.closest('[data-field]') ?? (control?.matches('[data-multiselect]') ? control : null);
		if (row) {
			if (row.matches('[data-multiselect]')) row.querySelector('[data-repeat-body]').append(hint(message(text)));
			else fieldHelp(row, message(text));
		}
		if (control && !state.canEditSettings && !['users', 'groups'].includes(name)) control.disabled = true;
	}
	form.querySelector('[data-settings-section]').before(statusPanel(state));
}
