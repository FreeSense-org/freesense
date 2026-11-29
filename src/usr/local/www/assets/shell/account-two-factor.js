/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Account > Security: the own two-factor authentication. Setting up is a short guide (password, scan, confirm, recovery
// codes), one step at a time. Turning it off and new recovery codes ask for the password and a code.
import {badge, el, errorOutput, labeled, style} from '../shared/ui.js';
import {registerForm} from '../shared/commands.js';
import {icon} from '../shared/icons.js';
import {message} from '../shared/language.js';
import {notify} from '../shared/notify.js';
import {clockWarning, enrolmentBlock, recoveryBlock} from './two-factor-enrolment.js';

const PATH = '/api/v1/session/two-factor';

export async function twoFactorSection(content, api, signal, operations) {
	if (!operations.beginTwoFactor) return;
	const section = el('section');
	section.className = 'account-form';
	section.dataset.twoFactor = '';
	content.append(section);
	let state;
	try {
		state = await api.request(PATH, {signal});
	} catch (error) {
		// A session opened with an API key, or an account from an authentication server, has nothing to manage here.
		if (error?.status === 403) { section.remove(); return; }
		throw error;
	}
	if (signal.aborted) return;
	if (!state.local) { section.remove(); return; }

	const heading = el('h2', message('Two-factor authentication'));
	const body = el('div');
	body.dataset.twoFactorBody = '';
	section.append(heading, body);

	// One form per step: the fields, the primary action, and Cancel where there is something to go back to.
	function step({name, label, fields, submit, send, done, cancel, before = [], danger = false}) {
		const descriptor = operations[name];
		const form = el('form');
		form.setAttribute('aria-label', message(label));
		form.append(...before);
		const inputs = {};
		for (const field of fields) {
			const input = el('input');
			input.name = field;
			input.type = field === 'password' ? 'password' : 'text';
			input.autocomplete = field === 'password' ? 'current-password' : 'one-time-code';
			input.maxLength = field === 'password' ? 1024 : 32;
			labeled(form, message(field === 'password' ? 'Password' : 'Verification code'), input);
			input.parentElement.append(errorOutput(field));
			inputs[field] = input;
		}
		const footer = el('footer');
		if (cancel) {
			const back = el('button', message('Cancel'));
			back.type = 'button';
			style(back, 'button.secondary');
			back.addEventListener('click', cancel);
			footer.append(back);
		}
		const button = el('button', message(submit));
		button.type = 'submit';
		button.disabled = true;
		if (danger) style(button, 'button.danger');
		else button.dataset.save = '';
		footer.append(button, errorOutput());
		form.append(footer);
		registerForm(form, {descriptor, signal, async execute(values) {
			const result = await api.request(descriptor.path, {method: descriptor.method, command: name, body: values, signal});
			if (signal.aborted) return;
			for (const input of Object.values(inputs)) input.value = '';
			for (const warning of result.warnings ?? []) notify(warning, {kind: 'warning'});
			if (done) notify(result.message);
			await send(result);
		}});
		return form;
	}

	function codes(list) {
		const done = el('button', message('I saved the codes'));
		done.type = 'button';
		done.dataset.recoveryDone = '';
		style(done, 'button');
		done.addEventListener('click', () => reload());
		body.replaceChildren(recoveryBlock(list), done);
		done.focus();
	}

	async function reload() {
		const next = await api.request(PATH, {signal});
		if (signal.aborted) return;
		state = next;
		show();
	}

	function status() {
		const line = el('p');
		line.dataset.twoFactorState = '';
		line.append(badge(message(state.enrolled ? 'On' : 'Off'), state.enrolled ? 'pass' : 'neutral'), ' ',
			message(state.enrolled ? 'Signing in asks for a code from your authenticator app.' : 'Only your password protects this account.'));
		return line;
	}

	function show() {
		const notes = [status()];
		if (state.clockSynchronised === false) notes.push(clockWarning());
		if (state.sshApplied === false && (state.enrolled || state.required)) {
			notes.push(el('p', message('The SSH two-factor settings are not applied. SSH may not ask for a code, or may refuse these accounts.')));
		}
		if (state.required) notes.push(el('p', message('Your administrator requires two-factor authentication for this account.')));
		if (!state.enrolled) {
			body.replaceChildren(...notes, step({name: 'beginTwoFactor', label: 'Set up two-factor authentication', fields: ['password'], submit: 'Set up',
				send: enrol => {
					body.replaceChildren(step({name: 'confirmTwoFactor', label: 'Confirm the first code', fields: ['code'], submit: 'Turn on',
						before: [enrolmentBlock(enrol)], cancel: () => show(), done: true, send: result => codes(result.recoveryCodes)}));
					body.querySelector('input').focus();
				}}));
			return;
		}
		notes.push(el('p', message('Unused recovery codes: {n}', {n: state.recoveryRemaining})));
		const actions = el('p');
		actions.dataset.twoFactorActions = '';
		const choose = (label, glyph, name, submit, send, danger) => {
			const control = el('button');
			control.type = 'button';
			style(control, danger ? 'button.danger' : 'button.secondary', 'button.small');
			control.append(icon(glyph), ' ' + message(label));
			control.addEventListener('click', () => {
				body.replaceChildren(status(), step({name, label, fields: ['password', 'code'], submit, danger, cancel: () => show(), done: true, send}));
				body.querySelector('input').focus();
			});
			actions.append(control);
		};
		choose('New recovery codes', 'refresh', 'renewTwoFactorRecovery', 'Create codes', result => codes(result.recoveryCodes), false);
		if (!state.required) choose('Turn off', 'close', 'disableTwoFactor', 'Turn off', () => reload(), true);
		body.replaceChildren(...notes, actions);
	}
	show();
}
