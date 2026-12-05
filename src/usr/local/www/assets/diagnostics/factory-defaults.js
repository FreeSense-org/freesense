/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Diagnostics > Factory Defaults (1.2 diag_defaults.php): erase every setting, user and optional package and restart with the factory
// configuration. 2.0 has no default password: the operator chooses the one of "admin" here and types the confirmation word.
import {registerForm} from '../shared/commands.js';
import {message as t} from '../shared/language.js';
import {banner, el, errorOutput, formActions, hint, labeled, panel, style} from '../shared/ui.js';

const endpoint = '/api/v1/diagnostics/factory-defaults';

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [data, registry] = await Promise.all([api.request(endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	const descriptor = registry.operations?.resetFactoryDefaults;
	if (signal.aborted) return;
	if (!descriptor) {
		target.append(banner(t('You may not reset this appliance.'), undefined, 'warn'));
		return;
	}
	target.append(banner(t('This erases every setting, user, key and optional package. The firewall restarts and only the factory configuration remains.'), undefined, 'warn'));
	if (data.error) {
		target.append(banner(t(data.error), undefined, 'error'));
		return;
	}
	const form = el('form');
	form.setAttribute('aria-label', t('Factory Defaults'));
	const after = panel('After the reset', false, {icon: 'info'});
	after.append(el('p', data.lan === null
		? t('Single interface {wan} by DHCP, the web console from private networks, user "admin".', {wan: data.wan})
		: t('WAN {wan} by DHCP, LAN {lan} {address}/24 with DHCP and the DNS Resolver, user "admin".', {wan: data.wan, lan: data.lan, address: data.address})));
	const login = panel('Administrator password', false, {icon: 'user',
		description: 'Choose the password of "admin" after the reset. There is no default password.'});
	labeled(login, t('New password of admin'), Object.assign(el('input'), {type: 'password', name: 'password', autocomplete: 'new-password', maxLength: 72}));
	login.append(errorOutput('password'));
	labeled(login, t('Repeat the password'), Object.assign(el('input'), {type: 'password', name: 'passwordConfirm', autocomplete: 'new-password', maxLength: 72}));
	login.append(errorOutput('passwordConfirm'));
	const confirmation = panel('Confirmation', false, {icon: 'warning'});
	labeled(confirmation, t('Confirmation word'), Object.assign(el('input'), {type: 'text', name: 'phrase', autocomplete: 'off', maxLength: 32}));
	confirmation.append(hint(t('Type {word} to continue.', {word: data.phrase})), errorOutput('phrase'));
	const submit = el('button', t('Reset to factory defaults'));
	submit.type = 'submit';
	style(submit, 'button.danger');
	form.append(after, login, confirmation, formActions(submit));
	const status = el('p');
	status.setAttribute('role', 'status');
	target.append(form, status);
	registerForm(form, {descriptor, signal,
		async execute(body) {
			try {
				const receipt = await api.request(descriptor.path, {method: descriptor.method, command: 'resetFactoryDefaults', body, signal});
				if (signal.aborted) return;
				status.textContent = t(receipt.message);
				for (const warning of receipt.warnings ?? []) status.append(el('br'), t('WARNING: {text}', {text: t(warning)}));
				submit.disabled = true;
				for (const field of form.querySelectorAll('input')) field.value = '';
			} catch (error) {
				if (typeof error?.status === 'number' || error?.fields) throw error;
				if (!signal.aborted) status.textContent = t('The firewall is rebooting.');
			}
		}});
}
