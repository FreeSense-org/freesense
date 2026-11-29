/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {style, el, errorOutput, labeled} from '../shared/ui.js';
import {registerForm,RequestError} from '../shared/commands.js';
import {icon as fontIcon} from '../shared/icons.js';
import {message} from '../shared/language.js';
import {twoFactorSection} from './account-two-factor.js';

const states = {active:'Active', expired:'Expired', revoked:'Revoked', unavailable:'Unavailable'};

// The signed-in local user changes their own password here; the command is the one the User Manager page uses.
function passwordSection(content,api,signal,descriptor) {
	const form = el('form');
	form.className = 'account-form';
	form.setAttribute('aria-label',message('Change password'));
	form.append(el('h2',message('Change password')));
	const inputs = {};
	for (const [name,label,complete] of [['current','Current password','current-password'],['new','New password','new-password'],['confirm','Confirmation','new-password']]) {
		const input = el('input');
		input.type = 'password';
		input.name = name;
		input.autocomplete = complete;
		labeled(form,message(label),input);
		input.parentElement.append(errorOutput(name));
		inputs[name] = input;
	}
	const footer = el('footer'), button = el('button');
	button.append(fontIcon('save'),document.createTextNode(message('Save')));
	button.type = 'submit'; button.disabled = true; button.dataset.save = '';
	footer.append(button,errorOutput());
	form.append(footer);
	registerForm(form,{descriptor,signal,
		async execute(body) {
			if (body.new !== body.confirm) throw new RequestError(422,{message:message('The passwords do not match.'),fields:{confirm:message('The passwords do not match.')}});
			await api.request(descriptor.path,{method:descriptor.method,command:'changeOwnPassword',body,signal});
			if (signal.aborted) return;
			for (const input of Object.values(inputs)) input.value = '';
			form.querySelector('[data-password-saved]')?.remove();
			const done = el('p',message('Password changed.'));
			done.dataset.passwordSaved = ''; done.setAttribute('role','status');
			form.querySelector('h2').after(done);
		}});
	content.append(form);
}

export async function securityPage(content,api,signal,revoked,permissions = {ownApiKeys:true}) {
	const [inventory,registry] = await Promise.all([permissions.ownApiKeys ? api.request('/api/v1/me/api-keys',{signal}) : null,api.request('/api/v1/forms',{signal})]);
	if (signal.aborted) return;
	if (permissions.ownPassword && registry.operations.changeOwnPassword) passwordSection(content,api,signal,registry.operations.changeOwnPassword);
	if (permissions.twoFactor) await twoFactorSection(content,api,signal,registry.operations);
	if (signal.aborted) return;
	if (inventory === null) return;
	const section = el('section');
	section.className = 'account-form';
	section.append(el('h2',message('API keys')));
	const frame = el('div'), table = el('table'), header = table.createTHead().insertRow();
	style(frame, 'tableWrap'), frame.dataset.tableWrap = '';
	for (const name of ['Key ID','Status','Created','Expires','Access']) {
		const item = el('th',message(name));
		item.scope = 'col'; header.append(item);
	}
	const body = table.createTBody();
	const date = new Intl.DateTimeFormat(document.documentElement.lang,{dateStyle:'medium',timeStyle:'short'});
	for (const key of inventory.keys) {
		const row = body.insertRow(), ident = row.insertCell();
		ident.append(el('code',key.id ?? message('Unavailable')));
		if (key.session) ident.append(document.createTextNode(' · '+message('Browser session')));
		if (key.current) ident.append(document.createTextNode(' · '+message('This key')));
		row.insertCell().textContent = message(states[key.state] ?? 'Unavailable');
		row.insertCell().textContent = key.created === null ? '—' : date.format(key.created*1000);
		row.insertCell().textContent = key.expires === null ? message(key.state === 'unavailable' ? 'Unavailable' : 'No expiry') : date.format(key.expires*1000);
		row.insertCell().textContent = message(key.readonly ? 'Read-only' : 'Account permissions');
	}
	frame.append(table);
	if (inventory.total) section.append(frame);
	else section.append(el('p',message('You have no personal API keys.')));
	if (inventory.keys.length < inventory.total) section.append(el('p',message('Showing {shown} of {total} personal API keys.',
		{shown:inventory.keys.length,total:inventory.total})));
	const descriptor = registry.operations.revokeOwnApiKeys;
	if (descriptor && inventory.total) {
		const form = el('form'), footer = el('footer'), button = el('button',message('Revoke all my API keys'));
		style(button, 'button.danger'); button.type = 'submit'; button.disabled = true;
		form.append(el('p',message('Revoking your keys also signs you out. Each application using one of these keys will need a new key.')),
			button,errorOutput());
		registerForm(form,{descriptor,signal,computed:{revision:()=>inventory.revision,confirmation:()=>'revoke-all'},
			confirmation:()=>message('Revoke all {count} of your personal API keys, including this key, and sign out?',{count:inventory.total}),
			async execute(body) {
				await api.request(descriptor.path,{method:descriptor.method,command:'revokeOwnApiKeys',body,signal});
				if (!signal.aborted) revoked();
			}});
		footer.append(form); section.append(footer);
	}
	content.append(section);
}
