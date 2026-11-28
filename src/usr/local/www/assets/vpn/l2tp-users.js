/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// VPN > L2TP > Users (pinned vpn_l2tp_users.php and vpn_l2tp_users_edit.php): the user list with search; add and edit open a
// modal (Username, Password, IP Address); an empty password keeps the stored one. Users stay sorted by name, as pinned.
// Changes reach the running server with Apply on the Configuration tab. Controls come from shared/ui.js.
import {registerForm} from '../shared/commands.js';
import {message} from '../shared/language.js';
import {table} from '../shared/page-parts.js';
import {settingsForm} from '../shared/settings-form.js';
import {asIconButton, banner, button, countLabel, el, emptyState, errorOutput, iconButton, labeled, modal, rowActions, toolbar, toolbarFill} from '../shared/ui.js';

const endpoint = '/api/v1/vpn/l2tp';
let serial = 0;

function openEditor(content, state, row, operation, descriptor, api, signal, reload) {
	const editor = modal({host: content, signal});
	const dialog = editor.dialog;
	content.append(dialog);
	const values = {revision: state.revision, id: row?.id ?? '', username: row?.username ?? '', ip: row?.ip ?? ''};
	settingsForm(dialog, {operation, descriptor, values, title: row ? message('Edit user') : message('Add user'), submit: message('Save'), api, signal,
		alwaysSubmit: ['username', 'ip'],
		sections: [{title: 'User', icon: 'users', description: row ? message('Leave the password empty to keep it.') : message('The user name and password the client signs in with.'),
			fields: ['id', 'username', 'password', 'ip']}],
		saved: async () => { editor.close(); await reload(message('User saved. Apply the L2TP configuration to update the running server.')); }});
	const form = dialog.querySelector('form');
	const heading = dialog.querySelector('h2');
	heading.id = 'l2tp-user-' + (++serial);
	editor.labelBy(heading);
	const id = form.querySelector('[name="id"], [data-computed="id"]');
	if (id) { id.type = 'hidden'; id.closest('[data-field]').hidden = true; }
	form.querySelector('[data-form-actions]')?.prepend(button(message('Cancel'), () => editor.close()));
	editor.open();
}

function deleteForm(row, state, descriptor, api, signal, reload) {
	const form = el('form');
	const submit = el('button', message('Delete'));
	submit.type = 'submit';
	submit.setAttribute('aria-label', message('Delete {name}', {name: row.username}));
	asIconButton(submit, 'delete', 'danger');
	form.append(submit, errorOutput());
	registerForm(form, {descriptor, signal, computed: {revision: () => state.revision, id: () => row.id},
		confirmation: () => message('Delete the L2TP user {name}?', {name: row.username}),
		async execute(body) {
			await api.request(descriptor.path, {method: descriptor.method, command: 'removeL2tpUser', body, signal});
			if (!signal.aborted) await reload(message('User deleted.'));
		}});
	return form;
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request(endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const ops = registry.operations ?? {};
	const reload = text => ctx.reload(text);
	const bar = toolbar();
	const search = labeled(bar, message('Search users'), el('input'));
	search.type = 'search';
	const count = countLabel('user');
	bar.append(toolbarFill(), count);
	if (ops.createL2tpUser) bar.append(button(message('Add'), () => openEditor(target, state, null, 'createL2tpUser', ops.createL2tpUser, api, signal, reload), ''));
	const results = el('section');
	target.append(bar, results);
	if (state.radiusEnable) target.append(banner(message('RADIUS authentication is enabled. The local user database will not be used.'), undefined, 'warn'));
	const display = () => {
		const term = search.value.toLowerCase().trim();
		const body = [];
		for (const row of state.users) {
			if (term && ![row.username, row.ip].some(text => text.toLowerCase().includes(term))) continue;
			const actions = rowActions();
			if (ops.editL2tpUser) actions.append(iconButton('edit', message('Edit {name}', {name: row.username}),
				() => openEditor(target, state, row, 'editL2tpUser', ops.editL2tpUser, api, signal, reload)));
			if (ops.removeL2tpUser) actions.append(deleteForm(row, state, ops.removeL2tpUser, api, signal, reload));
			body.push([row.username, row.ip, actions]);
		}
		results.replaceChildren(body.length ? table([message('Username'), message('IP address'), message('Actions')], body, {sortable: [0]})
			: emptyState(state.users.length ? message('No matching users.') : message('No L2TP users yet.')));
		count.update(body.length);
	};
	search.addEventListener('input', display);
	display();
}
