/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// VPN > IPsec > Pre-Shared Keys (pinned vpn_ipsec_keys.php and vpn_ipsec_keys_edit.php): the key list with search, users with
// a stored IPsec key (read-only, edited in the User Manager), and the add/edit editor as a modal. Keys never reach the browser.
import {registerForm} from '../shared/commands.js';
import {settingsForm} from '../shared/settings-form.js';
import {asIconButton, badge, button, countLabel, el, emptyState, errorOutput, iconButton, labeled, modal, rowActions, toolbar, toolbarFill} from '../shared/ui.js';
import {table} from '../shared/page-parts.js';
import {message} from '../shared/language.js';
import {applyBanner, control, endpoint, showWhen} from './ipsec-tunnels.js';

let serial = 0;

function openEditor(content, state, row, descriptor, api, signal, reload) {
	const editor = modal({host: content, signal});
	content.append(editor.dialog);
	const values = row ? {revision: state.revision, id: row.id, ident: row.ident, type: row.type, psk: '', ident_type: row.identType,
		pool_address: row.poolAddress, pool_netbits: row.poolNetbits, dns_address: row.dnsAddress} : {revision: state.revision, id: '', type: 'PSK', ident_type: 'none'};
	settingsForm(editor.dialog, {operation: 'saveIpsecKey', descriptor, values, title: row ? message('Edit Pre-Shared Key') : message('Add Pre-Shared Key'),
		submit: 'Save', api, signal, alwaysSubmit: Object.keys(descriptor.fields),
		sections: [{title: 'Edit pre-shared-secret', icon: 'key', description: 'Identifier, secret type and the key.', fields: ['ident', 'type', 'psk']},
			{title: 'EAP options', icon: 'mobile', description: 'Per-user identifier type, address pool and DNS server (EAP only).',
				fields: ['ident_type', 'pool_address', 'pool_netbits', 'dns_address']}],
		saved: async () => { editor.close(); await reload('Saved IPsec Pre-Shared Key. Apply the changes to activate it.'); }});
	const form = editor.dialog.querySelector('form');
	const heading = editor.dialog.querySelector('h2');
	heading.id = 'ipsec-key-' + (++serial);
	editor.labelBy(heading);
	form.querySelector('[name="id"], [data-computed="id"]')?.closest('[data-field]')?.toggleAttribute('hidden', true);
	if (row) control(form, 'psk').placeholder = message('A key is stored; leave empty to keep it');
	showWhen(form, ['ident_type', 'pool_address', 'pool_netbits', 'dns_address'], () => control(form, 'type')?.value === 'EAP');
	form.querySelector('[data-form-actions]')?.prepend(button('Cancel', () => editor.close()));
	editor.open();
}

function deleteForm(row, state, descriptor, api, signal, reload) {
	const form = el('form');
	const submit = el('button', 'Delete');
	submit.type = 'submit';
	submit.setAttribute('aria-label', message('Delete key {name}', {name: row.ident}));
	asIconButton(submit, 'delete', 'danger');
	form.append(submit, errorOutput('id'), errorOutput());
	registerForm(form, {descriptor, signal, computed: {revision: () => state.revision, id: () => row.id},
		confirmation: () => message('Delete the pre-shared key of {name}?', {name: row.ident}),
		async execute(body) {
			await api.request(descriptor.path, {method: descriptor.method, command: 'removeIpsecKey', body, signal});
			if (!signal.aborted) await reload('Deleted IPsec Pre-Shared Key. Apply the changes to activate it.');
		}});
	return form;
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request(endpoint + '/keys', {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const ops = registry.operations ?? {};
	const reload = text => ctx.reload(message(text));
	applyBanner(target, state, ops, api, signal, reload);
	const bar = toolbar();
	const search = labeled(bar, message('Search keys'), el('input'));
	search.type = 'search';
	search.value = new URLSearchParams(location.search).get('q') ?? '';
	const count = countLabel('key');
	bar.append(toolbarFill(), count);
	if (ops.saveIpsecKey) bar.append(button(message('Add'), () => openEditor(target, state, null, ops.saveIpsecKey, api, signal, reload), ''));
	const results = el('section');
	target.append(bar, results);
	const display = () => {
		const term = search.value.toLowerCase().trim();
		const keep = new URLSearchParams(location.search);
		if (term) keep.set('q', term); else keep.delete('q');
		history.replaceState(history.state, '', location.pathname + (keep.size ? '?' + keep : ''));
		const body = [];
		for (const row of state.rows) {
			if (term && ![row.ident, row.type, row.poolAddress].some(v => (v ?? '').toLowerCase().includes(term))) continue;
			const actions = rowActions();
			if (ops.saveIpsecKey) actions.append(iconButton('edit', message('Edit key {name}', {name: row.ident}),
				() => openEditor(target, state, row, ops.saveIpsecKey, api, signal, reload)));
			if (ops.removeIpsecKey) actions.append(deleteForm(row, state, ops.removeIpsecKey, api, signal, reload));
			const eap = row.type === 'EAP' && row.poolAddress ? row.poolAddress + '/' + row.poolNetbits + (row.dnsAddress ? ' · DNS ' + row.dnsAddress : '') : '';
			body.push([row.ident, badge(row.type, 'info'), '••••••', eap, actions]);
		}
		for (const user of state.users) {
			if (term && !user.toLowerCase().includes(term)) continue;
			body.push([user, badge(message('User'), 'neutral'), '••••••', message('Edited in the User Manager'), rowActions()]);
		}
		results.replaceChildren(body.length ? table(['Identifier', 'Type', 'Pre-shared key', 'EAP options', 'Actions'], body, {sortable: [0, 1]})
			: emptyState(state.rows.length ? message('No matching keys.') : message('No pre-shared keys yet.')));
		count.update(body.length);
	};
	search.addEventListener('input', display, {signal});
	display();
	if (ctx.subPath.startsWith('/edit') && ops.saveIpsecKey) {
		const id = ctx.id;
		openEditor(target, state, id === null ? null : state.rows.find(r => r.id === id) ?? null, ops.saveIpsecKey, api, signal, reload);
	}
}
