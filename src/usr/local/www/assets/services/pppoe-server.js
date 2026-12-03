/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > PPPoE Server (pinned services_pppoe.php and services_pppoe_edit.php). The list of server instances with search;
// add/edit open a tabbed modal (Server, Users, RADIUS); Delete removes an instance; Apply starts or stops the mpd5 servers to
// match the saved settings (the pinned page applied on save). Passwords and secrets are never sent to the browser: an empty
// password keeps the stored one. Controls come from shared/ui.js.
import {registerForm} from '../shared/commands.js';
import {message} from '../shared/language.js';
import {settingsForm} from '../shared/settings-form.js';
import {addButton, pageAdd, asIconButton, badge, banner, countLabel, el, emptyState, errorOutput, iconButton, labeled, modal, rowActions, tabbedPanels,
	toolbar, toolbarFill, formCancel} from '../shared/ui.js';
import {table} from '../shared/page-parts.js';

const page = '/services/pppoe-server';
const endpoint = '/api/v1' + page;
let serial = 0;

const SECTIONS = [
	{tab: 'Server', title: 'PPPoE Server Configuration', icon: 'pppoe-server', description: 'Interface, address pool and authentication.',
		fields: ['enable', 'interface', 'units', 'maxLogin', 'localip', 'remoteip', 'subnet', 'paporchap', 'descr', 'dns1', 'dns2'],
		help: 'Server Address is the address the PPPoE server gives to clients as their gateway: typically an unused address just outside the client range, never an address in use on this firewall. If DNS servers are entered they are given to all clients, otherwise LAN DNS and one WAN DNS.'},
	{tab: 'Users', title: 'User table', icon: 'users', description: 'Local users; leave a password empty to keep it.', fields: ['users']},
	{tab: 'RADIUS', title: 'RADIUS', icon: 'authentication', description: 'Authenticate users with RADIUS instead of the local table.',
		fields: ['radiusEnable', 'radiusAccounting', 'radiusBackup', 'radiusNasIp', 'radiusAcctUpdate', 'radiusIssueIps', 'radiusServer', 'radiusPort',
			'radiusAcctPort', 'radiusSecret', 'radiusServer2', 'radiusPort2', 'radiusAcctPort2', 'radiusSecret2'],
		help: 'Users will be authenticated using the RADIUS server specified below; the local user database will not be used. Standard ports are 1812 (authentication) and 1813 (accounting).'},
];

function interfaceEditor(interfaces) {
	return value => {
		const holder = el('div');
		const select = el('select');
		for (const [role, label] of Object.entries(interfaces)) select.add(new Option(label, role));
		select.value = typeof value === 'string' && value ? value : Object.keys(interfaces)[0] ?? '';
		labeled(holder, message('Interface'), select);
		return {group: holder.firstElementChild, read: () => select.value};
	};
}

function openEditor(content, data, row, operation, descriptor, api, signal, reload) {
	const editor = modal({host: content, signal, className: 'is-wide'});
	const dialog = editor.dialog;
	content.append(dialog);
	const values = row ? {...row, revision: data.revision} : {revision: data.revision, enable: true, units: 1, maxLogin: 1, subnet: 24, paporchap: 'pap', users: []};
	settingsForm(dialog, {operation, descriptor: {...descriptor, choiceLabels: {paporchap: {pap: 'PAP', chap: 'CHAP'}}}, values,
		title: row ? message('Edit PPPoE server {id}', {id: row.id}) : 'Add PPPoE server', submit: 'Save', api, signal,
		fieldEditors: {byName: {interface: interfaceEditor(data.interfaces)}},
		sections: SECTIONS.map(({title, icon, description, help, fields}) => ({title, icon, description, help, fields})),
		saved: async () => { editor.close(); await reload('PPPoE server saved. Apply the changes to start or restart the servers.'); }});
	const form = dialog.querySelector('form');
	const heading = dialog.querySelector('h2');
	heading.id = 'pppoe-dialog-' + (++serial);
	editor.labelBy(heading);
	const id = form.querySelector('[name="id"], [data-computed="id"]');
	if (id) { id.type = 'hidden'; id.closest('[data-field]').hidden = true; }
	// User passwords are typed, never shown.
	const mask = () => form.querySelectorAll('[data-repeat] input').forEach(input => {
		if (/Password/.test(input.labels?.[0]?.textContent ?? '')) { input.type = 'password'; input.autocomplete = 'new-password'; }
	});
	form.addEventListener('click', () => queueMicrotask(mask));
	mask();
	const panels = new Map([...form.querySelectorAll('[data-settings-section]')].map(panel => [panel.querySelector('[data-panel-title]')?.textContent, panel]));
	tabbedPanels(form, {label: message('PPPoE server sections'), tabs: SECTIONS.filter(section => panels.has(section.title)).map(section => ({
		key: section.tab.toLowerCase(), title: message(section.tab), icon: section.icon, panels: [panels.get(section.title)],
	}))});
	formCancel(form, () => editor.close());
	editor.open();
}

function deleteForm(row, state, descriptor, api, signal, reload) {
	const form = el('form');
	const submit = el('button', message('Delete'));
	submit.type = 'submit';
	submit.setAttribute('aria-label', message('Delete PPPoE server ') + row.id);
	asIconButton(submit, 'delete', 'danger');
	form.append(submit, errorOutput());
	registerForm(form, {descriptor, signal, computed: {revision: () => state.revision, id: () => row.id},
		confirmation: () => 'Delete the PPPoE server on ' + (state.interfaces[row.interface] ?? row.interface) + '? Apply afterwards to stop it.',
		async execute(body) {
			await api.request(descriptor.path, {method: descriptor.method, command: 'removePppoeServer', body, signal});
			if (!signal.aborted) await reload('PPPoE server deleted. Apply the changes to stop it.');
		}});
	return form;
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request(endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const ops = registry.operations ?? {};
	const reload = message => ctx.reload(message);
	const open = async row => {
		const data = await api.request(endpoint + '/edit' + (row ? '/' + row.id : ''), {signal});
		openEditor(target, data, data.row, row ? 'editPppoeServer' : 'createPppoeServer', ops[row ? 'editPppoeServer' : 'createPppoeServer'], api, signal, reload);
	};
	const bar = toolbar();
	const search = labeled(bar, message('Search PPPoE servers'), el('input'));
	search.type = 'search';
	const count = countLabel('server');
	bar.append(toolbarFill(), count);
	if (ops.createPppoeServer) pageAdd(signal, bar, addButton(message('Add'), () => open(null)));
	if (ops.applyPppServers) {
		const apply = el('form');
		const submit = el('button', message('Apply Changes'));
		submit.type = 'submit';
		apply.append(submit, errorOutput());
		registerForm(apply, {descriptor: ops.applyPppServers, signal, computed: {revision: () => state.revision}, async execute(body) {
			const receipt = await api.request(ops.applyPppServers.path, {method: ops.applyPppServers.method, command: 'applyPppServers', body, signal});
			if (!signal.aborted) await reload(receipt.message);
		}});
		bar.append(apply);
	}
	const results = el('section');
	target.append(bar, results, banner("Don't forget to add a firewall rule to permit traffic from PPPoE clients."));
	const display = () => {
		const term = search.value.toLowerCase().trim();
		const body = [];
		for (const row of state.rows) {
			const name = state.interfaces[row.interface] ?? row.interface.toUpperCase();
			if (term && ![name, row.localip, row.descr].some(text => text.toLowerCase().includes(term))) continue;
			const running = state.running['pppoe' + row.id];
			const status = !row.enable ? badge('Disabled') : running ? badge('Running', 'pass') : badge('Not running', 'warn');
			const actions = rowActions();
			if (ops.editPppoeServer || ctx.permissions.pppoeServerEditor) actions.append(iconButton('edit', message('Edit PPPoE server {id}', {id: row.id}), () => open(row)));
			if (ops.removePppoeServer) actions.append(deleteForm(row, state, ops.removePppoeServer, api, signal, reload));
			body.push([name, row.localip, String(row.units), row.descr, status, actions]);
		}
		results.replaceChildren(body.length ? table(['Interface', 'Local IP', 'Number of users', 'Description', 'Status', 'Actions'], body, {sortable: [0]})
			: emptyState(state.rows.length ? 'No matching servers.' : 'No PPPoE servers yet.'));
		count.update(body.length);
	};
	search.addEventListener('input', display);
	display();
	if (ctx.subPath.startsWith('/edit')) {
		const id = ctx.subPath.slice('/edit/'.length);
		await open(id ? state.rows.find(row => row.id === id) ?? null : null);
	}
}
