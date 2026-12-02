/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > Dynamic DNS > Dynamic DNS Clients, as on 1.2: the client list with state and cached address, row actions
// (edit, copy, enable or disable, force update, delete) and one editor whose fields follow the service type.
import {message as t, serverMessage} from '../shared/language.js';
import {recordList} from '../shared/record-list.js';
import {editorDialog, rowCommand, settingsForm} from '../shared/settings-form.js';
import {badge, button, el, hint, iconButton, showWhen, tableWrap, theme} from '../shared/ui.js';

const PAGE = '/services/dynamic-dns';
// Fields only some service types use; the server sends which ones per type.
const BY_TYPE = ['domainname', 'resultmatch', 'updateurl', 'requestif', 'curl_ipresolve_v4', 'curl_ssl_verifypeer', 'username', 'host', 'mx',
	'wildcard', 'proxied', 'zoneid', 'ttl', 'maxcacheage'];
const HELP = {
	interface: 'If the interface IP address is private the public IP address will be fetched and used instead.',
	requestif: 'This is almost always the same as the Interface to Monitor.',
	check_ip_mode: 'By default, the Check IP service will only be used if a private address is detected.',
	host: 'Enter the host name. Azure, Cloudflare, Linode, LuaDNS, Porkbun and Name.com: enter @ for an empty field. deSEC: enter the FQDN. DNSimple: enter only the domain name. DNS Made Easy: the Dynamic DNS ID, not a hostname. GleSYS: the record ID. he.net tunnelbroker: the tunnel ID.',
	domainname: 'The domain or subdomain zone handled by the provider.',
	mx: 'Set this only if a special MX record is needed; use a hostname, not an IP address. Not all services support this.',
	proxied: 'Enables the Cloudflare proxy: traffic is routed through their servers. By default it is disabled and your real IP address is exposed.',
	verboselog: 'Set a suitable default log level under Status > System Logs > Settings to see informational messages.',
	curl_ssl_verifypeer: 'When set, the server must provide a certificate chain this firewall can verify.',
	username: 'Required for all providers except Cloudflare, Custom, DigitalOcean, DNS Made Easy, FreeDNS, Linode and Namecheap. Azure: the application ID. Cloudflare: e-mail for the Global API Key, or the Zone ID for an API token. Custom: HTTP authentication user. DNSimple: account ID. Domeneshop: API token. Dreamhost: a record comment. GoDaddy and Porkbun: API key. Route 53: Access Key ID. No-IP group authentication: write # instead of the colon.',
	passwordfld: 'The password, API key or token of the provider. FreeDNS: the token after update.php? (v1) or u/ (v2). Route 53: Secret Access Key. Azure: client secret. Leave blank to keep the saved one.',
	zoneid: 'Azure: resource ID of the DNS zone. DNSimple: ID of the record to update. Route 53: AWS Zone ID.',
	updateurl: 'Only used by Custom entries. %IP% is replaced with the new address.',
	resultmatch: 'The exact answer of a successful update; leave blank to skip the check. %IP% is the new address. Separate several answers with | and write a literal | as \\|.',
	ttl: 'TTL for the DNS record.',
	maxcacheage: 'Days after which the record is updated even if the address did not change.',
	curl_proxy: 'Use the proxy configured under System > Advanced, Miscellaneous.',
	descr: 'For administrative reference. The dashboard shows it for Custom services.',
};

export function stateBadge(row) {
	const [text, tone] = {updated: ['Updated', 'pass'], failed: ['Failed', 'block'], pending: ['Not updated yet', 'neutral']}[row.state];
	const mark = badge(t(text), tone);
	if (row.message) mark.title = serverMessage(row.message);
	return mark;
}

// The server descriptor with the pinned help texts added.
export function withHelp(descriptor, help) {
	return {...descriptor, fields: Object.fromEntries(Object.entries(descriptor.fields).map(([name, spec]) =>
		[name, help[name] ? {...spec, help: help[name]} : spec]))};
}

// "Save & Force Update" beside Save: it presses Save with the force flag set, so Enter still means a plain Save. The shared
// command client reads the field values while the click is handled.
export function forceButton(form, state) {
	const save = form.querySelector('[type=submit]');
	const force = button(t('Save & Force Update'), () => {
		state.force = true;
		save.click();
		state.force = false;
	});
	force.dataset.forceSave = '';
	force.classList.remove(theme['button.small']); // as high as Cancel and Save beside it
	save.before(force);
}

function editor({host, signal, api, operations, data, index, copy, saved}) {
	const client = data.clients[index ?? copy];
	const values = client ? {...client} : {type: 'dyndns', interface: 'wan', requestif: 'wan', check_ip_mode: 'default', curl_ssl_verifypeer: true};
	if (copy !== undefined) values.host = '';
	delete values.hasPassword;
	Object.assign(values, {passwordfld: '', passwordfld_confirm: '', revision: data.revision});
	const state = {force: false};
	const descriptor = withHelp(operations.saveDynamicDnsClient, HELP);
	editorDialog({host, signal}, body => {
		settingsForm(body, {operation: 'saveDynamicDnsClient', descriptor, values, api, signal,
			title: t(index === undefined ? 'Add Dynamic DNS client' : 'Edit Dynamic DNS client'), submit: t('Save'),
			hidden: {id: () => index, copy: () => copy, force: () => state.force},
			textareas: ['resultmatch'],
			sections: [
				{title: t('Dynamic DNS Client'), icon: 'refresh', fields: ['disable', 'type', 'interface', 'requestif', 'check_ip_mode', 'descr']},
				{title: t('Record'), icon: 'network', fields: ['host', 'domainname', 'mx', 'wildcard', 'proxied', 'zoneid', 'ttl']},
				{title: t('Account'), icon: 'key', fields: ['username', 'passwordfld', 'passwordfld_confirm', 'updateurl', 'resultmatch']},
				{title: t('Advanced'), icon: 'sliders', disclosure: true, fields: ['verboselog', 'curl_ipresolve_v4', 'curl_ssl_verifypeer',
					'maxcacheage', ...(descriptor.fields.curl_proxy ? ['curl_proxy'] : [])]},
			],
			saved});
		const form = body.querySelector('form');
		if (index !== undefined) forceButton(form, state);
		for (const name of BY_TYPE) showWhen(form, [name], current => (data.providers[current.type] ?? []).includes(name));
		if (client?.hasPassword) form.querySelector('[name="passwordfld"]').placeholder = t('Saved; leave blank to keep it');
	});
}

export async function render(ctx) {
	const {target: content, api, signal} = ctx;
	const [data, registry] = await Promise.all([api.request('/api/v1' + PAGE, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const operations = registry.operations;
	const done = receipt => ctx.navigate(PAGE + location.search, serverMessage(receipt.message));
	const open = options => editor({host: content, signal, api, operations, data, saved: done, ...options});
	const command = (row, name, icon, label, extra = {}) => rowCommand({icon, label, command: name, descriptor: operations[name],
		values: {revision: data.revision, id: row.index}, api, signal, done, ...extra});
	recordList(content, {
		signal,
		rows: data.rows.map(row => ({...row, disabled: !row.enabled})),
		title: t('Dynamic DNS Clients'), search: t('Search Dynamic DNS clients'), noun: t('Dynamic DNS client'), nouns: t('Dynamic DNS clients'),
		empty: t('No Dynamic DNS clients yet.'),
		create: operations.saveDynamicDnsClient ? {label: t('Add client'), open: () => open({})} : null,
		text: row => [row.interface, row.service, row.hostname, row.cached ?? '', row.description].join(' '),
		columns: [
			{title: t('Status'), cell: stateBadge},
			{title: t('Interface'), cell: row => row.interface},
			{title: t('Service'), cell: row => row.service},
			{title: t('Hostname'), cell: row => row.hostname},
			{title: t('Cached IP'), cell: row => row.cached ?? t('N/A')},
			{title: t('Description'), cell: row => row.description},
		],
		actions: row => {
			const name = row.hostname || row.description || row.service;
			const list = [];
			if (operations.saveDynamicDnsClient) {
				list.push(iconButton('edit', t('Edit client {name}', {name}), () => open({index: row.index})),
					iconButton('copy', t('Copy client {name}', {name}), () => open({copy: row.index})));
			}
			if (operations.forceDynamicDnsUpdate && row.enabled) list.push(command(row, 'forceDynamicDnsUpdate', 'refresh', t('Update {name} now', {name})));
			if (operations.toggleDynamicDnsClient) {
				list.push(command(row, 'toggleDynamicDnsClient', row.enabled ? 'pause' : 'play',
					t(row.enabled ? 'Disable client {name}' : 'Enable client {name}', {name})));
			}
			if (operations.removeDynamicDnsClient) {
				list.push(command(row, 'removeDynamicDnsClient', 'delete', t('Delete client {name}', {name}),
					{danger: true, confirmation: t('Delete client {name}?', {name})}));
			}
			return list;
		},
	});
	const note = hint(t('A saved, enabled client is updated at once. An update can also be forced from the list or the editor.'));
	note.classList.add('mt-5');
	content.append(note);
}

// ---- Dashboard widget "Dynamic DNS Status" (1.2) ------------------------------------------------------------------------------
export function dynamicDnsWidget(data) {
	if (!data.rows.length) return el('p', t('No Dynamic DNS clients yet.'));
	const box = el('div');
	const grid = el('table');
	const head = grid.createTHead().insertRow();
	for (const title of ['Hostname', 'Cached IP', 'Status']) {
		const cell = el('th', t(title));
		cell.scope = 'col';
		head.append(cell);
	}
	const body = grid.createTBody();
	for (const row of data.rows) {
		if (!row.enabled) continue;
		const line = body.insertRow();
		line.insertCell().textContent = row.service.startsWith('Custom') && row.description ? row.description : row.hostname;
		line.insertCell().textContent = row.cached ?? t('N/A');
		line.insertCell().append(stateBadge(row));
	}
	box.append(tableWrap(grid));
	return box;
}
