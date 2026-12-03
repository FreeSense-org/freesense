/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > Dynamic DNS > RFC 2136 Clients, as on 1.2: list with cached IPv4 and IPv6 addresses and one editor.
import {message as t, serverMessage} from '../shared/language.js';
import {recordList} from '../shared/record-list.js';
import {editorDialog, rowCommand, settingsForm} from '../shared/settings-form.js';
import {el, hint, iconButton} from '../shared/ui.js';
import {forceButton, stateBadge, withHelp} from './dynamic-dns.js';

const PAGE = '/services/dynamic-dns/rfc2136';
const HELP = {
	interface: 'Interface to monitor for updates. Its address is used in the updated DNS record.',
	host: 'Fully qualified hostname of the host to be updated.',
	zone: 'Hostname zone (optional).',
	keyname: 'This must match the setting on the DNS server.',
	keydata: 'Secret TSIG domain key. Leave blank to keep the saved one.',
	usepublicip: 'If the interface IP is private, attempt to fetch and use the public IP instead.',
	updatesource: 'Interface or address from which the firewall sends the DNS update request.',
	updatesourcefamily: 'Address family to use for sourcing updates.',
	descr: 'A description for administrative reference (not parsed).',
};

function editor({host, signal, api, operations, data, index, copy, saved}) {
	const client = data.clients[index ?? copy];
	const values = client ? {...client} : {interface: 'wan', keyalgorithm: 'hmac-md5', ttl: '60', recordtype: 'both', updatesource: '', updatesourcefamily: ''};
	if (copy !== undefined) values.host = '';
	delete values.hasKey;
	Object.assign(values, {keydata: '', revision: data.revision});
	const state = {force: false};
	editorDialog({host, signal}, body => {
		settingsForm(body, {operation: 'saveRfc2136Client', descriptor: withHelp(operations.saveRfc2136Client, HELP), values, api, signal,
			title: t(index === undefined ? 'Add RFC 2136 client' : 'Edit RFC 2136 client'), submit: t('Save'),
			hidden: {id: () => index, copy: () => copy, force: () => state.force},
			sections: [
				{title: t('RFC 2136 Client'), icon: 'refresh', fields: ['enable', 'interface', 'host', 'zone', 'ttl', 'recordtype', 'descr']},
				{title: t('Server and key'), icon: 'key', fields: ['keyname', 'keyalgorithm', 'keydata', 'server', 'usetcp']},
				{title: t('Advanced'), icon: 'sliders', disclosure: true, fields: ['usepublicip', 'updatesource', 'updatesourcefamily']},
			],
			saved});
		const form = body.querySelector('form');
		if (index !== undefined) forceButton(form, state);
		if (client?.hasKey) form.querySelector('[name="keydata"]').placeholder = t('Saved; leave blank to keep it');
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
	const cached = row => {
		const box = el('div');
		box.append(el('div', t('IPv4: {address}', {address: row.cached ?? t('N/A')})), el('div', t('IPv6: {address}', {address: row.cached6 ?? t('N/A')})));
		return box;
	};
	recordList(content, {
		signal,
		rows: data.rows.map(row => ({...row, disabled: !row.enabled})),
		search: t('Search RFC 2136 clients'), noun: t('RFC 2136 client'), nouns: t('RFC 2136 clients'),
		empty: t('No RFC 2136 clients yet.'),
		create: operations.saveRfc2136Client ? {label: t('Add client'), open: () => open({})} : null,
		text: row => [row.interface, row.server, row.hostname, row.cached ?? '', row.cached6 ?? '', row.description].join(' '),
		columns: [
			{title: t('Status'), cell: stateBadge},
			{title: t('Interface'), cell: row => row.interface},
			{title: t('Server'), cell: row => row.server},
			{title: t('Hostname'), cell: row => row.hostname},
			{title: t('Cached IP'), cell: cached},
			{title: t('Description'), cell: row => row.description},
		],
		actions: row => {
			const name = row.hostname || row.description;
			const list = [];
			if (operations.saveRfc2136Client) {
				list.push(iconButton('edit', t('Edit client {name}', {name}), () => open({index: row.index})),
					iconButton('copy', t('Copy client {name}', {name}), () => open({copy: row.index})));
			}
			if (operations.forceRfc2136Update && row.enabled) list.push(command(row, 'forceRfc2136Update', 'refresh', t('Update {name} now', {name})));
			if (operations.toggleRfc2136Client) {
				list.push(command(row, 'toggleRfc2136Client', row.enabled ? 'pause' : 'play',
					t(row.enabled ? 'Disable client {name}' : 'Enable client {name}', {name})));
			}
			if (operations.removeRfc2136Client) {
				list.push(command(row, 'removeRfc2136Client', 'delete', t('Delete client {name}', {name}),
					{danger: true, confirmation: t('Delete client {name}?', {name})}));
			}
			return list;
		},
	});
	const note = hint(t('Updates need a DNS server under System > General Setup, or one learned from DHCP or PPP on WAN.'));
	note.classList.add('mt-5');
	content.append(note);
}
