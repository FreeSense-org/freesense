/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > DNS Forwarder, as on 1.2: General Settings, Host Overrides and Domain Overrides, with Apply Changes while
// the saved settings differ from the running service.
import {applyChanges} from '../shared/apply-changes.js';
import {message as t, serverMessage} from '../shared/language.js';
import {recordList} from '../shared/record-list.js';
import {editorDialog, multiselectField, rowCommand, serviceToggle, settingsForm} from '../shared/settings-form.js';
import {banner, el, hint, iconButton} from '../shared/ui.js';
import {withHelp} from './dynamic-dns.js';

const PAGE = '/services/dns-forwarder';
const READ = '/api/v1' + PAGE;
const HELP = {
	regdhcpstatic: 'IPv4 and IPv6 DHCP static mappings are registered so their names can be resolved. Set the domain under System > General Setup.',
	dhcpfirst: 'DHCP mappings are resolved before the manual list of names. This only affects the name given for a reverse lookup (PTR).',
	no_system_dns: 'The configured system DNS servers are ignored and custom "server=" options must be used.',
	strict_order: 'Query the DNS servers one after the other in the order of System > General Setup, rather than all at once.',
	domain_needed: 'Do not forward A or AAAA queries for plain names, without dots, to upstream servers.',
	no_private_reverse: 'Do not forward reverse lookups for private (RFC 1918) addresses unless a domain override names a server for them.',
	port: 'Normally left blank. Change it when another service needs TCP and UDP port 53.',
	interface: 'Interface addresses the forwarder answers on; queries to other addresses are discarded. Nothing selected means all.',
	strictbind: 'Bind only to the selected addresses instead of discarding queries to others. This does not work with IPv6.',
	custom_options: 'Additional dnsmasq options, separated by a space or newline. Changing them needs the custom options privilege.',
};

async function load(ctx, path) {
	const {target: content, api, signal} = ctx;
	const [data, registry] = await Promise.all([api.request(READ, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return null;
	const operations = registry.operations;
	await applyChanges(content, {operations, operation: 'applyDnsForwarder', api, signal,
		changedText: t('The DNS forwarder configuration has been changed. The changes must be applied for them to take effect.')});
	if (signal.aborted) return null;
	if (data.enable && !data.installed) content.append(banner(t('Saved; needs a package that is not installed') + ' (dns/dnsmasq).', undefined, 'warn'));
	const done = receipt => ctx.navigate(path + location.search, serverMessage(receipt.message));
	return {content, api, signal, data, operations, done};
}

function general({content, api, signal, data, operations, done}) {
	const descriptor = operations.saveForwarderSettings;
	if (!descriptor) {
		content.append(el('p', t('You may view the DNS Forwarder but not change it.')));
		return;
	}
	const values = Object.fromEntries(Object.keys(descriptor.fields).map(name => [name, data[name]]));
	const settings = settingsForm(content, {operation: 'saveForwarderSettings', descriptor: withHelp(descriptor, HELP), values, api, signal,
		title: t('General DNS Forwarder Options'), submit: t('Save'), textareas: ['custom_options'],
		accordion: 'dns-forwarder',
		fieldEditors: {byName: {interface: multiselectField()}},
		sections: [
			{title: t('DNS Forwarder'), icon: 'network', disclosure: true, open: true, fields: ['enable', 'port', 'interface', 'strictbind']},
			{title: t('DNS Query Forwarding'), icon: 'exchange', disclosure: true, fields: ['no_system_dns', 'strict_order', 'domain_needed',
				'no_private_reverse']},
			{title: t('DHCP Registration'), icon: 'leases', disclosure: true, fields: ['regdhcpstatic', 'dhcpfirst']},
			{title: t('Advanced'), icon: 'sliders', disclosure: true, fields: ['custom_options']},
		],
		saved: done});
	serviceToggle(signal, {...settings, name: 'DNS Forwarder', enabled: data.enable, installed: data.installed, staged: true});
	const note = hint(t('With the forwarder enabled, the DHCP server hands out the firewall as DNS server. It uses the DNS servers of System > General Setup, or those learned on WAN.'));
	note.classList.add('mt-5');
	content.append(note);
}

function overrideEditor({content, api, signal, operations, done}, operation, title, values, index, sections) {
	editorDialog({host: content, signal}, body => {
		const help = operation === 'saveForwarderHost' ? {
			host: 'Name of the host, without the domain part, for example "myhost".',
			domain: 'Domain of the host, for example "example.com".',
			ip: 'IP address of the host, for example 192.168.100.100 or fd00:abcd::1.',
			descr: 'A description for administrative reference (not parsed).',
		} : {
			domain: 'Domain to override (it does not have to be a valid TLD), for example test, nas.home.arpa or 1.168.192.in-addr.arpa.',
			ip: 'Authoritative DNS server of this domain. # passes it on to the standard servers; ! forwards it nowhere.',
			source: 'Source address for queries to that server. Leave blank unless it is reached through a VPN tunnel.',
			descr: 'A description for administrative reference (not parsed).',
		};
		settingsForm(body, {operation, descriptor: withHelp(operations[operation], help), values, api, signal, title, submit: t('Save'),
			hidden: {index: () => index}, sections, saved: done});
	});
}

export async function renderGeneral(ctx) {
	const page = await load(ctx, PAGE);
	if (page) general(page);
}

export async function renderHosts(ctx) {
	const page = await load(ctx, PAGE + '/host-overrides');
	if (!page) return;
	const {content, api, signal, data, operations, done} = page;
	const open = row => overrideEditor(page, 'saveForwarderHost', t(row ? 'Edit host override' : 'Add host override'),
		{revision: data.revision, host: row?.host ?? '', domain: row?.domain ?? '', ip: row?.ip ?? '', descr: row?.descr ?? '',
			aliases: row?.aliases ?? []}, row?.index,
		[{title: t('Host Override Options'), icon: 'web-console', fields: ['host', 'domain', 'ip', 'descr']},
			{title: t('Additional Names for this Host'), icon: 'add', fields: ['aliases']}]);
	const names = row => [row.host, row.domain].filter(Boolean).join('.');
	recordList(content, {
		signal,
		rows: [...data.hosts].sort((a, b) => a.host.localeCompare(b.host)),
		search: t('Search host overrides'), noun: t('host override'), nouns: t('host overrides'), empty: t('No host overrides yet.'),
		create: operations.saveForwarderHost ? {label: t('Add host override'), open: () => open(null)} : null,
		text: row => [row.host, row.domain, row.ip, row.descr, ...row.aliases.map(names)].join(' '),
		columns: [
			{title: t('Host'), cell: row => {
				const box = el('div', row.host);
				if (row.aliases.length) box.append(hint(t('Aliases: {names}', {names: row.aliases.map(names).join(', ')})));
				return box;
			}},
			{title: t('Domain'), cell: row => row.domain},
			{title: t('IP'), cell: row => row.ip},
			{title: t('Description'), cell: row => row.descr},
		],
		actions: row => {
			const name = names(row);
			const list = [];
			if (operations.saveForwarderHost) list.push(iconButton('edit', t('Edit override {name}', {name}), () => open(row)));
			if (operations.removeForwarderHost) {
				list.push(rowCommand({icon: 'delete', label: t('Delete override {name}', {name}), command: 'removeForwarderHost',
					descriptor: operations.removeForwarderHost, values: {revision: data.revision, index: row.index}, danger: true,
					confirmation: t('Delete override {name}?', {name}), api, signal, done}));
			}
			return list;
		},
	});
	const note = hint(t('The forwarder answers lookups for these hosts with the given address instead of asking the upstream DNS servers.'));
	note.classList.add('mt-5');
	content.append(note);
}

export async function renderDomains(ctx) {
	const page = await load(ctx, PAGE + '/domain-overrides');
	if (!page) return;
	const {content, api, signal, data, operations, done} = page;
	const open = row => overrideEditor(page, 'saveForwarderDomain', t(row ? 'Edit domain override' : 'Add domain override'),
		{revision: data.revision, domain: row?.domain ?? '', ip: row?.ip ?? '', source: row?.source ?? '', descr: row?.descr ?? ''}, row?.index,
		[{title: t('Domain Override Options'), icon: 'network', fields: ['domain', 'ip', 'source', 'descr']}]);
	recordList(content, {
		signal,
		rows: [...data.domains].sort((a, b) => a.domain.localeCompare(b.domain)),
		search: t('Search domain overrides'), noun: t('domain override'), nouns: t('domain overrides'), empty: t('No domain overrides yet.'),
		create: operations.saveForwarderDomain ? {label: t('Add domain override'), open: () => open(null)} : null,
		text: row => [row.domain, row.ip, row.source, row.descr].join(' '),
		columns: [
			{title: t('Domain'), cell: row => row.domain},
			{title: t('Lookup Server IP Address'), cell: row => row.source ? row.ip + '@' + row.source : row.ip},
			{title: t('Description'), cell: row => row.descr},
		],
		actions: row => {
			const name = row.domain;
			const list = [];
			if (operations.saveForwarderDomain) list.push(iconButton('edit', t('Edit override {name}', {name}), () => open(row)));
			if (operations.removeForwarderDomain) {
				list.push(rowCommand({icon: 'delete', label: t('Delete override {name}', {name}), command: 'removeForwarderDomain',
					descriptor: operations.removeForwarderDomain, values: {revision: data.revision, index: row.index}, danger: true,
					confirmation: t('Delete override {name}?', {name}), api, signal, done}));
			}
			return list;
		},
	});
	const note = hint(t('Lookups for these domains and their subdomains go to the given server. For several servers of one domain, add one entry each.'));
	note.classList.add('mt-5');
	content.append(note);
}

export async function render(ctx) {
	await renderGeneral(ctx);
}
