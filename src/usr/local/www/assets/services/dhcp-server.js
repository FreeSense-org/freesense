/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > DHCP Server (pinned services_dhcp.php). The shell draws the tab row (Settings, then one tab per internal interface
// with a static IPv4 subnet); each interface tab has its settings, Apply Changes and the way to its static mappings.
import {serviceToggle, settingsForm} from '../shared/settings-form.js';
import {addButton, actionLink, banner, emptyState, iconButton, pageActions, panel, rowActions, toolbar, toolbarFill} from '../shared/ui.js';
import {table} from '../shared/page-parts.js';
import {annotate, deleteForm, editor, textArea, withListHelp} from './dhcpv6.js';
import {message} from '../shared/language.js';

export const base = '/services/dhcp';

/** The interface of a `/services/dhcp/<role>/...` address; LAN elsewhere. */
export const roleOf = path => /^\/services\/dhcp\/(lan|opt[1-9][0-9]{0,8})(?:\/|$)/.exec(path)?.[1] ?? 'lan';

export const help = {
	denyUnknown: 'Which clients get an address: all, those with a static mapping on any interface, or those with one on this interface.',
	ignoreClientIds: 'Do not record the client identifier of a request, for clients that dual boot with different identifiers.',
	dnsRegistrationPolicy: 'Overrides the server default for registering lease names with the DNS Resolver.',
	wins: 'WINS (NetBIOS name) servers handed to clients.',
	gateway: 'Leave blank for the router of the interface, or enter "none" for no router.',
	domain: 'The default is the domain name of this firewall.',
	domainSearchList: 'Domain names separated by semicolons, such as example.com;sub.example.com.',
	staticArp: 'Only hosts in static mappings with MAC and IP address reach the firewall here. In force even with the server off.',
	staticArpEntry: 'Create a permanent ARP table entry for this MAC and IP address pair.',
	macAllow: 'Full or partial MAC addresses that may use this pool, separated by commas. Every other address is denied.',
	macDeny: 'Full or partial MAC addresses that may not use this pool, separated by commas.',
	ntp: 'NTP servers handed to clients, as IPv4 addresses.',
	tftp: 'IP address, hostname or URL of the TFTP server.',
	ldap: 'Full URI, such as ldap://ldap.example.com/dc=example,dc=com.',
	netboot: 'Hand the boot server and file names below to booting clients.',
	nextServer: 'IPv4 address of the boot server.',
	uefiHttpBoot: 'http://servername/firmwarepath',
	rootPath: 'iscsi:servername:protocol:port:LUN:targetname',
	customKeaConfig: 'JSON merged into this Kea scope. Changing it requires the DHCP custom configuration privilege.',
};

const boot = ['netboot', 'nextServer', 'filename', 'filename32', 'filename64', 'filename32arm', 'filename64arm', 'uefiHttpBoot', 'rootPath'];
export const optionSections = fields => [
	{title: message('NTP, TFTP and LDAP'), icon: 'time', disclosure: true, description: message('Time, boot file and directory servers.'),
		fields: ['ntp', 'tftp', 'ldap']},
	{title: message('Network Booting'), icon: 'settings', disclosure: true, description: message('Boot server and file names by client type.'),
		fields: boot.filter(name => fields.includes(name))},
	{title: message('Custom Configuration'), icon: 'tunables', disclosure: true, description: message('Kea JSON merged into this scope.'),
		fields: ['customKeaConfig']},
];

const sections = fields => [
	{title: message('Primary Address Pool'), icon: 'dhcp', description: message('Turn the server on and set the leased range. Disabling keeps the saved pool.'),
		fields: ['interface', 'enabled', 'from', 'to', 'denyUnknown', 'ignoreClientIds']},
	{title: message('Server Options'), icon: 'dns', description: message('The router, DNS and WINS servers handed to clients.'),
		fields: ['routerMode', 'gateway', 'dns', 'wins']},
	{title: message('Other DHCP Options'), icon: 'settings', description: message('Lease times and the DNS names of this interface.'),
		fields: ['defaultLease', 'maxLease', 'domain', 'domainSearchList', 'dnsRegistrationPolicy', 'registrationDomain', 'registrationPolicy']},
	{title: message('Access Control'), icon: 'firewall', disclosure: true, description: message('MAC address restrictions and static ARP.'),
		fields: ['macAllow', 'macDeny', 'staticArp']},
	...optionSections(fields),
];

const poolSections = fields => [
	{title: message('Additional Address Pool'), icon: 'dhcp', description: message('The range of this pool and who may use it.'),
		fields: ['from', 'to', 'description', 'denyUnknown', 'macAllow', 'macDeny']},
	{title: message('Server Options'), icon: 'dns', disclosure: true, description: message('Options that differ from the interface.'),
		fields: ['gateway', 'dns', 'wins', 'domain', 'domainSearchList']},
	...optionSections(fields),
];

function pools(content, state, operations, api, signal, refresh) {
	const box = panel(message('Additional Pools'), false, {icon: 'dhcp', description: message('Further ranges in this subnet, each with its own options.')});
	const open = row => {
		const operation = row ? 'editDhcpPool' : 'createDhcpPool';
		const descriptor = operations[operation];
		const blank = {from: '', to: '', description: '', denyUnknown: 'disabled', macAllow: '', macDeny: '', gateway: '', dns: [], wins: [], domain: '',
			domainSearchList: '', ntp: [], tftp: '', ldap: '', netboot: false, filename: '', filename32: '', filename64: '', filename32arm: '',
			filename64arm: '', uefiHttpBoot: '', rootPath: '', customKeaConfig: ''};
		editor(content, {title: message(row ? 'Edit Address Pool' : 'Add Address Pool'), operation, descriptor,
			values: {...blank, ...(row ?? {}), interface: state.interface, revision: state.revision},
			sections: poolSections(Object.keys(descriptor.fields)), notes: help, hidden: ['interface', 'id'], api, signal, refresh,
			message: message('Address pool saved. Apply the changes to serve it.')});
	};
	if (operations.createDhcpPool) box.append(toolbar(toolbarFill(), addButton(message('Add Address Pool'), () => open(null), 'secondary')));
	if (!state.pools.length) box.append(emptyState(message('No additional pools on this interface.')));
	else box.append(table([message('Pool Start'), message('Pool End'), message('Description'), message('Actions')], state.pools.map(row => {
		const actions = rowActions();
		if (operations.editDhcpPool) actions.append(iconButton('edit', message('Edit pool {name}', {name: row.from}), () => open(row)));
		if (operations.removeDhcpPool) actions.append(deleteForm('the pool ' + row.from + ' - ' + row.to, 'removeDhcpPool', operations.removeDhcpPool,
			{interface: state.interface, revision: state.revision, id: row.id}, api, signal, refresh,
			message('Address pool deleted. Apply the changes to stop serving it.')));
		return [row.from, row.to, row.description, actions];
	})));
	content.append(box);
}

/** Services > DHCP Server > Settings: the server-wide choices (pinned services_dhcp_settings.php). */
export function serverSettings(content, descriptor, values, api, signal, refresh) {
	const settings = [
		{title: message('General Settings'), icon: 'dhcp', description: message('DNS registration defaults and logging for all interfaces.'),
			fields: ['dnsRegistration', 'earlyDnsRegistration', 'logLevel']},
		{title: message('High Availability'), icon: 'high-availability', disclosure: true, description: message('Kea hot-standby with one peer firewall.'),
			fields: ['ha_enable', 'ha_role', 'ha_localname', 'ha_localip', 'ha_localport', 'ha_remotename', 'ha_remoteip', 'ha_remoteport']},
		{title: message('High Availability Advanced'), icon: 'high-availability', disclosure: true,
			description: message('Timers and the TLS transport between the peers.'), fields: ['ha_heartbeatdelay', 'ha_maxresponsedelay', 'ha_maxackdelay',
				'ha_maxunackedclients', 'ha_maxrejectedleaseupdates', 'ha_tls', 'ha_scertref', 'ha_mutualtls', 'ha_ccertref']},
		{title: message('Custom Configuration'), icon: 'tunables', disclosure: true, description: message('Kea JSON merged into the whole DHCPv4 configuration.'),
			fields: ['customKeaConfig']},
	];
	const notes = {earlyDnsRegistration: message('Publish saved reservations with a fixed IP address and hostname before clients obtain a lease. Interface and mapping settings can override this default.')};
	settingsForm(content, {operation: 'saveDhcpSettings', descriptor: {...descriptor, fields: {...descriptor.fields,
		earlyDnsRegistration: {...descriptor.fields.earlyDnsRegistration, help: notes.earlyDnsRegistration}}}, title: message('DHCP Server Settings'), submit: message('Save'), api, signal,
		sections: settings, accordion: 'dhcp-settings', values: {...values, ha_role: values.ha_role || 'primary'}, alwaysSubmit: Object.keys(descriptor.fields),
		fieldEditors: {byName: {customKeaConfig: textArea('JSON Configuration')}},
		saved: () => refresh(message('DHCP server settings saved. Apply the changes on an interface tab, and the DNS resolver if early registration changed.'))});
}

export async function dhcpServerPage(ctx, role, edit) {
	const {content, api, signal, permissions, facts, node, showPage} = ctx;
	const [state, forms] = await Promise.all([api.request('/api/v1' + base + '/' + role, {signal}),
		edit ? api.request('/api/v1/forms', {signal}) : null]);
	if (signal.aborted) return;
	if (typeof state?.enabled !== 'boolean' || typeof state.revision !== 'string' || !Array.isArray(state.dns)
		|| !['auto', 'none', 'explicit'].includes(state.routerMode)) throw new Error('Invalid DHCP server settings.');
	if (edit) pageActions(signal, actionLink(message('Static Mappings'), base + '/' + role + '/mappings', 'table'));
	if (!state.offered) {
		content.append(banner(message('The DHCP server needs an enabled internal interface with a static IPv4 subnet large enough for clients.'), null, 'warn'));
	}
	content.append(facts([[message('Saved DHCP setting'), message(state.enabled ? 'Enabled' : 'Disabled')], [message('Interface'), state.label],
		[message('Device'), state.device ?? message('Unassigned')], [message('Saved address'), state.cidr ?? message('Unconfigured')],
		[message('Static mappings'), String(state.mappingCount)]]));
	if (state.relayEnabled) {
		content.append(banner(message('DHCP Relay is currently enabled. DHCP Server cannot be enabled while the DHCP Relay is enabled on any interface.'), null, 'error'));
	}
	const descriptor = forms?.operations?.saveDhcpServer;
	if (descriptor) {
		const names = Object.keys(descriptor.fields);
		const settings = settingsForm(content, {operation: 'saveDhcpServer', descriptor: withListHelp({...descriptor, checks: state.checks}, help), values: state,
			sections: sections(names), accordion: 'dhcp-' + role, alwaysSubmit: names.slice(names.indexOf('dnsRegistrationPolicy')),
			fieldEditors: {byName: {customKeaConfig: textArea('JSON Configuration')}},
			title: message('DHCP Server settings'), submit: message('Save DHCP settings'), api, signal,
			saved: () => showPage(false, message('DHCP settings saved. Apply the changes to serve them, and the DNS resolver if registration settings changed.'))});
		serviceToggle(signal, {...settings, field: 'enabled', name: 'DHCP Server', enabled: state.enabled, staged: true});
		// The tab chooses the interface.
		const choice = content.querySelector('form [name="interface"]')?.closest('[data-field]');
		if (choice) choice.hidden = true;
		annotate(content.querySelector('form'), help);
		pools(content, state, forms.operations, api, signal, text => showPage(false, text));
		const apply = forms.operations.applyDhcp;
		if (apply) settingsForm(content, {operation: 'applyDhcp', descriptor: apply, values: {}, title: message('Apply Changes'), submit: message('Apply Changes'),
			api, signal, saved: receipt => showPage(false, receipt.message ?? message('The changes have been applied successfully.'))});
	} else if (state.from && state.to) {
		const section = node('section');
		section.append(node('h2', message('Saved pool settings')));
		section.append(facts([[message('Address range'), state.from + ' – ' + state.to],
			[message('Router'), state.routerMode === 'explicit' ? state.gateway : message(state.routerMode === 'auto' ? 'Automatic' : 'None')],
			[message('DNS servers'), state.dns.join(', ') || message('Automatic')],
			[message('Default lease'), state.defaultLease + ' ' + message('seconds')],
			[message('Maximum lease'), state.maxLease + ' ' + message('seconds')]]));
		content.append(section);
	} else {
		content.append(node('p', message('No address pool is configured.'), 'quiet'));
	}
}
