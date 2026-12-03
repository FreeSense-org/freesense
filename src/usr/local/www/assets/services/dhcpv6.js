/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > DHCPv6 Server (pinned services_dhcpv6.php, Kea backend). Tabs: Settings, then one per interface with static IPv6 or
// Track Interface (?if=role). Each interface tab: the settings form (accordion panels in the pinned section order), the additional
// address pools and the static mappings (lists with modal editors), and Apply Changes. Every control comes from shared/ui.js.
import {registerForm} from '../shared/commands.js';
import {serviceToggle, settingsForm} from '../shared/settings-form.js';
import {addButton, asIconButton, badge, banner, el, emptyState, errorOutput, fieldHelp, hint, iconButton, labeled, modal, panel, rowActions,
	tab, tabs, toolbar, toolbarFill, formCancel} from '../shared/ui.js';
import {fitPageTabs, table} from '../shared/page-parts.js';
import {icon} from '../shared/icons.js';
import {message as translate} from '../shared/language.js';

export const page = '/services/dhcpv6';
const settingsPage = '/services/dhcpv6/settings';
let serial = 0;

const help = {
	denyUnknown: 'Allow all clients: any client gets an address from this pool. Known clients from any interface: only clients with a static mapping on any interface. Known clients from only this interface: only clients with a static mapping on this interface.',
	dnsRegistration: 'Overrides the DHCPv6 server default DNS registration policy (Settings tab) for this interface.',
	earlyDnsRegistration: 'Overrides the default early DNS registration policy (Settings tab) for this interface.',
	rangeFrom: 'The range of this pool must not be within the range of any other address pool of this interface.',
	pdPrefix: 'Starting address range from which delegated prefixes will be assigned. Its length (below) is the fixed part and must be smaller than or equal to the delegated length.',
	pdDelegatedLength: 'The length of the prefixes that will be delegated to clients.',
	dnsEnabled: 'Unchecking this box disables the dns-servers option. Use with caution, as the resulting behavior may violate RFCs and lead to unintended client behavior.',
	dns: 'Leave blank to use the IP address of this interface if the DNS Resolver is enabled, otherwise the servers in System > General Setup.',
	domain: 'The default is the domain name of this firewall. An alternate domain name may be specified here.',
	domainSearchList: 'The DHCP server can optionally provide a domain search list. Use the semicolon character as separator.',
	defaultLease: 'Used for clients that do not ask for a specific expiration time. The default is 7200 seconds.',
	maxLease: 'The maximum lease time for clients that ask for a specific expiration time. The default is 86400 seconds.',
	customKeaConfig: 'JSON merged into the generated Kea DHCPv6 configuration of this scope. It must be a well formed JSON object. Hook libraries, sockets, databases, interfaces and loggers stay managed by FreeSense.',
	duid: 'Enter a DHCP Unique Identifier (DUID) as colon separated hex bytes, for example 00:01:00:01:2a:3b:4c:5d:00:11:22:33:44:55.',
};

export function tabStrip(interfaces, active) {
	const strip = tabs('DHCPv6 Server');
	const glyph = name => { const node = icon(name); node.classList.add('fs-tab-icon'); return node; };
	const settings = tab('Settings', settingsPage);
	settings.prepend(glyph('settings'));
	settings.dataset.page = '';
	if (active === null) settings.setAttribute('aria-current', 'page');
	strip.append(settings);
	for (const row of interfaces) {
		const link = tab(row.label, page + '?if=' + encodeURIComponent(row.interface));
		link.prepend(glyph('lan'));
		link.dataset.page = '';
		if (row.interface === active) link.setAttribute('aria-current', 'page');
		strip.append(link);
	}
	return fitPageTabs(strip, 'services-dhcpv6');
}

export function textArea(label) {
	return value => {
		const holder = el('div');
		const area = el('textarea');
		area.rows = 6;
		area.spellcheck = false;
		area.value = typeof value === 'string' ? value : '';
		labeled(holder, translate(label), area);
		return {group: holder.firstElementChild, read: () => area.value};
	};
}

/** List fields take their help from the descriptor (the shared repeater places it); copy the page help in before rendering. */
export function withListHelp(descriptor, notes = help) {
	const fields = {...descriptor.fields};
	for (const [name, text] of Object.entries(notes)) {
		if (fields[name]?.type === 'list') fields[name] = {...fields[name], help: text};
	}
	return {...descriptor, fields};
}

export function annotate(form, notes = help) {
	for (const [name, text] of Object.entries(notes)) {
		// List fields (shared repeaters) carry their help from withListHelp().
		if (form.querySelector('[data-computed="' + name + '"]')?.matches('[data-repeat]')) continue;
		const control = form.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');
		const row = control?.closest('[data-field]') ?? control?.closest('[data-computed]');
		if (row) fieldHelp(row, text);
	}
}

export function hideField(form, name) {
	const control = form.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');
	const row = control?.closest('[data-field]');
	if (!row) return;
	row.hidden = true;
	// The selector rows sit in an untitled panel of their own; hide it when nothing in it is visible.
	const box = row.closest('[data-form-panel]');
	if (box && !box.querySelector('[data-panel-header]') && [...box.querySelectorAll('[data-field]')].every(field => field.hidden)) box.hidden = true;
}

const policyLabel = {default: 'Track server', enable: 'Enable', disable: 'Disable'};

export function deleteForm(label, command, descriptor, body, api, signal, refresh, message) {
	const form = el('form');
	const submit = el('button', translate('Delete'));
	submit.type = 'submit';
	submit.setAttribute('aria-label', translate('Delete ') + label);
	asIconButton(submit, 'delete', 'danger');
	form.append(submit, errorOutput());
	registerForm(form, {descriptor, signal, computed: Object.fromEntries(Object.entries(body).map(([key, value]) => [key, () => value])),
		confirmation: () => 'Delete ' + label + '?',
		async execute(values) {
			await api.request(descriptor.path, {method: descriptor.method, command, body: values, signal});
			if (!signal.aborted) await refresh(message);
		}});
	return form;
}

export function editor(content, {title, operation, descriptor, values, sections, notes, hidden, api, signal, refresh, message}) {
	const shell = modal({host: content, signal});
	content.append(shell.dialog);
	settingsForm(shell.dialog, {operation, descriptor: withListHelp(descriptor, notes), values, title, submit: 'Save', api, signal, sections,
		alwaysSubmit: Object.keys(descriptor.fields), fieldEditors: {byName: {customKeaConfig: textArea('JSON Configuration')}},
		saved: async () => { shell.close(); await refresh(message); }});
	const form = shell.dialog.querySelector('form');
	for (const name of hidden) hideField(form, name);
	annotate(form, notes);
	const heading = shell.dialog.querySelector('h2');
	heading.id = 'dhcpv6-dialog-' + (++serial);
	shell.labelBy(heading);
	formCancel(form, () => shell.close());
	shell.open();
}

const poolSections = [
	{title: 'Address Pool', icon: 'dhcp', description: 'The address range of this pool and who may use it.', fields: ['rangeFrom', 'rangeTo', 'description', 'denyUnknown']},
	{title: 'Server Options', icon: 'dns', description: 'DNS servers and domains given to clients of this pool.', fields: ['dns', 'domain', 'domainSearchList']},
	{title: 'NTP and Network Booting', icon: 'time', description: 'Time servers and the network boot file for this pool.', fields: ['ntp', 'netboot', 'bootfileUrl']},
	{title: 'Custom Configuration', icon: 'tunables', disclosure: true, description: 'Kea JSON merged into this scope.', fields: ['customKeaConfig']},
];

const mappingSections = [
	{title: 'Static DHCPv6 Mapping', icon: 'dhcp', description: 'A fixed address, prefix and host name for one DUID.',
		fields: ['duid', 'address', 'pdPrefix', 'hostname', 'description', 'earlyDnsRegistration']},
	{title: 'Custom Configuration', icon: 'tunables', disclosure: true, description: 'Kea JSON merged into this scope.', fields: ['customKeaConfig']},
];

function pools(content, selected, operations, api, signal, refresh) {
	const box = panel('Additional Pools', false, {icon: 'dhcp', description: 'Further address ranges inside this prefix, each with its own options.'});
	const add = operations.createDhcp6Pool;
	const open = (row) => {
		const command = row ? 'editDhcp6Pool' : 'createDhcp6Pool';
		const values = {interface: selected.interface, revision: selected.revision, rangeFrom: '', rangeTo: '', denyUnknown: 'disabled', domain: '',
			domainSearchList: '', dns: [], ntp: [], netboot: false, bootfileUrl: '', customKeaConfig: '', description: '', ...(row ?? {})};
		editor(content, {title: row ? 'Edit Address Pool' : 'Add Address Pool', operation: command, descriptor: operations[command], values,
			sections: poolSections, notes: {denyUnknown: help.denyUnknown, rangeFrom: help.rangeFrom, customKeaConfig: help.customKeaConfig},
			hidden: ['interface', 'id'], api, signal, refresh, message: 'Address pool saved. Apply the changes to serve it.'});
	};
	if (add) {
		const bar = toolbar(toolbarFill(), addButton(translate('Add Address Pool'), () => open(null), 'secondary'));
		box.append(bar);
	}
	if (!selected.pools.length) box.append(emptyState(translate('No additional pools on this interface.')));
	else {
		box.append(table(['Pool Start', 'Pool End', 'Description', 'Actions'], selected.pools.map(row => {
			const actions = rowActions();
			if (operations.editDhcp6Pool) actions.append(iconButton('edit', translate('Edit pool {name}', {name: row.rangeFrom}), () => open(row)));
			if (operations.removeDhcp6Pool) actions.append(deleteForm('the pool ' + row.rangeFrom + ' - ' + row.rangeTo, 'removeDhcp6Pool',
				operations.removeDhcp6Pool, {interface: selected.interface, revision: selected.revision, id: row.id}, api, signal, refresh,
				'Address pool deleted. Apply the changes to stop serving it.'));
			return [row.rangeFrom, row.rangeTo, row.description, actions];
		})));
	}
	content.append(box);
}

function mappings(content, selected, operations, api, signal, refresh) {
	const box = panel('Static Mappings', false, {icon: 'dhcp', description: 'Fixed addresses, delegated prefixes and host names by DUID.'});
	const bar = toolbar();
	const search = labeled(bar, translate('Search static mappings'), el('input'));
	search.type = 'search';
	search.placeholder = translate('Search address, hostname, DUID…');
	bar.append(toolbarFill());
	const open = (row) => {
		const command = row ? 'editDhcp6Mapping' : 'createDhcp6Mapping';
		const values = {interface: selected.interface, revision: selected.revision, duid: '', address: '', pdPrefix: '', hostname: '', description: '',
			earlyDnsRegistration: 'default', customKeaConfig: '', ...(row ?? {})};
		editor(content, {title: row ? 'Edit Static DHCPv6 Mapping' : 'Add Static DHCPv6 Mapping', operation: command, descriptor: operations[command],
			values, sections: mappingSections, notes: {duid: help.duid, customKeaConfig: help.customKeaConfig,
				address: selected.mode === 'track6' ? 'Enter the interface identifier only (the upper 64 bits zero), for example ::1:2:3:4. The delegated prefix is added.'
					: 'An address on ' + (selected.prefix ?? 'this subnet') + ', outside the address pools. Leave blank for a dynamic address.'},
			hidden: ['interface', 'id'], api, signal, refresh, message: 'Static mapping saved. Apply the changes to serve it.'});
	};
	if (operations.createDhcp6Mapping) bar.append(addButton(translate('Add static mapping'), () => open(null), 'secondary'));
	box.append(bar);
	const results = el('div');
	box.append(results);
	const display = () => {
		const term = search.value.toLowerCase().trim();
		const rows = selected.mappings.filter(row => !term || [row.duid, row.address, row.hostname, row.description, row.pdPrefix]
			.some(value => (value ?? '').toLowerCase().includes(term)));
		results.replaceChildren(rows.length ? table(['DUID', 'IPv6 address', 'Delegated Prefix', 'Hostname', 'Description', 'Early DNS', 'Actions'], rows.map(row => {
			const actions = rowActions();
			if (operations.editDhcp6Mapping) actions.append(iconButton('edit', translate('Edit mapping {name}', {name: row.hostname || row.duid}), () => open(row)));
			if (operations.removeDhcp6Mapping) actions.append(deleteForm('the static mapping ' + (row.hostname || row.duid), 'removeDhcp6Mapping',
				operations.removeDhcp6Mapping, {interface: selected.interface, revision: selected.revision, id: row.id}, api, signal, refresh,
				'Static mapping deleted. Apply the changes to stop serving it.'));
			return [row.duid, row.address, row.pdPrefix, row.hostname, row.description, policyLabel[row.earlyDnsRegistration] ?? row.earlyDnsRegistration, actions];
		}), {sortable: [0, 1, 3]}) : emptyState(selected.mappings.length ? 'No matching static mappings.' : 'No static mappings on this interface yet.'));
	};
	search.addEventListener('input', display);
	display();
	content.append(box);
}

const interfaceSections = [
	{title: 'General Settings', icon: 'dhcp', description: 'Turn the server on for this interface and choose who it serves.',
		fields: ['enabled', 'denyUnknown', 'dnsRegistration', 'earlyDnsRegistration']},
	{title: 'Primary Address Pool', icon: 'dhcp', description: 'The main range of addresses leased on this interface.', fields: ['rangeFrom', 'rangeTo']},
	{title: 'Prefix Delegation Pool', icon: 'ipv6', disclosure: true, description: 'Prefixes delegated to downstream routers.',
		fields: ['pdPrefix', 'pdPrefixLength', 'pdDelegatedLength']},
	{title: 'Server Options', icon: 'dns', disclosure: true, description: 'The DNS servers offered to clients.', fields: ['dnsEnabled', 'dns']},
	{title: 'Other DHCPv6 Options', icon: 'settings', disclosure: true, description: 'Domain, lease times, NTP and network booting.',
		fields: ['domain', 'domainSearchList', 'defaultLease', 'maxLease', 'ntp', 'netboot', 'bootfileUrl']},
	{title: 'Custom Configuration', icon: 'tunables', disclosure: true, description: 'Kea JSON merged into this scope.', fields: ['customKeaConfig']},
];

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const role = ctx.query.get('if');
	const [state, registry] = await Promise.all([
		api.request('/api/v1' + page, role ? {signal, query: new URLSearchParams({if: role})} : {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const operations = registry.operations;
	const selected = state.selected;
	const refresh = message => ctx.reload(message);
	target.append(tabStrip(state.interfaces, selected?.interface ?? null));
	if (!selected) {
		target.append(emptyState(translate('No interface can run the DHCPv6 server yet.'),
			'It needs an interface with a static IPv6 address or one that tracks another interface.'));
		return;
	}
	const facts = el('p');
	facts.append(badge(state.service === 'running' ? 'Running' : state.service === 'stopped' ? 'Stopped' : 'Unavailable',
		state.service === 'running' ? 'pass' : 'neutral'), ' ', selected.label + ' (' + selected.device + '): ',
		selected.mode === 'track6' ? 'tracks ' + (selected.tracks ?? 'a delegated prefix') + '; ranges use the interface identifier only' : 'prefix ' + selected.prefix);
	target.append(facts);
	if (selected.relayEnabled) {
		target.append(banner('DHCPv6 Relay is currently enabled. DHCPv6 Server cannot be enabled while the DHCPv6 Relay is enabled on any interface.', null, 'error'));
	}
	const save = operations.saveDhcp6Interface;
	if (save) {
		const settings = settingsForm(target, {operation: 'saveDhcp6Interface', descriptor: withListHelp(save), values: {interface: selected.interface, revision: selected.revision,
			...selected.values, pdPrefixLength: selected.values.pdPrefixLength === null ? '' : String(selected.values.pdPrefixLength),
			pdDelegatedLength: selected.values.pdDelegatedLength === null ? '' : String(selected.values.pdDelegatedLength),
			defaultLease: selected.values.defaultLease === null ? '' : String(selected.values.defaultLease),
			maxLease: selected.values.maxLease === null ? '' : String(selected.values.maxLease)},
			title: translate('DHCPv6 Server on {name}', {name: selected.label}), submit: 'Save', api, signal, sections: interfaceSections, accordion: 'dhcpv6-' + selected.interface,
			alwaysSubmit: Object.keys(save.fields), fieldEditors: {byName: {customKeaConfig: textArea('JSON Configuration')}},
			saved: () => refresh('DHCPv6 settings saved. Apply the changes for them to take effect.')});
		serviceToggle(signal, {...settings, field: 'enabled', name: 'DHCPv6 Server', enabled: selected.values.enabled === true,
			running: {running: true, stopped: false}[state.service] ?? null, staged: true});
		const form = target.querySelector('form');
		hideField(form, 'interface');
		annotate(form);
	} else {
		target.append(hint(translate('Your account can view but not change these settings.')));
	}
	pools(target, selected, operations, api, signal, refresh);
	mappings(target, selected, operations, api, signal, refresh);
	if (operations.applyDhcp6) {
		settingsForm(target, {operation: 'applyDhcp6', descriptor: operations.applyDhcp6, values: {}, title: 'Apply Changes', submit: 'Apply Changes',
			api, signal, saved: receipt => refresh(receipt.message ?? 'The changes have been applied successfully.')});
	}
}
