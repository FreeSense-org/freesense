/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Adapter table for the pages that predate the page module contract (planning/webui-page-modules.md). Each entry is the
// former branch of the shell's showPage chain, moved unchanged: title -> async (ctx) => {...}. ctx carries the contract
// fields plus ctx.name (the page title), ctx.shell (shell internals), ctx.selected, ctx.aliasDraft and ctx.refresh.
// Converting a page to `export async function render(ctx)` in its own module deletes its entry here; this file must reach zero.
import {applyChanges} from '../shared/apply-changes.js';
import {style, labeled, fieldHelp} from '../shared/ui.js';
import {ipv6Bytes} from '../shared/formats.js';
import {RequestError} from '../shared/commands.js';
import {editorDialog, listToolbar, multiselectField, serviceToggle, settingsForm} from '../shared/settings-form.js';
import {button, iconButton, rowActions} from '../shared/ui.js';
import {message as translated} from '../shared/language.js';
import {dhcpReturnStatus, editableRule, firewallForms, ruleInterfaceLabel, ruleOwner} from '../firewall/rules.js';
import {portForwardPage} from '../firewall/port-forwards.js';

function scope(ctx) {
	const {shell} = ctx;
	return {...shell, shell, name: ctx.name, content: ctx.target, api: ctx.api, signal: ctx.signal, permissions: ctx.permissions,
		refresh: ctx.refresh, selected: ctx.selected, aliasDraft: ctx.aliasDraft};
}

// The Overview "Manage routing" link opens the first routing page the account may use (the menu's System > Routing order).
const routingTargets = [['gateways', '/system/routing/gateways'], ['staticRoutes', '/system/routing/routes'], ['gatewayGroups', '/system/routing/groups'],
	['gatewayEditor', '/system/routing/gateways/edit'], ['staticRouteEditor', '/system/routing/routes/edit'], ['gatewayGroupEditor', '/system/routing/groups/edit']];
const linkStates = {up: 'Up', admin_down: 'Disabled', down: 'Down', no_carrier: 'No carrier'};
const linkName = (row) => linkStates[row.link?.state] ?? 'Unknown';
const addresses = (items) => (items ?? []).map(({address, prefix}) => address + (prefix == null ? '' : '/' + prefix)).join(', ') || '—';
// D1: the prefix the DHCPv6 client received (WAN) or was given from it (tracking LAN); "waiting" until the first report.
const delegatedPrefix = (r) => !r.dhcp6 ? '—' : ([...(r.dhcp6.prefixes ?? []), ...(r.dhcp6.delegated ? [r.dhcp6.delegated] : [])].join(', ')
	|| (r.dhcp6.state === 'waiting' ? 'Waiting for DHCPv6' : '—'));

function interfaces(ctx, data, overview) {
	const {content, table, facts, node, orderedInterfaces} = scope(ctx);
	if (!Array.isArray(data)) throw new Error('Invalid interface status.');
	data = orderedInterfaces(data, row => row.description || row.name);
	if (overview) {
		content.append(facts([['Assigned interfaces', data.length], ['Link up', data.filter(r => r.link?.state === 'up').length],
			['Enabled', data.filter(r => r.enabled === true).length]]));
	}
	const section = node('section');
	if (overview) section.append(node('h2', 'Assigned interfaces'));
	if (!data.length) section.append(node('p', 'No interfaces are assigned.', 'quiet'));
	else if (overview) section.append(table(['Interface', 'Device', 'Link', 'IPv4'], data.map(r =>
		[r.description || r.name, r.device, linkName(r), addresses(r.ipv4)])));
	else section.append(table(['Interface', 'Device', 'Link', 'IPv4', 'IPv6', 'IPv6 prefix', 'MTU'], data.map(r =>
		[r.description || r.name, r.device, linkName(r), addresses(r.ipv4), addresses(r.ipv6), delegatedPrefix(r), r.mtu])));
	content.append(section);
	// D4: the PPP rows of the pinned page (link, uptime, cumulative uptime when "Uptime logging" is on).
	if (!overview) for (const r of data.filter(row => row.ppp)) {
		const duration = seconds => seconds == null ? '–' : [[86400, 'd'], [3600, 'h'], [60, 'm'], [1, 's']]
			.reduce(([text, rest], [unit, label]) => rest >= unit || (label === 's' && !text) ? [
				text + Math.floor(rest / unit) + label + ' ', rest % unit] : [text, rest], ['', seconds])[0].trim();
		const box = node('section');
		box.append(node('h2', (r.description || r.name) + ' · ' + ({pppoe: 'PPPoE', pptp: 'PPTP', l2tp: 'L2TP', ppp: 'PPP'}[r.ppp.mode] ?? 'PPP')));
		const values = [[r.ppp.mode.toUpperCase(), r.ppp.state === 'up' ? 'up' : 'down'], ['Uptime', duration(r.ppp.uptime)]];
		if (r.ppp.total != null) values.push(['Uptime (historical)', duration(r.ppp.total)]);
		if (r.ppp.remote) values.push(['Remote address', r.ppp.remote]);
		box.append(facts(values));
		content.append(box);
	}
}

function firewall(ctx, data, editable = false) {
	const {content, table, facts, node} = scope(ctx);
	if (!data || !Array.isArray(data.rules) || typeof data.revision !== 'string') throw new Error('Invalid firewall policy.');
	// The editable list counts its own rules; the read-only view states the totals.
	const values = editable ? [] : [['Saved rules', data.rules.length]];
	if (data.outbound_nat != null) values.push(['Outbound NAT', {disabled: 'Disabled', automatic: 'Automatic', hybrid: 'Hybrid', manual: 'Manual'}[data.outbound_nat] ?? 'Unknown']);
	if (values.length) content.append(facts(values));
	if (data.dhcp_return) content.append(dhcpReturnStatus(data.dhcp_return, facts));
	const section = node('section');
	const listed = data.rules.map((rule, index) => ({rule, order: index + 1}))
		.filter(({rule}) => !editable || !editableRule(rule, data.editable_roles));
	if (!editable || listed.length) section.append(node('h2', editable ? 'Read-only firewall rules' : 'Saved firewall rules'));
	if (listed.length) {
		const match = (r, side) => {
			const alias = r[side + '_port_alias'], first = r[side + '_port'], end = r[side + '_port_end'];
			if (alias) return r[side] + ' \u00b7 @' + alias;
			return first == null ? r[side] : r[side] + ' \u00b7 ' + first + (end == null ? '' : '\u2013' + end);
		};
		const protocol = r => r.protocol === 'icmp' && r.icmp_types?.length ? 'icmp · types ' + r.icmp_types.join(', ') : r.protocol ?? 'any';
		const directions = listed.some(({rule}) => rule.traffic && rule.traffic !== 'transit');
		const descriptions = listed.some(({rule}) => rule.description);
		const hasRouting = listed.some(({rule}) => rule.gateway || rule.gateway_group);
		const routing = rule => {
			if (!rule.gateway && !rule.gateway_group) return 'Default routing';
			const target = data.routing_labels?.[rule.id];
			const value = node('div', target ?? (rule.gateway ? 'Unavailable gateway' : 'Unavailable group'));
			if (rule.gateway_group) value.append(node('small', 'Gateway group', 'quiet'));
			return value;
		};
		const scheduled = listed.some(({rule}) => rule.sched);
		const schedule = r => !r.sched ? '' : r.sched + (data.schedules?.[r.sched] === undefined ? '' : data.schedules[r.sched].active ? ' · Active now' : ' · Not active now');
		const tagged = listed.some(({rule}) => rule.tag || rule.tagged);
		const packetTags = r => [r.tag ? 'Set ' + r.tag : '', r.tagged ? (r.nottagged ? 'Match except ' : 'Match ') + r.tagged : ''].filter(Boolean).join(' · ');
		const description = r => {
			const cell = node('div', r.description ?? '');
			if (data.trackers?.[r.id]) cell.append(node('div', 'Log tracker ' + data.trackers[r.id], 'quiet'));
			return cell;
		};
		const traffic = r => r.traffic === 'floating' ? 'Floating ' + r.direction + (r.quick ? ' (Quick)' : '') : (
			{'local-in': 'Receive on firewall', 'local-out': 'Send from firewall', 'broadcast-in': 'Receive broadcast',
			'broadcast-out': 'Relay broadcast'}[r.traffic] ?? 'Forward through firewall');
		const picker = node('div');
		const filter = node('select');
		filter.add(new Option('All interfaces', ''));
		for (const role of new Set(listed.map(({rule}) => ruleOwner(rule)))) filter.add(new Option(ruleInterfaceLabel(role, data.groupNames), role));
		labeled(picker, translated('Show saved rules on'), filter);
		const result = node('div');
		const render = () => result.replaceChildren(table(
			['Order', 'Interface', 'Action', ...(directions ? ['Traffic direction'] : []), 'Family', 'Protocol', 'Source', 'Destination',
				...(hasRouting ? ['Gateway'] : []), 'Enabled', ...(scheduled ? ['Schedule'] : []), ...(tagged ? ['Packet tagging'] : []), ...(descriptions ? ['Description'] : [])],
			listed.filter(({rule}) => !filter.value || ruleOwner(rule) === filter.value)
				.map(({rule: r, order}) => [order, r.traffic === 'floating' ? (
					r.interfaces.map(role => ruleInterfaceLabel(role, data.groupNames)).join(', ') || 'All interfaces') : ruleInterfaceLabel(
					ruleOwner(r), data.groupNames), r.action, ...(directions ? [traffic(r)] : []),
					r.family === 'inet6' ? 'IPv6' : 'IPv4', protocol(r), match(r, 'source'), match(r, 'destination'),
						...(hasRouting ? [routing(r)] : []), r.enabled ? 'Yes' : 'No', ...(scheduled ? [schedule(r)] : []), ...(tagged ? [packetTags(r)] : []),
						...(descriptions ? [description(r)] : [])])));
		render();
		filter.addEventListener('change', render);
		section.append(picker, result);
	}
	else if (!data.rules.length) section.append(node('p', 'No saved firewall rules.', 'quiet'));
	if (editable) section.append(node('p', 'Saved changes take effect after Apply Changes.', 'quiet'));
	const revision = node('details', undefined, 'quiet');
	revision.append(node('summary', 'Saved revision'));
	revision.append(node('code', data.revision, 'value'));
	section.append(revision);
	content.append(section);
}

async function addressAliases(ctx, edit, selected = '', proposed = null) {
	const {content, api, signal, permissions, table, facts, node, showPage} = scope(ctx);
	if (location.pathname === '/firewall/aliases/urls') {
		const {urlAliasPage} = await import('../firewall/url-aliases.js');
		if (signal.aborted) return;
		return urlAliasPage({signal, edit, selected, listingAllowed: permissions.aliases, api, content, node, table,
			refresh: (message, selection) => showPage(false, message, selection)});
	}
	const {aliasPage} = await import('../firewall/aliases.js');
	if (signal.aborted) return;
	return aliasPage({signal, edit, selected, proposed, ports: location.pathname === '/firewall/aliases/ports',
		listingAllowed: permissions.aliases, api, content, node, table, facts,
		refresh: (message, selection) => showPage(false, message, selection)});
}

async function staticIpv6(ctx, edit) {
	const {content, api, signal, facts, node, showPage} = scope(ctx);
	const [state, forms] = await Promise.all([api.request('/api/v1/interfaces/ipv6', {signal}),
		edit ? api.request('/api/v1/forms', {signal}) : null]);
	if (signal.aborted) return;
	if (typeof state?.enabled !== 'boolean' || typeof state.revision !== 'string') throw new Error('Invalid IPv6 routing settings.');
	const display = [['Saved static routing', state.enabled ? 'Enabled' : 'Disabled']];
	if (state.enabled) display.push(['LAN', state.lanCidr], ['WAN', state.wanCidr], ['WAN gateway', state.gateway]);
	content.append(facts(display));
	const descriptor = forms?.operations?.saveStaticIpv6;
	if (descriptor) {
		content.append(node('p', 'Saving updates the draft. Confirm the firewall policy and start or stop IPv6 forwarding from the console.', 'quiet'));
		const settings = settingsForm(content, {operation: 'saveStaticIpv6', descriptor, values: state, title: 'Static IPv6 routing',
			submit: 'Save IPv6 settings', api, signal, saved: () => showPage(false, 'IPv6 settings saved.')});
		serviceToggle(signal, {...settings, field: 'enabled', name: 'Static IPv6 routing', short: 'static IPv6 routing', enabled: state.enabled, staged: true});
	}
}

async function wanSettings(ctx, edit) {
	const {content, api, signal, facts, node, showPage} = scope(ctx);
	const [state, forms] = await Promise.all([api.request('/api/v1/interfaces/wan', {signal}),
		edit ? api.request('/api/v1/forms', {signal}) : null]);
	if (signal.aborted) return;
	if (typeof state?.revision !== 'string' || ![null, 'dhcp', 'static'].includes(state.mode)) throw new Error('Invalid WAN settings.');
	const display = [['Saved interface', state.device ?? 'Unassigned'], ['Saved IPv4 mode', {dhcp: 'DHCP', static: 'Static'}[state.mode] ?? 'Unconfigured']];
	if (state.mode === 'static') display.push(['Saved address', state.cidr], ['Saved gateway', state.gateway]);
	content.append(facts(display));
	const descriptor = forms?.operations?.saveWanAddress;
	if (descriptor) {
		content.append(node('p', 'Changes take effect at the next appliance startup.', 'quiet'));
		settingsForm(content, {operation: 'saveWanAddress', descriptor, values: {...state, mode: state.mode ?? 'dhcp'},
			title: 'WAN address settings', submit: 'Save WAN settings', api, signal, saved: () => showPage(false, 'WAN settings saved.')});
	}
}

async function dnsResolver(ctx, edit, permissions) {
	const {name, content, api, signal, facts, node, showPage} = scope(ctx);
	const [state, forms] = await Promise.all([api.request('/api/v1/services/dns/forwarders', {signal}),
		edit ? api.request('/api/v1/forms', {signal}) : null]);
	if (signal.aborted) return;
	if (typeof state?.enabled !== 'boolean' || typeof state.revision !== 'string' || !Array.isArray(state.forwarders)
		|| !state.forwarders.every(value => typeof value === 'string')) throw new Error('Invalid DNS resolver settings.');
	content.append(facts([['Resolver setting', translated(state.enabled ? 'Enabled' : 'Disabled')]]));
	if (state.service) {
		const serviceForm = forms?.operations?.saveResolverService;
		if (serviceForm) {
			// The pinned help of the interface selections (services_unbound.php).
			const helped = Object.fromEntries(Object.entries({
				interfaces: 'Addresses that answer clients; queries to other addresses are discarded. All listens on every address.',
				outgoing: 'Interfaces used to reach other name servers. All uses any interface.',
				strictout: 'Refuse recursive queries when none of the selected Outgoing Network Interfaces is available.',
				port: 'Leave blank for port 53 unless another service needs it.',
				tls: 'Answer clients over SSL/TLS too. It works best with specific interface bindings.',
				certificate: 'The server certificate of the SSL/TLS service; its chain is added.',
				tlsPort: 'Leave blank for port 853.',
				zoneType: 'The local-zone type of the system domain. Transparent is the default.',
				regovpnclients: 'Register the common name of connected OpenVPN clients.',
			}).map(([name, help]) => [name, {...serviceForm.fields[name], help}]));
			const settings = settingsForm(content, {operation: 'saveResolverService', descriptor: {...serviceForm, fields: {...serviceForm.fields, ...helped}}, values: state.service,
				alwaysSubmit: Object.keys(serviceForm.fields).filter(name => name !== 'revision'),
				fieldEditors: {byName: {interfaces: multiselectField(), outgoing: multiselectField()}},
				sections: [
					{title: 'General settings', icon: 'dns', description: 'Whether the resolver runs and where it answers.',
						fields: ['enabled', 'interfaces', 'outgoing', 'strictout', 'dnssec']},
					{title: 'Registration', icon: 'dhcp', description: 'Names the resolver learns from other services.', fields: ['regdhcp', 'regdhcpstatic', 'regovpnclients']},
					{title: 'Listening and SSL/TLS', icon: 'settings', disclosure: true, description: 'Ports, the SSL/TLS service for clients and the system domain.',
						fields: ['port', 'tls', 'certificate', 'tlsPort', 'zoneType']},
				],
				title: 'General settings', submit: 'Save service settings', api, signal,
				saved: () => showPage(false, 'Resolver service settings saved.')});
			serviceToggle(signal, {...settings, field: 'enabled', name: 'DNS Resolver', enabled: state.service.enabled ?? state.enabled});
			// The pinned DHCP Registration and Static DHCP options (services_unbound.php), help under each box.
			for (
				const [name, text] of [
				[
				'regdhcp',
				'Hosts that send their name with a DHCP or DHCPv6 lease are registered so their name resolves. The domain in System > General Setup should be set.'],
				['regdhcpstatic', 'DHCP and DHCPv6 static mappings with a host name and address are registered so their name resolves.']]) {
				const row = content.querySelector('[data-computed="' + name + '"], [name="' + name + '"]')?.closest('[data-field]');
				if (row) fieldHelp(row, text);
			}
		} else {
			content.append(facts([['Network Interfaces', state.service.interfaces.join(', ')], ['Outgoing Network Interfaces', state.service.outgoing.join(', ')],
				['DNSSEC', state.service.dnssec ? 'Enabled' : 'Disabled']]));
		}
	}
	const descriptor = forms?.operations?.saveDnsForwarders;
	if (descriptor) {
		content.append(
			node(
			'p',
			'Enter an IP address for each upstream. For TLS certificate name verification, use address#hostname. Enable Forwarding Mode to also use the System DNS servers, including those learned from WAN DHCP or PPP when General Setup allows the override. Leave the list empty and the mode off to resolve names from the DNS root servers. DNSSEC validates answers from the default upstreams. Domain overrides exempt their suffixes from validation. Apply the changes to update the running resolver.',
			'quiet'));
		settingsForm(content, {operation: 'saveDnsForwarders', descriptor, values: state, alwaysSubmit: ['tls', 'system'], title: 'Upstream servers', submit: 'Save forwarders',
			api, signal, saved: () => showPage(false, 'Forwarders saved.')});
	} else {
		const section = node('section');
		section.append(node('h2', 'Saved upstream servers'), facts([['Forwarding mode', translated(state.system ? 'Enabled' : 'Disabled')], ['Upstream transport', state.tls ? 'DNS over TLS' : 'Plain DNS']]));
		const list = node('ol');
		for (const address of state.forwarders) list.append(node('li', address));
		section.append(list.children.length ? list : node('p', 'No upstream servers: names are resolved from the DNS root servers.', 'quiet'));
		content.append(section);
	}
	const custom = forms?.operations?.saveResolverCustom;
	if (custom && state.custom) {
		const {textArea} = await import('../services/dhcpv6.js');
		if (signal.aborted) return;
		settingsForm(content, {operation: 'saveResolverCustom', descriptor: custom, values: state.custom, alwaysSubmit: ['customOptions'],
			sections: [{title: 'Custom options', icon: 'tunables', disclosure: true,
				description: 'Extra directives. Those that load files or code, or change sockets, are refused.', fields: ['revision', 'customOptions']}],
			fieldEditors: {byName: {customOptions: textArea('Custom options')}},
			title: 'Custom options', submit: 'Save custom options', api, signal,
			saved: () => showPage(false, 'Custom options saved.')});
	}
	const apply = forms?.operations?.applyResolver;
	if (apply) settingsForm(content, {operation: 'applyResolver', descriptor: apply, values: {}, title: 'Apply Changes', submit: 'Apply Changes',
		api, signal, saved: receipt => showPage(false, receipt.message ?? 'The changes have been applied successfully.')});
}

async function dhcpServer(ctx, edit, role) {
	const {content, api, signal, permissions, facts, node, showPage} = scope(ctx);
	const {dhcpServerPage, roleOf} = await import('../services/dhcp-server.js');
	await dhcpServerPage({content, api, signal, permissions, facts, node, showPage}, role ?? roleOf(location.pathname), edit);
}

function packageCollection(ctx, slug, values, available) {
	const {name, content, api, signal, selected, table, facts, node, showPage} = scope(ctx);
	const collection = values.collection;
	const rows = values[collection.name];
	if (!Array.isArray(rows)) throw new Error('Invalid package collection.');
	const op = name => 'package.' + slug + '.' + collection[name];
	const item = collection.itemLabel ?? 'instance';
	const draw = value => Array.isArray(value) ? value.join(', ') : typeof value === 'boolean' ? (value ? 'Yes' : 'No') : String(value ?? '');
	function form(target, name, fields, title) {
		const command = op(name), descriptor = available[command];
		if (!descriptor) return;
		settingsForm(target, {operation: command, descriptor, values: fields, title, submit: descriptor.label,
			api, signal, saved: () => showPage(false, name === 'apply' ? 'Settings applied.' : 'Changes saved.')});
	}
	if (available[op('general')]) form(content, 'general', values, 'General Settings');
	else content.append(facts(Object.entries(collection.generalFields ?? {enabled: 'Enabled'}).map(([field, label]) => [label, draw(values[field])])));
	content.append(node('h2', collection.title));
	const columns = Object.entries(collection.columns);
	const canEdit = Object.hasOwn(available, op('edit'));
	const canRemove = Object.hasOwn(available, op('remove'));
	// The editor opens in a dialog, so the list keeps its place and the page stays short.
	function edit(row, duplicate = false) {
		editorDialog({host: content, signal}, editor => {
			const fields = {...values, ...(row ?? collection.defaults), ...(duplicate ? collection.copyReset : {})};
			form(editor, 'edit', fields, collection.editTitle);
			const id = editor.querySelector('[data-computed="id"]');
			if (id) id.readOnly = true;
			if (row && !duplicate && canRemove) {
				form(editor, 'remove', {id: row.id, revision: values.revision}, 'Remove ' + item);
				const selected = editor.querySelector('section:last-child [data-computed="id"]');
				if (selected) selected.readOnly = true;
			}
		});
	}
	if (rows.length) {
		const grid = table([...columns.map(([, label]) => label), ...(canEdit || canRemove ? ['Actions'] : [])],
			rows.map(row => columns.map(([key]) => draw(row[key]))));
		if (canEdit || canRemove) {
			[...grid.querySelector('tbody').rows].forEach((tr, i) => {
				const actions = rowActions(iconButton('edit', translated('Edit {item} {id}', {item, id: rows[i].id}), () => edit(rows[i])));
				if (canEdit && collection.copyReset) actions.append(iconButton('copy', translated('Duplicate {item} {id}', {item, id: rows[i].id}), () => edit(rows[i], true)));
				tr.insertCell().append(actions);
			});
		}
		content.append(grid);
	} else {
		content.append(node('p', 'No ' + item + 's configured.', 'quiet'));
	}
	if (canEdit) content.append(listToolbar(button(collection.createLabel, () => edit(null), '')));
	form(content, 'apply', values, 'Apply changes');
}

async function packages(ctx) {
	const {shell, content, api, signal, permissions, table, facts, node, showPage, liveStatistics, packagePages, packagePath} = scope(ctx);
	const registrations = [...packagePages.values()];
	const slug = packagePages.get(location.pathname)?.id ?? packagePath.exec(location.pathname)?.[1];
	if (!slug) {
		const items = await api.request('/api/v1/packages', {signal});
		if (signal.aborted) return;
		if (!Array.isArray(items)) throw new Error('Invalid package listing.');
		const list = node('ul', undefined, 'package-list');
		for (const item of items) {
			if (typeof item.id !== 'string' || !packagePath.test('/packages/' + item.id)) continue;
			const link = node('a', item.title); link.href = registrations.find(page => page.id === item.id)?.path ?? '/packages/' + item.id; link.dataset.page = '';
			const row = node('li'); row.append(link); list.append(row);
		}
		content.append(list.children.length ? list : node('p', 'No package pages are available.', 'quiet'));
		return;
	}
	const [detail, forms] = await Promise.all([api.request('/api/v1/packages/' + slug, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	if (detail.id !== slug || !detail.values) throw new Error('Invalid package settings.');
	ctx.setTitle(detail.title);
	const grants = Array.isArray(detail.operations) ? detail.operations : [];
	const operations = grants.filter(op => typeof op === 'string' && op.startsWith('package.' + slug + '.') && Object.hasOwn(forms.operations, op));
	const registration = registrations.find(page => page.id === slug);
	const fleetNode = slug === 'fleet' && registration?.path === '/system/central-management';
	if (fleetNode || registration?.module) {
		const module = registration.module;
		if (!fleetNode && (!/^[a-z][a-z0-9-]{0,47}$/.test(module) || (module !== slug && !slug.startsWith(module + '-')))) throw new Error('Invalid package module.');
		const {renderPage} = fleetNode ? await import('/assets/system/central-management.js') : await import('/assets/packages/' + module + '/page.js');
		if (signal.aborted) return;
		await renderPage({target: content, detail, api, signal, settingsForm, serviceToggle, facts, table,
			canOpen: path => registrations.some(item => item.path === path),
			showLiveStatistics: permissions.interfaces && shell.liveStatisticsAvailable ? () => liveStatistics(signal) : null,
			operations: {...Object.fromEntries(operations.map(op => [op, forms.operations[op]])),
				...(fleetNode ? Object.fromEntries(['saveFleetUserConsent','suspendFleetChanges','resumeFleetChanges']
					.filter(id=>Object.hasOwn(forms.operations,id)).map(id=>[id,forms.operations[id]])) : {})},
			saved: message => showPage(false, message ?? 'Changes saved.'), pages: registrations.filter(page => page.module === module)});
		return;
	}
	if (detail.values.collection) {
		packageCollection(ctx, slug, detail.values, Object.fromEntries(operations.map(op => [op, forms.operations[op]])));
		return;
	}
	if (Array.isArray(detail.values.files)) {
		const section = node('section');
		section.append(node('h2', 'Files'));
		const list = node('ul', undefined, 'package-list');
		for (const file of detail.values.files) if (typeof file === 'string') list.append(node('li', file));
		section.append(list.children.length ? list : node('p', 'No files available.', 'quiet'));
		content.append(section);
	}
	if (operations.length) {
		for (const operation of operations) {
			const descriptor = forms.operations[operation];
			settingsForm(content, {operation, descriptor, values: detail.values, title: descriptor.label ?? 'Settings', submit: descriptor.label ?? 'Save settings',
				api, signal, saved: () => showPage(false, 'Changes saved.')});
		}
	} else {
		const values = Object.entries(detail.values).filter(([k]) => k !== 'revision' && k !== 'files');
		if (values.length) content.append(table(['Setting', 'Value'], values.map(([k, v]) => [k, String(v)])));
		else if (!Array.isArray(detail.values.files)) content.append(node('p', 'No settings are available.', 'quiet'));
	}
}

// Title of each page that has no catalogue record yet (path -> title), kept beside its adapter.
const views = new Map([
	['/account/profile', 'Account'], ['/account/appearance', 'Account'], ['/account/preferences', 'Account'], ['/account/security', 'Account'],
	['/', 'Overview'], ['/overview', 'Overview'], ['/interfaces', 'Interfaces'], ['/firewall', 'Firewall'],
	['/system/rest-api/keys', 'All Keys'],
	['/system/rest-api/my-keys', 'My API Keys'], ['/dashboard', 'Dashboard'], ['/services/router-advertisement/lan', 'Router Advertisement'],
		['/services/dns/access-lists', 'Access Lists'],
	['/services/dns/access-lists/edit', 'Add access list'], ['/services/dns/domain-overrides', 'Domain Overrides'],
		['/services/dns/domain-overrides/edit', 'Add domain override'], ['/services/dns/advanced', 'Advanced Resolver Settings'],
	['/services/dhcp/settings', 'DHCP Settings'], ['/system/routing/gateways', 'Gateways'],
	['/system/routing/gateways/edit', 'Edit gateway'], ['/system/routing/groups', 'Gateway Groups'],
		['/system/routing/groups/edit', 'Edit Gateway Group'], ['/system/routing/routes', 'Static Routes'],
	['/system/routing/routes/edit', 'Edit static route'], ['/interfaces/groups', 'Interface Groups'], ['/interfaces/groups/edit', 'Edit interface group'],
	['/firewall/aliases', 'Address aliases'], ['/firewall/aliases/ports', 'Port aliases'], ['/firewall/aliases/urls', 'URL aliases'],
		['/diagnostics/configuration-history', 'Configuration History'], ['/diagnostics/states', 'States'],
	['/diagnostics/backup/import', 'Import 1.2 configuration'],
	['/status/dhcp-leases', 'DHCP Leases'], ['/diagnostics/routes', 'Routes'], ['/diagnostics/system-activity', 'System Activity'], ['/diagnostics/smart', 'S.M.A.R.T. Status'],
	['/diagnostics/tables', 'Tables'], ['/diagnostics/arp', 'ARP Table'], ['/diagnostics/ndp', 'NDP Table'], ['/diagnostics/sockets', 'Sockets'],
	['/diagnostics/pf-info', 'pfInfo'], ['/diagnostics/pf-top', 'pfTop'], ['/diagnostics/states-summary', 'States Summary'], ['/diagnostics/states/sources', 'Source Tracking'],
	['/diagnostics/ping', 'Ping'], ['/diagnostics/traceroute', 'Traceroute'], ['/diagnostics/test-port', 'Test Port'], ['/diagnostics/states/reset', 'Reset States'],
	['/diagnostics/dns-lookup', 'DNS Lookup'], ['/status/services', 'Services status'], ['/status/gateways', 'Gateway status'], ['/status/gateways/groups', 'Gateway group status'],
	['/status/logs/settings', 'System Log Settings'], ['/status/logs/settings/remote', 'Remote Logging'], ['/status/logs/firewall', 'Firewall log'],
		['/status/logs/firewall/live', 'Live firewall log'],
	['/status/logs/firewall/summary', 'Firewall log summary'], ['/firewall/nat/port-forwards', 'Port forwards'],
		['/firewall/nat/one-to-one', '1:1 NAT'], ['/firewall/nat/outbound', 'Outbound NAT'],
		['/firewall/nat/npt', 'NPt'],
	['/services/dns', 'DNS resolver'], ['/interfaces/wan', 'WAN IPv4'], ['/interfaces/ipv6', 'Static IPv6'],
	['/interfaces/nic-settings', 'NIC Settings'], ['/interfaces/nic-settings/profile', 'NIC Settings'], ['/system/user-manager', 'User Manager'],
		['/system/user-manager/groups', 'User Manager'],
	['/system/user-manager/password', 'User Password Manager'], ['/packages', 'Packages'],
]);
const editTitles = [
	[/^\/services\/router-advertisement\/opt[1-9][0-9]{0,28}$/, 'Router Advertisement'],
	[/^\/interfaces\/groups\/edit\/[a-f0-9]{32}$/, 'Edit interface group'],
	[/^\/services\/dns\/access-lists\/edit\/[a-f0-9]{32}$/, 'Edit access list'],
	[/^\/services\/dns\/domain-overrides\/edit\/[a-f0-9]{32}$/, 'Edit domain override'],
	[/^\/system\/routing\/gateways\/edit\/[a-f0-9]{32}$/, 'Edit gateway'],
	[/^\/system\/routing\/routes\/edit\/[a-f0-9]{32}$/, 'Edit static route'],
	[/^\/system\/routing\/groups\/edit\/[a-f0-9]{32}$/, 'Edit Gateway Group'],
	[/^\/services\/dhcp\/(?:lan|opt[1-9][0-9]{0,8})$/, 'DHCP Server'],
	[/^\/services\/dhcp\/(?:lan|opt[1-9][0-9]{0,8})\/mappings$/, 'Static Mappings'],
	[/^\/services\/dhcp\/(?:lan|opt[1-9][0-9]{0,8})\/mappings\/edit$/, 'Add static mapping'],
	[/^\/services\/dhcp\/(?:lan|opt[1-9][0-9]{0,8})\/mappings\/edit\/[a-f0-9]{32}$/, 'Edit static mapping'],
];

/** @returns {string|undefined} the title of a page that is not in the catalogue */
export function legacyTitle(path, search = '') {
	if (/^\/services\/dhcp\/(?:lan|opt[1-9][0-9]{0,8})\/mappings\/edit$/.test(path) && new URLSearchParams(search).has('reservation')) return 'Edit static mapping';
	return views.get(path) ?? editTitles.find(([pattern]) => pattern.test(path))?.[1];
}

const pages = new Map();
const register = (names, handler) => { for (const name of names) pages.set(name, handler); };

register(['Account'], async (ctx) => {
	const {shell, content, api, signal, permissions, showPage, signOut, applyAppearance, navigation, setPageTitle, accountAvailable, translated, $} = scope(ctx);
	if (!accountAvailable) throw new RequestError(403);
	const {accountPage} = await import('./account-appearance.js');
	await accountPage(content,api,signal,permissions,async (tab,saved) => {
		if (tab === 'Profile') navigation.account(saved,shell.browserTitle?.host?.split('.')[0]);
		else if (await applyAppearance(saved)) {
			if (!signal.aborted) {
				await showPage(false,tab + ' saved.');
				content.querySelector('.account-form button[type=submit]')?.focus({preventScroll:true});
			}
			return;
		}
		if (!signal.aborted) {
			setPageTitle($('#page-title').textContent);
			$('#feedback').textContent = translated(tab + ' saved.');
		}
	},()=>{
		history.replaceState(null,'','/');
		signOut();
		const notice = $('#sign-in-notice');
		notice.textContent = translated('Your personal API keys have been revoked. Sign in with a new key.');
		notice.hidden = false;
	});
});

register(['Dashboard'], async (ctx) => {
	const {content, api, signal, permissions, table, setPageTitle, dashboardStartsLive, orderedInterfaces, translated, $} = scope(ctx);
	if (!permissions.dashboard) throw new RequestError(403);
	$('#page-title').textContent = translated('Dashboard'); setPageTitle(translated('Dashboard'));
	const {dashboardPage} = await import('./dashboard.js');
	// The Interfaces widget carries the live rates; the separate live statistics table belongs to the Overview only.
	await dashboardPage(content,api,signal,permissions,table,dashboardStartsLive,orderedInterfaces);
});

register(['All Keys', 'My API Keys'], async (ctx) => {
	const {name, content, api, signal, permissions, signOut} = scope(ctx);
	if (!(name === 'All Keys' ? permissions.allApiKeys : permissions.ownApiKeys)) throw new RequestError(403);
	const {apiKeysPage} = await import('../system/api-keys.js');
	await apiKeysPage(content,api,signal,name === 'All Keys',permissions.allApiKeys,() => {
		history.replaceState(null,'','/');
		signOut('Your API key was revoked. Sign in with a different key.');
	},permissions);
});

register(['Remote Logging'], async (ctx) => {
	const {content, api, signal, permissions, showPage} = scope(ctx);
	if (!permissions.logDisplay) throw new RequestError(403);
	const {remoteSyslogPage} = await import('../status/remote-syslog.js');
	await remoteSyslogPage(content,api,signal,(notice = 'Remote logging draft saved.') => showPage(false,typeof notice === 'string' ? notice : 'Remote logging draft saved.'));
});

register(['System Log Settings'], async (ctx) => {
	const {content, api, signal, permissions, node, showPage} = scope(ctx);
	if (!permissions.logDisplay) throw new RequestError(403);
	const {logDisplayPage} = await import('../status/log-display.js');
	const remote = node('a', 'Remote Logging');
	remote.href = '/status/logs/settings/remote';
	remote.dataset.page = '';
	content.append(remote);
	await logDisplayPage(content,api,signal,permissions,message => showPage(false,message));
});

register(['Gateway Groups', 'Edit Gateway Group'], async (ctx) => {
	const {name, content, api, signal, permissions, table, showPage} = scope(ctx);
	if (!(name === 'Gateway Groups' ? permissions.gatewayGroups : permissions.gatewayGroupEditor)) throw new RequestError(403);
	const {gatewayGroupsPage} = await import('../system/gateway-groups.js');
	await gatewayGroupsPage(content,api,signal,permissions,table,(path,message) => {
		if (path !== location.pathname) history.pushState(null,'',path);
		return showPage(true,message);
	});
});

register(['Gateways', 'Edit gateway', 'Static Routes', 'Edit static route'], async (ctx) => {
	const {name, content, api, signal, permissions, table, showPage} = scope(ctx);
	const gateway = name === 'Gateways' || name === 'Edit gateway';
	const listing = name === 'Gateways' || name === 'Static Routes';
	if (!permissions[gateway ? (listing ? 'gateways' : 'gatewayEditor') : (listing ? 'staticRoutes' : 'staticRouteEditor')]) throw new RequestError(403);
	const {staticRoutingPage} = await import('../system/static-routing.js');
	await staticRoutingPage(content,api,signal,gateway,listing,permissions,table,(path,message) => {
		if (path !== location.pathname) history.pushState(null,'',path);
		return showPage(true,message);
	});
});

register(['Interface Groups', 'Edit interface group'], async (ctx) => {
	const {name, content, api, signal, permissions, table, showPage} = scope(ctx);
	const listing = name === 'Interface Groups';
	if (!(listing ? permissions.interfaceGroups : permissions.interfaceGroupEditor)) throw new RequestError(403);
	const {interfaceGroupsPage} = await import('../interfaces/groups.js');
	await interfaceGroupsPage(content, api, signal, listing, permissions, table, (path, message) => {
		if (path !== location.pathname) history.pushState(null, '', path);
		return showPage(true, message);
	});
});

register(['Static Mappings', 'Add static mapping', 'Edit static mapping'], async (ctx) => {
	const {name, content, api, signal, permissions, table, showPage} = scope(ctx);
	const listing = name === 'Static Mappings';
	if (!(listing ? permissions.dhcp : permissions.dhcpMappingEditor)) throw new RequestError(403);
	const {dhcpMappingsPage} = await import('../services/dhcp-mappings.js');
	await dhcpMappingsPage(content, api, signal, listing, permissions, table, (path, message) => {
		if (path !== location.pathname) history.pushState(null, '', path);
		return showPage(true, message);
	});
});

register(['Router Advertisement'], async (ctx) => {
	const {content, api, signal, permissions, facts, showPage} = scope(ctx);
	if (!permissions.routerAdvertisement) throw new RequestError(403);
	const {routerAdvertisementPage} = await import('../services/router-advertisement.js');
	await routerAdvertisementPage(content, api, signal, facts, message => showPage(false, message));
});

register(['Configuration History'], async (ctx) => {
	const {content, api, signal, permissions, table, showPage} = scope(ctx);
	if (!permissions.configurationHistory) throw new RequestError(403);
	const {configurationHistoryPage} = await import('../diagnostics/configuration-history.js');
	await configurationHistoryPage(content, api, signal, table, message => showPage(false, message));
});

register(['Import 1.2 configuration'], async (ctx) => {
	const {content, api, signal, permissions} = scope(ctx);
	if (!permissions.configurationImport) throw new RequestError(403);
	const {configurationImportPage} = await import('../diagnostics/configuration-import.js');
	await configurationImportPage(content, api, signal);
});

register(['Services status'], async (ctx) => {
	const {content, api, signal, permissions, table, facts} = scope(ctx);
	if (!permissions.serviceInventory) throw new RequestError(403);
	const {servicesPage} = await import('../status/services.js');
	await servicesPage(content, api, signal, table, facts);
});

register(['Gateway group status'], async (ctx) => {
	const {content, api, signal, permissions, table, facts} = scope(ctx);
	if (!permissions.gatewayGroupStatus) throw new RequestError(403);
	const {gatewayGroupStatusPage} = await import('../status/gateways.js');
	await gatewayGroupStatusPage(content,api,signal,permissions,table,facts);
});

register(['Gateway status'], async (ctx) => {
	const {content, api, signal, permissions, table, facts} = scope(ctx);
	if (!permissions.gatewayStatus) throw new RequestError(403);
	const {gatewayStatusPage} = await import('../status/gateways.js');
	await gatewayStatusPage(content,api,signal,permissions,table,facts);
});

register(['DHCP Leases'], async (ctx) => {
	const {content, api, signal, permissions, table} = scope(ctx);
	if (!permissions.dhcpLeases) throw new RequestError(403);
	const {dhcpLeasesPage} = await import('../status/dhcp-leases.js');
	await dhcpLeasesPage(content, api, signal, table);
});

register(['Firewall log summary'], async (ctx) => {
	const {content, api, signal, permissions, table, facts} = scope(ctx);
	if (!permissions.firewallLogSummary) throw new RequestError(403);
	const {filterLogSummaryPage} = await import('../status/filter-log-summary.js');
	await filterLogSummaryPage(content, api, signal, table, facts, permissions);
});

register(['Firewall log', 'Live firewall log'], async (ctx) => {
	const {name, content, api, signal, permissions, table, facts, expandLogFilters} = scope(ctx);
	const live = name === 'Live firewall log';
	if (!(live ? permissions.liveFirewallLogs : permissions.firewallLogs)) throw new RequestError(403);
	const {filterLogPage} = await import('../status/filter-log.js');
	await filterLogPage(content, api, signal, table, facts, permissions, live, expandLogFilters);
});

register(['DNS Lookup'], async (ctx) => {
	const {content, api, signal, permissions, table, showPage} = scope(ctx);
	if (!permissions.dnsLookup) throw new RequestError(403);
	const {dnsLookupPage} = await import('../diagnostics/dns-lookup.js');
	await dnsLookupPage(content,api,signal,table,permissions, draft => {
		history.pushState(null, '', '/firewall/aliases');
		void showPage(true, '', draft.name, false, draft);
	});
});

register(['Ping', 'Traceroute'], async (ctx) => {
	const {name, content, api, signal, permissions, selected, node} = scope(ctx);
	const trace = name === 'Traceroute';
	const tool = trace ? 'traceroute' : 'ping';
	const operation = trace ? 'runTraceroute' : 'runPing';
	if (!permissions[tool]) throw new RequestError(403);
	const path = '/api/v1/diagnostics/' + tool;
	const [{values, sources}, {operations}] = await Promise.all([
		api.request(path, {signal}), api.request('/api/v1/forms', {signal}),
	]);
	if (signal.aborted || !operations[operation]) return;
	const descriptor = operations[operation];
	const choices = {auto:'Automatic', ...sources.ipv4, ...sources.ipv6};
	const output = node('section');
	output.setAttribute('aria-live','polite');
	const target = new URLSearchParams(location.search).get('host');
	const initial = target && new TextEncoder().encode(target).length <= descriptor.fields.host.maxBytes
		? {host: target, family: ipv6Bytes(target) ? 'ipv6' : values.family} : {};
	settingsForm(content, {operation, api, signal, values:{...values,...initial,source:'auto'},
		descriptor:{...descriptor, fields:{...descriptor.fields, source:{...descriptor.fields.source,type:'enum',choices:Object.keys(choices)}},
			choiceLabels:{family:{ipv4:'IPv4',ipv6:'IPv6'},source:choices}},
		alwaysSubmit:['source'], title:name + ' settings', submit:name,
		saved(result) {
			output.replaceChildren(node('h2',name + ' results'), node('p', result.ok ? name + ' complete.'
				: result.timed_out ? name + ' timed out.' : trace ? 'Traceroute failed.' : 'No replies received.'));
			if (result.output) output.append(node('pre',result.output));
		}});
	const family = content.querySelector('[name=family]'), source = content.querySelector('[name=source]');
	const updateSources = () => {
		const selected = source.value;
		const current = {auto:'Automatic', ...sources[family.value]};
		source.replaceChildren(...Object.entries(current).map(([key,label]) => new Option(label,key)));
		source.value = Object.hasOwn(current,selected) ? selected : 'auto';
	};
	family.addEventListener('change',updateSources,{signal});
	updateSources();
	content.append(output);
});

register(['Test Port'], async (ctx) => {
	const {content, api, signal, permissions} = scope(ctx);
	if (!permissions.testPort) throw new RequestError(403);
	const {testPortPage} = await import('../diagnostics/test-port.js');
	await testPortPage(content, api, signal);
});

register(['Reset States'], async (ctx) => {
	const {content, api, signal, permissions, translated, $} = scope(ctx);
	if (!permissions.resetStates) throw new RequestError(403);
	const {resetStatesPage} = await import('../diagnostics/reset-states.js');
	await resetStatesPage(content, api, signal, message => { if (!signal.aborted) $('#feedback').textContent = translated(message); });
});

register(['System Activity'], async (ctx) => {
	const {content, api, signal, permissions, table, facts} = scope(ctx);
	if (!permissions.systemActivity) throw new RequestError(403);
	const {systemActivityPage} = await import('../diagnostics/system.js');
	await systemActivityPage(content, api, signal, table, facts);
});

register(['S.M.A.R.T. Status'], async (ctx) => {
	const {content, api, signal, permissions, facts} = scope(ctx);
	if (!permissions.smart) throw new RequestError(403);
	const {smartPage} = await import('../diagnostics/system.js');
	await smartPage(content, api, signal, facts);
});

register(['Tables'], async (ctx) => {
	const {content, api, signal, permissions, facts} = scope(ctx);
	if (!permissions.tables) throw new RequestError(403);
	const {tablesPage} = await import('../diagnostics/system.js');
	await tablesPage(content, api, signal, facts);
});

register(['Routes'], async (ctx) => {
	const {content, api, signal, permissions, table, facts} = scope(ctx);
	if (!permissions.routes) throw new RequestError(403);
	const {routeTablePage} = await import('../diagnostics/routes.js');
	await routeTablePage(content,api,signal,table,facts);
});

register(['pfInfo', 'pfTop', 'States Summary', 'Source Tracking'], async (ctx) => {
	const {name, content, api, signal, permissions, table, facts} = scope(ctx);
	const grant = {pfInfo: 'pfInfo', pfTop: 'pfTop', 'States Summary': 'statesSummary', 'Source Tracking': 'sourceTracking'}[name];
	if (!permissions[grant]) throw new RequestError(403);
	const pf = await import('../diagnostics/pf.js');
	await ({pfInfo: pf.pfInfoPage, pfTop: pf.pfTopPage, 'States Summary': pf.statesSummaryPage,
		'Source Tracking': pf.sourceTrackingPage}[name])(content, api, signal, table, facts, permissions);
});

register(['ARP Table', 'NDP Table'], async (ctx) => {
	const {name, content, api, signal, permissions, table, facts} = scope(ctx);
	const ndp = name === 'NDP Table';
	if (!(ndp ? permissions.ndp : permissions.arp)) throw new RequestError(403);
	const {arpTablePage, ndpTablePage} = await import('../diagnostics/neighbors.js');
	await (ndp ? ndpTablePage : arpTablePage)(content,api,signal,table,facts);
});

register(['Sockets'], async (ctx) => {
	const {content, api, signal, permissions, table, facts} = scope(ctx);
	if (!permissions.sockets) throw new RequestError(403);
	const {socketsPage} = await import('../diagnostics/sockets.js');
	await socketsPage(content,api,signal,table,facts);
});

register(['States'], async (ctx) => {
	const {content, api, signal, permissions, table, facts} = scope(ctx);
	if (!permissions.states) throw new RequestError(403);
	const {stateTablePage} = await import('../diagnostics/states.js');
	await stateTablePage(content, api, signal, table, facts);
});

register(['Firewall'], async (ctx) => {
	const {content, api, signal, permissions, facts, showPage, ruleSelection} = scope(ctx);
	if (!permissions.firewall && !permissions.nat) throw new RequestError(403);
	// The Rules tab strip (?if=floating or ?if=<interface>) preselects the interface filter.
	if (ctx.query.has('if')) ruleSelection.role = ctx.query.get('if');
	const [forms, policy, nat] = await Promise.all([
		api.request('/api/v1/forms', {signal}), permissions.firewall ? api.request('/api/v1/firewall/rules', {signal}) : null,
		permissions.nat ? api.request('/api/v1/firewall/nat/outbound-mode', {signal}) : null
	]);
	if (!signal.aborted) {
		const editable = Boolean(forms.operations.saveRules);
		if (policy && !editable) firewall(ctx, policy);
		else if (!policy && nat) content.append(facts([['Outbound NAT', nat.mode]]));
		firewallForms(content, forms.operations, policy, nat, api, signal, () => showPage(false, 'Draft saved.'), ruleSelection);
		if (policy && editable) firewall(ctx, policy, true);
		await applyChanges(content, {operations: forms.operations, operation: policy ? 'applyFirewallRules' : 'applyNat', api, signal});
	}
});

register(['Address aliases', 'Port aliases', 'URL aliases'], async (ctx) => {
	const {permissions, selected, aliasDraft} = scope(ctx);
	if (!permissions.aliases && !permissions.aliasEditor) throw new RequestError(403);
	await addressAliases(ctx, true, selected, aliasDraft);
});

register(['1:1 NAT'], async (ctx) => {
	const {content, api, signal, permissions, selected, table, showPage} = scope(ctx);
	if (!permissions.oneToOne && !permissions.oneToOneEditor) throw new RequestError(403);
	const {oneToOnePage} = await import('../firewall/one-to-one.js');
	await oneToOnePage(content, api, signal, permissions, selected, (message, id) => showPage(false, message, id), table);
});

register(['NPt'], async (ctx) => {
	const {content, api, signal, permissions, showPage} = scope(ctx);
	if (!permissions.npt && !permissions.nptEditor) throw new RequestError(403);
	const {nptPage} = await import('../firewall/npt.js');
	await nptPage(content, api, signal, permissions, (message, id) => showPage(false, message, id));
});

register(['Outbound NAT'], async (ctx) => {
	const {content, api, signal, permissions, selected, table, showPage} = scope(ctx);
	if (!permissions.nat && !permissions.outboundEditor) throw new RequestError(403);
	const {outboundPage} = await import('../firewall/outbound.js');
	await outboundPage(content, api, signal, permissions, selected, (message, id) => showPage(false, message, id), table);
});

register(['Port forwards'], async (ctx) => {
	const {content, api, signal, permissions, selected, table, showPage} = scope(ctx);
	if (!permissions.portForwards && !permissions.portForwardEditor) throw new RequestError(403);
	await portForwardPage(content, api, signal, permissions, selected,
		(message, id) => showPage(false, message, id), table);
});

register(['WAN IPv4'], async (ctx) => {
	const {name, permissions} = scope(ctx);
	if (!permissions.wan) throw new RequestError(403);
	await wanSettings(ctx, name === 'WAN IPv4');
});

register(['User Manager', 'User Password Manager'], async (ctx) => {
	const {content, api, signal, permissions, translated, $} = scope(ctx);
	const {userManagerPage} = await import('../system/user-manager.js');
	await userManagerPage(content, api, signal, permissions, location.pathname.endsWith('/groups') ? 'groups'
		: location.pathname.endsWith('/password') ? 'password' : 'users',
		message => { if (!signal.aborted) $('#feedback').textContent = translated(message); });
});

register(['NIC Settings'], async (ctx) => {
	const {content, api, signal, permissions, translated, $} = scope(ctx);
	if (!permissions.nicSettings) throw new RequestError(403);
	const {nicSettingsPage} = await import('../interfaces/nic-settings.js');
	await nicSettingsPage(content, api, signal, location.pathname.endsWith('/profile') ? 'profile' : 'adapters',
		message => { if (!signal.aborted) $('#feedback').textContent = translated(message); });
});

register(['Static IPv6'], async (ctx) => {
	const {permissions} = scope(ctx);
	if (!permissions.ipv6) throw new RequestError(403);
	await staticIpv6(ctx, true);
});

register(['Access Lists', 'Add access list', 'Edit access list'], async (ctx) => {
	const {name, content, api, signal, permissions, table, showPage} = scope(ctx);
	if (!permissions.dnsAccessLists) throw new RequestError(403);
	const {dnsAccessPage} = await import('../services/dns-access.js');
	await dnsAccessPage(content,api,signal,name === 'Overview' || name === 'Access Lists',permissions,table,(path,message) => {
		if (path !== location.pathname) history.pushState(null,'',path);
		return showPage(true,message);
	});
});

register(['Domain Overrides', 'Add domain override', 'Edit domain override'], async (ctx) => {
	const {name, content, api, signal, permissions, table, showPage} = scope(ctx);
	const listing = name === 'Domain Overrides';
	if (!(listing ? permissions.resolver : permissions.dnsDomainEditor)) throw new RequestError(403);
	const {dnsDomainsPage} = await import('../services/dns-domains.js');
	await dnsDomainsPage(content, api, signal, listing, permissions, table, (path, message) => {
		if (path !== location.pathname) history.pushState(null, '', path);
		return showPage(true, message);
	});
});

register(['Advanced Resolver Settings'], async (ctx) => {
	const {content, api, signal, permissions, facts, showPage} = scope(ctx);
	if (!permissions.dnsAdvanced) throw new RequestError(403);
	const {advancedResolver} = await import('../services/dns-resolver.js');
	await advancedResolver(content, api, signal, permissions, facts, () => showPage(false, 'Advanced settings saved.'));
});

register(['DNS resolver'], async (ctx) => {
	const {permissions} = scope(ctx);
	if (!permissions.resolver) throw new RequestError(403);
	await dnsResolver(ctx, true, permissions);
});

register(['DHCP Settings'], async (ctx) => {
	const {content, api, signal, permissions, facts, node, showPage} = scope(ctx);
	if (!permissions.dhcpSettings) throw new RequestError(403);
	const [state, registry] = await Promise.all([api.request('/api/v1/services/dhcp/registration', {signal}), api.request('/api/v1/forms', {signal})]);
	if (!signal.aborted) {
		content.append(facts([['Early DNS registration', state.enabled ? 'Enabled' : 'Disabled'], ['System domain', state.systemDomain]]));
		const server = registry.operations.saveDhcpSettings;
		if (server) {
			const {serverSettings} = await import('../services/dhcp-server.js');
			if (!signal.aborted) serverSettings(content, server, state.server, api, signal, text => showPage(false, text));
		}
	}
});

register(['DHCP Server'], async (ctx) => {
	const {permissions} = scope(ctx);
	if (!permissions.dhcp) throw new RequestError(403);
	await dhcpServer(ctx, true);
});

register(['Packages'], async (ctx) => {
	const {permissions} = scope(ctx);
	if (!permissions.packages) throw new RequestError(403);
	await packages(ctx);
});

// What the Overview shows: the first rule that matches the session grants, in the order of the former chain.
const overviewFirst = [
	[permissions => permissions.dashboard, 'Dashboard'],
	[permissions => !permissions.interfaces && !permissions.firewall && !permissions.nat && (permissions.portForwards || permissions.portForwardEditor), 'Port forwards'],
	[permissions => permissions.wan && !permissions.interfaces, 'WAN IPv4'],
	[permissions => permissions.dnsAccessLists && !permissions.resolver && !permissions.interfaces, 'Access Lists'],
	[permissions => permissions.dnsAdvanced && !permissions.resolver && !permissions.interfaces, 'Advanced Resolver Settings'],
	[permissions => permissions.dhcpSettings && !permissions.dhcp && !permissions.interfaces, 'DHCP Settings'],
];

const overviewThen = [
	[permissions => permissions.interfaces, async (ctx) => {
		const {shell, name, api, signal, refresh, liveStatistics} = scope(ctx);
		const data = await api.request('/api/v1/status/nics', {signal});
		if (name === 'Overview' && refresh && !shell.liveStatisticsAvailable && location.protocol === 'https:') {
			const session = await api.request('/api/v1/session', {signal});
			if (!signal.aborted) shell.liveStatisticsAvailable = session?.liveStatistics === true;
		}
		if (!signal.aborted) {
			interfaces(ctx, data, name === 'Overview');
			if (name === 'Overview' && shell.liveStatisticsAvailable) liveStatistics(signal);
		}
	}],
	[permissions => permissions.firewall, async (ctx) => {
		const {api, signal} = scope(ctx);
		const policy = await api.request('/api/v1/firewall/rules', {signal});
		if (!signal.aborted) firewall(ctx, policy);
	}],
	[permissions => permissions.nat, async (ctx) => {
		const {content, api, signal, facts} = scope(ctx);
		const nat = await api.request('/api/v1/firewall/nat/outbound-mode', {signal});
		if (!signal.aborted) content.append(facts([['Outbound NAT', nat.mode]]));
	}],
	[permissions => permissions.packages, async (ctx) => {
		await packages(ctx);
	}],
	[permissions => permissions.resolver, async (ctx) => {
		const {permissions} = scope(ctx);
		await dnsResolver(ctx, false, permissions);
	}],
	[permissions => permissions.dhcp, async (ctx) => {
		await dhcpServer(ctx, false, 'lan');
	}],
	[permissions => permissions.ipv6, async (ctx) => {
		await staticIpv6(ctx, false);
	}],
	[permissions => permissions.aliases || permissions.aliasEditor, async (ctx) => {
		const {permissions} = scope(ctx);
		await addressAliases(ctx, !permissions.aliases);
	}],
	[permissions => permissions.routes, async (ctx) => {
		const {content, node} = scope(ctx);
		const link=node('a','Inspect kernel routes'); link.href='/diagnostics/routes'; link.dataset.page=''; content.append(link);
	}],
	[permissions => permissions.states, async (ctx) => {
		const {content, node} = scope(ctx);
		const states = node('a', 'Inspect firewall states');
		states.href = '/diagnostics/states'; states.dataset.page = ''; content.append(states);
	}],
	[permissions => permissions.adminAccess, async (ctx) => {
		const {content, node} = scope(ctx);
		const link = node('a', 'Open Admin Access');
		link.href = '/system/advanced/admin'; link.dataset.page = ''; content.append(link);
	}],
	[permissions => permissions.configurationHistory, async (ctx) => {
		const {content, node} = scope(ctx);
		const revisions = node('a', 'View configuration history');
		revisions.href = '/diagnostics/configuration-history'; revisions.dataset.page = ''; content.append(revisions);
	}],
	[permissions => permissions.gatewayStatus, async (ctx) => {
		const {content, node} = scope(ctx);
		const link=node('a','View gateway status'); link.href='/status/gateways'; link.dataset.page=''; link.className='btn-outline theme-secondary btn-sm'; content.append(link);
	}],
	[permissions => permissions.dhcpLeases, async (ctx) => {
		const {content, node} = scope(ctx);
		const leases = node('a', 'View DHCP leases');
		leases.href = '/status/dhcp-leases'; leases.dataset.page = ''; content.append(leases);
	}],
	[permissions => permissions.firewallLogs || permissions.liveFirewallLogs, async (ctx) => {
		const {content, node} = scope(ctx);
		const logs = node('a', 'Read firewall log');
		logs.href = ctx.permissions.firewallLogs ? '/status/logs/firewall' : '/status/logs/firewall/live'; logs.dataset.page = ''; content.append(logs);
	}],
	[permissions => routingTargets.some(([flag]) => permissions[flag]), async (ctx) => {
		const {content, node} = scope(ctx);
		const routing = node('a','Manage routing');
		routing.href = routingTargets.find(([flag]) => ctx.permissions[flag])[1]; routing.dataset.page = ''; content.append(routing);
	}],
	[permissions => permissions.virtualIps || permissions.virtualIpEditor, async (ctx) => {
		const {content, node} = scope(ctx);
		const link = node('a','Manage virtual IPs');
		link.href = ctx.permissions.virtualIps ? '/firewall/virtual-ips' : '/firewall/virtual-ips/edit'; link.dataset.page = ''; content.append(link);
	}],
	[permissions => permissions.interfaceGroups || permissions.interfaceGroupEditor, async (ctx) => {
		const {content, node} = scope(ctx);
		const link = node('a', 'Manage interface groups');
		link.href = ctx.permissions.interfaceGroups ? '/interfaces/groups' : '/interfaces/groups/edit'; link.dataset.page = ''; content.append(link);
	}],
	[permissions => permissions.routerAdvertisement, async (ctx) => {
		const {content, node} = scope(ctx);
		const link = node('a', 'LAN router advertisement settings');
		link.href = '/services/router-advertisement/lan'; link.dataset.page = ''; content.append(link);
	}],
];

const interfacesPage = overviewThen[0][1];
register(['Overview'], async (ctx) => {
	const {permissions} = ctx;
	const first = overviewFirst.find(([allowed]) => allowed(permissions));
	if (first) return pages.get(first[1])(ctx);
	const landing = overviewThen.find(([allowed]) => allowed(permissions));
	if (landing) return landing[1](ctx);
	// As in 1.2: signing in without the Dashboard goes to the first page the account's privileges give it. Only at the home
	// address; opening /overview itself keeps answering that the page is not available.
	if (location.pathname !== '/') throw new RequestError(403);
	const target = [...document.querySelectorAll('nav a[data-page]:not([hidden])')].find(link => !['/', '/overview', '/account'].includes(link.pathname));
	if (target) return ctx.navigate(target.pathname);
	const note = document.createElement('p');
	note.dataset.noPage = '';
	note.textContent = translated('No page assigned to this user! Use Logout to sign out.');
	ctx.target.append(note);
});
register(['Interfaces'], async (ctx) => {
	if (!ctx.permissions.interfaces) throw new RequestError(403);
	return interfacesPage(ctx);
});

/** @returns {Function|undefined} the adapter of the page with this title */
export const legacyPage = (title) => pages.get(title);
