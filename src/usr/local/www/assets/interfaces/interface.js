/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Interfaces: the overview of assigned interfaces (no query) and the per-interface page (`?if=<role>`, like the old
// interfaces.php?if=<id>). The per-interface page is one page of panels with no tab strip (1.2 had none): General Configuration,
// Link Settings (collapsed), IPv4 Configuration (static), the DHCP and DHCPv6 client panels (collapsed, shown for those types)
// and Reserved Networks last.
import {applyChanges} from '../shared/apply-changes.js';
import {settingsForm} from '../shared/settings-form.js';
import {icon} from '../shared/icons.js';
import {notify} from '../shared/notify.js';
import {actions, button, el, hint, labeled, panel} from '../shared/ui.js';
import {facts, table} from '../shared/page-parts.js';
import {ipv6Panels, ipv6Sections, ipv6Values} from './interface-ipv6.js';
import {dhcpSections, linkEditors, linkNames, linkPanels, linkSection, linkValues} from './interface-link.js';
import {wirelessPanels} from './interface-wireless.js';
import {message as translated} from '../shared/language.js';

const page = '/interfaces/settings';
const stateLabels = {up: 'Link up', down: 'No link', admin_down: 'Down', missing: 'Port not present'};
const typeLabels = {none: 'None', static: 'Static IPv4', dhcp: 'DHCP'};
const laterLabels = {pppoe: 'PPPoE', pptp: 'PPTP', l2tp: 'L2TP', ppp: 'PPP'};
const ipv6Labels = {none: 'None', dhcp6: 'DHCPv6', slaac: 'SLAAC', track6: 'Track interface', '6rd': '6rd', '6to4': '6to4'};

// Panel icons (planning/page-design.md): one name per concept, resolved by shared/icons.js.
const panelIcons = {general: 'sliders', static: 'interfaces', link: 'exchange', dhcp: 'download', dhcp6: 'download', reserved: 'firewall'};
// The pinned help of the two Reserved Networks options: a one-line summary and the full text under Details.
const reservedHelp = {
	blockpriv: ['Drops inbound traffic from private and loopback addresses. Keep on unless this network is itself private.',
		'Blocks traffic from IP addresses that are reserved for private networks per RFC 1918 (10/8, 172.16/12, 192.168/16) and unique local addresses per RFC 4193 (fc00::/7) as well as loopback addresses (127/8). This option should generally be turned on, unless this network interface resides in such a private address space, too.'],
	blockbogons: ['Drops inbound traffic from bogon addresses. Use it on external interfaces only.',
		'Blocks traffic from reserved IP addresses (but not RFC 1918) or not yet assigned by IANA. Bogons are prefixes that should never appear in the Internet routing table, and so should not appear as the source address in any packets received. This option should only be used on external interfaces (WANs), it is not necessary on local interfaces and it can potentially block required local traffic. Note: The update frequency can be changed under System > Advanced, Firewall & NAT settings.'],
};

function link(title, path) {
	const anchor = el('a', title);
	anchor.href = path;
	anchor.dataset.page = '';
	return anchor;
}

async function overview(ctx) {
	const {target, api, signal, permissions} = ctx;
	const state = await api.request('/api/v1' + page, {signal});
	if (signal.aborted) return;
	const rows = state.interfaces.map(row => {
		const name = el('div');
		name.append(link(row.label, page + '?if=' + row.role));
		if (!row.enabled) name.append(' ', el('span', translated('Disabled')));
		const addresses = el('div');
		for (const text of [row.ipv4, row.ipv6]) if (text) addresses.append(el('div', text));
		if (!addresses.childElementCount) addresses.append('None');
		return [name, row.device ?? 'None', stateLabels[row.link] ?? row.link, addresses];
	});
	target.append(rows.length ? table(['Interface', 'Network port', 'Link', 'Addresses'], rows) : el('p', translated('No interfaces are assigned.')));
	if (permissions?.assignments) target.append(link('Interface Assignments', '/interfaces/assignments'));
}

function statusFacts(state) {
	const live = state.link;
	const addresses = [...live.inet.map(item => item.address + (item.prefix === null ? '' : '/' + item.prefix)),
		...live.inet6.map(item => item.address + (item.prefix === null ? '' : '/' + item.prefix))];
	return facts([['Network port', state.device || 'None'], ['Link', stateLabels[live.state] ?? live.state], ['MAC address', live.mac || 'Unknown'],
		['MTU', live.mtu ? String(live.mtu) : 'Unknown'], ['Media', live.media || 'Unknown'], ['Addresses', addresses.join(', ') || 'None']]);
}

// The full pinned text stays reachable under "Details" until the shared help popover exists (page-design.md, Help).
function more(text) {
	const details = el('details');
	details.dataset.helpMore = '';
	details.append(el('summary', translated('Details')), el('p', text));
	return details;
}

// Add the panel icon in front of the heading and a one-line description under it.
function decorate(box, key, lead) {
	const bar = box.querySelector(':scope > [data-panel-header]');
	// The shared panel header already has an icon slot: put this panel's own concept icon there, and the lead in the description slot.
	const glyph = icon(panelIcons[key]);
	glyph.dataset.panelIcon = '';
	const current = bar.querySelector(':scope > [data-panel-icon]');
	if (current) current.replaceWith(glyph); else bar.prepend(glyph);
	const description = el('p', lead);
	description.dataset.panelDescription = '';
	bar.after(description);
	box.dataset.interfacePanel = key;
	return box;
}

// D4 (agent ppp): the pinned PPP, PPPoE and PPTP/L2TP sections as one record editor. Rows follow the IPv4 type; Advanced and
// MLPPP options open Interfaces > PPPs. An empty password or secret keeps the stored one (the server never sends it).
const pppRows = {username: ['pppoe', 'pptp', 'l2tp', 'ppp'], password: ['pppoe', 'pptp', 'l2tp', 'ppp'], secret: ['l2tp'], provider: ['pppoe'],
	hostuniq: ['pppoe'], ondemand: ['pppoe', 'pptp', 'l2tp'], idletimeout: ['pppoe', 'pptp', 'l2tp'], localip: ['pptp', 'l2tp'], subnet: ['pptp', 'l2tp'],
	gateway: ['pptp', 'l2tp'], port: ['ppp'], phone: ['ppp'], apn: ['ppp']};
const pppLabels = {username: 'Username', password: 'Password', secret: 'Shared Secret', provider: 'Service name', hostuniq: 'Host-Uniq', ondemand: 'Dial on demand',
	idletimeout: 'Idle timeout', localip: 'Local IP address', subnet: 'Subnet', gateway: 'Remote IP address', port: 'Modem port', phone: 'Phone number', apn: 'Access Point Name'};
function pppEditor(state) {
	return value => {
		const group = el('div');
		const current = value ?? {};
		const inputs = {};
		for (const [key, label] of Object.entries(pppLabels)) {
			const input = el('input');
			if (key === 'ondemand') { input.type = 'checkbox'; input.checked = current.ondemand === true; }
			else {
				input.value = ['password', 'secret'].includes(key) ? '' : current[key] ?? '';
				if (['password', 'secret'].includes(key)) {
					input.type = 'password'; input.autocomplete = 'new-password';
					if (current[key === 'password' ? 'hasPassword' : 'hasSecret']) input.placeholder = translated('Unchanged');
				}
			}
			labeled(group, label, input);
			inputs[key] = input;
		}
		inputs.hostuniq.closest('[data-field]').append(hint(translated('A unique host tag value for this PPPoE client. Leave blank unless a value is required by the service provider.')));
		inputs.idletimeout.closest('[data-field]').append(hint(translated('Seconds without qualifying outgoing packets before the link is brought down; 0 disables this.')));
		inputs.phone.closest('[data-field]').append(hint(translated('Typically *99# for GSM networks and #777 for CDMA networks.')));
		const advanced = link(current.id !== undefined ? 'Advanced and MLPPP' : 'Advanced PPP', '/interfaces/ppps' + (current.id !== undefined ? '/edit/' + current.id : ''));
		group.append(advanced, hint(current.multilink ? 'There are additional links defined for MLPPP. Save first if changes have been made.'
			: 'Click for additional PPP configuration options. Save first if changes have been made.'));
		group.setType = type => {
			for (const [key, types] of Object.entries(pppRows)) inputs[key].closest('[data-field]').hidden = !types.includes(type);
		};
		return {group, read: () => Object.fromEntries(Object.entries(inputs).map(([key, input]) => [key, key === 'ondemand' ? input.checked : input.value.trim()]))};
	};
}
function resetEditor(value) {
	const group = el('div');
	group.dataset.pppReset = '';
	const current = value ?? {};
	const type = labeled(group, translated('Periodic reset'), el('select'));
	for (const [key, text] of [['', 'Disabled'], ['custom', 'Custom'], ['preset', 'Pre-set']]) type.add(new Option(text, key));
	type.value = current.type ?? '';
	const inputs = {hour: labeled(group, translated('Reset hour (0-23, blank for every)'), el('input')), minute: labeled(group, translated('Reset minute (0-59, blank for every)'), el('input')),
		date: labeled(group, translated('Specific date (mm/dd/yyyy)'), el('input'))};
	for (const key of Object.keys(inputs)) inputs[key].value = current[key] ?? '';
	const preset = labeled(group, 'cron based reset', el('select'));
	for (const [key, text] of [['monthly', 'Reset at each month ("0 0 1 * *")'], ['weekly', 'Reset at each week ("0 0 * * 0")'],
		['daily', 'Reset at each day ("0 0 * * *")'], ['hourly', 'Reset at each hour ("0 * * * *")']]) preset.add(new Option(text, key));
	preset.value = current.preset || 'daily';
	const sync = () => {
		for (const input of Object.values(inputs)) input.closest('[data-field]').hidden = type.value !== 'custom';
		preset.closest('[data-field]').hidden = type.value !== 'preset';
	};
	type.addEventListener('change', sync);
	sync();
	return {group, read: () => ({type: type.value, hour: inputs.hour.value.trim(), minute: inputs.minute.value.trim(), date: inputs.date.value.trim(),
		preset: type.value === 'preset' ? preset.value : ''})};
}

function settings(target, state, descriptor, ctx, role, operations = {}) {
	const fields = {...descriptor.fields};
	const ppp = Object.keys(laterLabels);
	const choices = state.type === 'keep' ? ['none', 'static', 'dhcp', ...ppp, 'keep'] : ['none', 'static', 'dhcp', ...ppp];
	fields.type = {...fields.type, choices};
	const labels = {...typeLabels, ...laterLabels, keep: (state.laterType ?? '') + ' (kept as it is)'};
	const pppValues = state.ppp ?? {};
	settingsForm(target, {operation: 'saveInterface', descriptor: {...descriptor, fields, choiceLabels: {type: labels}},
		values: {revision: state.revision, role: state.role, enable: state.enabled, descr: state.description || state.label, type: state.type,
			cidr: state.cidr, gateway: state.gateway, blockpriv: state.blockpriv, blockbogons: state.blockbogons, ppp: state.ppp,
			pppReset: {type: pppValues.resetType ?? '', hour: pppValues.resetHour ?? '0', minute: pppValues.resetMinute ?? '0',
				date: pppValues.resetDate ?? '', preset: pppValues.resetPreset ?? ''}, ...ipv6Values(state), ...linkValues(state)},
		title: 'Interface settings', submit: 'Save', api: ctx.api, signal: ctx.signal,
		fieldEditors: {byName: {ppp: pppEditor(state), pppReset: resetEditor, ...linkEditors(state)}}, alwaysSubmit: ['ppp', 'pppReset', ...linkNames],
		sections: [{title: 'General Configuration', fields: ['role', 'enable', 'descr', 'type', 'type6']},
			{title: 'IPv4 Configuration', fields: ['cidr', 'gateway']}, linkSection(state), ...dhcpSections(), ...ipv6Sections(),
			{title: 'PPP Configuration', icon: 'ppp', description: 'Credentials and link options of the PPP connection.', fields: ['ppp', 'pppReset']},
			{title: 'Reserved Networks', fields: ['blockpriv', 'blockbogons']}],
		saved: async receipt => {
			// D1: put saved DHCPv6/SLAAC/track settings into effect on the running client (1.2 applied the WAN at once).
			const applied = await six.afterSave();
			ctx.reload([receipt.message ?? 'Saved.', applied].filter(Boolean).join(' '));
		}});
	const form = target.querySelector('form');
	const input = name => form.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');
	const boxes = Object.fromEntries([...form.querySelectorAll('[data-form-panel]')].map(box => [box.querySelector('[data-panel-header]').textContent, box]));
	const general = decorate(boxes['General Configuration'], 'general', 'Name, status and how this interface gets its addresses.');
	const staticBox = decorate(boxes['IPv4 Configuration'], 'static', 'The fixed IPv4 address of this interface.');
	decorate(boxes['Reserved Networks'], 'reserved', 'Blocks inbound traffic from addresses that should never appear on this link.');
	const hiddenRole = input('role');
	hiddenRole.type = 'hidden';
	hiddenRole.closest('[data-field]').hidden = true;
	if (state.lockedEnabled) {
		input('enable').disabled = true;
		input('enable').closest('[data-field]').append(hint(translated('WAN and LAN stay enabled.')));
	}
	// D1 (agent dhcp6-client): IPv6 Configuration Type and the DHCP6, SLAAC and Track panels live in interface-ipv6.js.
	const six = ipv6Panels(form, state, ctx, boxes, operations);
	const type = input('type');
	input('cidr').placeholder = '192.0.2.1/24';
	input('cidr').closest('[data-field]').append(hint(translated('Address and prefix length, for example 192.0.2.1/24.')));
	if (state.gatewayEditable) {
		input('gateway').closest('[data-field]').append(
			hint(
			role === 'wan' ? 'The IPv4 address of the next hop on the WAN link.' : 'The next hop of this link. With a gateway the interface is an uplink: outbound NAT translates to it.'));
	}
	const engineLimit = {blockbogons: [hint(translated('Saved with the interface; the firewall engine does not block bogon networks yet.'))]};
	for (const name of ['blockpriv', 'blockbogons']) {
		input(name).closest('[data-field]').append(hint(reservedHelp[name][0]), ...(engineLimit[name] ?? []), more(reservedHelp[name][1]));
	}
	// The pinned order: Link Settings and the DHCPv4 panels follow the static address (the form appends by field order).
	staticBox.after(...['Link Settings', 'DHCP Client Configuration', 'Protocol timing', 'Lease Requirements and Requests'].map(title => boxes[title]));
	const dhcpType = linkPanels(form, state, boxes, statusFacts(state),
		ctx.permissions?.nicSettings ? link('Offload settings (NIC Settings)', '/interfaces/nic-settings') : null);
	// Release / Renew (Status > Interfaces in 1.2) of the saved DHCPv4 client of this interface, for an operator who may control it.
	const renew = operations.renewDhcp4Client, release = operations.releaseDhcp4Client;
	if (boxes['DHCP Client Configuration'] && renew && release && state.type === 'dhcp') {
		const act = (descriptor, command, done) => async () => {
			try {
				const receipt = await ctx.api.request(descriptor.path, {method: descriptor.method, command, body: {role: state.role ?? role}, signal: ctx.signal});
				if (ctx.message) ctx.message(receipt.message ?? done); else notify(receipt.message ?? done);
			} catch (error) {
				notify(error.message ?? 'The DHCP client could not do this now.', {kind: 'error'});
			}
		};
		const row = actions();
		row.classList.add('justify-content-end');
		row.dataset.dhcp4Actions = '';
		row.append(button(translated('Release'), act(release, 'releaseDhcp4Client', 'Released.')), button(translated('Renew'), act(renew, 'renewDhcp4Client', 'Renewed.')));
		boxes['DHCP Client Configuration'].append(row);
	}
	const pppBox = boxes['PPP Configuration'];
	const sync = () => {
		if (pppBox) {
			pppBox.hidden = !laterLabels[type.value];
			pppBox.querySelectorAll('div').forEach(node => node.setType?.(type.value));
			const reset = pppBox.querySelector('[data-ppp-reset]');
			if (reset) reset.hidden = type.value !== 'pppoe';
		}
		staticBox.hidden = type.value !== 'static';
		dhcpType(type.value);
		input('gateway').closest('[data-field]').hidden = !(type.value === 'static' && state.gatewayEditable);
	};
	type.addEventListener('change', sync);
	sync();
	wirelessPanels(target, state, ctx, operations);
	if (state.usage.length) {
		target.append(hint(translated('Used by: ') + state.usage.map(use => use.area + (use.count > 1 ? ' (' + use.count + ')' : '')).join(', ') + '.'));
	}
}

// Without the save descriptor (a read-only credential) the same panels show the values.
function readOnly(target, state) {
	const make = (key, title, lead, content) => {
		const box = decorate(panel(title), key, lead);
		box.append(content);
		target.append(box);
	};
	make('general', 'General Configuration', 'Name, status and how this interface gets its addresses.',
		facts([['Enabled', state.enabled ? 'Yes' : 'No'], ['Description', state.label], ['IPv4 Configuration Type', typeLabels[state.type] ?? state.laterType],
			['IPv4 address', state.cidr || 'None'], ['IPv4 gateway', state.gateway || 'None'],
			['IPv6 Configuration Type', ipv6Labels[state.ipv6Mode] ?? state.ipv6Mode], ['IPv6 address', state.ipv6 || 'None']]));
	make('link', 'Link Settings', 'The port as it reports itself now.', statusFacts(state));
	make('reserved', 'Reserved Networks', 'Blocks inbound traffic from addresses that should never appear on this link.',
		facts([['Block private networks and loopback addresses', state.blockpriv ? 'Yes' : 'No'], ['Block bogon networks', state.blockbogons ? 'Yes' : 'No']]));
}

async function single(ctx, role) {
	const {target, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request('/api/v1' + page, {signal, query: new URLSearchParams({if: role})}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	// The shell header draws the breadcrumb and the page title; the page adds neither.
	ctx.setTitle(state.label + (state.device ? ' (' + state.device + ')' : ''));
	const descriptor = registry.operations?.saveInterface;
	if (descriptor) settings(target, state, descriptor, ctx, role, registry.operations);
	else readOnly(target, state);
}

export async function render(ctx) {
	const role = ctx.query.get('if');
	if (role === null) await overview(ctx);
	else await single(ctx, role);
	const {target, api, signal} = ctx;
	if (signal.aborted) return;
	const registry = await api.request('/api/v1/forms', {signal});
	// The 1.2 Apply Changes of the interface pages.
	await applyChanges(target, {operations: registry.operations, operation: 'applyInterfaces', api, signal});
}
