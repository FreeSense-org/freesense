/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {addButton, style, badge, button, choices, countLabel, el, emptyState, errorOutput, formActions, formCancel, hint, iconButton, labeled, modal,
	note, panel, rowActions, tableWrap, toolbar, toolbarFill} from '../shared/ui.js';
import {message} from '../shared/language.js';
import {disjointBroadcastLinks, protocolHasPorts, registerForm} from '../shared/commands.js';
import {icon} from '../shared/icons.js';
import {notify} from '../shared/notify.js';
import {editorDialog, listEditor, settingsForm} from '../shared/settings-form.js';
import {listCommand} from './nat-list.js';

export function editableRule(row, roles) {
	return !Array.isArray(roles) || (!row.gateway_group && !row.gateway && (!row.traffic || row.traffic === 'transit') && roles.includes(row.interface ?? 'lan'));
}

export function ruleOwner(rule) {
	return rule.traffic === 'floating' ? 'floating' : rule.interface ?? 'lan';
}

export function ruleInterfaceLabel(role, groupNames) {
	if (role === 'floating') return 'Floating';
	if (role === 'openvpn') return 'OpenVPN';
	if (role === 'enc0') return 'IPsec';
	if (role === 'pppoe') return 'PPPoE Server';
	if (role === 'l2tp') return 'L2TP VPN';
	if (!role.startsWith('group:')) return role.toUpperCase();
	return groupNames && Object.hasOwn(groupNames, role) ? groupNames[role] + ' (group)' : 'Unavailable group';
}

export function dhcpReturnStatus(status, facts) {
	const panel = el('section');
	panel.append(el('h2', message('WAN IPv4 return gateway')));
	const phases = {open: 'Open', withdrawn: 'Withdrawn', pending: 'Pending', unapproved: 'Awaiting approval', unavailable: 'Unavailable'};
	const labels = [['Gateway source', 'DHCP lease'], ['Effective policy', phases[status.phase] ?? 'Unavailable']];
	if (status.gateway) labels.push(['Observed DHCP gateway', status.gateway]);
	if (Number.isInteger(status.expires)) {
		labels.push(['Lease expires', new Date(status.expires * 1000).toISOString().replace('T', ' ').replace('.000Z', ' UTC')]);
	}
	panel.append(facts(labels));
	const notes = {
		lease_unavailable: 'The appliance could not verify the WAN lease and its route.',
		tuple_changed: 'The observed WAN address or gateway differs from the approved return path. Check and approve the new return path.',
		approval_required: 'Apply the firewall changes once the DHCP lease is available to approve the return path.',
		native_mismatch: 'The running firewall differs from its confirmed policy. Check firewall status before recovery.',
		transition_pending: 'A policy transition is pending. Check firewall status before continuing.'
	};
	if (notes[status.reason]) panel.append(el('p', notes[status.reason]));
	return panel;
}

// The advanced options of a rule (1.2 "Advanced Options"), in the 1.2 page order, and what each of them needs.
const RULE_OPTIONS = {os: 'Source operating system', dscp: 'DSCP value', allow_options: 'Allow IP options', disable_reply_to: 'Disable reply-to',
	max_states: 'Maximum state entries', max_src_nodes: 'Maximum source hosts', max_src_conn: 'Maximum connections per source',
	max_src_states: 'Maximum states per source', max_src_conn_rate: 'Maximum new connections per source',
	max_src_conn_rate_seconds: 'Per how many seconds', state_timeout: 'State timeout (seconds)', tcp_flags_any: 'Match any TCP flags',
	tcp_flags: 'TCP flags (set/out of)', no_sync: 'Do not synchronize states', state_policy: 'State policy', state_type: 'State type',
	no_config_sync: 'No XMLRPC sync', vlan_prio: 'Match VLAN priority', vlan_prio_set: 'Set VLAN priority'};
const PASS_OPTIONS = ['state_type', 'state_policy', 'max_states', 'max_src_nodes', 'max_src_conn', 'max_src_states', 'max_src_conn_rate',
	'max_src_conn_rate_seconds', 'state_timeout', 'no_sync', 'disable_reply_to'];
const TCP_OPTIONS = ['os', 'tcp_flags_any', 'tcp_flags'];
// Connection limits count TCP handshakes.
const CONNECTION_OPTIONS = ['max_src_conn', 'max_src_conn_rate', 'max_src_conn_rate_seconds'];
// A rule without state has none of these.
const STATEFUL_OPTIONS = ['state_policy', 'no_sync', 'max_states', 'max_src_nodes', 'max_src_conn', 'max_src_states', 'max_src_conn_rate',
	'max_src_conn_rate_seconds', 'state_timeout'];
const OPTION_HINTS = {max_src_conn: 'Established TCP connections per source host.', max_src_conn_rate: 'Hosts over this rate are blocked for an hour (virusprot table).',
	state_policy: 'The default is set under System > Advanced > Firewall & NAT.', no_config_sync: 'Not sent to the other HA member; it can still be overwritten there.'};
const STATE_TYPE_HINTS = {'': 'Keep: works with all IP protocols.', sloppy: 'Sloppy: works with all IP protocols, without sequence checks.',
	synproxy: 'Synproxy: completes the TCP handshake itself to protect servers from SYN floods. Default gateway only.',
	modulate: 'Modulate: randomizes TCP sequence numbers.', none: 'None: keeps no state, so the answers need a rule of their own.'};
const STATE_LABELS = {state_type: {'': 'Keep', sloppy: 'Sloppy', synproxy: 'Synproxy', modulate: 'Modulate', none: 'None'},
	state_policy: {'': 'Use global default', 'if-bound': 'Interface Bound States', floating: 'Floating States'}};

// The traffic shaper fields (1.2 "In / Out pipe" and "Ackqueue / Queue"), with their labels.
const SHAPING = {dnpipe: 'In pipe', pdnpipe: 'Out pipe', ackqueue: 'Ackqueue', defaultqueue: 'Queue'};

const hasShaping = rule => Object.keys(SHAPING).some(name => rule[name]);

// The queue and limiter choices; a saved name that is gone stays selectable until the rule is changed.
function shapingFields(raw, spec) {
	if (!spec.itemFields.defaultqueue) return null;
	const box = el('div');
	const selects = {};
	const limiters = Object.entries(spec.limiterNames ?? {});
	for (const [name, title] of Object.entries(SHAPING)) {
		const select = labeled(box, message(title), el('select'));
		select.add(new Option(message('none'), ''));
		const names = name.endsWith('queue') ? spec.queueNames ?? [] : limiters.map(([limiter]) => limiter);
		for (const choice of names) {
			select.add(new Option(!name.endsWith('queue') && spec.limiterNames[choice] === 'queue' ? choice + ' (' + message('Queue') + ')' : choice, choice));
		}
		if (raw[name] && !names.includes(raw[name])) select.add(new Option(raw[name] + ' (' + message('unavailable') + ')', raw[name]));
		select.value = raw[name] ?? '';
		selects[name] = select;
		if (name === 'pdnpipe') {
			box.append(hint(message('In applies to traffic entering the interface of the rule, Out to traffic leaving it. A floating rule with direction out swaps them.')));
		}
	}
	box.append(hint(message('Choose the acknowledge queue only if there is a selected queue.')));
	return {box, selects};
}

function hasOptions(rule) {
	return Object.keys(RULE_OPTIONS).some(name => rule[name] !== undefined && rule[name] !== false && rule[name] !== '');
}

// The editor of one rule, as on the 1.2 edit page: `index` is the rule's position in the list that is saved, so that the
// server's and the shared validator's field paths land on this form.
function ruleEditor(raw, spec, index) {
	const aliases = el('datalist');
	aliases.id = 'rule-address-aliases';
	for (const vip of spec.virtualIps ?? []) aliases.append(new Option([vip.role.toUpperCase(), vip.description].filter(Boolean).join(' · '), vip.address));
	for (const name of spec.aliasNames ?? []) aliases.append(new Option('@' + name, '@' + name));
	// The interface selectors of 1.2: the firewall itself, the network or the address of an interface, interface group networks and the client pools.
	aliases.append(new Option(message('This firewall'), 'self'));
	for (const role of spec.ingressRoles ?? []) {
		if (/^(wan|lan|opt[1-9][0-9]*)$/.test(role)) {
			aliases.append(new Option(role.toUpperCase() + ' ' + message('subnets'), 'network:' + role), new Option(role.toUpperCase() + ' ' + message('address'), 'address:' + role));
		} else if (role === 'pppoe' || role === 'l2tp') {
			aliases.append(new Option(role === 'pppoe' ? message('PPPoE clients') : message('L2TP clients'), 'clients:' + role));
		} else if (Object.hasOwn(spec.groupNames ?? {}, role)) {
			aliases.append(new Option(spec.groupNames[role] + ' ' + message('subnets'), 'network:' + role));
		}
	}
	const row = el('div');
	row.className = 'rule-editor';
	row.setAttribute('role', 'group');
	row.setAttribute('aria-label', message('Rule ') + (index + 1));
	const fields = panel(message('Edit Firewall Rule'), false, {icon: 'firewall'});
	const sources = panel(message('Source'), false, {icon: 'upload'}), destinations = panel(message('Destination'), false, {icon: 'download'});
	const extra = panel(message('Extra Options'), false, {icon: 'sliders'});
	const advanced = panel(message('Advanced Options'), true, {icon: 'tools'});
	advanced.open = Boolean(raw.tag || raw.tagged || raw.gateway || raw.gateway_group || hasOptions(raw) || hasShaping(raw));
	const inputs = {};
	const sourcePorts = el('div'), destinationPorts = el('div');
	const tags = el('div');
	for (const [name, title] of Object.entries({action: 'Action', traffic: 'Traffic direction', interface: 'Internal interface',
		interfaces: 'Interfaces (empty for all)', direction: 'Direction', quick: 'Quick', family: 'Address family', source: 'Source', source_not: message('Invert source'), destination: 'Destination', destination_not: message('Invert destination'),
		protocol: 'Protocol', enabled: 'Enabled', log: 'Log matching traffic', description: 'Description', source_port: 'Source port', source_port_end: 'Source port end',
		source_port_alias: 'Source port alias', destination_port_alias: 'Destination port alias', destination_port: 'Destination port',
			destination_port_end: 'Destination port end', tag: 'Tag', tagged: 'Tagged', nottagged: 'Invert tagged match'})) {
		const def = spec.itemFields[name];
		if (!def) continue;
		let control;
		if (def.type === 'enum') {
			control = choices(def, raw[name] ?? ({protocol: 'any', family: 'inet', traffic: 'transit', direction: 'any'}[name] ?? ''));
			if (name === 'family') {
				for (const option of control.options) option.textContent = {inet6: 'IPv6', inet46: message('IPv4+IPv6')}[option.value] ?? 'IPv4';
			}
			if (name === 'traffic') {
				const labels = {floating: 'Floating rule', transit: 'Forward through the firewall', 'local-in': 'Receive on the firewall', 'local-out': 'Send from the firewall',
					'broadcast-in': 'Receive a UDP broadcast', 'broadcast-out': 'Relay a UDP broadcast'};
				for (const option of control.options) option.textContent = labels[option.value] ?? option.value;
			}
		} else if (def.type === 'portAlias') {
			control = el('select');
			control.add(new Option('Numeric range', ''));
			for (const alias of spec.portAliasNames ?? []) control.add(new Option(alias, alias));
			if (raw[name] && !(spec.portAliasNames ?? []).includes(raw[name])) control.add(new Option(raw[name] + ' (unavailable)', raw[name]));
			control.value = raw[name] ?? '';
		} else if (name === 'interfaces') {
			control = el('select');
			control.multiple = true;
			for (const role of new Set([...(raw.interfaces ?? []), ...(spec.ingressRoles ?? [])])) {
				control.add(new Option(ruleInterfaceLabel(role, spec.groupNames), role, false, raw.interfaces?.includes(role)));
			}
		} else if (name === 'interface') {
			control = el('select');
		} else {
			control = el('input');
			control.type = def.type === 'boolean' ? 'checkbox' : def.type === 'integer' ? 'number' : 'text';
			if (def.type === 'ipMatch') {
				control.placeholder = message('Address, network, any or @alias');
				control.setAttribute('list', aliases.id);
			}
			if (control.type === 'checkbox') control.checked = raw[name] === true;
			else control.value = raw[name] ?? '';
			if (control.type === 'number') { control.min = def.min; control.max = def.max; }
			if (def.type === 'packetTag') control.maxLength = def.maxBytes;
		}
		const group = ['tag', 'tagged', 'nottagged'].includes(name) ? tags : name.startsWith('source_port') ? sourcePorts
			: name.includes('destination_port') ? destinationPorts : ['source', 'source_not'].includes(name) ? sources
			: ['destination', 'destination_not'].includes(name) ? destinations : ['log', 'description'].includes(name) ? extra : fields;
		inputs[name] = labeled(group, title, control);
		if (name === 'quick') {
			control.parentElement.append(hint(message('Stop evaluating later rules when this rule matches.')));
			control.setAttribute('aria-label', title);
		}
	}
	let schedule;
	if (spec.itemFields.sched) {
		schedule = labeled(extra, message('Schedule'), el('select'));
		schedule.add(new Option(message('none'), ''));
		for (const name of spec.scheduleNames ?? []) schedule.add(new Option(name, name));
		if (raw.sched && !(spec.scheduleNames ?? []).includes(raw.sched)) schedule.add(new Option(raw.sched + ' (' + message('unavailable') + ')', raw.sched));
		schedule.value = raw.sched ?? '';
		extra.append(hint(message("Leave as 'none' to leave the rule enabled all the time.")));
	}
	let routing, gateway, unavailable;
	if (spec.itemFields.gateway_group && spec.gatewayGroups) {
		routing = el('div');
		gateway = labeled(routing, message('Gateway or group'), el('select'));
		unavailable = labeled(routing, message('When all gateways are unavailable'), el('select'));
		const down = hint(message('A configured gateway that is measured down uses the default route.'));
		down.hidden = true;
		routing.append(down);
		const fallback = new Option('Use the default route', 'fallback');
		unavailable.add(fallback);
		unavailable.add(new Option('Skip this rule', 'skip'));
		unavailable.value = raw.gateway_unavailable ?? 'fallback';
		const refresh = () => {
			const saved = raw.gateway ? 'direct:' + raw.gateway : raw.gateway_group ?? '';
			const selected = gateway.options.length ? gateway.value : saved;
			gateway.replaceChildren(new Option('Default routing', ''));
			// A NAT64 rule leaves as IPv4, so it takes an IPv4 gateway.
			const family = nat64?.checked && inputs.family.value === 'inet6' ? 'inet' : inputs.family.value;
			const targets = [
				...Object.entries(spec.gateways ?? {}).map(([id,target]) => ['direct:' + id, target, 'Gateways']),
				...Object.entries(spec.gatewayGroups).map(([id,target]) => [id, target, 'Gateway groups']),
			];
			for (const category of ['Gateways', 'Gateway groups']) {
				const matching = targets.filter(([, target, label]) => label === category && target.family === family);
				if (!matching.length) continue;
				const options = el('optgroup');
				options.label = category;
				for (const [id, target] of matching) options.append(new Option(target.address ? target.name + ' (' + target.address + ')' : target.name, id));
				gateway.append(options);
			}
			if (selected && selected === saved && !targets.some(([id]) => id === selected)) {
				gateway.add(new Option('Previously selected gateway or group (unavailable)', selected));
			}
			gateway.value = Array.from(gateway.options).some(option => option.value === selected) ? selected : '';
			// Interface, group and floating pass rules; a floating one routes in one direction only (1.2).
			gateway.disabled = !['transit', 'floating'].includes(inputs.traffic.value) || inputs.action.value !== 'pass'
				|| (inputs.traffic.value === 'floating' ? !['in', 'out'].includes(inputs.direction?.value)
					: !inputs.interface.value || ['openvpn', 'enc0', 'pppoe', 'l2tp'].includes(inputs.interface.value));
			routing.hidden = gateway.disabled && !saved;
			unavailable.disabled = gateway.disabled || !gateway.value;
			const direct = gateway.value.startsWith('direct:');
			fallback.textContent = direct ? 'Use the default route if the gateway is unavailable' : 'Use the default route';
			unavailable.options[1].textContent = direct ? 'Skip if the gateway is unconfigured or unusable' : 'Skip this rule';
			unavailable.parentElement.firstChild.textContent = direct ? 'When the gateway is unconfigured or unusable' : 'When all gateways are unavailable';
			down.hidden = !direct;
		};
		for (const input of [inputs.traffic, inputs.action, inputs.family, inputs.interface, inputs.direction, gateway]) {
			input?.addEventListener('change', refresh);
		}
		queueMicrotask(() => nat64?.addEventListener('change', refresh));
		queueMicrotask(refresh);
	}
	const tracker = spec.ruleTrackers?.[raw.id];
	if (tracker) extra.append(hint(message('Log tracker ') + tracker));
	const typeSpec = spec.itemFields.icmp_types;
	const origin = labeled(fields, message('Original source interface'), el('select'));
	origin.add(new Option('Choose the original source link', ''));
	for (const [name, link] of Object.entries(spec.broadcastLinks ?? {})) origin.add(new Option(name + ' · ' + link.network, name));
	if (raw.traffic === 'broadcast-out' && !Object.hasOwn(spec.broadcastLinks ?? {}, raw.source)) {
		origin.add(new Option(raw.source + ' (unavailable)', raw.source));
	}
	origin.value = raw.traffic === 'broadcast-out' ? raw.source : '';
	const target = labeled(fields, message('Broadcast destination'), el('select'));
	target.add(new Option('Selected link broadcast', 'link-broadcast'));
	target.add(new Option('Limited broadcast · 255.255.255.255', '255.255.255.255'));
	target.value = raw.traffic === 'broadcast-in' ? raw.destination : 'link-broadcast';
	const types = typeSpec ? listEditor('icmp_types', {...typeSpec, label: 'ICMP types'}, raw.icmp_types ?? []) : null;
	const typeHint = hint('');
	const interfaceHint = hint('');
	const interfaceError = errorOutput();
	interfaceError.removeAttribute('data-form-error');
	interfaceError.dataset.roleError = '';
	inputs.interface.dataset.roleControl = '';
	const interfaceGroup = el('div');
	const interfaceLabel = inputs.interface.parentElement;
	interfaceLabel.replaceWith(interfaceGroup);
	interfaceGroup.append(interfaceLabel, interfaceHint, interfaceError);
	const sourceHint = hint('');
	sources.append(sourceHint);
	if (types) types.group.firstElementChild.after(typeHint);
	const protocolChanged = () => {
		sourcePorts.hidden = destinationPorts.hidden = !protocolHasPorts(inputs.protocol.value);
		for (const side of ['source', 'destination']) {
			const field = side + '_port', alias = inputs[field + '_alias'];
			if (!alias) continue;
			const allowAlias = ['transit', 'floating'].includes(inputs.traffic.value);
			alias.parentElement.hidden = !allowAlias;
			inputs[field].disabled = inputs[field + '_end'].disabled = allowAlias && Boolean(alias.value);
		}
		if (inputs.interface) {
			const transit = inputs.traffic.value === 'transit';
			const staticLink = inputs.traffic.value === 'local-in' && inputs.family.value !== 'inet6' && inputs.enabled.checked;
			for (const option of inputs.interface.options) {
				option.disabled = option.value !== '' && (staticLink && !spec.ipv4IngressRoles?.includes(option.value)
					|| inputs.traffic.value.startsWith('broadcast-') && inputs.enabled.checked && !Object.hasOwn(spec.broadcastLinks ?? {}, option.value));
			}
			const needsGateway = transit && inputs.enabled.checked && inputs.action.value === 'pass'
				&& spec.ingressRoles?.includes(inputs.interface.value)
				&& (inputs.family.value === 'inet46' ? ['inet', 'inet6'] : [inputs.family.value]).some(family => !spec.ingressPassRoles?.[family]?.includes(inputs.interface.value));
			const dhcp = transit && inputs.action.value === 'pass' && inputs.family.value === 'inet'
				&& spec.dynamicReturnRoles?.includes(inputs.interface.value);
			const groupPass = transit && inputs.action.value === 'pass' && inputs.interface.value.startsWith('group:');
			interfaceHint.hidden = !needsGateway && !dhcp && !groupPass;
			interfaceHint.textContent = dhcp ? 'The appliance learns the return gateway from DHCP. A draft can be saved before a lease arrives.'
				: groupPass ? 'Replies use the firewall routing table on every member of this group.'
				: needsGateway ? 'A pass in this address family needs a reviewed reply gateway on this interface.' : '';
			for (const option of origin.options) {
				option.disabled = option.value !== '' && inputs.enabled.checked && inputs.interface.value !== ''
					&& !disjointBroadcastLinks(spec.broadcastLinks, option.value, inputs.interface.value);
			}
			const address = spec.broadcastLinks?.[inputs.interface.value]?.address;
			target.options[0].textContent = message('Selected link broadcast') + (address ? ' · ' + address : '');
		}
		if (types) types.group.hidden = inputs.protocol.value !== 'icmp';
		typeHint.textContent = inputs.family.value === 'inet6'
			? 'Leave empty for any ICMPv6 type. Echo request is 128 and echo reply is 129.'
			: 'Leave empty for any ICMP type. Echo request is 8 and echo reply is 0.';
	};
	inputs.protocol.addEventListener('change', protocolChanged);
	inputs.source_port_alias?.addEventListener('change', protocolChanged);
	inputs.destination_port_alias?.addEventListener('change', protocolChanged);
	inputs.action.addEventListener('change', protocolChanged);
	inputs.family.addEventListener('change', protocolChanged);
	inputs.enabled.addEventListener('change', protocolChanged);
	inputs.interface.addEventListener('change', protocolChanged);
	let local = Boolean(raw.traffic && !['transit', 'floating'].includes(raw.traffic));
	let transitSource = local ? '' : inputs.source.value;
	let transitProtocol = local ? 'any' : inputs.protocol.value;
	let transitRole = local ? '' : raw.interface ?? 'lan';
	let localRole = local ? raw.interface : '';
	let wasBroadcast = raw.traffic?.startsWith('broadcast-') ?? false;
	let previousFamily = wasBroadcast ? 'inet' : inputs.family.value;
	if (wasBroadcast) inputs.destination.value = '';
	const trafficChanged = () => {
		const direction = inputs.traffic?.value ?? 'transit';
		const broadcast = direction.startsWith('broadcast-');
		const before = local;
		const floating = direction === 'floating';
		local = direction !== 'transit' && !floating;
		tags.hidden = local;
		interfaceGroup.hidden = floating;
		for (const name of ['interfaces', 'direction', 'quick']) {
			if (inputs[name]) inputs[name].parentElement.hidden = !floating;
		}
		// 1.2 offers Match on floating rules; a match rule saved on another tab keeps it.
		const matching = floating || (raw.action === 'match' && direction === 'transit');
		for (const option of inputs.action.options) {
			if (option.value === 'match') option.disabled = !matching;
		}
		if (!matching && inputs.action.value === 'match') inputs.action.value = 'block';
		if (inputs.interface.options.length) {
			if (before) localRole = inputs.interface.value;
			else transitRole = inputs.interface.value;
		}
		const selected = local ? localRole : transitRole;
		const available = local ? spec.internalRoles ?? [] : spec.ingressRoles ?? [];
		inputs.interface.replaceChildren(new Option(local ? 'Choose an internal interface' : 'Choose an interface', ''));
		for (const role of available) inputs.interface.add(new Option(ruleInterfaceLabel(role, spec.groupNames), role));
		if (selected && !available.includes(selected)) inputs.interface.add(new Option(ruleInterfaceLabel(selected, spec.groupNames) + ' (unavailable)', selected));
		inputs.interface.value = selected;
		inputs.interface.parentElement.firstChild.textContent = local ? 'Internal interface' : 'Interface';
		if (!before && local) {
			transitSource = inputs.source.value;
			transitProtocol = inputs.protocol.value;
		}
		if (local) {
			inputs.source.value = direction === 'local-in' || direction === 'broadcast-in' ? 'link' : 'interface';
			inputs.protocol.value = 'udp';
			if (inputs.destination.value === 'any') inputs.destination.value = '';
			inputs.destination.placeholder = message('Link-local multicast group');
			inputs.destination.removeAttribute('list');
		} else if (before) {
			inputs.source.value = transitSource;
			inputs.protocol.value = transitProtocol;
			if (inputs.destination.value === '') inputs.destination.value = 'any';
			inputs.destination.placeholder = message('Address, network, any or @alias');
			inputs.destination.setAttribute('list', aliases.id);
		}
		origin.parentElement.hidden = direction !== 'broadcast-out';
		target.parentElement.hidden = !broadcast;
		target.options[1].disabled = direction !== 'broadcast-in';
		if (direction === 'broadcast-out') target.value = 'link-broadcast';
		if (broadcast && !wasBroadcast) previousFamily = inputs.family.value;
		if (broadcast) inputs.family.value = 'inet';
		else if (wasBroadcast) inputs.family.value = previousFamily;
		wasBroadcast = broadcast;
		inputs.family.disabled = broadcast;
		inputs.source.parentElement.hidden = direction === 'broadcast-out';
		inputs.destination.parentElement.hidden = broadcast;
		inputs.source.readOnly = local;
		inputs.protocol.disabled = local;
		sourceHint.hidden = !local;
		sourceHint.textContent = direction === 'broadcast-out' ? 'The relay preserves the sender address from the original source interface.'
			: direction === 'local-in' || direction === 'broadcast-in' ? 'The source matches the selected link.'
			: 'The source matches the firewall address on the selected interface.';
		if (inputs.destination_port_end) inputs.destination_port_end.parentElement.hidden = local;
		protocolChanged();
	};
	inputs.traffic?.addEventListener('change', trafficChanged);
	trafficChanged();
	sources.append(sourcePorts);
	destinations.append(destinationPorts);
	if (types) fields.append(types.group);
	advanced.append(tags);
	if (routing) advanced.append(routing);
	const shaping = shapingFields(raw, spec);
	if (shaping) {
		advanced.append(shaping.box);
		const applies = () => { shaping.box.hidden = !['transit', 'floating'].includes(inputs.traffic?.value ?? 'transit'); };
		inputs.traffic?.addEventListener('change', applies);
		queueMicrotask(applies);
	}
	const options = el('div');
	for (const [name, title] of Object.entries(RULE_OPTIONS)) {
		const def = spec.itemFields[name];
		if (!def) continue;
		let control;
		if (def.type === 'enum') {
			control = el('select');
			control.add(new Option(message(STATE_LABELS[name]?.[''] ?? 'none'), ''));
			for (const choice of def.choices) {
				// 1.2 no longer offers modulate state; a rule that has it keeps it.
				if (choice === 'modulate' && raw[name] !== choice) continue;
				control.add(new Option(message(STATE_LABELS[name]?.[choice] ?? choice), choice));
			}
			control.value = raw[name] ?? '';
		} else {
			control = el('input');
			control.type = def.type === 'boolean' ? 'checkbox' : def.type === 'integer' ? 'number' : 'text';
			if (control.type === 'checkbox') control.checked = raw[name] === true;
			else control.value = raw[name] ?? '';
			if (control.type === 'number') { control.min = def.min; control.max = def.max; }
			if (control.type === 'text') control.maxLength = def.maxBytes;
		}
		inputs[name] = labeled(options, message(title), control);
		if (OPTION_HINTS[name]) control.closest('[data-field]').append(hint(message(OPTION_HINTS[name])));
	}
	const stateHint = hint('');
	inputs.state_type?.closest('[data-field]').append(stateHint);
	advanced.append(options);
	// NAT64 (1.2 "Enable NAT64"): an IPv6 interface pass translated to IPv4 from the named source.
	let nat64, nat64Source;
	if (spec.itemFields.nat64) {
		const group = el('div');
		nat64 = labeled(group, message('Enable NAT64'), el('input'));
		nat64.type = 'checkbox';
		nat64.checked = Boolean(raw.nat64);
		const holder = el('div');
		nat64Source = labeled(holder, message('NAT64 source address'), el('input'));
		nat64Source.value = raw.nat64 ?? 'auto';
		nat64Source.maxLength = spec.itemFields.nat64.maxBytes;
		const choices = el('datalist');
		choices.id = 'rule-nat64-sources';
		for (const [value, label] of [['auto', message('Automatic')], ['address:wan', 'WAN']]) choices.append(new Option(label, value));
		nat64Source.setAttribute('list', choices.id);
		holder.append(choices, hint(message('Matching traffic is translated to IPv4 and uses the source given here.')));
		group.append(holder);
		advanced.append(group);
		if (raw.nat64) advanced.open = true;
		const refresh = () => {
			const traffic = inputs.traffic?.value ?? 'transit';
			const applies = inputs.family.value === 'inet6' && inputs.action.value === 'pass'
				&& (traffic === 'transit' || (traffic === 'floating' && inputs.direction?.value === 'in'));
			group.hidden = !applies;
			holder.hidden = !nat64.checked;
			if (nat64.checked && applies && ['', 'any'].includes(inputs.destination.value)) inputs.destination.value = '64:ff9b::/96';
		};
		for (const input of [inputs.family, inputs.action, inputs.traffic, inputs.direction, nat64]) input?.addEventListener('change', refresh);
		queueMicrotask(refresh);
	}
	// IPv4+IPv6 as one rule (the server refuses what cannot hold in both families, with the reason): warn while the rule is edited.
	const dualNote = note('', 'warn');
	dualNote.hidden = true;
	inputs.family.parentElement.after(dualNote);
	const selectorInBothFamilies = value => value === '' || value === 'any' || value.startsWith('@') || /^(?:network|address):[A-Za-z0-9_.-]+$/.test(value);
	const dualChanged = () => {
		const problems = [];
		if (inputs.family.value === 'inet46') {
			const traffic = inputs.traffic?.value ?? 'transit';
			if (traffic !== 'transit' && traffic !== 'floating') problems.push(message('An IPv4+IPv6 rule cannot be a receive, send or broadcast rule of the firewall itself.'));
			if (gateway && !gateway.disabled && gateway.value) problems.push(message('An IPv4+IPv6 rule cannot use a gateway or gateway group: the gateway belongs to one address family.'));
			if (nat64?.checked) problems.push(message('An IPv4+IPv6 rule cannot use NAT64.'));
			if (traffic === 'transit' || traffic === 'floating') {
				const literal = ['source', 'destination'].some(side => !inputs[side].parentElement.hidden && !selectorInBothFamilies(inputs[side].value.trim()));
				if (literal) problems.push(message('An IPv4+IPv6 rule cannot match a literal address or network: use any, an @alias or an interface selector.'));
			}
		}
		dualNote.hidden = problems.length === 0;
		dualNote.textContent = problems.join(' ');
	};
	for (const input of [inputs.family, inputs.traffic, inputs.source, inputs.destination, gateway, nat64]) {
		input?.addEventListener('change', dualChanged);
		input?.addEventListener('input', dualChanged);
	}
	queueMicrotask(dualChanged);
	// An option that does not apply to the action or protocol is hidden and not saved.
	const optionsChanged = () => {
		const direction = inputs.traffic?.value ?? 'transit';
		options.hidden = !['transit', 'floating'].includes(direction);
		for (const name of Object.keys(RULE_OPTIONS)) {
			const control = inputs[name];
			if (!control) continue;
			const applies = !options.hidden && (!PASS_OPTIONS.includes(name) || inputs.action.value === 'pass')
				&& (name !== 'allow_options' || ['pass', 'match'].includes(inputs.action.value))
				&& (!TCP_OPTIONS.includes(name) || inputs.protocol.value === 'tcp')
				&& (!CONNECTION_OPTIONS.includes(name) || ['tcp', 'tcp/udp'].includes(inputs.protocol.value))
				&& (!STATEFUL_OPTIONS.includes(name) || inputs.state_type?.value !== 'none');
			control.disabled = !applies;
			control.closest('[data-field]').hidden = !applies;
		}
		stateHint.textContent = message(STATE_TYPE_HINTS[inputs.state_type?.value ?? ''] ?? '');
	};
	for (const input of [inputs.traffic, inputs.action, inputs.protocol, inputs.state_type]) input?.addEventListener('change', optionsChanged);
	optionsChanged();
	const position = errorOutput('rules.' + index + '.interface');
	position.id = 'rules.' + index + '.interface-error';
	position.dataset.roleError = '';
	inputs.interface.dataset.computed = 'rules.' + index + '.interface';
	inputs.interface.setAttribute('aria-errormessage', position.id);
	interfaceError.replaceWith(position);
	row.append(aliases, fields, sources, destinations, extra, advanced);
	const read = () => {
		const edited = {...raw};
		delete edited.nat64;
		if (nat64?.checked && !nat64.closest('[hidden]')) edited.nat64 = nat64Source.value.trim() || 'auto';
		for (const [name, control] of Object.entries(inputs)) {
			const floating = inputs.traffic.value === 'floating';
			if (Object.hasOwn(RULE_OPTIONS, name) && (control.disabled || control.value === '' || (control.type === 'checkbox' && !control.checked))) delete edited[name];
			else if (local && ['tag', 'tagged', 'nottagged'].includes(name)) delete edited[name];
			else if (name === 'nottagged' && !control.checked) delete edited[name];
			else if (['interfaces', 'direction', 'quick'].includes(name) && !floating) delete edited[name];
			else if (name === 'interfaces') edited.interfaces = [...control.selectedOptions].map(option => option.value);
			else if (floating && name === 'interface') delete edited.interface;
			else if ((!local && !floating && name === 'traffic') || (local && name === 'destination_port_end')) delete edited[name];
			else if (!local && name === 'interface' && !control.value) edited.interface = '';
			else if (!local && name === 'interface' && control.value === 'lan' && !raw.interface) delete edited.interface;
			else if (name === 'source' && inputs.traffic.value === 'broadcast-out') edited.source = origin.value;
			else if (name === 'destination' && inputs.traffic.value.startsWith('broadcast-')) edited.destination = target.value;
			else if (name === 'family' && control.value === 'inet') delete edited.family;
			else if (name === 'log' && !control.checked) delete edited.log;
			else if ((name === 'source_not' || name === 'destination_not') && (local || !control.checked)) delete edited[name];
			else if (name.endsWith('_port_alias') && (local || !control.value)) delete edited[name];
			else if (name.includes('_port') && (control.disabled || !protocolHasPorts(inputs.protocol.value))) delete edited[name];
			else if (control.type === 'checkbox') edited[name] = control.checked;
			else if (control.value === '' && !spec.itemFields[name].required) delete edited[name];
			else edited[name] = control.type === 'number' ? control.valueAsNumber : control.value;
		}
		if (gateway) {
			delete edited.gateway_group;
			delete edited.gateway;
			delete edited.gateway_unavailable;
			if (!gateway.disabled && gateway.value) {
				if (gateway.value.startsWith('direct:')) edited.gateway = gateway.value.slice('direct:'.length);
				else edited.gateway_group = gateway.value;
				edited.gateway_unavailable = unavailable.value;
			} else if (raw.gateway) edited.gateway = '';
			else if (raw.gateway_group) edited.gateway_group = '';
		}
		// An empty value removes a saved schedule; an omitted one would keep it.
		if (schedule?.value) edited.sched = schedule.value;
		else if (raw.sched) edited.sched = '';
		for (const [name, select] of Object.entries(shaping?.selects ?? {})) {
			// Like the schedule: an empty value removes a saved one.
			const value = local ? '' : select.value;
			if (value) edited[name] = value;
			else if (raw[name]) edited[name] = '';
			else delete edited[name];
		}
		if (types) {
			const selected = types.read();
			if (inputs.protocol.value === 'icmp' && selected.length) edited.icmp_types = selected;
			else delete edited.icmp_types;
		}
		return edited;
	};
	return {node: row, read};
}

// ---- The list, as on 1.2: one table per interface filter, row actions, one editor per rule ------------------------------

const ACTIONS = {pass: ['Pass', 'pass'], block: ['Block', 'block'], reject: ['Reject', 'reject'], match: ['Match', 'info']};
const TRAFFIC = {'local-in': 'Receive on firewall', 'local-out': 'Send from firewall', 'broadcast-in': 'Receive broadcast', 'broadcast-out': 'Relay broadcast'};

// 1.2 shows the schedule of a rule and whether the rule applies now.
function scheduleMark(name, state) {
	const active = state?.active;
	const label = active === undefined ? message('Schedule {name}', {name})
		: message(active ? 'Schedule {name}: active now' : 'Schedule {name}: not active now', {name});
	const mark = badge('', active ? 'info' : 'warn');
	mark.dataset.ruleSchedule = active ? 'active' : 'inactive';
	mark.title = state?.descr ? label + ' (' + state.descr + ')' : label;
	const text = el('span', name);
	text.setAttribute('aria-hidden', 'true');
	const spoken = el('span', label);
	spoken.className = 'visually-hidden';
	mark.append(icon(active ? 'clock' : 'pause'), text, spoken);
	return mark;
}

function stacked(...lines) {
	const cell = el('div');
	cell.append(el('div', lines[0]));
	for (const line of lines.slice(1)) if (line) cell.append(style(el('div', line), 'quiet'));
	return cell;
}

function flag(name, label) {
	const mark = el('span');
	mark.dataset.ruleFlag = '';
	mark.title = label;
	mark.append(icon(name), style(el('span', label), 'quiet'));
	mark.lastElementChild.className = 'visually-hidden';
	return mark;
}

const address = (rule, side) => (rule[side + '_not'] ? '! ' : '') + (rule[side] === 'any' || rule[side] === undefined ? '*' : rule[side]);

function port(rule, side) {
	if (rule[side + '_port_alias']) return '@' + rule[side + '_port_alias'];
	const first = rule[side + '_port'], end = rule[side + '_port_end'];
	return first === undefined || first === null ? '*' : end === undefined || end === null ? String(first) : first + '–' + end;
}

function protocolText(rule) {
	const family = {inet6: 'IPv6', inet46: 'IPv4+IPv6'}[rule.family] ?? 'IPv4';
	const protocol = rule.protocol && rule.protocol !== 'any' ? rule.protocol.toUpperCase() : '*';
	return family + ' ' + protocol + (rule.protocol === 'icmp' && rule.icmp_types?.length ? ' (' + rule.icmp_types.join(', ') + ')' : '');
}

function gatewayText(rule, policy) {
	if (!rule.gateway && !rule.gateway_group) return '*';
	return policy.routing_labels?.[rule.id] ?? policy.routing_gateways?.[rule.gateway]?.name ?? policy.routing_groups?.[rule.gateway_group]?.name
		?? message(rule.gateway ? 'Unavailable gateway' : 'Unavailable group');
}

// The 1.2 rows at the top of an interface tab that no saved rule describes.
const AUTOMATIC = {antilockout: ['Anti-Lockout Rule', 'pass', '/system/advanced/admin'],
	private: ['Block private networks', 'block', '/interfaces/settings?if='], bogons: ['Block bogon networks', 'block', '/interfaces/settings?if=']};

function bytes(value) {
	const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
	let unit = 0;
	while (value >= 1024 && unit < units.length - 1) { value /= 1024; ++unit; }
	return (unit ? value.toFixed(1) : String(value)) + ' ' + units[unit];
}

// 1.2 States column: states and bytes of the loaded rule, the other counters on hover.
function counterMark(counter) {
	const mark = style(el('span', counter.states + '/' + bytes(counter.bytes)), 'quiet');
	mark.dataset.ruleStates = '';
	mark.title = message('Evaluations {evaluations}, packets {packets}, bytes {bytes}, states {states}, state creations {creations}',
		{evaluations: counter.evaluations, packets: counter.packets, bytes: bytes(counter.bytes), states: counter.states, creations: counter.state_creations});
	return mark;
}

// A copy of a rule on another tab (1.2 "Copy selected rules"); `convert` moves its interface net and address along.
export function copiedRule(rule, source, destination, convert) {
	const {id, ...copy} = rule;
	copy.interface = destination;
	if (convert && /^(wan|lan|opt[0-9]+)$/.test(destination)) {
		for (const side of ['source', 'destination']) {
			for (const kind of ['network', 'address']) {
				if (copy[side] === kind + ':' + source) copy[side] = kind + ':' + destination;
			}
		}
	}
	return copy;
}

function ruleList(target, {operations, policy, api, signal, saved, selection, tools}) {
	const operation = operations.saveRules;
	const rules = policy.rules;
	const spec = {...operation.fields.rules, savedIngressRoles: Object.fromEntries(rules.filter(rule => !rule.traffic || rule.traffic === 'transit')
		.map(rule => [rule.id, rule.interface ?? 'lan'])), gatewayGroups: policy.routing_groups, gateways: policy.routing_gateways, ruleTrackers: policy.trackers ?? {}};
	const descriptor = {...operation, fields: {...operation.fields, rules: spec}};
	const params = new URLSearchParams(location.search);
	const separators = policy.separators ?? [];
	const roles = [...new Set([...(spec.ingressRoles ?? []), ...(spec.itemFields.traffic?.choices.includes('floating') ? ['floating'] : []), ...rules.map(ruleOwner),
		...separators.map(mark => mark.tab)])];
	const checked = new Set();

	const bar = toolbar();
	const filter = labeled(bar, message('Filter by interface'), el('select'));
	filter.add(new Option(message('All interfaces'), ''));
	for (const role of roles) filter.add(new Option(ruleInterfaceLabel(role, spec.groupNames), role));
	filter.value = roles.includes(selection?.role) ? selection.role : '';
	const search = labeled(bar, message('Search rules'), el('input'));
	search.type = 'search';
	search.value = params.get('q') ?? '';
	const count = countLabel(message('rule'), message('rules'));
	const removeChecked = button(message('Delete selected'), () => {
		if (window.confirm(message('Delete the selected rules?'))) send(rules.filter((rule, index) => !checked.has(index)));
	}, 'danger');
	const toggleChecked = button(message('Toggle selected'), () => send(rules.map((rule, index) => checked.has(index) ? {...rule, enabled: !rule.enabled} : rule)));
	const draft = () => {
		// A single-interface appliance has no LAN: a new rule then belongs to the first interface there is.
		const owner = filter.value || (spec.editableRoles || !spec.ingressRoles?.includes('lan') ? spec.ingressRoles?.[0] : 'lan');
		// 1.2 starts a new rule enabled, from any to any.
		const start = {enabled: true, source: 'any', destination: 'any'};
		return owner === 'floating' ? {...start, traffic: 'floating'} : {...start, interface: owner ?? ''};
	};
	const add = addButton(message('Add rule'), () => edit(rules.length, draft(), false));
	const addTop = addButton(message('Add rule to the top'), () => edit(0, draft(), false), 'secondary');
	add.disabled = addTop.disabled = rules.length >= spec.maxItems;
	const copySelection = button(message('Copy selected'), () => copyDialog());
	const addSeparator = addButton(message('Add separator'), () => separatorDialog(null), 'secondary');
	// Two groups that wrap as a whole: what acts on the selection, then what adds to the list.
	const adding = el('div');
	adding.className = 'd-flex flex-wrap gap-3 justify-content-end ms-auto';
	adding.append(...tools, ...(operations.createRuleSeparator ? [addSeparator] : []), addTop, add);
	bar.append(count, toolbarFill(), removeChecked, toggleChecked, copySelection, adding);
	const results = el('div');
	target.append(bar, results);

	async function send(list) {
		try {
			await api.request(operation.path, {method: operation.method, command: 'saveRules', body: {revision: policy.revision, rules: list}, signal});
			if (!signal.aborted) await saved();
		} catch (error) {
			if (!signal.aborted) notify(error.fields?.rules ?? error.message, {kind: 'error'});
		}
	}

	// `at` is where the rule goes in the saved list; `replace` says whether it takes the place of the rule there.
	function edit(at, raw, replace) {
		const dialog = modal({host: target, signal, className: 'is-wide'});
		const heading = el('h2', message(replace ? 'Edit rule' : 'Add rule'));
		dialog.labelBy(heading);
		const form = el('form');
		const editor = ruleEditor(raw, spec, at);
		const holder = el('div');
		holder.dataset.computed = 'rules';
		holder.append(editor.node);
		const submit = el('button', message('Save rule'));
		submit.type = 'submit';
		form.append(holder, errorOutput('rules'), formActions(submit));
		formCancel(form, () => dialog.close(), message('Cancel'));
		dialog.dialog.append(heading, form);
		registerForm(form, {descriptor, signal, computed: {revision: () => policy.revision,
			rules: () => [...rules.slice(0, at), editor.read(), ...rules.slice(replace ? at + 1 : at)]},
		async execute(body) {
			await api.request(operation.path, {method: operation.method, command: 'saveRules', body, signal});
			dialog.close();
			if (!signal.aborted) await saved();
		}});
		dialog.open();
	}

	const tabRules = tab => rules.filter(rule => ruleOwner(rule) === tab);

	function copyDialog() {
		const source = filter.value;
		const dialog = modal({host: target, signal});
		const heading = el('h2', message('Copy selected rules'));
		dialog.labelBy(heading);
		const form = el('form');
		const fields = panel();
		const destination = labeled(fields, message('Destination interface'), el('select'));
		for (const role of spec.editableRoles ?? spec.ingressRoles ?? []) destination.add(new Option(ruleInterfaceLabel(role, spec.groupNames), role));
		destination.value = source;
		const box = el('input');
		box.type = 'checkbox';
		const convert = labeled(fields, message('Convert interface definitions'), box);
		convert.closest('[data-field]').append(hint(message('Converts the interface address and net of the source tab to those of the destination.')));
		form.append(fields);
		const holder = el('div');
		holder.dataset.computed = 'rules';
		const submit = el('button', message('Paste'));
		submit.type = 'submit';
		form.append(holder, errorOutput('rules'), formActions(submit));
		formCancel(form, () => dialog.close(), message('Cancel'));
		dialog.dialog.append(heading, form);
		const copies = () => [...checked].sort((a, b) => a - b).map(index => copiedRule(rules[index], source, destination.value, convert.checked));
		registerForm(form, {descriptor, signal, computed: {revision: () => policy.revision, rules: () => [...rules, ...copies()]},
			async execute(body) {
				await api.request(operation.path, {method: operation.method, command: 'saveRules', body, signal});
				dialog.close();
				if (!signal.aborted) await saved();
			}});
		dialog.open();
	}

	function separatorDialog(mark) {
		const name = mark ? 'saveRuleSeparator' : 'createRuleSeparator';
		const tab = mark?.tab ?? filter.value;
		editorDialog({host: target, signal}, editor => {
			settingsForm(editor, {operation: name, descriptor: operations[name],
				values: {revision: policy.separator_revision, color: 'info', tab, position: tabRules(tab).length, ...(mark ?? {})},
				title: message(mark ? 'Edit separator' : 'Add separator'), submit: message('Save separator'), api, signal, saved: () => saved()});
			for (const field of ['id', 'tab']) {
				const control = editor.querySelector('[name="' + field + '"]');
				if (control) control.closest('[data-field]').hidden = true;
			}
		});
	}

	function separatorLine(body, mark, width) {
		const line = body.insertRow();
		line.dataset.separator = mark.id;
		const cell = line.insertCell();
		cell.colSpan = width;
		cell.className = 'bg-subtle-' + mark.color;
		const box = el('div');
		box.className = 'd-flex align-items-center gap-3';
		const title = el('strong', mark.text);
		title.className = 'me-auto';
		box.append(title);
		const values = position => () => ({revision: policy.separator_revision, id: mark.id, tab: mark.tab, text: mark.text, color: mark.color, position});
		if (operations.saveRuleSeparator) {
			const last = tabRules(mark.tab).length;
			for (const [glyph, label, position, disabled] of [['arrow-up', 'Move separator {name} up', Math.max(0, mark.position - 1), mark.position === 0],
				['arrow-down', 'Move separator {name} down', Math.min(last, mark.position + 1), mark.position >= last]]) {
				const move = listCommand({icon: glyph, label: message(label, {name: mark.text}), name: 'saveRuleSeparator', descriptor: operations.saveRuleSeparator,
					values: values(position), api, signal, done: () => saved()});
				move.submit.disabled = disabled;
				box.append(move.form);
			}
			box.append(iconButton('edit', message('Edit separator {name}', {name: mark.text}), () => separatorDialog(mark)));
		}
		if (operations.removeRuleSeparator) {
			box.append(listCommand({icon: 'delete', danger: true, label: message('Remove separator {name}', {name: mark.text}), name: 'removeRuleSeparator',
				descriptor: operations.removeRuleSeparator, values: () => ({revision: policy.separator_revision, id: mark.id}), api, signal,
				done: () => saved()}).form);
		}
		cell.append(box);
	}

	function automaticLine(body, tab, entry, width) {
		const [title, tone, href] = AUTOMATIC[entry.kind];
		const line = body.insertRow();
		line.dataset.automatic = entry.kind;
		const cell = line.insertCell();
		cell.colSpan = width;
		const box = el('div');
		box.className = 'd-flex align-items-center gap-3';
		const from = entry.sources ? ' · ' + message('Source') + ' ' + entry.sources.join(', ') : '';
		const detail = style(el('span', entry.ports ? message('Ports') + ' ' + entry.ports.join(', ') + from : ''), 'quiet');
		detail.className += ' me-auto';
		const link = el('a', message('Settings'));
		link.href = href.endsWith('=') ? href + tab : href;
		link.dataset.page = '';
		box.append(badge(message(tone === 'pass' ? 'Pass' : 'Block'), tone), el('span', message(title)), detail, link);
		cell.append(box);
	}

	// 1.2 "move checked rules above this one" (Shift: below).
	function moveChecked(index, below) {
		const moving = rules.filter((rule, at) => checked.has(at));
		const rest = rules.filter((rule, at) => !checked.has(at));
		const at = rest.indexOf(rules[index]) + (below ? 1 : 0);
		return send([...rest.slice(0, at), ...moving, ...rest.slice(at)]);
	}

	function display() {
		const term = search.value.toLowerCase().trim();
		const interfaces = filter.value === '' || filter.value === 'floating';
		const owner = rule => rule.traffic === 'floating'
			? (rule.interfaces?.map(role => ruleInterfaceLabel(role, spec.groupNames)).join(', ') || message('All interfaces'))
			: ruleInterfaceLabel(ruleOwner(rule), spec.groupNames);
		const shown = rules.map((rule, index) => ({rule, index})).filter(({rule}) => (filter.value === '' || ruleOwner(rule) === filter.value)
			&& (!term || [owner(rule), rule.description, rule.sched, rule.source, rule.destination, protocolText(rule), port(rule, 'source'), port(rule, 'destination')]
				.some(text => String(text ?? '').toLowerCase().includes(term))));
		for (const index of [...checked]) if (!shown.some(item => item.index === index)) checked.delete(index);
		const anchors = [];
		const mark = () => {
			removeChecked.disabled = toggleChecked.disabled = checked.size === 0;
			copySelection.disabled = checked.size === 0 || add.disabled;
			for (const [button, index] of anchors) button.disabled = Boolean(term) || checked.size === 0 || checked.has(index);
		};
		// Separators, automatic rows and copying belong to one tab.
		const tab = filter.value;
		const marks = tab && !term ? separators.filter(item => item.tab === tab) : [];
		const automatic = tab && !term ? policy.automatic?.[tab] ?? [] : [];
		copySelection.hidden = !tab || tab === 'floating';
		addSeparator.hidden = !tab || !(spec.editableRoles?.includes(tab) ?? true);
		mark();
		count.update(shown.length);
		if (!shown.length && !marks.length && !automatic.length) {
			results.replaceChildren(emptyState(message(rules.length ? 'No rules match these filters.' : 'No saved firewall rules.')));
			return;
		}
		const grid = el('table');
		grid.dataset.ruleList = '';
		const head = grid.createTHead().insertRow();
		const columns = ['', message('State'), ...(interfaces ? [message('Interface')] : []), message('Protocol'), message('Source'), message('Port'),
			message('Destination'), message('Port'), message('Gateway'), message('Description'), message('Actions')];
		columns.forEach((title, index) => {
			const cell = el('th', title);
			cell.scope = 'col';
			if (index === 0) { cell.textContent = ''; cell.append(Object.assign(el('span', message('Select')), {className: 'visually-hidden'})); }
			if (index === columns.length - 1) cell.className = 'fs-actions-col';
			head.append(cell);
		});
		const body = grid.createTBody();
		for (const entry of automatic) automaticLine(body, tab, entry, columns.length);
		shown.forEach(({rule, index}, position) => {
			for (const item of marks.filter(item => item.position === position)) separatorLine(body, item, columns.length);
			const line = body.insertRow();
			line.dataset.rule = String(index + 1);
			if (!rule.enabled) line.dataset.disabled = '';
			const select = style(el('input'), 'check');
			select.type = 'checkbox';
			select.checked = checked.has(index);
			select.setAttribute('aria-label', message('Select rule {number}', {number: index + 1}));
			select.addEventListener('change', () => { if (select.checked) checked.add(index); else checked.delete(index); mark(); });
			const state = el('div');
			state.dataset.ruleState = '';
			const [label, tone] = ACTIONS[rule.action] ?? [rule.action, 'neutral'];
			state.append(badge(message(label), tone));
			if (!rule.enabled) state.append(badge(message('Disabled')));
			if (rule.quick) state.append(flag('bolt', message('Quick: applied immediately on match')));
			if (rule.log) state.append(flag('table', message('Traffic is logged')));
			if (hasOptions(rule)) state.append(flag('sliders', message('Advanced options are set')));
			if (rule.sched) state.append(scheduleMark(rule.sched, policy.schedules?.[rule.sched]));
			if (hasShaping(rule)) {
				state.append(flag('shaper', message('Shaped: {names}', {names: Object.keys(SHAPING).filter(name => rule[name])
					.map(name => message(SHAPING[name]) + ' ' + rule[name]).join(', ')})));
			}
			if (policy.counters?.[rule.id]) state.append(counterMark(policy.counters[rule.id]));
			const swap = (other) => {
				const list = [...rules];
				[list[index], list[other]] = [list[other], list[index]];
				return send(list);
			};
			const number = {number: index + 1};
			const up = iconButton('arrow-up', message('Move rule {number} up', number), () => swap(shown[position - 1].index));
			const down = iconButton('arrow-down', message('Move rule {number} down', number), () => swap(shown[position + 1].index));
			up.disabled = position === 0 || Boolean(term);
			down.disabled = position === shown.length - 1 || Boolean(term);
			const copy = iconButton('copy', message('Copy rule {number}', number), () => {
				const {id, ...rest} = rule;
				edit(index + 1, rest, false);
			});
			copy.disabled = add.disabled;
			const anchor = iconButton('grip', message('Move selected rules above rule {number} (Shift: below)', number), event => moveChecked(index, event.shiftKey));
			anchors.push([anchor, index]);
			const kill = operations.killRuleStates && rule.action === 'pass' && rule.description && rule.id
				? [iconButton('disconnect', message('Kill states created by rule {number}', number), async () => {
					if (!window.confirm(message('Kill the states created by this rule?'))) return;
					const command = operations.killRuleStates;
					try {
						await api.request(command.path, {method: command.method, command: 'killRuleStates', body: {id: rule.id}, signal});
						notify(message('States ended.'));
					} catch (error) {
						if (!signal.aborted) notify(error.message, {kind: 'error'});
					}
				})] : [];
			const actions = rowActions(up, down, anchor,
				iconButton('edit', message('Edit rule {number}', number), () => edit(index, rule, true)), copy, ...kill,
				iconButton(rule.enabled ? 'stop' : 'play', message(rule.enabled ? 'Disable rule {number}' : 'Enable rule {number}', number),
					() => send(rules.map((item, at) => at === index ? {...item, enabled: !item.enabled} : item))),
				iconButton('delete', message('Delete rule {number}', number), () => {
					if (window.confirm(message('Delete this rule?'))) send(rules.filter((item, at) => at !== index));
				}, 'danger'));
			const traffic = rule.traffic === 'floating' ? message('Direction') + ': ' + (rule.direction ?? 'any') : TRAFFIC[rule.traffic] && message(TRAFFIC[rule.traffic]);
			const tags = [rule.tag ? message('Set tag') + ' ' + rule.tag : '', rule.tagged ? message(rule.nottagged ? 'Match except tag' : 'Match tag') + ' ' + rule.tagged : ''].filter(Boolean).join(' · ');
			const tracker = policy.trackers?.[rule.id];
			const cells = [select, state, ...(interfaces ? [owner(rule)] : []), stacked(protocolText(rule), traffic), address(rule, 'source'), port(rule, 'source'),
				address(rule, 'destination'), port(rule, 'destination'), gatewayText(rule, policy),
				stacked(rule.description ?? '', tags, tracker ? message('Log tracker') + ' ' + tracker : ''), actions];
			for (const value of cells) line.insertCell().append(value);
		});
		for (const item of marks.filter(item => item.position >= shown.length)) separatorLine(body, item, columns.length);
		mark();
		results.replaceChildren(tableWrap(grid));
	}
	const remember = () => {
		const query = new URLSearchParams(location.search);
		for (const [key, value] of [['if', filter.value], ['q', search.value]]) {
			if (value) query.set(key, value);
			else query.delete(key);
		}
		history.replaceState(history.state, '', location.pathname + (query.size ? '?' + query : ''));
	};
	filter.addEventListener('change', () => { if (selection) selection.role = filter.value; remember(); display(); });
	search.addEventListener('input', () => { remember(); display(); });
	display();
}

// A button that opens one of the page's whole-list actions (import, NAT mode) in a dialog.
function formButton(target, label, {operation, descriptor, values, title, submit, api, signal, saved}) {
	return button(message(label), () => {
		const dialog = modal({host: target, signal});
		settingsForm(dialog.dialog, {operation, descriptor, values, title: message(title), submit: message(submit), api, signal,
			saved: async receipt => { dialog.close(); await saved(receipt); }});
		dialog.labelBy(dialog.dialog.querySelector('h2'));
		formCancel(dialog.dialog.querySelector('form'), () => dialog.close(), message('Cancel'));
		dialog.open();
	});
}

export function firewallForms(target, operations, policy, nat, api, signal, saved, ruleSelection) {
	if (Array.isArray(policy?.editable_roles)) {
		policy = {...policy, rules: policy.rules.filter(row => editableRule(row, policy.editable_roles))};
	}
	const options = {api, signal, saved};
	const tools = [];
	if (operations.importRules && policy) {
		const operation = operations.importRules;
		const savedIngressRoles = Object.fromEntries(policy.rules.filter(row => !row.traffic || row.traffic === 'transit').map(row => [row.id, row.interface ?? 'lan']));
		const descriptor = {...operation, fields: {...operation.fields, file: {...operation.fields.file, savedIngressRoles,
			gatewayGroups: policy.routing_groups, gateways: policy.routing_gateways, ruleTrackers: policy.trackers ?? {}}}};
		tools.push(formButton(target, 'Import rules', {...options, operation: 'importRules', descriptor, values: policy, title: 'Import ordered rules', submit: 'Import JSON'}));
	}
	if (operations.natMode && nat) {
		tools.push(formButton(target, 'Outbound NAT mode', {...options, operation: 'natMode', descriptor: operations.natMode, values: nat,
			title: 'Outbound NAT mode', submit: 'Save NAT mode'}));
	}
	if (operations.saveRules && policy) ruleList(target, {operations, policy, api, signal, saved, selection: ruleSelection, tools});
	else if (tools.length) target.append(toolbar(...tools));
}
