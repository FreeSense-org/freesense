/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {style, badge, button, choices, countLabel, el, emptyState, errorOutput, formActions, formCancel, hint, iconButton, labeled, modal,
	panel, rowActions, tableWrap, toolbar, toolbarFill} from '../shared/ui.js';
import {message} from '../shared/language.js';
import {disjointBroadcastLinks, protocolHasPorts, registerForm} from '../shared/commands.js';
import {icon} from '../shared/icons.js';
import {notify} from '../shared/notify.js';
import {listEditor, settingsForm} from '../shared/settings-form.js';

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
	panel.append(el('h2', 'WAN IPv4 return gateway'));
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

// The editor of one rule, as on the 1.2 edit page: `index` is the rule's position in the list that is saved, so that the
// server's and the shared validator's field paths land on this form.
function ruleEditor(raw, spec, index) {
	const aliases = el('datalist');
	aliases.id = 'rule-address-aliases';
	for (const vip of spec.virtualIps ?? []) aliases.append(new Option([vip.role.toUpperCase(), vip.description].filter(Boolean).join(' · '), vip.address));
	for (const name of spec.aliasNames ?? []) aliases.append(new Option('@' + name, '@' + name));
	const row = el('div');
	row.className = 'rule-editor';
	row.setAttribute('role', 'group');
	row.setAttribute('aria-label', 'Rule ' + (index + 1));
	const fields = panel(message('Edit Firewall Rule'), false, {icon: 'firewall'});
	const sources = panel(message('Source'), false, {icon: 'upload'}), destinations = panel(message('Destination'), false, {icon: 'download'});
	const extra = panel(message('Extra Options'), false, {icon: 'sliders'});
	const advanced = panel(message('Advanced Options'), true, {icon: 'tools'});
	advanced.open = Boolean(raw.tag || raw.tagged || raw.gateway || raw.gateway_group);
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
				for (const option of control.options) option.textContent = option.value === 'inet6' ? 'IPv6' : 'IPv4';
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
				control.placeholder = 'Address, network, any or @alias';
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
			control.parentElement.append(hint('Stop evaluating later rules when this rule matches.'));
			control.setAttribute('aria-label', title);
		}
	}
	let routing, gateway, unavailable;
	if (spec.itemFields.gateway_group && spec.gatewayGroups) {
		routing = el('div');
		gateway = labeled(routing, 'Gateway or group', el('select'));
		unavailable = labeled(routing, 'When all gateways are unavailable', el('select'));
		const down = hint('A configured gateway that is measured down uses the default route.');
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
			const targets = [
				...Object.entries(spec.gateways ?? {}).map(([id,target]) => ['direct:' + id, target, 'Gateways']),
				...Object.entries(spec.gatewayGroups).map(([id,target]) => [id, target, 'Gateway groups']),
			];
			for (const category of ['Gateways', 'Gateway groups']) {
				const matching = targets.filter(([, target, label]) => label === category && target.family === inputs.family.value);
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
			gateway.disabled = inputs.traffic.value !== 'transit' || inputs.action.value !== 'pass'
				|| !inputs.interface.value || inputs.interface.value.startsWith('group:');
			routing.hidden = gateway.disabled && !saved;
			unavailable.disabled = gateway.disabled || !gateway.value;
			const direct = gateway.value.startsWith('direct:');
			fallback.textContent = direct ? 'Use the default route if the gateway is unavailable' : 'Use the default route';
			unavailable.options[1].textContent = direct ? 'Skip if the gateway is unconfigured or unusable' : 'Skip this rule';
			unavailable.parentElement.firstChild.textContent = direct ? 'When the gateway is unconfigured or unusable' : 'When all gateways are unavailable';
			down.hidden = !direct;
		};
		for (const input of [inputs.traffic, inputs.action, inputs.family, inputs.interface, gateway]) {
			input.addEventListener('change', refresh);
		}
		queueMicrotask(refresh);
	}
	const tracker = spec.ruleTrackers?.[raw.id];
	if (tracker) extra.append(hint('Log tracker ' + tracker));
	const typeSpec = spec.itemFields.icmp_types;
	const origin = labeled(fields, 'Original source interface', el('select'));
	origin.add(new Option('Choose the original source link', ''));
	for (const [name, link] of Object.entries(spec.broadcastLinks ?? {})) origin.add(new Option(name + ' · ' + link.network, name));
	if (raw.traffic === 'broadcast-out' && !Object.hasOwn(spec.broadcastLinks ?? {}, raw.source)) {
		origin.add(new Option(raw.source + ' (unavailable)', raw.source));
	}
	origin.value = raw.traffic === 'broadcast-out' ? raw.source : '';
	const target = labeled(fields, 'Broadcast destination', el('select'));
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
				&& !spec.ingressPassRoles?.[inputs.family.value]?.includes(inputs.interface.value);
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
			target.options[0].textContent = 'Selected link broadcast' + (address ? ' · ' + address : '');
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
		for (const option of inputs.action.options) {
			if (option.value === 'match') option.disabled = !floating;
		}
		if (!floating && inputs.action.value === 'match') inputs.action.value = 'block';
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
			inputs.destination.placeholder = 'Link-local multicast group';
			inputs.destination.removeAttribute('list');
		} else if (before) {
			inputs.source.value = transitSource;
			inputs.protocol.value = transitProtocol;
			inputs.destination.placeholder = 'Address, network, any or @alias';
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
	const position = errorOutput('rules.' + index + '.interface');
	position.id = 'rules.' + index + '.interface-error';
	position.dataset.roleError = '';
	inputs.interface.dataset.computed = 'rules.' + index + '.interface';
	inputs.interface.setAttribute('aria-errormessage', position.id);
	interfaceError.replaceWith(position);
	row.append(aliases, fields, sources, destinations, extra, advanced);
	const read = () => {
		const edited = {...raw};
		for (const [name, control] of Object.entries(inputs)) {
			const floating = inputs.traffic.value === 'floating';
			if (local && ['tag', 'tagged', 'nottagged'].includes(name)) delete edited[name];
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
	const family = rule.family === 'inet6' ? 'IPv6' : 'IPv4';
	const protocol = rule.protocol && rule.protocol !== 'any' ? rule.protocol.toUpperCase() : '*';
	return family + ' ' + protocol + (rule.protocol === 'icmp' && rule.icmp_types?.length ? ' (' + rule.icmp_types.join(', ') + ')' : '');
}

function gatewayText(rule, policy) {
	if (!rule.gateway && !rule.gateway_group) return '*';
	return policy.routing_labels?.[rule.id] ?? policy.routing_gateways?.[rule.gateway]?.name ?? policy.routing_groups?.[rule.gateway_group]?.name
		?? message(rule.gateway ? 'Unavailable gateway' : 'Unavailable group');
}

function ruleList(target, {operations, policy, api, signal, saved, selection, tools}) {
	const operation = operations.saveRules;
	const rules = policy.rules;
	const spec = {...operation.fields.rules, savedIngressRoles: Object.fromEntries(rules.filter(rule => !rule.traffic || rule.traffic === 'transit')
		.map(rule => [rule.id, rule.interface ?? 'lan'])), gatewayGroups: policy.routing_groups, gateways: policy.routing_gateways, ruleTrackers: policy.trackers ?? {}};
	const descriptor = {...operation, fields: {...operation.fields, rules: spec}};
	const params = new URLSearchParams(location.search);
	const roles = [...new Set([...(spec.ingressRoles ?? []), ...(spec.itemFields.traffic?.choices.includes('floating') ? ['floating'] : []), ...rules.map(ruleOwner)])];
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
	const add = button(message('Add rule'), () => {
		const owner = filter.value || (spec.editableRoles ? spec.ingressRoles?.[0] : 'lan');
		edit(rules.length, owner === 'floating' ? {traffic: 'floating'} : {interface: owner ?? ''}, false);
	}, '');
	add.disabled = rules.length >= spec.maxItems;
	bar.append(count, toolbarFill(), removeChecked, toggleChecked, ...tools, add);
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

	function display() {
		const term = search.value.toLowerCase().trim();
		const interfaces = filter.value === '' || filter.value === 'floating';
		const owner = rule => rule.traffic === 'floating'
			? (rule.interfaces?.map(role => ruleInterfaceLabel(role, spec.groupNames)).join(', ') || message('All interfaces'))
			: ruleInterfaceLabel(ruleOwner(rule), spec.groupNames);
		const shown = rules.map((rule, index) => ({rule, index})).filter(({rule}) => (filter.value === '' || ruleOwner(rule) === filter.value)
			&& (!term || [owner(rule), rule.description, rule.source, rule.destination, protocolText(rule), port(rule, 'source'), port(rule, 'destination')]
				.some(text => String(text ?? '').toLowerCase().includes(term))));
		for (const index of [...checked]) if (!shown.some(item => item.index === index)) checked.delete(index);
		const mark = () => { removeChecked.disabled = toggleChecked.disabled = checked.size === 0; };
		mark();
		count.update(shown.length);
		if (!shown.length) {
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
		shown.forEach(({rule, index}, position) => {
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
			const actions = rowActions(up, down,
				iconButton('edit', message('Edit rule {number}', number), () => edit(index, rule, true)), copy,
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
