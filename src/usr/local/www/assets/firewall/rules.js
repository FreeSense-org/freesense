/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {style, button, choices, el, errorOutput, iconButton, labeled} from '../shared/ui.js';
import {disjointBroadcastLinks, protocolHasPorts} from '../shared/commands.js';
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

function orderedRules(initial, spec, selection) {
	const group = el('div');
	group.dataset.computed = 'rules';
	const aliases = el('datalist');
	aliases.id = 'rule-address-aliases';
	for (const vip of spec.virtualIps ?? []) aliases.append(new Option([vip.role.toUpperCase(), vip.description].filter(Boolean).join(' · '), vip.address));
	for (const name of spec.aliasNames ?? []) aliases.append(new Option('@' + name, '@' + name));
	group.append(aliases);
	const list = el('div');
	const readers = new WeakMap();
	const filter = labeled(group, 'Filter by interface', el('select'));
	filter.add(new Option('All interfaces', ''));
	const roles = [...new Set([...(spec.ingressRoles ?? []), ...(spec.itemFields.traffic.choices.includes('floating') ? ['floating'] : []), ...initial.map(ruleOwner)])];
	for (const role of roles) filter.add(new Option(ruleInterfaceLabel(role, spec.groupNames), role));
	filter.value = roles.includes(selection?.role) ? selection.role : '';
	const updateOrder = () => {
		const visible = [];
		for (const [index, row] of [...list.children].entries()) {
			row.querySelector('legend').textContent = 'Rule ' + (index + 1);
			const control = row.querySelector('select[data-role-control]');
			const error = row.querySelector('[data-role-error]');
			const path = 'rules.' + index + '.interface';
			control.dataset.computed = path;
			error.dataset.errorFor = path;
			error.id = path + '-error';
			control.setAttribute('aria-errormessage', error.id);
			row.hidden = filter.value !== '' && row.dataset.role !== filter.value;
			if (!row.hidden) visible.push(row);
		}
		visible.forEach((row, index) => {
			row.querySelector(':scope > [data-row-actions] > [data-up]').disabled = index === 0;
			row.querySelector(':scope > [data-row-actions] > [data-down]').disabled = index === visible.length - 1;
		});
	};
	const move = (row, offset) => {
		const visible = [...list.children].filter(child => !child.hidden);
		const other = visible[visible.indexOf(row) + offset];
		if (!other) return;
		const originalPosition = document.createComment('');
		row.replaceWith(originalPosition);
		other.replaceWith(row);
		originalPosition.replaceWith(other);
		updateOrder();
	};
	filter.addEventListener('change', () => { if (selection) selection.role = filter.value; updateOrder(); });
	const add = raw => {
		const row = el('fieldset');
		row.className = 'rule-editor';
		const legend = el('legend');
		row.append(legend);
		const fields = el('div');
		fields.className = 'rule-fields';
		const inputs = {};
		const ports = el('details');
		ports.append(el('summary', 'Port range'));
		const tags = el('details');
		tags.append(el('summary', 'Packet tagging'));
		tags.open = Boolean(raw.tag || raw.tagged);
		for (const [name, title] of Object.entries({action: 'Action', traffic: 'Traffic direction', interface: 'Internal interface',
			interfaces: 'Interfaces (empty for all)', direction: 'Direction', quick: 'Quick', family: 'Address family', source: 'Source', destination: 'Destination',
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
			const group = ['tag', 'tagged', 'nottagged'].includes(name) ? tags : name.includes('_port') ? ports : fields;
			inputs[name] = labeled(group, title, control);
			if (name === 'quick') {
				const hint = el('small', 'Stop evaluating later rules when this rule matches.');
				control.parentElement.append(hint);
				control.setAttribute('aria-label', title);
			}
		}
		let routing, gateway, unavailable;
		if (spec.itemFields.gateway_group && spec.gatewayGroups) {
			routing = el('details');
			routing.open = Boolean(raw.gateway_group || raw.gateway);
			routing.append(el('summary', 'Policy routing'));
			gateway = labeled(routing, 'Gateway or group', el('select'));
			unavailable = labeled(routing, 'When all gateways are unavailable', el('select'));
			const hint = el('small', 'A configured gateway that is measured down uses the default route.');
			hint.hidden = true;
			routing.append(hint);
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
				hint.hidden = !direct;
			};
			for (const input of [inputs.traffic, inputs.action, inputs.family, inputs.interface, gateway]) {
				input.addEventListener('change', refresh);
			}
			queueMicrotask(refresh);
		}
		const tracker = spec.ruleTrackers?.[raw.id];
		if (tracker) fields.append(el('small', 'Log tracker ' + tracker));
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
		const typeHint = el('p');
		const interfaceHint = el('p');
		style(interfaceHint, 'quiet');
		const interfaceError = errorOutput();
		interfaceError.removeAttribute('data-form-error');
		interfaceError.dataset.roleError = '';
		inputs.interface.dataset.roleControl = '';
		const interfaceGroup = el('div');
		const interfaceLabel = inputs.interface.parentElement;
		interfaceLabel.replaceWith(interfaceGroup);
		interfaceGroup.append(interfaceLabel, interfaceHint, interfaceError);
		const sourceHint = el('p');
		style(sourceHint, 'quiet');
		fields.append(sourceHint);
		if (types) types.group.firstElementChild.after(typeHint);
		const protocolChanged = () => {
			ports.hidden = !protocolHasPorts(inputs.protocol.value);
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
		inputs.interface.addEventListener('change', () => { row.dataset.role = inputs.interface.value; protocolChanged(); updateOrder(); });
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
				if (['reject', 'match'].includes(option.value)) option.disabled = !floating;
			}
			if (!floating && ['reject', 'match'].includes(inputs.action.value)) inputs.action.value = 'block';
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
			row.dataset.role = floating ? 'floating' : selected;
			if (!before && local) {
				transitSource = inputs.source.value;
				transitProtocol = inputs.protocol.value;
			}
			if (local) {
				inputs.source.value = direction === 'local-in' || direction === 'broadcast-in' ? 'link' : 'interface';
				inputs.protocol.value = 'udp';
				inputs.destination.placeholder = 'Link-local multicast group';
				inputs.destination.removeAttribute('list');
				ports.open = true;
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
		const actions = el('div');
		style(actions, 'rowActions');
		actions.dataset.rowActions = '';
		const up = iconButton('arrow-up', 'Move up', () => move(row, -1));
		const down = iconButton('arrow-down', 'Move down', () => move(row, 1));
		up.dataset.up = ''; down.dataset.down = '';
		actions.append(up, down, iconButton('delete', 'Remove', () => { row.remove(); updateOrder(); }, 'danger'));
		row.append(fields, ports, tags);
		if (types) row.append(types.group);
		if (routing) row.append(routing);
		row.append(actions);
		readers.set(row, () => {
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
		});
		list.append(row);
	};
	initial.forEach(add);
	updateOrder();
	group.append(list, button('Add rule', () => {
		if (list.children.length >= spec.maxItems) return;
		const owner = filter.value || (spec.editableRoles ? spec.ingressRoles?.[0] : 'lan');
		add(owner === 'floating' ? {traffic: 'floating'} : {interface: owner ?? ''});
		updateOrder();
	}));
	return {group, read: () => [...list.children].map(row => readers.get(row)())};
}

export function firewallForms(target, operations, policy, nat, api, signal, saved, ruleSelection) {
	const options = {api, signal, saved, fieldEditors: {rules: (rows, spec) => orderedRules(rows, spec, ruleSelection)}};
	if (Array.isArray(policy?.editable_roles)) {
		policy = {...policy, rules: policy.rules.filter(row => editableRule(row, policy.editable_roles))};
	}
	for (const [operation, values, title, submit] of [
		['saveRules', policy, 'Edit ordered firewall rules', 'Save rules'],
		['importRules', policy, 'Import ordered rules', 'Import JSON'],
		['natMode', nat, 'Outbound NAT mode', 'Save NAT mode']
	]) {
		if (!operations[operation] || !values) continue;
		let descriptor = operations[operation];
		if (operation !== 'natMode') {
			const key = operation === 'importRules' ? 'file' : 'rules';
			const savedIngressRoles = Object.fromEntries(values.rules.filter(row => !row.traffic || row.traffic === 'transit')
				.map(row => [row.id, row.interface ?? 'lan']));
			descriptor = {...descriptor, fields: {...descriptor.fields, [key]: {
				...descriptor.fields[key], savedIngressRoles, gatewayGroups: values.routing_groups, gateways: values.routing_gateways,
				ruleTrackers: values.trackers ?? {}}}};
		}
		settingsForm(target, {...options, operation, descriptor, values, title, submit});
	}
}
