/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > DHCP Relay (pinned services_dhcp_relay.php); Services > DHCPv6 Relay reuses relayPage(). One panel in the pinned field
// order; saving reconfigures the relay at once. The relay and the DHCP server of the same family never run together.
import {serviceToggle, settingsForm} from '../shared/settings-form.js';
import {badge, banner, el, fieldHelp, hint} from '../shared/ui.js';
import {message as translated} from '../shared/language.js';

export async function relayPage(ctx, family) {
	const {target, api, signal} = ctx;
	const v6 = family === 6;
	const path = v6 ? '/api/v1/services/dhcpv6-relay' : '/api/v1/services/dhcp-relay';
	const name = v6 ? 'DHCPv6 Relay' : 'DHCP Relay';
	const [state, registry] = await Promise.all([api.request(path, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const status = el('p');
	status.append(badge({running: 'Running', stopped: 'Stopped'}[state.service] ?? 'Unavailable', state.service === 'running' ? 'pass' : 'neutral'));
	target.append(status);
	if (state.serverEnabled) {
		target.append(banner(v6 ? 'DHCPv6 Relay cannot be enabled while the DHCPv6 Server is enabled on any interface.'
			: 'DHCP Relay cannot be enabled while DHCP Server is enabled on any interface.', null, 'error'));
	}
	const operation = v6 ? 'saveDhcp6Relay' : 'saveDhcpRelay';
	const descriptor = registry.operations[operation];
	if (!descriptor) {
		target.append(hint(translated('Your account can view but not change the relay settings.')));
		return;
	}
	const lists = {
		interfaces: v6 ? 'Interfaces without an IPv6 address will not be shown.' : 'Interfaces without an IPv4 address will not be shown.',
		servers: 'The ' + (v6 ? 'IPv6' : 'IPv4') + ' addresses of the servers to which ' + (v6 ? 'DHCPv6' : 'DHCP') + ' requests are relayed.',
	};
	const fields = {...descriptor.fields};
	for (const [name, text] of Object.entries(lists)) fields[name] = {...fields[name], help: text};
	const roles = Object.keys(state.availableInterfaces);
	for (const role of state.interfaces) if (!roles.includes(role)) roles.push(role);
	const settings = settingsForm(target, {operation, descriptor: {...descriptor, fields}, title: name + ' Configuration', submit: 'Save', api, signal,
		values: {...state, availableRoles: roles, roleLabels: state.availableInterfaces},
		sections: [
			{title: name + ' Configuration', icon: 'dhcp', description: 'Forward client requests from the selected interfaces to upstream servers.',
			fields: ['enabled', 'interfaces', 'carpStatusVip', 'agentOption', 'servers']}],
		alwaysSubmit: Object.keys(descriptor.fields), saved: receipt => ctx.reload(receipt.message ?? 'Relay settings saved.')});
	serviceToggle(signal, {...settings, field: 'enabled', name, enabled: state.enabled, running: {running: true, stopped: false}[state.service] ?? null});
	const form = target.querySelector('form');
	const notes = {
		carpStatusVip: name + ' will be stopped when the chosen VIP is in BACKUP status, and started in MASTER status.',
		agentOption: 'Append the circuit ID (interface number) and the agent ID to the ' + (v6 ? 'DHCPv6' : 'DHCP') + ' request.',
	};
	for (const [field, text] of Object.entries(notes)) {
		const control = form.querySelector('[name="' + field + '"], [data-computed="' + field + '"]');
		const row = control?.closest('[data-field]') ?? control;
		if (row) fieldHelp(row, text);
	}
	if (state.serverEnabled && !state.enabled) {
		const enabled = form.querySelector('[name="enabled"], [data-computed="enabled"]');
		if (enabled) enabled.disabled = true;
	}
}

export async function render(ctx) {
	await relayPage(ctx, 4);
}
