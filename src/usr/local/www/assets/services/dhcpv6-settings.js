/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > DHCPv6 Server > Settings (pinned services_dhcpv6_settings.php): registration defaults, log level and the global custom
// Kea JSON. High availability is kept as saved and named read-only until 2.0 manages a DHCPv6 peer.
import {settingsForm} from '../shared/settings-form.js';
import {banner, hint} from '../shared/ui.js';
import {annotate, tabStrip, textArea} from './dhcpv6.js';
import {message as translated} from '../shared/language.js';

const sections = [
	{title: 'General Settings', icon: 'dhcp', description: 'Registration defaults and logging for all interfaces.', fields: ['dnsRegistration', 'earlyDnsRegistration', 'logLevel']},
	{title: 'High Availability', icon: 'high-availability', disclosure: true, description: 'Kea hot-standby with one peer firewall.',
		fields: ['ha_enable', 'ha_role', 'ha_localname', 'ha_localip', 'ha_localport', 'ha_remotename', 'ha_remoteip', 'ha_remoteport']},
	{title: 'High Availability Advanced', icon: 'high-availability', disclosure: true, description: 'Timers and the TLS transport between the peers.',
		fields: ['ha_heartbeatdelay', 'ha_maxresponsedelay', 'ha_maxackdelay', 'ha_maxunackedclients', 'ha_maxrejectedleaseupdates',
			'ha_tls', 'ha_scertref', 'ha_mutualtls', 'ha_ccertref']},
	{title: 'Custom Configuration', icon: 'tunables', disclosure: true, description: 'Kea JSON merged into the whole DHCPv6 configuration.', fields: ['customKeaConfig']},
];

const notes = {
	dnsRegistration: 'Default DNS registration policy: DHCPv6 leases are registered with the DNS Resolver.',
	earlyDnsRegistration: 'Default early registration policy: static mappings are pre-registered with the DNS Resolver.',
	logLevel: 'Minimum severity of Kea messages sent to the DHCP log.',
	ha_role: 'Primary serves clients; standby takes over when the primary fails.',
	ha_localport: 'Port of this node for the high availability link. Default 8766.',
	ha_remoteport: 'Port of the peer for the high availability link. Default 8766.',
	ha_heartbeatdelay: 'Milliseconds between heartbeats. Default 10000.',
	ha_maxresponsedelay: 'Milliseconds without a peer response before failover checks start. Default 60000.',
	ha_maxackdelay: 'Milliseconds a client may wait for the peer before it counts as unacked. Default 60000.',
	ha_maxunackedclients: 'Unacked clients before the peer is considered down. Default 0.',
	ha_maxrejectedleaseupdates: 'Rejected lease updates before the peers stop synchronising. Default 10.',
	ha_scertref: 'Certificate (with key) presented by this node; its issuing authority is the trust anchor.',
	ha_ccertref: 'Certificate (with key) this node presents to the peer when mutual TLS is on.',
	customKeaConfig: 'JSON merged into the Dhcp6 section of the generated Kea configuration. It must be a well formed JSON object. Hook libraries, sockets, databases, interfaces and loggers stay managed by FreeSense.',
};

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request('/api/v1/services/dhcpv6/settings', {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	target.append(tabStrip(state.interfaces, null));
	if (state.relayEnabled) {
		target.append(banner('DHCPv6 Relay is currently enabled. DHCPv6 Server cannot be enabled while the DHCPv6 Relay is enabled on any interface.', null, 'error'));
	}
	if (!state.interfaces.length) {
		target.append(banner('DHCPv6 Server can only be enabled on interfaces configured with a static IPv6 address or Track Interface. This system has none.', null, 'warning'));
	}
	const descriptor = registry.operations.saveDhcp6Settings;
	if (!descriptor) {
		target.append(hint(translated('Your account can view but not change these settings.')));
		return;
	}
	settingsForm(target, {operation: 'saveDhcp6Settings', descriptor, title: 'DHCPv6 Server Settings', submit: 'Save', api, signal,
		sections, accordion: 'dhcpv6-settings', values: {...state, ha_role: state.ha_role || 'primary'}, alwaysSubmit: Object.keys(descriptor.fields),
		fieldEditors: {byName: {customKeaConfig: textArea('JSON Configuration')}},
		saved: () => ctx.reload('DHCPv6 settings saved. Apply the changes on an interface tab for them to take effect.')});
	annotate(target.querySelector('form'), notes);
}
