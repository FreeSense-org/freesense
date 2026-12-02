/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > Advanced > Firewall & NAT. Packet processing, state table limits, SYN cookies, state timeouts, the firewall switch
// and the alias options in one descriptor-driven form. Saving changes the configured policy only; the options reach the packet
// filter when the policy is reviewed and activated on the Firewall pages.
import {settingsForm} from '../shared/settings-form.js';
import {message} from '../shared/language.js';
import {el, hint} from '../shared/ui.js';

const endpoint = '/api/v1/system/advanced/firewall';
const optimization = {normal: 'Normal', 'high-latency': 'High-latency', aggressive: 'Aggressive', conservative: 'Conservative'};
const cookies = {never: 'Never (default)', adaptive: 'Adaptive', always: 'Always'};
const statePolicy = {'if-bound': 'Interface Bound States (default)', floating: 'Floating States'};
const reflection = {disable: 'Disabled', proxy: 'NAT + Proxy', purenat: 'Pure NAT'};
const timeouts = ['tcpfirst', 'tcpopening', 'tcpestablished', 'tcpclosing', 'tcpfinwait', 'tcpclosed', 'tcptsdiff', 'sctpfirst', 'sctpopening',
	'sctpestablished', 'sctpclosing', 'sctpclosed', 'udpfirst', 'udpsingle', 'udpmultiple', 'icmpfirst', 'icmperror', 'otherfirst', 'othersingle', 'othermultiple']
	.map(name => name + 'timeout');

function sections(values) {
	const open = names => names.some(name => values[name] === true);
	return [
		{title: 'Packet Processing', fields: ['scrubnodf', 'scrubrnid', 'disablescrub', 'maxmss_enable', 'maxmss', 'vpn_scrubnodf',
			'vpn_fragment_reassemble'], disclosure: true, open: true,
			help: 'Normalization of packets passing through the firewall. Clearing the DF bit allows communication with hosts that send fragmented packets with the do-not-fragment bit set (Linux NFS is known to do this). A random ID replaces predictable IP identification values and only applies to packets that are not fragmented after reassembly. Disable Firewall Scrub switches the normalization rule off even when one of the options above is set. The VPN options (Maximum MSS, DF bits and fragment reassembly) apply to the assigned tunnel interfaces, such as WireGuard, and are not affected by Disable Firewall Scrub. Maximum MSS helps to overcome problems with path MTU discovery on TCP flows over VPN links; the default is 1400 bytes. Reassembly buffers fragments until they form a complete packet, at the cost of memory.'},
		{title: 'Network Address Translation', fields: ['natreflection', 'reflectiontimeout', 'enablebinatreflection', 'enablenatreflectionhelper', 'allow_nat64_prefix_override'], disclosure: true,
			open: values.natreflection !== 'disable' || open(['reflectiontimeout', 'enablebinatreflection', 'enablenatreflectionhelper', 'allow_nat64_prefix_override']),
			help: 'NAT reflection lets hosts on the LAN reach a port forward or 1:1 mapping through the public address. Pure NAT adds translation rules that send those packets to the target of the port forward; there is no limit on the number of ports and every protocol of a port forward is supported. Reflection for 1:1 NAT does the same for the inbound side of the 1:1 mappings. The automatic outbound NAT sends the replies back through the firewall and is needed for both to work completely. The LAN firewall rules must still allow the traffic to the target. NAT + Proxy relays IPv4 TCP and UDP connections through a helper on the firewall: use it when the way to the target is not known when the rules load. It skips ranges over 500 ports, uses at most 990 ports in all, and Reflection Timeout (seconds, empty for 2000) closes idle connections. NAT64 Prefix Override allows NAT64 rules to use another prefix than 64:ff9b::/96 and drops the default blocks for non-global IPv4 addresses; other prefixes can violate the standard.'},
		{title: 'State Table', fields: ['optimization', 'statepolicy', 'adaptivestart', 'adaptiveend', 'maximumstates', 'maximumtableentries', 'maximumfrags'], disclosure: true,
			help: 'Leave a field empty to use the default shown in it. Optimization selects the state table expiry strategy: Normal is the default, High-latency suits satellite links and expires idle connections later, Aggressive expires idle connections sooner, Conservative keeps them longer. Interface Bound States are stricter: a packet that takes a path through another interface than the one its state is bound to is dropped. Floating States are more lenient and tolerate asymmetric routing, but may let connections take unexpected paths. Adaptive timeouts scale all state timeouts down linearly once the state count passes Adaptive start and purge every state at Adaptive end; they must be set together, and 0 for both turns them off. Changing the maximum number of states affects the size of the state hash tables, which only takes effect after a restart. The table entry limit covers aliases and other tables combined.'},
		{title: 'SYN Cookies', fields: ['syncookies', 'syncookies_start', 'syncookies_end'], disclosure: true,
			help: 'With SYN cookies the firewall answers a connection attempt without creating a state and only keeps the connection once the handshake completes, so a SYN flood cannot fill the state table. Adaptive turns them on when the state table is Start percent full and off again below End percent (empty uses 25 and 12). While they are on, window scaling and other options of the first packet are not passed on.'},
		{title: 'Aliases', fields: ['aliasesresolveinterval', 'checkaliasesurlcert'], disclosure: true,
			help: 'The interval, in seconds, at which hostnames in firewall aliases are resolved. Leave it empty for the default of 300 seconds. Verifying certificates is on by default; switching it off allows a network attacker to change alias contents, and a failed download keeps the previous data.'},
		{title: 'Advanced Options', fields: ['disable_auto_floating_states', 'bypassstaticroutes', 'disablevpnrules', 'disablereplyto', 'disablenegate',
			'no_apipa_block'], disclosure: true,
			open: open(['disable_auto_floating_states', 'bypassstaticroutes', 'disablevpnrules', 'disablereplyto', 'disablenegate', 'no_apipa_block']),
			help: 'With several WANs the firewall adds reply-to so that replies leave through the interface the traffic arrived on. When using bridging this has to be disabled if the WAN gateway address differs from the gateway address of the hosts behind the bridge. '
				+ 'Static route filtering passes traffic that enters and leaves through the same interface, between a static route network and that interface subnet, without the firewall rules (asymmetric routing). Blocking IPv4 link-local (169.254.0.0/16) is on by default; disable it only for devices that need APIPA addresses through the firewall. '
				+ 'With interface bound states, IPsec rules use floating states where VTI or transport mode tunnels need them, unless the override is disabled. '
				+ 'Disable Auto-added VPN rules removes the automatic IPsec permits. Negate rules let policy-routed rules reach VPN networks directly; without them you must write those rules yourself.'},
		{title: 'Bogon Networks', fields: ['bogonsinterval'], disclosure: true,
			help: 'How often the lists of reserved and unassigned networks are downloaded for interfaces with Block bogon networks. A shipped list is used until the first download.'},
		{title: 'Disable the firewall', fields: ['disablefilter', 'confirm_disablefilter'], disclosure: true, open: values.disablefilter === true,
			help: 'This converts the system into a routing only platform and also turns off NAT. It is refused while no confirmed management permit exists, and the management permit stays part of the reviewed policy so the setting can be reverted. To disable NAT only, use the Outbound NAT page.'},
		{title: 'State Timeouts (seconds - blank for default)', fields: timeouts, disclosure: true},
	];
}

function placeholders(form, defaults) {
	for (const [name, value] of Object.entries(defaults ?? {})) {
		const input = form.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');
		if (input && value !== '') input.placeholder = value;
	}
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request(endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const descriptor = registry.operations.saveFirewallOptions;
	if (!descriptor) {
		target.append(el('h2', message('Firewall & NAT')), el('p', message('Your key does not allow changing the firewall options.')));
		return;
	}
	const shown = {...descriptor, choiceLabels: {...descriptor.choiceLabels, optimization, syncookies: cookies, statepolicy: statePolicy, natreflection: reflection}};
	const required = Object.entries(descriptor.fields).filter(([, spec]) => spec.required).map(([name]) => name);
	const {defaults, ...values} = state;
	settingsForm(target, {operation: 'saveFirewallOptions', descriptor: shown, values, title: 'Firewall & NAT', submit: 'Save', api, signal,
		saved: () => ctx.reload(message('Firewall options saved. Review and activate the firewall policy to apply them.')),
		sections: sections(values), alwaysSubmit: required, accordion: 'system-advanced-firewall'});
	const form = target.querySelector('form');
	placeholders(form, {...defaults, maxmss: '1400'});
	form.append(
		hint(
		message('Saving changes the configured policy. The options reach the packet filter when you review and activate the firewall policy; nothing is applied from this page.')));
}
