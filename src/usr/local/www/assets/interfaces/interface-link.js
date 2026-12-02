/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// The Link Settings, DHCP Client Configuration and Lease Requirements and Requests panels of the per-interface page, with the
// pinned field names, labels, groups and visibility. Every value is optional in the command, so other clients keep it.
import {choices, el, hint} from '../shared/ui.js';
import {group, row} from './interface-ipv6.js';
import {message as translated} from '../shared/language.js';

const linkFields = ['spoofmac', 'mtu', 'mss', 'mediaopt'];
const dhcpFields = ['adv_dhcp_config_advanced', 'adv_dhcp_config_file_override', 'dhcphostname', 'alias-address', 'alias-subnet', 'dhcprejectfrom',
	'dhcpvlanenable', 'dhcpcvpt', 'adv_dhcp_config_file_override_path'];
const timings = ['adv_dhcp_pt_timeout', 'adv_dhcp_pt_retry', 'adv_dhcp_pt_select_timeout', 'adv_dhcp_pt_reboot', 'adv_dhcp_pt_backoff_cutoff',
	'adv_dhcp_pt_initial_interval'];
const timingFields = ['adv_dhcp_pt_values', ...timings];
const leaseFields = ['adv_dhcp_send_options', 'adv_dhcp_request_options', 'adv_dhcp_required_options', 'adv_dhcp_option_modifiers'];
export const linkNames = [...linkFields, ...dhcpFields, ...timingFields, ...leaseFields];

const presetLabels = {'': 'None', DHCP: 'FreeBSD default', Clear: 'Clear', FreeSense: 'FreeSense Default', SavedCfg: 'Saved Cfg'};
// timeout, retry, select-timeout, reboot, backoff-cutoff, initial-interval, as the pinned presets set them.
const presets = {DHCP: ['60', '300', '0', '10', '120', '10'], FreeSense: ['60', '15', '0', '', '', '1'], Clear: ['', '', '', '', '', '']};
const priorityLabels = {'': 'None', bk: 'Background (BK, 0)', be: 'Best Effort (BE, 1)', ee: 'Excellent Effort (EE, 2)', ca: 'Critical Applications (CA, 3)',
	vi: 'Video (VI, 4)', vo: 'Voice (VO, 5)', ic: 'Internetwork Control (IC, 6)', nc: 'Network Control (NC, 7)'};

const help = {
	spoofmac: 'Modify ("spoof") the MAC address: xx:xx:xx:xx:xx:xx, or blank for the adapter\'s own.',
	mtu: 'Blank uses the adapter\'s default, typically 1500 bytes.',
	mss: 'Clamps TCP MSS to this value minus 40 for IPv4 and minus 60 for IPv6.',
	mediaopt: 'Keep the default (autoselect) unless the other end of the link has forced speed and duplex.',
	dhcphostname: 'Sent as the DHCP client identifier and hostname. Some ISPs require it.',
	'alias-address': 'A fixed alias IPv4 address of the DHCP client.',
	dhcprejectfrom: 'DHCP servers whose offers are rejected, separated by commas.',
	dhcpvlanenable: 'Normally off unless specifically required by the ISP.',
	adv_dhcp_config_file_override_path: 'The full absolute path to a DHCP client configuration file.',
	adv_dhcp_send_options: 'Options sent when requesting a lease. [option declaration [, ...]]',
	adv_dhcp_request_options: 'DHCP option 55 sent when requesting a lease. [option [, ...]]',
	adv_dhcp_required_options: 'Options the client requires from the server. [option [, ...]]',
	adv_dhcp_option_modifiers: 'Applied to the obtained lease: default, supersede, prepend or append. [modifier option declaration [, ...]]',
};
const groups = [
	['Options', ['adv_dhcp_config_advanced', 'adv_dhcp_config_file_override']],
	['DHCP VLAN Priority', ['dhcpvlanenable', 'dhcpcvpt']],
];

function select(name, values, labels, current, label) {
	const all = values.includes(current) ? values : [...values, current];
	const box = el('div');
	box.dataset.field = '';
	const input = choices({choices: all}, current, Object.fromEntries(all.map(value => [value, labels[value] ?? value])));
	input.dataset.computed = name;
	input.id = 'interface-' + name;
	const caption = el('label', label);
	caption.htmlFor = input.id;
	box.append(caption, input);
	return {group: box, read: () => input.value};
}

/** Editors of the fields that are choices; the others are the shared text and check fields. */
export function linkEditors(state) {
	const link = state.linkSettings ?? {};
	return {
		mediaopt: value => select('mediaopt', ['', ...link.mediaChoices ?? []], {'': 'Default (no preference, typically autoselect)'}, value ?? '', 'Speed and Duplex'),
		dhcpcvpt: value => select('dhcpcvpt', Object.keys(priorityLabels), priorityLabels, value ?? '', 'DHCPv4 VLAN Prio'),
		adv_dhcp_pt_values: value => select('adv_dhcp_pt_values', Object.keys(presetLabels), presetLabels, value ?? '', 'Presets'),
	};
}

export function linkValues(state) {
	const link = state.linkSettings ?? {};
	return {...Object.fromEntries(linkFields.map(name => [name, link[name] ?? ''])), ...(state.dhcp4 ?? {})};
}

/** The pinned order: Link Settings first, then the DHCPv4 panels. */
export function linkSection(state) {
	const link = state.linkSettings ?? {};
	return {title: 'Link Settings', icon: 'exchange', description: 'The port as it reports itself now, and what to set on it.', fields: linkFields,
		disclosure: true, open: Boolean(link.spoofmac || link.mtu || link.mss || link.mediaopt)};
}

export function dhcpSections() {
	return [
		{title: 'DHCP Client Configuration', icon: 'download', description: 'Options of the DHCP client on this interface.', disclosure: true, fields: dhcpFields},
		{title: 'Protocol timing', icon: 'schedule', description: 'DHCP timings in seconds; see dhclient.conf(5).', disclosure: true, fields: timingFields},
		{title: 'Lease Requirements and Requests', icon: 'settings', description: 'Statements of the advanced DHCP client configuration.', disclosure: true,
			help: 'Send options take the substitutions {interface}, {hostname}, {mac_addr_asciiCD} and {mac_addr_hexCD}, where C is U(pper) or L(ower) case and D is a delimiter. Some ISPs require certain options be or not be sent. See dhclient.conf(5).',
			fields: leaseFields},
	];
}

/**
 * Finish the panels after settingsForm drew them. `status` is the live port facts, `nicLink` the NIC Settings link.
 * Returns a function that shows the DHCP panels for the chosen IPv4 type.
 */
export function linkPanels(form, state, boxes, status, nicLink) {
	const link = state.linkSettings ?? {};
	const input = name => form.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');
	const linkBox = boxes['Link Settings'], dhcpBox = boxes['DHCP Client Configuration'], leaseBox = boxes['Lease Requirements and Requests'];
	const timingBox = boxes['Protocol timing'];
	timingBox.dataset.interfacePanel = 'timing';
	linkBox.dataset.interfacePanel = 'link';
	dhcpBox.dataset.interfacePanel = 'dhcp';
	leaseBox.dataset.interfacePanel = 'lease';
	linkBox.append(status);
	if (nicLink) linkBox.append(nicLink);
	if (!link.macEditable) {
		input('spoofmac').disabled = true;
		input('spoofmac').closest('[data-field]').append(hint(link.vlan ? 'The MAC address of a VLAN interface must be set on its parent interface.'
			: 'This interface type has no MAC address to change.'));
	} else {
		input('spoofmac').placeholder = 'xx:xx:xx:xx:xx:xx';
	}
	if (link.bridgeMember) {
		input('mtu').disabled = true;
		input('mtu').closest('[data-field]').append(hint(translated('This interface is a bridge member, its MTU is controlled by the bridge.')));
	}
	input('alias-subnet').placeholder = '32';
	for (const [label, names] of groups) {
		group(form, label, names);
		// The shared row grouping marks its rows for the IPv6 panels; these are named apart.
		const merged = row(form, names[0]);
		delete merged.dataset.ipv6Group;
		merged.querySelector('[data-ipv6-group]')?.removeAttribute('data-ipv6-group');
		merged.dataset.linkGroup = label;
	}
	for (const [name, text] of Object.entries(help)) row(form, name)?.append(hint(text));
	if (!link.mediaChoices?.length && !link.mediaopt) row(form, 'mediaopt').hidden = true;
	const advanced = input('adv_dhcp_config_advanced'), override = input('adv_dhcp_config_file_override');
	const preset = input('adv_dhcp_pt_values');
	preset.addEventListener('change', () => {
		const values = preset.value === 'SavedCfg' ? timings.map(name => state.dhcp4?.[name] ?? '') : presets[preset.value];
		values?.forEach((value, index) => { input(timings[index]).value = value; });
	});
	let type = state.type;
	const sync = () => {
		const dhcp = type === 'dhcp';
		dhcpBox.hidden = !dhcp;
		timingBox.hidden = leaseBox.hidden = !dhcp || !advanced.checked || override.checked;
		for (const name of ['dhcphostname', 'alias-address', 'dhcprejectfrom']) row(form, name).hidden = override.checked;
		row(form, 'dhcpvlanenable').hidden = !link.vlan;
		row(form, 'adv_dhcp_config_file_override_path').hidden = !override.checked;
	};
	advanced.addEventListener('change', sync);
	override.addEventListener('change', sync);
	sync();
	return value => { type = value; sync(); };
}
