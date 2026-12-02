/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// D1 (agent dhcp6-client): the IPv6 part of the per-interface page. IPv6 Configuration Type in General Configuration, then the
// pinned DHCP6 Client Configuration, Advanced DHCP6 Client Configuration (closed), DHCP6 Authentication (closed, the pinned
// Authentication and Keyinfo statements), SLAAC IPv6 Configuration and Track IPv6 Interface panels, each shown for its type.
// Pinned groups (Options, VLAN Priority, Identity Association, Prefix Delegation, ...) are one row each. A setting dhcpcd cannot
// express shows the server's note under its row (saved, never dropped). Renew and Release act on the running client.
import {notify} from '../shared/notify.js';
import {actions, button, choices, el, hint} from '../shared/ui.js';
import {message as translated} from '../shared/language.js';

// The pinned order of interfaces_edit_ipv6_types(); Static IPv6 is kept as stored (LAN/WAN static routing has its own page).
const typeLabels = {none: 'None', dhcp6: 'DHCP6', slaac: 'SLAAC', '6rd': '6rd Tunnel', '6to4': '6to4 Tunnel', track6: 'Track Interface'};
const keptLabels = {};
const dhcpFields = ['adv_dhcp6_config_advanced', 'adv_dhcp6_config_file_override', 'dhcp6usev4iface', 'dhcp6prefixonly', 'dhcp6-ia-pd-len',
	'dhcp6-ia-pd-send-hint', 'dhcp6withoutra', 'dhcp6vlanenable', 'dhcp6cvpt', 'adv_dhcp6_config_file_override_path'];
const advancedFields = ['adv_dhcp6_interface_statement_information_only_enable', 'adv_dhcp6_interface_statement_send_options',
	'adv_dhcp6_interface_statement_request_options', 'adv_dhcp6_interface_statement_script', 'adv_dhcp6_id_assoc_statement_address_enable',
	'adv_dhcp6_id_assoc_statement_address_id', 'adv_dhcp6_id_assoc_statement_address', 'adv_dhcp6_id_assoc_statement_address_pltime',
	'adv_dhcp6_id_assoc_statement_address_vltime', 'adv_dhcp6_id_assoc_statement_prefix_enable', 'adv_dhcp6_id_assoc_statement_prefix_id',
	'adv_dhcp6_id_assoc_statement_prefix', 'adv_dhcp6_id_assoc_statement_prefix_pltime', 'adv_dhcp6_id_assoc_statement_prefix_vltime',
	'adv_dhcp6_prefix_interface_statement_sla_id', 'adv_dhcp6_prefix_interface_statement_sla_len', 'adv_dhcp6_prefix_selected_interface'];
const authFields = ['adv_dhcp6_authentication_statement_authname', 'adv_dhcp6_authentication_statement_protocol',
	'adv_dhcp6_authentication_statement_algorithm', 'adv_dhcp6_authentication_statement_rdm', 'adv_dhcp6_key_info_statement_keyname',
	'adv_dhcp6_key_info_statement_realm', 'adv_dhcp6_key_info_statement_keyid', 'adv_dhcp6_key_info_statement_secret',
	'adv_dhcp6_key_info_statement_expire'];
// The pinned Form_Group rows: label, then the members (the first keeps its row).
const groups = [
	['Options', ['adv_dhcp6_config_advanced', 'adv_dhcp6_config_file_override']],
	['DHCP6 VLAN Priority', ['dhcp6vlanenable', 'dhcp6cvpt']],
	['Identity Association Statement', ['adv_dhcp6_id_assoc_statement_address_enable', 'adv_dhcp6_id_assoc_statement_address_id',
		'adv_dhcp6_id_assoc_statement_address', 'adv_dhcp6_id_assoc_statement_address_pltime', 'adv_dhcp6_id_assoc_statement_address_vltime']],
	['Prefix Delegation', ['adv_dhcp6_id_assoc_statement_prefix_enable', 'adv_dhcp6_id_assoc_statement_prefix_id',
		'adv_dhcp6_id_assoc_statement_prefix', 'adv_dhcp6_id_assoc_statement_prefix_pltime', 'adv_dhcp6_id_assoc_statement_prefix_vltime']],
	['Prefix interface statement', ['adv_dhcp6_prefix_interface_statement_sla_id', 'adv_dhcp6_prefix_interface_statement_sla_len']],
	['Authentication statement', ['adv_dhcp6_authentication_statement_authname', 'adv_dhcp6_authentication_statement_protocol',
		'adv_dhcp6_authentication_statement_algorithm', 'adv_dhcp6_authentication_statement_rdm']],
	['Keyinfo statement', ['adv_dhcp6_key_info_statement_keyname', 'adv_dhcp6_key_info_statement_realm', 'adv_dhcp6_key_info_statement_keyid',
		'adv_dhcp6_key_info_statement_secret', 'adv_dhcp6_key_info_statement_expire']],
];
// Pinned help, one line each (the long texts of the pinned page went into the `?` popover of the panel).
const help = {
	adv_dhcp6_config_advanced: 'Use advanced DHCPv6 configuration options.',
	dhcp6usev4iface: 'Request a IPv6 prefix/information through the IPv4 connectivity link.',
	dhcp6prefixonly: 'Only request an IPv6 prefix, do not request an IPv6 address.',
	'dhcp6-ia-pd-len': 'The delegated prefix length provided by the DHCPv6 server. Normally specified by the ISP.',
	'dhcp6-ia-pd-send-hint': 'Send an IPv6 prefix hint to indicate the desired prefix size for delegation.',
	dhcp6withoutra: 'Required by some ISPs, especially those not using PPPoE.',
	dhcp6vlanenable: 'Normally off unless specifically required by the ISP.',
	adv_dhcp6_config_file_override_path: 'The full absolute path to a DHCP client configuration file.',
	adv_dhcp6_interface_statement_information_only_enable: 'Only exchange informational configuration parameters with servers.',
	adv_dhcp6_interface_statement_send_options: 'DHCP send options to be sent when requesting a DHCP lease. [option declaration [, ...]]',
	adv_dhcp6_interface_statement_request_options: 'DHCP request options to be sent when requesting a DHCP lease. [option [, ...]]',
	adv_dhcp6_interface_statement_script: 'Absolute path to a script invoked on certain conditions including when a reply message is received.',
	adv_dhcp6_prefix_selected_interface: 'Select the interface on which to apply the prefix delegation.',
	slaacusev4iface: 'IPv6 will use the IPv4 connectivity link (PPPoE).',
	'prefix-6rd': '6RD IPv6 prefix assigned by the ISP. e.g. "2001:db8::/32"',
	'gateway-6rd': '6RD IPv4 gateway address assigned by the ISP',
	'prefix-6rd-v4plen': '6RD IPv4 prefix length. Normally specified by the ISP. 0 embeds the entire IPv4 address.',
	'track6-interface': 'Selects the dynamic IPv6 WAN interface to track for configuration.',
};
const panelHelp = {
	dhcp6: 'Configuration File Override: value substitutions {interface}, {hostname}, {mac_addr_asciiCD}, {mac_addr_hexCD}, where C is U(pper) or L(ower) case and D is a delimiter. Some ISPs may require certain options be or not be sent. FreeSense 2.0 runs dhcpcd instead of dhcp6c; settings dhcpcd cannot use are saved and marked.',
	advanced: 'Send options take value substitutions {interface}, {hostname}, {mac_addr_asciiCD}, {mac_addr_hexCD}. Some DHCP services may require certain options be or not be sent or requested. See dhcp6c.conf(5) for the 1.2 meaning of each statement.',
	track: 'IPv6 Prefix ID: hexadecimal from 0 to the range the tracked delegation size allows. It selects the configurable network ID based on the dynamic IPv6 connection. The default value is 0.',
};

/** The form sections of the IPv6 panels, in pinned order (General Configuration lists `type6` itself). */
export function ipv6Sections() {
	return [
		{title: 'DHCP6 Client Configuration', icon: 'download', description: 'How the DHCPv6 client asks for an address and a delegated prefix.',
			help: panelHelp.dhcp6, disclosure: true, open: true, fields: dhcpFields},
		{title: 'Advanced DHCP6 Client Configuration', icon: 'settings', description: 'Statements of the advanced DHCPv6 client configuration.',
			help: panelHelp.advanced, disclosure: true, fields: advancedFields},
		{title: 'DHCP6 Authentication', icon: 'authentication', description: 'Delayed authentication of the advanced configuration.',
			disclosure: true, fields: authFields},
		{title: 'SLAAC IPv6 Configuration', icon: 'router-advert', description: 'Addresses from the router advertisements on this link.', fields: ['slaacusev4iface']},
		{title: '6RD Configuration', icon: 'tunnel', description: 'IPv6 rapid deployment over the IPv4 address of this interface.',
			fields: ['prefix-6rd', 'gateway-6rd', 'prefix-6rd-v4plen']},
		{title: 'Track IPv6 Interface', icon: 'link', description: 'A network from the prefix that another interface receives by DHCPv6.',
			help: panelHelp.track, fields: ['track6-interface', 'track6-prefix-id--hex']},
	];
}

export function ipv6Values(state) {
	return {...(state.ipv6Settings ?? {})};
}

export function row(form, name) {
	const control = form.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');
	// A member of a pinned group answers with the group's row, not its own check field.
	return control?.closest('[data-ipv6-group-row]') ?? control?.closest('[data-field]') ?? null;
}

// Merge the rows of a pinned group into the first one: one label, the controls side by side, each with its own accessible name.
export function group(form, label, names) {
	const rows = names.map(name => row(form, name)).filter(Boolean);
	if (rows.length < 2) return;
	const [first, ...rest] = rows;
	const controls = [];
	for (const item of rows) {
		const control = item.querySelector('input, select');
		const caption = item.querySelector('label')?.textContent ?? '';
		if (control.type === 'checkbox') {
			// An inline check (box, then its label) inside the group row; not a field row of its own, so the grid stays one row.
			const holder = el('div');
			holder.className = 'd-inline-flex align-items-center gap-3';
			const text = el('label', caption);
			text.htmlFor = control.id;
			holder.append(control, text);
			controls.push(holder);
		} else {
			control.setAttribute('aria-label', caption);
			control.placeholder ||= caption;
			controls.push(control);
		}
	}
	// Each member keeps its own error line (the shared client marks the control and fills `[data-error-for]`).
	const outputs = rows.flatMap(item => [...item.querySelectorAll(':scope > [data-error-for]')]);
	const text = el('label', label);
	text.htmlFor = controls[0].querySelector?.('input, select')?.id ?? controls[0].id;
	const box = actions();
	box.classList.add('align-items-center');
	box.append(...controls);
	box.dataset.ipv6Group = label;
	// A plain field row (label left, controls right), whatever the first member was.
	const merged = el('div');
	merged.dataset.field = '';
	merged.dataset.ipv6GroupRow = '';
	merged.className = rows.find(item => !item.querySelector('input[type="checkbox"]'))?.className ?? first.className;
	merged.append(text, box, ...outputs);
	first.replaceWith(merged);
	for (const item of rest) item.remove();
}

/**
 * Finish the IPv6 panels after settingsForm drew them: type select choices, the track interface picker, help and saved-only
 * notes, groups, visibility by type, and the client actions. Returns {afterSave} for the page's save handler.
 */
export function ipv6Panels(form, state, ctx, boxes, operations = {}) {
	const six = state.ipv6Settings ?? {type6: 'none'};
	const type6 = form.querySelector('[name="type6"]');
	// IPv6 Configuration Type: the pinned order. Static IPv6, 6rd and 6to4 keep their stored values ("kept"); static routing
	// of LAN and WAN has its own page.
	type6.replaceChildren(...Object.entries(typeLabels).map(([value, text]) => new Option(text, value)));
	if (six.type6 === 'keep') {
		type6.add(new Option((keptLabels[state.ipv6Mode] ?? 'Static IPv6') + ' (kept as it is)', 'keep'));
	}
	type6.value = six.type6;
	// The pinned option texts: the delegated prefix length for the stored sla-len, and the 802.1p priority names.
	const pdLabels = {none: 'None', 16: '48', 15: '49', 14: '50', 13: '51', 12: '52', 11: '53', 10: '54', 9: '55', 8: '56', 7: '57', 6: '58', 5: '59', 4: '60',
		3: '61', 2: '62', 1: '63', 0: '64'};
	const prioLabels = {'': 'None', bk: 'Background (BK, 0)', be: 'Best Effort (BE, 1)', ee: 'Excellent Effort (EE, 2)', ca: 'Critical Applications (CA, 3)',
		vi: 'Video (VI, 4)', vo: 'Voice (VO, 5)', ic: 'Internetwork Control (IC, 6)', nc: 'Network Control (NC, 7)'};
	for (const [name, labels] of [['dhcp6-ia-pd-len', pdLabels], ['dhcp6cvpt', prioLabels]]) {
		for (const option of form.querySelector('[name="' + name + '"]')?.options ?? []) option.textContent = labels[option.value] ?? option.value;
	}
	const typeRow = type6.closest('[data-field]');
	if (state.staticIpv6Owned) typeRow.append(hint(translated('Static IPv6 routing owns IPv6 on LAN and WAN; edit it on the Static IPv6 page.')));
	if (ctx.permissions?.ipv6 && (state.role === 'wan' || state.role === 'lan')) {
		const anchor = el('a', translated('Static IPv6 routing of LAN and WAN'));
		anchor.href = '/interfaces/ipv6';
		anchor.dataset.page = '';
		typeRow.append(anchor);
	}
	// Track interface: only the DHCPv6 interfaces another interface can track (the pinned build_ipv6interface_list).
	const trackInput = form.querySelector('[name="track6-interface"]');
	const options = {'': 'None'};
	for (const item of state.ipv6Trackable ?? []) options[item.role] = item.label;
	const trackSelect = choices({choices: Object.keys(options)}, six['track6-interface'] ?? '', options);
	trackSelect.name = 'track6-interface';
	trackSelect.id = trackInput.id;
	trackSelect.setAttribute('aria-describedby', trackInput.getAttribute('aria-describedby') ?? '');
	trackInput.replaceWith(trackSelect);
	const range = hint('');
	const updateRange = () => {
		const item = (state.ipv6Trackable ?? []).find(entry => entry.role === trackSelect.value);
		range.textContent = translated('Hexadecimal from 0 to ') + (item ? item.maxPrefixId.toString(16) : '0') + '.';
	};
	trackSelect.addEventListener('change', updateRange);
	updateRange();
	row(form, 'track6-prefix-id--hex')?.append(range);
	// Pinned groups first, so help and notes land on the merged rows.
	for (const [label, names] of groups) group(form, label, names);
	// The secret is write-only: the server never sends it.
	const secret = form.querySelector('[name="adv_dhcp6_key_info_statement_secret"]');
	if (secret && state.ipv6SecretStored) secret.placeholder = translated('Unchanged');
	for (const [name, text] of Object.entries(help)) row(form, name)?.append(hint(text));
	// Settings dhcpcd cannot express: saved, with the reason under the row.
	for (const [name, note] of Object.entries(state.dhcp6Notes ?? {})) {
		const target = row(form, name);
		if (target) {
			const line = hint(note);
			line.dataset.savedOnly = name;
			target.append(line);
		}
	}
	// The VLAN priority applies only to a VLAN interface, as on the pinned page.
	const isVlan = /^vlan[0-9]+$/.test(state.device ?? '');
	const vlanRow = row(form, 'dhcp6vlanenable');
	const panelOf = title => [...form.querySelectorAll('[data-form-panel]')].find(box => box.querySelector('[data-panel-title]')?.textContent === title) ?? boxes[title];
	const dhcpBox = panelOf('DHCP6 Client Configuration');
	const advancedBox = panelOf('Advanced DHCP6 Client Configuration');
	const authBox = panelOf('DHCP6 Authentication');
	const slaacBox = panelOf('SLAAC IPv6 Configuration');
	const rdBox = panelOf('6RD Configuration');
	const trackBox = panelOf('Track IPv6 Interface');
	// Pinned order: the IPv6 panels follow the IPv4 ones and Reserved Networks stays last (the form draws sections in field order).
	const reserved = panelOf('Reserved Networks');
	if (reserved) {
		reserved.before(...[dhcpBox, advancedBox, authBox, slaacBox, rdBox, trackBox].filter(Boolean));
		const panels = [...form.querySelectorAll(':scope > [data-form-panel]')];
		panels.at(-1)?.after(reserved);
	}
	// Renew / Release (Status > Interfaces in 1.2) for a saved DHCPv6 interface whose client the operator may control.
	const renew = operations.renewDhcp6Client;
	const release = operations.releaseDhcp6Client;
	if (dhcpBox && renew && release && six.type6 === 'dhcp6') {
		const act = (descriptor, done) => async () => {
			try {
				const receipt = await ctx.api.request(descriptor.path, {method: descriptor.method, command: descriptor === renew ? 'renewDhcp6Client' : 'releaseDhcp6Client',
					body: {role: state.role}, signal: ctx.signal});
				// The shell's message() fills the #feedback announcement and shows the toast.
				if (ctx.message) ctx.message(receipt.message ?? done); else notify(receipt.message ?? done);
			} catch (error) {
				notify(error.message ?? 'The DHCPv6 client could not do this now.', {kind: 'error'});
			}
		};
		// One row, right-aligned (button-row rule): Release, then Renew as the primary action.
		const row = actions();
		row.classList.add('justify-content-end');
		row.dataset.dhcp6Actions = '';
		row.append(button(translated('Release'), act(release, 'Released.')), button(translated('Renew'), act(renew, 'Renewed.')));
		dhcpBox.append(row);
	}
	const advanced = form.querySelector('[data-computed="adv_dhcp6_config_advanced"], [name="adv_dhcp6_config_advanced"]');
	const override = form.querySelector('[data-computed="adv_dhcp6_config_file_override"], [name="adv_dhcp6_config_file_override"]');
	const sync = () => {
		const value = type6.value;
		if (dhcpBox) dhcpBox.hidden = value !== 'dhcp6';
		// The pinned page shows the advanced statements only with "Advanced Configuration" on, and the path only with "Override".
		const showAdvanced = value === 'dhcp6' && advanced?.checked && !override?.checked;
		if (advancedBox) advancedBox.hidden = !showAdvanced;
		if (authBox) authBox.hidden = !showAdvanced;
		row(form, 'adv_dhcp6_config_file_override_path')?.toggleAttribute('hidden', !override?.checked);
		if (vlanRow) vlanRow.hidden = !isVlan;
		if (slaacBox) slaacBox.hidden = value !== 'slaac';
		if (rdBox) rdBox.hidden = value !== '6rd';
		if (trackBox) trackBox.hidden = value !== 'track6';
	};
	form.addEventListener('change', sync);
	sync();
	return {
		// After a save: apply the saved DHCPv6/SLAAC/track settings to the running client (the WAN apply of 1.2).
		async afterSave() {
			const apply = operations.applyDhcp6Client;
			const touched = ['dhcp6', 'slaac', '6rd', '6to4', 'track6'].includes(type6.value) || ['dhcp6', 'slaac', '6rd', '6to4', 'track6'].includes(six.type6);
			if (!apply || !touched) return '';
			try {
				const receipt = await ctx.api.request(apply.path, {method: apply.method, command: 'applyDhcp6Client', body: {}, signal: ctx.signal});
				return receipt.message ?? '';
			} catch (error) {
				return error.message ?? 'The DHCPv6 client could not apply the settings now.';
			}
		},
	};
}
