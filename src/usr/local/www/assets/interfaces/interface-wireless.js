/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// The wireless panels of the per-interface page for an interface on a wireless clone: Common Wireless Configuration, Regulatory
// Settings, Network-Specific Wireless Configuration, WPA and the 802.1x RADIUS options, shown for the mode and the key management
// they apply to. Its own form and Save: a saved change is put on the radio at once (a changed mode rebuilds the clone).
import {settingsForm} from '../shared/settings-form.js';
import {el, hint, labeled, showWhen} from '../shared/ui.js';
import {message} from '../shared/language.js';

const labels = {
	standard: {auto: 'Auto', '11a': '802.11a', '11b': '802.11b', '11g': '802.11g', '11ng': '802.11ng', '11na': '802.11na'},
	mode: {bss: 'Infrastructure (BSS)', adhoc: 'Ad-hoc (IBSS)', hostap: 'Access Point'},
	protmode: {off: 'Off', cts: 'CTS to self', rtscts: 'RTS and CTS'},
	diversity: {'': 'Default', 0: 'Off', 1: 'On'},
	txantenna: {'': 'Default', 0: 'Auto', 1: '#1', 2: '#2'},
	rxantenna: {'': 'Default', 0: 'Auto', 1: '#1', 2: '#2'},
	reglocation: {'': 'Default', indoor: 'Indoor', outdoor: 'Outdoor', anywhere: 'Anywhere'},
	puremode: {any: 'Any', '11g': '802.11g', '11n': '802.11n'},
	wpa_mode: {1: 'WPA', 2: 'WPA2', 3: 'Both'},
	wpa_key_mgmt: {'WPA-PSK': 'Pre-Shared Key', 'WPA-EAP': 'Extensible Authentication Protocol', 'WPA-PSK WPA-EAP': 'Both'},
	wpa_pairwise: {'CCMP TKIP': 'Both', CCMP: 'AES (recommended)', TKIP: 'TKIP'},
	wpa_eap_client_mode: {PEAP: 'PEAP', TLS: 'TLS', TTLS: 'TTLS'},
	wpa_eap_inner_auth: {MSCHAPV2: 'MSCHAPv2', MD5: 'MD5', PAP: 'PAP'},
};
const sections = [
	{title: 'Common Wireless Configuration', icon: 'wireless', description: 'Settings that apply to every wireless network on this radio.',
		fields: ['persistcommonwireless', 'standard', 'channel', 'channel_width', 'protmode', 'distance', 'diversity', 'txantenna', 'rxantenna']},
	{title: 'Regulatory Settings', icon: 'settings', description: 'Country and domain decide the channels and power the radio may use. Changing them restarts the radio.',
		disclosure: true, fields: ['regdomain', 'regcountry', 'reglocation']},
	{title: 'Network-Specific Wireless Configuration', icon: 'wireless', description: 'The wireless network of this interface.',
		fields: ['mode', 'ssid', 'puremode', 'apbridge_enable', 'wme_enable', 'hidessid_enable']},
	{title: 'WPA', icon: 'authentication', description: 'Encryption of the wireless network.',
		fields: ['wpa_enable', 'passphrase', 'wpa_mode', 'wpa_key_mgmt', 'wpa_pairwise', 'wpa_group_rekey', 'wpa_gmk_rekey', 'wpa_strict_rekey', 'rsn_preauth', 'ieee8021x']},
	{title: 'EAP Client', icon: 'authentication', description: 'How this interface logs in to a WPA-Enterprise network.',
		fields: ['wpa_eap_client_mode', 'wpa_eap_inner_auth', 'wpa_eap_inner_id', 'wpa_eap_inner_password', 'wpa_eap_cert', 'wpa_eap_ca']},
	{title: '802.1x RADIUS Options', icon: 'authentication', description: 'The authentication servers of an access point with 802.1X.',
		fields: ['auth_server_addr', 'auth_server_port', 'auth_server_shared_secret', 'auth_server_addr2', 'auth_server_port2', 'auth_server_shared_secret2']},
];
const help = {
	channel_width: 'HT channel width for 802.11n standards. Only the widths the radio supports on the chosen channel are listed.',
	protmode: 'Protection for 802.11g networks that also have 802.11b stations.',
	distance: 'Distance in meters between the access point and its farthest client; adjusts the acknowledgement timeouts. Empty keeps the driver default.',
	passphrase: 'Between 8 and 63 characters. Leave empty to keep the saved key.',
	wpa_eap_inner_password: 'Leave empty to keep the saved passphrase.',
	auth_server_shared_secret: 'Leave empty to keep the saved secret.',
	auth_server_shared_secret2: 'Leave empty to keep the saved secret.',
	wpa_group_rekey: 'Seconds between group key rotations (1 to 9999).',
	wpa_gmk_rekey: 'Seconds between master key regenerations; larger than the rotation (1 to 9999).',
	wme_enable: '802.11n standards require WME.',
	ssid: 'At most 32 bytes. An access point needs one.',
};

function select(choices, name) {
	return (value, spec) => {
		const holder = el('div');
		const control = el('select');
		control.dataset.computed = name;
		for (const [key, text] of choices) control.add(new Option(text, key));
		if (value && !choices.some(([key]) => key === value)) control.add(new Option(value + ' (' + message('unavailable') + ')', value));
		control.value = value ?? choices[0]?.[0] ?? '';
		labeled(holder, spec.label, control);
		return {group: holder.firstElementChild, read: () => control.value};
	};
}

function editors(wireless) {
	const radio = wireless.capabilities;
	const channels = Object.entries(radio.channels ?? {}).sort((a, b) => Number(a[0]) - Number(b[0]));
	const widths = radio.widthChoices ?? [];
	const regulatory = wireless.regulatory;
	const list = records => records.map(([id, text]) => [id, text]);
	return {
		channel: select([['0', message('Auto')], ...channels.map(([channel, mhz]) => [channel, channel + ' (' + mhz + ' MHz)'])], 'channel'),
		channel_width: select([['0', message('Default')], ...widths.map(width => [width, width.toUpperCase()])], 'channel_width'),
		regdomain: select([['', message('Default')], ...Object.entries(regulatory?.domains ?? {})], 'regdomain'),
		regcountry: select([['', message('Default')], ...Object.entries(regulatory?.countries ?? {}).map(([code, name]) => [code, name + ' (' + code + ')'])], 'regcountry'),
		wpa_eap_ca: select([['', message('None')], ...list(wireless.authorities)], 'wpa_eap_ca'),
		wpa_eap_cert: select([['', message('None')], ...list(wireless.certificates)], 'wpa_eap_cert'),
	};
}

/** Append the wireless form of one interface to the page; `state` is the interface page data, `ctx` its context. */
export function wirelessPanels(target, state, ctx, operations) {
	const wireless = state.wireless;
	const descriptor = operations.saveWireless;
	if (!wireless || !descriptor) return;
	const radio = wireless.capabilities;
	const values = {...wireless.values, revision: wireless.revision, role: state.role, passphrase: '', wpa_eap_inner_password: '',
		auth_server_shared_secret: '', auth_server_shared_secret2: ''};
	const fields = Object.fromEntries(Object.entries(descriptor.fields).map(([name, spec]) => [name, {...spec, ...(help[name] ? {help: help[name]} : {})}]));
	const section = el('section');
	section.dataset.wirelessPanels = '';
	target.append(section);
	settingsForm(section, {operation: 'saveWireless', descriptor: {...descriptor, fields, choiceLabels: labels}, values, title: 'Wireless Configuration',
		submit: 'Save', api: ctx.api, signal: ctx.signal, alwaysSubmit: Object.keys(fields), fieldEditors: {byName: editors(wireless)},
		sections: sections.map(item => ({...item, open: item.disclosure ? false : undefined})),
		saved: receipt => ctx.reload([message('Saved.'), receipt.native === 'pending' && receipt.message ? message('Not applied yet.') + ' ' + receipt.message : ''].filter(Boolean).join(' '))});
	const form = section.querySelector('form');
	const input = name => form.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');
	for (const name of ['role', 'revision']) {
		const control = input(name);
		if (control && name === 'role') {
			control.type = 'hidden';
			control.closest('[data-field]').hidden = true;
		}
	}
	const note = (name, text) => input(name)?.closest('[data-field]')?.append(hint(text));
	if (!radio.present) note('standard', 'The radio is not present now: channels and widths are listed from what is saved.');
	for (const [name, saved, text] of [['passphrase', wireless.values.passphraseStored, 'A key is saved.'],
		['wpa_eap_inner_password', wireless.values.eapPasswordStored, 'A passphrase is saved.'],
		['auth_server_shared_secret', wireless.values.radiusSecretStored, 'A secret is saved.'],
		['auth_server_shared_secret2', wireless.values.radiusSecret2Stored, 'A secret is saved.']]) {
		if (saved) note(name, text);
	}
	// What the driver does not offer is not shown (known only while the radio is present).
	if (radio.present) {
		for (const name of ['diversity', 'txantenna', 'rxantenna']) if (!radio.antennas?.[name]) input(name)?.closest('[data-field]')?.setAttribute('hidden', '');
		if (!radio.distance) input('distance')?.closest('[data-field]')?.setAttribute('hidden', '');
	}
	// The 1.2 page shows each panel only where it applies.
	showWhen(form, ['channel_width'], v => String(v.standard).includes('11n'));
	showWhen(form, ['protmode'], v => ['auto', '11g', '11ng'].includes(v.standard));
	showWhen(form, ['puremode', 'apbridge_enable', 'hidessid_enable'], v => v.mode === 'hostap');
	showWhen(form, ['passphrase', 'wpa_mode', 'wpa_key_mgmt', 'wpa_pairwise', 'wpa_group_rekey', 'wpa_gmk_rekey', 'wpa_strict_rekey', 'rsn_preauth', 'ieee8021x'],
		v => v.wpa_enable === true);
	showWhen(form, ['wpa_group_rekey', 'wpa_gmk_rekey', 'wpa_strict_rekey', 'rsn_preauth', 'ieee8021x'], v => v.wpa_enable === true && v.mode === 'hostap');
	showWhen(form, ['passphrase'], v => v.wpa_enable === true && String(v.wpa_key_mgmt).includes('WPA-PSK'));
	showWhen(form, ['wpa_eap_client_mode', 'wpa_eap_inner_auth', 'wpa_eap_inner_id', 'wpa_eap_inner_password', 'wpa_eap_cert', 'wpa_eap_ca'],
		v => v.wpa_enable === true && v.mode === 'bss' && String(v.wpa_key_mgmt).includes('WPA-EAP'));
	showWhen(form, ['wpa_eap_inner_auth', 'wpa_eap_inner_id', 'wpa_eap_inner_password'], v => v.wpa_enable === true && v.mode === 'bss'
		&& String(v.wpa_key_mgmt).includes('WPA-EAP') && v.wpa_eap_client_mode !== 'TLS');
	showWhen(form, ['wpa_eap_cert'], v => v.wpa_enable === true && v.mode === 'bss' && String(v.wpa_key_mgmt).includes('WPA-EAP') && v.wpa_eap_client_mode !== 'PEAP');
	showWhen(form, ['auth_server_addr', 'auth_server_port', 'auth_server_shared_secret', 'auth_server_addr2', 'auth_server_port2', 'auth_server_shared_secret2'],
		v => v.wpa_enable === true && v.mode === 'hostap' && v.ieee8021x === true);
}
