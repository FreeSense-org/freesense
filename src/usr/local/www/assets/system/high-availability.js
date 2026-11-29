/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > High Availability Sync. State synchronization (pfsync) and configuration synchronization to the other firewall: the
// address, user and password of the peer, how its certificate is trusted, and which sections are sent. Test connection and Sync now
// work on the saved settings; the last result and the certificate fingerprint the peer presented are shown in the status card.
import {registerForm} from '../shared/commands.js';
import {message} from '../shared/language.js';
import {settingsForm} from '../shared/settings-form.js';
import {icon} from '../shared/icons.js';
import {badge, button, card, el, errorOutput, fieldHelp, hint} from '../shared/ui.js';

const operation = 'saveHaSyncSettings';
const field = (root, name) => root.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');

function sections(values) {
	const sending = values.synchronizetoip !== '';
	return [
		{title: 'State Synchronization (pfsync)', fields: ['pfsyncenabled', 'pfsyncinterface', 'pfsyncpeerip', 'pfhostid'], disclosure: true, open: true,
			help: 'Copies the firewall state table to the other node so connections survive a failover.'},
		{title: 'Configuration Synchronization', fields: ['synchronizetoip', 'username', 'password', 'syncpeerpin', 'synctlsinsecure', 'adminsync'],
			disclosure: true, open: sending, help: 'Sends the selected configuration to the other node over HTTPS. Set this on the primary node only.'},
		{title: 'Synchronize Accounts', fields: ['synchronizeusers', 'synchronizeauthservers', 'synchronizecerts'], disclosure: true, open: sending,
			help: 'Users, authentication servers and certificates that the other node receives.'},
		{title: 'Synchronize Firewall and Network', fields: ['synchronizerules', 'synchronizealiases', 'synchronizenat', 'synchronizestaticroutes',
			'synchronizevirtualip', 'synchronizedhcpd', 'synchronizednsforwarder'], disclosure: true, open: sending,
			help: 'Rules, aliases, NAT, routes, virtual IPs, DHCP server and DNS settings that the other node receives.'},
	];
}

// One-line helpers stay visible; longer text moves into a popover next to the field.
function annotate(form, state) {
	const help = {
		pfsyncenabled: 'pfsync sends state insertions, updates and deletions between firewalls with IP protocol 240, by multicast on the chosen interface. Turn it on for every member of the failover group. Saving also sets up the pfsync interface.',
		pfsyncinterface: 'Use a dedicated interface, not LAN. Each node needs an IP address on it.',
		pfsyncpeerip: 'Send state updates to this address instead of directed multicast. Leave empty for multicast.',
		pfhostid: 'A non-zero hexadecimal ID (up to 8 digits) that tells the nodes apart in state data. Empty lets pf pick one at boot. Every node needs its own. Saved here; pf takes it from the ruleset, not from this page.',
		synchronizetoip: 'The IP address of the other firewall. Leave it empty on a node that only receives. A node that sends refuses to receive, so two nodes never overwrite each other.',
		username: 'A user on the other firewall with the privilege "System - HA node sync". Not the administrator account.',
		password: state.passwordSet ? 'A password is saved. Leave this empty to keep it.' : 'The password of that user. It is stored in the configuration and never shown again.',
		syncpeerpin: 'SHA-256 fingerprint of the other firewall\'s web certificate. When set, exactly that certificate is trusted, also a self-signed one. Run Test connection to see it.',
		synctlsinsecure: 'Turns certificate checking off. Unsafe: use a fingerprint or import the issuing authority instead.',
		adminsync: 'Also send the admin account. By default each node keeps its own admin and password.',
	};
	for (const [name, text] of Object.entries(help)) {
		const row = field(form, name)?.closest('[data-field]');
		if (row) fieldHelp(row, message(text), row.querySelector('label')?.textContent ?? '');
	}
}

function line(label, text) {
	const row = el('p');
	row.append(el('strong', message(label) + ': '), document.createTextNode(text));
	return row;
}

function when(seconds) {
	return new Date(seconds * 1000).toLocaleString();
}

function outcome(record) {
	if (!record) return message('Not run yet.');
	return when(record.at) + ' - ' + message(record.message);
}

function trustLabel(trust) {
	return {fingerprint: 'Pinned certificate', authority: 'Certificate authority', none: 'Not verified'}[trust] ?? '';
}

// One action of the status card: its own small form, so the global form error handling and toasts apply.
function action(label, command, registry, state, api, signal, done, confirmation) {
	const descriptor = registry.operations[command];
	if (!descriptor) return null;
	const form = el('form');
	form.dataset.haAction = '';
	const revision = el('input');
	revision.type = 'hidden'; revision.name = 'revision'; revision.value = state.revision;
	const submit = el('button', message(label));
	submit.type = 'submit';
	form.append(revision, submit, errorOutput());
	registerForm(form, {descriptor, signal, confirmation: () => confirmation ? message(confirmation) : '',
		async execute(body) {
			const receipt = await api.request(descriptor.path, {method: descriptor.method, command, body, signal});
			if (!signal.aborted) await done(receipt);
		}});
	return form;
}

function statusCard(state, registry, api, signal, ctx) {
	const status = state.status;
	const last = status.sync;
	const panel = card(message('Status'), {icon: icon('status'), status: last ? (last.ok ? 'pass' : 'block') : undefined});
	panel.dataset.haStatus = '';
	if (!state.sending) {
		panel.append(hint(message('Configuration synchronization is off on this node. Enter the address of the other firewall below to send it the configuration.')));
		return panel;
	}
	panel.append(line('Last synchronization', outcome(last)));
	panel.append(line('Last connection test', outcome(status.test)));
	if (status.lastSuccess) panel.append(line('Last successful synchronization', when(status.lastSuccess)));
	if (last?.sections?.length) panel.append(line('Sections sent', last.sections.length + ', ' + Math.round(last.bytes / 1024) + ' KiB'));
	const seen = last?.trust ?? status.test?.trust;
	if (seen) {
		const row = el('p');
		row.append(el('strong', message('Certificate check') + ': '), badge(message(trustLabel(seen)), seen === 'none' ? 'warn' : 'pass'));
		panel.append(row);
	}
	if (status.fingerprint) {
		const row = line('Certificate fingerprint of the other firewall', status.fingerprint);
		row.dataset.haFingerprint = '';
		panel.append(row);
	}
	const bar = el('div');
	bar.dataset.formActions = '';
	const refresh = receipt => ctx.reload(receipt?.message);
	for (const item of [action('Test connection', 'testHaSyncConnection', registry, state, api, signal, refresh),
		action('Sync now', 'runHaSync', registry, state, api, signal, refresh, 'Send the selected configuration to the other firewall now? It replaces those sections there.')]) {
		if (item) bar.append(item);
	}
	bar.className = 'd-flex flex-wrap gap-3';
	panel.append(bar, hint(message('Both actions use the saved settings.')));
	return panel;
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request('/api/v1/system/high-availability', {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const descriptor = registry.operations[operation];
	if (!descriptor) {
		target.append(el('h2', message('High Availability Sync')), hint(message('Your key does not allow changing the high availability settings.')));
		return;
	}
	const devices = Object.fromEntries(state.interfaces.map(item => [item.role, item.role.toUpperCase() + ' (' + item.device + ')']));
	const shown = {...descriptor, choiceLabels: {...descriptor.choiceLabels, pfsyncinterface: {'': message('None'), ...devices}}};
	// The password is never sent back: the field starts empty and an empty value keeps the saved one.
	const {passwordSet, ...values} = state;
	target.append(statusCard(state, registry, api, signal, ctx));
	settingsForm(target, {operation, descriptor: shown, values: {...values, password: ''}, title: message('Settings'), submit: 'Save', api, signal, sections: sections(values),
		saved: receipt => ctx.reload(receipt.message), alwaysSubmit: Object.keys(descriptor.fields), accordion: 'system-high-availability'});
	const form = target.querySelector('form:not([data-ha-action])');
	annotate(form, state);
	if (state.unavailableSections > 0) {
		form.append(
			hint(
			message(
			'Switches for features this release does not have (schedules, IPsec, OpenVPN, DHCP and DHCPv6 relay, DHCPv6 server, Wake-on-LAN, traffic shaper, captive portal) are kept in the configuration and have no effect.')));
	}
	form.append(button(message('Reset'), () => ctx.reload()));
}
