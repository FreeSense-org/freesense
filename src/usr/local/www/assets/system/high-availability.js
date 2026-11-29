/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > High Availability Sync. State synchronization (pfsync) and configuration synchronization to the other firewall: the
// address, user and password of the peer, how its certificate is trusted, and which sections are sent. Test connection and Sync now
// work on the saved settings; the status card shows the last result, what is not in effect on the other node and the certificate
// fingerprint it presented. A node that receives shows what it last received and what is not in effect there.
import {registerForm} from '../shared/commands.js';
import {message} from '../shared/language.js';
import {settingsForm} from '../shared/settings-form.js';
import {icon} from '../shared/icons.js';
import {badge, banner, button, card, el, errorOutput, fieldHelp, hint} from '../shared/ui.js';

const operation = 'saveHaSyncSettings';
const field = (root, name) => root.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');

function sections(values) {
	const sending = values.synchronizetoip !== '';
	return [
		{title: 'State Synchronization (pfsync)', fields: ['pfsyncenabled', 'pfsyncinterface', 'pfsyncpeerip', 'pfhostid'], disclosure: true, open: true,
			help: 'Copies the firewall state table to the other node so connections survive a failover.'},
		{title: 'Configuration Synchronization', fields: ['synchronizetoip', 'username', 'password', 'syncpeerpin', 'synctlsinsecure', 'adminsync'],
			disclosure: true, open: sending, help: 'Sends changes to the other node over HTTPS within a minute. Set this on the primary node only.'},
		{title: 'Synchronize Accounts', fields: ['synchronizeusers', 'synchronizeauthservers', 'synchronizecerts'], disclosure: true, open: false,
			help: 'Users, authentication servers and certificates that the other node receives.'},
		{title: 'Synchronize Firewall and Network', fields: ['synchronizerules', 'synchronizeschedules', 'synchronizealiases', 'synchronizenat',
			'synchronizetrafficshaper', 'synchronizetrafficshaperlimiter', 'synchronizestaticroutes', 'synchronizevirtualip'], disclosure: true, open: false,
			help: 'Only what this firewall has applied is sent; the other node activates it.'},
		{title: 'Synchronize VPN', fields: ['synchronizeipsec', 'synchronizeopenvpn'], disclosure: true, open: false,
			help: 'VPN settings that the other node receives and applies.'},
		{title: 'Synchronize Services', fields: ['synchronizedhcpd', 'synchronizedhcrelay', 'synchronizekea6', 'synchronizedhcrelay6', 'synchronizewol',
			'synchronizednsforwarder', 'synchronizecaptiveportal'], disclosure: true, open: false, help: 'Service settings that the other node receives and applies.'},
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
		adminsync: 'Also send the admin account. By default each node keeps its own admin and password. A changed password of the synchronization user also updates the password saved here.',
		synchronizerules: 'Rules, rule separators, interface groups and schedules. Entries marked No XMLRPC Sync stay on their own firewall.',
		synchronizenat: 'Port forwards, outbound, 1:1 and NPt. Entries marked No XMLRPC Sync stay on their own firewall.',
		synchronizedhcpd: 'DHCP server and Kea settings. The Kea high availability settings stay on each firewall.',
		synchronizekea6: 'DHCPv6 server and router advertisement settings. The Kea high availability settings stay on each firewall.',
		synchronizednsforwarder: 'DNS Resolver and DNS Forwarder, with the certificate the resolver uses.',
		synchronizecaptiveportal: 'Zones, settings and voucher rolls. Connected users and voucher use stay on each firewall.',
		synchronizeopenvpn: 'OpenVPN servers, clients and overrides. Certificates are sent too.',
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

// What is not in effect: sections with the same outcome share one line. Applied sections are not listed.
function problems(results, labels) {
	const groups = new Map();
	for (const [name, result] of Object.entries(results ?? {})) {
		if (result.state === 'applied') continue;
		const key = result.state + '\n' + result.message;
		if (!groups.has(key)) groups.set(key, {...result, names: []});
		groups.get(key).names.push(message(labels[name] ?? name));
	}
	if (!groups.size) return null;
	const list = el('ul');
	list.dataset.haResults = '';
	for (const group of groups.values()) {
		const item = el('li');
		const [label, tone] = {failed: ['Failed', 'block'], held: ['Held back', 'warn'], saved: ['Saved only', 'neutral']}[group.state] ?? ['Saved only', 'neutral'];
		item.append(badge(message(label), tone), document.createTextNode(' '), el('strong', group.names.join(', ') + ': '), document.createTextNode(message(group.message)));
		list.append(item);
	}
	return list;
}

function receivedCard(state, labels) {
	const received = state.received;
	if (!received?.at) return null;
	const failed = Object.values(received.results).some(result => result.state === 'failed');
	const panel = card(message('Received configuration'), {icon: icon('sync'), status: failed ? 'block' : 'pass'});
	panel.dataset.haReceived = '';
	panel.append(line('Last received', when(received.at)));
	if (received.verify) panel.append(banner(message('A new firewall policy is active and waits for the sending firewall to confirm it. Without that it is rolled back.'), undefined, 'warn'));
	panel.append(problems(received.results, labels) ?? hint(message('Everything received is in effect.')));
	return panel;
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

function statusCard(state, registry, api, signal, ctx, labels) {
	const status = state.status;
	const last = status.sync;
	const panel = card(message('Status'), {icon: icon('status'), status: last ? (last.ok ? 'pass' : 'block') : undefined});
	panel.dataset.haStatus = '';
	if (!state.sending) {
		panel.append(hint(message('Configuration synchronization is off on this node. Enter the address of the other firewall below to send it the configuration.')));
		return panel;
	}
	panel.append(line('Last synchronization', outcome(last)));
	const open = problems(last?.results, labels);
	if (open) panel.append(open);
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
		// 64 characters without a space: let it wrap inside the card.
		row.className = 'text-break';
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
	const labels = Object.fromEntries(state.sections.map(item => [item.name, item.label]));
	target.append(statusCard(state, registry, api, signal, ctx, labels));
	const received = receivedCard(state, labels);
	if (received) target.append(received);
	settingsForm(target, {operation, descriptor: shown, values: {...values, password: ''}, title: message('Settings'), submit: 'Save', api, signal, sections: sections(values),
		saved: receipt => ctx.reload(receipt.message), alwaysSubmit: Object.keys(descriptor.fields), accordion: 'system-high-availability'});
	const form = target.querySelector('form:not([data-ha-action])');
	annotate(form, state);
	form.append(button(message('Reset'), () => ctx.reload()));
}
