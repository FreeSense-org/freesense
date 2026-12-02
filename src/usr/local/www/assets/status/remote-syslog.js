/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {serviceToggle, settingsForm} from '../shared/settings-form.js';
import {el, labeled} from '../shared/ui.js';
import {message as translated} from '../shared/language.js';

const names = {
	all:'Everything', system:'System events', filter:'Firewall events', resolver:'DNS resolver',
	dhcp:'DHCP events', ppp:'PPP events', auth:'Authentication', portalauth:'Captive Portal',
	vpn:'VPN events', dpinger:'Gateway monitoring', hostapd:'Wireless events', routing:'Routing',
	ntpd:'Time service',
};

function logCategories(values, spec) {
	const group = el('fieldset');
	group.append(el('legend', spec.label));
	const controls = new Map();
	for (const category of spec.items.choices) {
		const control = el('input');
		control.type = 'checkbox';
		control.checked = values.includes(category);
		labeled(group, names[category], control, {pick: true});
		controls.set(category, control);
	}
	const all = controls.get('all');
	const update = () => {
		for (const [category, control] of controls) {
			if (category !== 'all') control.disabled = all.checked;
		}
	};
	all.addEventListener('change', update);
	update();
	return {group, read: () => all.checked ? ['all'] :
		[...controls].filter(([category, control]) => category !== 'all' && control.checked).map(([category]) => category)};
}

export async function remoteSyslogPage(content, api, signal, saved) {
	const path = '/api/v1/logs/settings/remote';
	const operation = 'saveRemoteSyslog';
	const [{values, sources}, {operations}] = await Promise.all([
		api.request(path, {signal}), api.request('/api/v1/forms', {signal}),
	]);
	if (signal.aborted) return;
	const display = el('a', translated('Log display settings'));
	display.href = '/status/logs/settings';
	display.dataset.page = '';
	content.append(display);
	const command = operations[operation];
	if (!command) {
		content.append(el('p', translated('Remote logging is ') + (values.enable ? 'enabled.' : 'disabled.')));
		content.append(el('p', translated('Source address: ') + (sources[values.sourceip] ?? values.sourceip)),
			el('p', translated('Preferred IP protocol: ') + (values.ipproto === 'ipv6' ? 'IPv6' : 'IPv4')),
			el('p', translated('Remote syslog contents: ') + (values.contents.map(category => names[category]).join(', ') || 'None')));
		const list = el('ul');
		for (const target of values.servers) list.append(el('li', target));
		if (list.hasChildNodes()) content.append(list);
		await activationPanel(content, api, signal, null, values.revision, saved);
		return;
	}
	const labels = {...sources};
	if (values.sourceip && !Object.hasOwn(labels, values.sourceip)) labels[values.sourceip] = values.sourceip + ' (unavailable)';
	const descriptor = {...command, fields:{
		...command.fields, sourceip:{...command.fields.sourceip, type:'enum', choices:Object.keys(labels)},
	}, choiceLabels:{sourceip:labels, ipproto:{ipv4:'IPv4', ipv6:'IPv6'}}};
	content.append(el('p', translated('Use a hostname or IP address, with an optional port. Put IPv6 addresses in brackets when adding a port.')));
	const settings = settingsForm(content, {operation, descriptor, values, title:'Remote logging', submit:'Save settings',
		api, signal, saved, alwaysSubmit:['sourceip'], fieldEditors:{byName:{contents:logCategories}}});
	serviceToggle(signal, {...settings, name: 'Remote logging', enabled: values.enable === true, staged: true});
	await activationPanel(content, api, signal, operations.activateRemoteSyslog, values.revision, saved);
}

async function activationPanel(content, api, signal, command, revision, refresh) {
	const panel = el('section');
	panel.append(el('h2', translated('Active forwarding')));
	content.append(panel);
	let status;
	try {
		status = await api.request('/api/v1/logs/settings/remote/activation', {signal});
	} catch (error) {
		if (!signal.aborted) panel.append(el('p', error.message));
		return;
	}
	if (signal.aborted) return;
	const labels = {active:'Active', disabled:'Disabled', drift:'Runtime configuration changed', pending:'Activation pending'};
	panel.append(el('p', labels[status.state] ?? 'Status unavailable'));
	if (status.pending) panel.append(el('p', translated('The saved draft differs from the active forwarding settings.')));
	if (!command) return;
	for (const [action, enabled, label, target, confirmation] of [
		['apply', status.pending || status.state === 'drift', 'Apply saved settings', revision, 'Apply the saved remote logging settings?'],
		['rollback', status.canRollback, 'Restore previous forwarding', status.active, 'Restore the previous remote logging settings?'],
	]) {
		if (!enabled || typeof target !== 'string') continue;
		const descriptor = {...command, confirmation};
		settingsForm(panel, {operation:'activateRemoteSyslog', descriptor, values:{action,revision:target}, api, signal,
			title:label, submit:label, fieldEditors:{byName:{
				action: () => ({group:el('span'),read:() => action}),
			}}, saved:() => refresh(action === 'apply' ? 'Remote logging settings applied.' : 'Previous remote logging settings restored.')});
	}
}
