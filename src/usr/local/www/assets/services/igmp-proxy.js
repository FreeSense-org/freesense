/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > IGMP Proxy (pinned services_igmpproxy.php and services_igmpproxy_edit.php): the general options, the upstream and
// downstream interfaces with search, add/edit in a dialog and delete. Changes are staged until Apply Changes.
import {registerForm} from '../shared/commands.js';
import {editorDialog, rowCommand, serviceToggle, settingsForm, withHelp} from '../shared/settings-form.js';
import {message} from '../shared/language.js';
import {recordList} from '../shared/record-list.js';
import {badge, banner, el, errorOutput, hint, iconButton} from '../shared/ui.js';

const endpoint = '/api/v1/services/igmp-proxy';
const types = {upstream: 'Upstream Interface', downstream: 'Downstream Interface'};

const guidance = 'Add one upstream interface with its allowed networks and one or more downstream interfaces. The multicast streams also need firewall rules.';

const help = {
	enable: 'Start the IGMP proxy service to forward multicast traffic between networks.',
	igmpxverbose: 'Informational messages need a suitable log level under Status > System Logs > Settings.',
	descr: 'For administrative reference (not parsed).',
	type: 'The upstream interface faces the multicast sources; downstream interfaces have the clients.',
	threshold: 'Packets with a lower TTL are ignored. Optional, default 1.',
	networks: 'IPv4 network/CIDR the interface accepts, for example 10.0.0.0/8.',
};

function applyForm(descriptor, api, signal, done) {
	const form = el('form');
	const submit = el('button', message('Apply Changes'));
	submit.type = 'submit';
	form.append(submit, errorOutput());
	registerForm(form, {descriptor, signal, computed: {}, async execute(body) {
		const receipt = await api.request(descriptor.path, {method: descriptor.method, command: 'applyIgmpProxy', body, signal});
		if (!signal.aborted) await done(receipt.message);
	}});
	return form;
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request(endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const ops = registry.operations ?? {};
	const done = text => ctx.reload(message(text));
	if (!state.installed) target.append(banner(message('The IGMP proxy (igmpproxy) is not installed on this system.'), undefined, 'warn'));
	else if (state.enable && !state.pending && !state.running) target.append(banner(message('The IGMP proxy is not running.'), undefined, 'warn'));
	if (state.pending) {
		target.append(banner(message('The IGMP proxy settings have been changed. Apply the changes for them to take effect.'),
			ops.applyIgmpProxy ? applyForm(ops.applyIgmpProxy, api, signal, done) : undefined, 'warn'));
	}
	let settings = null;
	if (ops.saveIgmpProxySettings) {
		settings = settingsForm(target, {operation: 'saveIgmpProxySettings', descriptor: withHelp(ops.saveIgmpProxySettings, help), values: state,
			title: message('IGMP Proxy'), submit: message('Save'), api, signal, saved: receipt => done(receipt.message),
			saveWhenChanged: true, accordion: 'services-igmp-proxy',
			sections: [{title: message('General IGMP Options'), icon: 'settings', fields: ['enable', 'igmpxverbose'], disclosure: true, open: true}]});
	} else {
		target.append(hint(message('Your account may view but not change these settings.')));
	}

	// The header action saves what Save would, with Enable flipped; it stays staged until Apply Changes. The server refuses to
	// enable without an upstream and a downstream entry.
	if (settings) serviceToggle(signal, {...settings, name: message('IGMP Proxy'), short: message('IGMP'), enabled: state.enable,
		installed: state.installed, running: state.running, pending: state.pending, staged: true});

	const open = entry => {
		const descriptor = ops.saveIgmpProxyEntry;
		const values = entry ? {...entry, revision: state.revision} : {revision: state.revision, index: -1, ifname: '', descr: '', type: 'downstream', threshold: '', networks: []};
		if (!entry) values.ifname = descriptor.fields.ifname.choices[0] ?? '';
		editorDialog({host: target, signal}, body => {
			settingsForm(body, {operation: 'saveIgmpProxyEntry', descriptor: withHelp(descriptor, help), values, title: message(entry ? 'Edit IGMP entry' : 'Add IGMP entry'),
				submit: message('Save'), api, signal, saved: receipt => done(receipt.message)});
			const index = body.querySelector('[name="index"], [data-computed="index"]');
			if (index) index.closest('[data-field]').hidden = true;
		});
	};

	recordList(target, {
		rows: state.entries, signal, title: message('Upstream and downstream interfaces'),
		panel: {key: 'services-igmp-proxy', icon: 'network', placeholder: message('Search IGMP entries…'),
			note: message('Add one upstream interface and one or more downstream interfaces.')},
		search: message('Search IGMP entries'), noun: message('IGMP entry'), nouns: message('IGMP entries'),
		empty: message('No IGMP entries yet.'), noMatch: message('No matching IGMP entries.'),
		emptyDetail: message(guidance), footnote: message(guidance),
		create: ops.saveIgmpProxyEntry ? {label: message('Add IGMP entry'), open: () => open(null)} : undefined,
		text: entry => [entry.interface, entry.type, entry.descr, ...entry.networks].join('\n'),
		columns: [
			{title: message('Name'), cell: entry => entry.interface, sort: true},
			{title: message('Type'), cell: entry => badge(message(types[entry.type] ?? entry.type), entry.type === 'upstream' ? 'info' : 'neutral')},
			{title: message('Values'), cell: entry => entry.networks.slice(0, 10).join(', ') + (entry.networks.length > 10 ? ', …' : '') || '–'},
			{title: message('Description'), cell: entry => entry.descr || '–'},
		],
		actions: ops.saveIgmpProxyEntry || ops.deleteIgmpProxyEntry ? entry => [
			...(ops.saveIgmpProxyEntry ? [iconButton('edit', message('Edit IGMP entry') + ' ' + entry.interface, () => open(entry))] : []),
			...(ops.deleteIgmpProxyEntry ? [rowCommand({icon: 'delete', label: message('Delete IGMP entry') + ' ' + entry.interface, danger: true,
				command: 'deleteIgmpProxyEntry', descriptor: ops.deleteIgmpProxyEntry, values: {revision: state.revision, index: entry.index},
				confirmation: message('Delete this IGMP entry?'), api, signal, done: receipt => done(receipt.message)})] : []),
		] : undefined,
	});
}
