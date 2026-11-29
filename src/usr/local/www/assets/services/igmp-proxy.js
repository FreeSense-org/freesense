/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > IGMP Proxy (pinned services_igmpproxy.php and services_igmpproxy_edit.php): the general options, the upstream and
// downstream interfaces with search, add/edit in a dialog and delete. Changes are staged until Apply Changes.
import {registerForm} from '../shared/commands.js';
import {editorDialog, rowCommand, settingsForm, withHelp} from '../shared/settings-form.js';
import {message} from '../shared/language.js';
import {table} from '../shared/page-parts.js';
import {badge, banner, button, card, countLabel, el, emptyState, errorOutput, hint, iconButton, rowActions, toolbar, toolbarFill} from '../shared/ui.js';

const endpoint = '/api/v1/services/igmp-proxy';
const types = {upstream: 'Upstream Interface', downstream: 'Downstream Interface'};

const help = {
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
	if (ops.saveIgmpProxySettings) {
		settingsForm(target, {operation: 'saveIgmpProxySettings', descriptor: withHelp(ops.saveIgmpProxySettings, help), values: state,
			title: message('IGMP Proxy'), submit: message('Save'), api, signal, saved: receipt => done(receipt.message),
			sections: [{title: message('General IGMP Options'), icon: 'settings', fields: ['enable', 'igmpxverbose']}]});
	} else {
		target.append(hint(message('Your account may view but not change these settings.')));
	}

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

	const search = el('input');
	search.type = 'search'; search.maxLength = 64; search.value = new URLSearchParams(location.search).get('q') ?? '';
	search.setAttribute('aria-label', message('Search IGMP entries'));
	search.placeholder = message('Search IGMP entries…');
	const count = countLabel(message('IGMP entry'), message('IGMP entries'));
	const add = ops.saveIgmpProxyEntry ? button(message('Add IGMP entry'), () => open(null), '') : null;
	const results = el('div');
	const draw = () => {
		const term = search.value.trim().toLowerCase();
		const rows = state.entries.filter(entry => !term || [entry.interface, entry.type, entry.descr, ...entry.networks]
			.some(value => value.toLowerCase().includes(term)));
		count.update(rows.length);
		const body = rows.map(entry => {
			const actions = rowActions();
			if (ops.saveIgmpProxyEntry) actions.append(iconButton('edit', message('Edit IGMP entry') + ' ' + entry.interface, () => open(entry)));
			if (ops.deleteIgmpProxyEntry) {
				actions.append(rowCommand({icon: 'delete', label: message('Delete IGMP entry') + ' ' + entry.interface, danger: true,
					command: 'deleteIgmpProxyEntry', descriptor: ops.deleteIgmpProxyEntry, values: {revision: state.revision, index: entry.index},
					confirmation: message('Delete this IGMP entry?'), api, signal, done: receipt => done(receipt.message)}));
			}
			const networks = entry.networks.slice(0, 10).join(', ') + (entry.networks.length > 10 ? ', …' : '');
			return [entry.interface, badge(message(types[entry.type] ?? entry.type), entry.type === 'upstream' ? 'info' : 'neutral'),
				networks || '–', entry.descr || '–', actions];
		});
		results.replaceChildren(body.length ? table(['Name', 'Type', 'Values', 'Description', 'Actions'].map(name => message(name)), body, {sortable: [0]})
			: emptyState(message(state.entries.length ? 'No matching IGMP entries.' : 'No IGMP entries yet.')));
		const params = new URLSearchParams(location.search);
		search.value ? params.set('q', search.value) : params.delete('q');
		const next = location.pathname + (params.size ? '?' + params : '');
		if (next !== location.pathname + location.search) history.replaceState(history.state, '', next);
	};
	search.addEventListener('input', draw, {signal});
	const list = card(message('Upstream and downstream interfaces'), {icon: 'network'});
	list.append(toolbar(search, toolbarFill(), count, ...(add ? [add] : [])), results,
		hint(message('Add one upstream interface with its allowed networks and one or more downstream interfaces. The multicast streams also need firewall rules.')));
	target.append(list);
	draw();
}
