/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > REST API > Listeners (pinned restapi_listeners.inc): the listener list with search and access filter, an add/edit modal,
// enable/disable, delete, and the Add listener and Restart page actions.
import {registerForm} from '../shared/commands.js';
import {message} from '../shared/language.js';
import {settingsForm} from '../shared/settings-form.js';
import {table} from '../shared/page-parts.js';
import {addButton, asIconButton, badge, banner, countLabel, el, emptyState, errorOutput, fieldHelp, hint, iconButton, labeled, modal, pageActions,
	rowActions, toolbar, toolbarFill, formCancel} from '../shared/ui.js';

const base = '/api/v1/system/rest-api/listeners';
const tones = {running: 'pass', no_address: 'warn', no_certificate: 'block', error: 'block', stopped: 'block', disabled: 'neutral',
	api_disabled: 'neutral', webui_off: 'warn', not_started: 'neutral'};
const footnote = 'A listener serves only /api/ over HTTPS, on the addresses of one interface or virtual IP, in its own web server process: the ' +
	'WebGUI is not reachable on it. Before exposing one to the internet, prefer read-only, limit the allowed networks, use a trusted certificate ' +
	'(e.g. from the ACME package) and keep a rate limit. Clients that fail to authenticate are blocked by login protection, as on the WebGUI.';

const stack = (first, ...lines) => {
	const box = el('div');
	box.append(first);
	for (const line of lines) if (line) box.append(hint(line));
	return box;
};

function openEditor(ctx, state, descriptor, listener) {
	const editor = modal({host: ctx.target, signal: ctx.signal});
	const dialog = editor.dialog;
	ctx.target.append(dialog);
	const adding = listener.id === '';
	const fields = {...descriptor.fields};
	const choose = (name, options) => {
		fields[name] = {type: 'enum', required: true, label: fields[name].label, choices: Object.keys(options)};
		return options;
	};
	const certificates = Object.keys(state.certificates).length ? state.certificates : {'': message('No certificate with a private key')};
	const labels = {address: choose('address', state.choices), certref: choose('certref', {'': message('Choose a certificate'), ...certificates})};
	const values = {...listener, revision: state.revision};
	const body = el('div');
	dialog.append(body);
	const title = message(adding ? 'Add API Listener' : 'Edit API Listener');
	settingsForm(body, {operation: 'saveRestApiListener', descriptor: {...descriptor, fields, choiceLabels: labels}, values, title,
		submit: message('Save'), api: ctx.api, signal: ctx.signal,
		sections: [{title: 'Listener', icon: 'listeners', description: message('An HTTPS port that serves only the REST API.'),
			fields: ['id', 'enable', 'descr', 'address', 'port', 'certref', 'readonly', 'allowednetworks', 'ratelimit', 'firewall']}],
		saved: async receipt => { editor.close(); await ctx.reload(receipt.message); }});
	const form = body.querySelector('form');
	editor.labelBy(body.querySelector('h2'));
	const control = name => form.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');
	const row = name => control(name).closest('[data-field]');
	row('id').hidden = true;
	for (const [name, text] of [['enable', 'Serve the API on this listener'], ['readonly', 'Only allow requests that do not change anything'],
		['firewall', 'Pass this port on the interface automatically']]) row(name).append(hint(message(text)));
	control('descr').placeholder = message('e.g. Public API for monitoring');
	control('allowednetworks').placeholder = state.networks.join(' ') || '198.51.100.0/24 2001:db8::/48';
	const help = {
		address: message('An interface (its current IPv4 and IPv6 address, followed when it changes) or a virtual IP. The listener binds only these addresses.'),
		port: message('HTTPS only. It may not be a WebGUI or SSH port ({ports}).', {ports: state.reservedPorts.join(', ')}),
		certref: message('Clients see this certificate. Renewing it (e.g. by ACME) restarts the listeners.'),
		readonly: message('Recommended for a listener reachable from the internet: changes then need the WebGUI port or another listener.'),
		allowednetworks: state.networks.length
			? message('Addresses or networks, separated by spaces. Empty uses the general allowed networks ({networks}).', {networks: state.networks.join(' ')})
			: message('Addresses or networks, separated by spaces. Empty allows any address (the general setting is empty too).'),
		ratelimit: message('Requests per second per client address (bursts up to twice that); more get 429. 0 turns it off.'),
		firewall: message('Adds a pass rule for the port from the allowed networks, before the interface rules. Without it, add a rule in Firewall > Rules yourself.'),
	};
	for (const [name, text] of Object.entries(help)) fieldHelp(row(name), text, fields[name].label);
	formCancel(form, () => editor.close());
	editor.open(control('descr'));
}

// A one-button command on one listener (enable/disable, delete) with the shared confirmation.
function command(ctx, state, operation, name, label, iconName, kind, computed, confirmation) {
	const form = el('form'), submit = el('button', label);
	submit.type = 'submit';
	submit.setAttribute('aria-label', label);
	asIconButton(submit, iconName, kind);
	form.append(submit, errorOutput());
	registerForm(form, {descriptor: operation, signal: ctx.signal, computed: {revision: () => state.revision, ...computed}, confirmation,
		async execute(body) {
			const receipt = await ctx.api.request(operation.path, {method: operation.method, command: name, body, signal: ctx.signal});
			if (!ctx.signal.aborted) await ctx.reload(receipt.message);
		}});
	return form;
}

function row(ctx, state, operations, listener) {
	const status = stack(badge(message(state.states[listener.state] ?? 'Not started'), tones[listener.state] ?? 'neutral'), listener.error);
	const name = stack(el('strong', listener.name), listener.certificateName || message('Certificate missing'));
	const listens = stack(el('span', listener.addressLabel + ' :' + listener.port), listener.listening.join(', ') || message('no address'));
	const networks = listener.ownNetworks.length ? listener.ownNetworks : state.networks;
	const access = stack(badge(message(listener.readonly ? 'Read-only' : 'Read/write'), listener.readonly ? 'neutral' : 'warn'),
		networks.length ? message('From {networks}', {networks: networks.join(', ')}) + (listener.ownNetworks.length ? '' : ' (' + message('general setting') + ')')
			: message('From any address'));
	const protection = stack(el('span', listener.ratelimit > 0 ? message('{rate} req/s per client', {rate: listener.ratelimit}) : message('No rate limit')),
		message(listener.firewall ? 'Firewall rule added' : 'Own firewall rule needed'));
	const actions = rowActions();
	if (operations.saveRestApiListener) {
		actions.append(iconButton('edit', message('Edit {name}', {name: listener.name}),
			() => openEditor(ctx, state, operations.saveRestApiListener, listener)));
	}
	if (operations.setRestApiListener) {
		const label = message(listener.enable ? 'Disable {name}' : 'Enable {name}', {name: listener.name});
		actions.append(command(ctx, state, operations.setRestApiListener, 'setRestApiListener', label, listener.enable ? 'pause' : 'play', 'secondary',
			{id: () => listener.id, enable: () => !listener.enable}));
	}
	if (operations.deleteRestApiListener) {
		actions.append(command(ctx, state, operations.deleteRestApiListener, 'deleteRestApiListener', message('Delete {name}', {name: listener.name}),
			'delete', 'danger', {id: () => listener.id},
			() => message('Delete listener "{name}"? Clients using it can no longer connect. Its firewall rule is removed.', {name: listener.name})));
	}
	return [status, name, listens, access, protection, actions];
}

function listing(ctx, state, operations) {
	const params = new URLSearchParams(location.hash.slice(1));
	const bar = toolbar();
	const search = labeled(bar, message('Search listeners'), el('input'));
	search.type = 'search';
	search.value = params.get('q') ?? '';
	const access = labeled(bar, message('Access'), el('select'));
	for (const [value, label] of [['', 'Any access'], ['ro', 'Read-only'], ['rw', 'Read/write']]) access.add(new Option(message(label), value));
	access.value = params.get('access') ?? '';
	const count = countLabel(message('listener'), message('listeners'));
	bar.append(toolbarFill(), count);
	const results = el('div');
	const draw = () => {
		const text = search.value.trim().toLowerCase();
		const shown = state.listeners.filter(item => (!access.value || (item.readonly ? 'ro' : 'rw') === access.value)
			&& (!text || [item.name, item.addressLabel, String(item.port), item.certificateName, ...item.listening].some(value => value.toLowerCase().includes(text))));
		count.update(shown.length);
		results.replaceChildren(table([message('State'), message('Listener'), message('Listens on'), message('Access'), message('Protection'), 'Actions'],
			shown.map(item => row(ctx, state, operations, item)), {empty: message('No matching listeners.')}));
		const hash = new URLSearchParams();
		if (search.value) hash.set('q', search.value);
		if (access.value) hash.set('access', access.value);
		history.replaceState(history.state, '', location.pathname + location.search + (hash.size ? '#' + hash : ''));
	};
	search.addEventListener('input', draw);
	access.addEventListener('change', draw);
	ctx.target.append(bar, results, hint(message(footnote)));
	draw();
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [state, registry] = await Promise.all([api.request(base, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const operations = registry.operations;
	const add = (kind = '') => addButton(message('Add listener'), () => openEditor(ctx, state, operations.saveRestApiListener, {...state.defaults}), kind);
	const actions = [];
	if (operations.restartRestApiListeners && state.listeners.length) {
		const descriptor = operations.restartRestApiListeners;
		const form = el('form'), submit = el('button', message('Restart'));
		submit.type = 'submit';
		submit.className = 'btn-outline theme-secondary btn-sm';
		submit.title = message('Write the configuration again and restart every listener');
		form.append(submit, errorOutput());
		registerForm(form, {descriptor, signal, computed: {confirmation: () => 'restart'},
			confirmation: () => message('Restart the API listeners? Requests in progress on the listeners are cut off. The WebGUI port is not affected.'),
			async execute(body) {
				const receipt = await api.request(descriptor.path, {method: descriptor.method, command: 'restartRestApiListeners', body, signal});
				if (!signal.aborted) await ctx.reload(receipt.message);
			}});
		actions.push(form);
	}
	if (operations.saveRestApiListener && state.listeners.length < state.max) actions.push(add());
	pageActions(signal, ...actions);
	if (!state.enabled) {
		const link = el('a', message('Settings'));
		link.href = '/system/rest-api/settings';
		link.dataset.page = '';
		target.append(banner(message('The REST API is disabled, so no listener runs.'), link, 'warn'));
	}
	if (!state.listeners.length) {
		target.append(emptyState(message('The API is served on the WebGUI port only.'),
			message('Add a listener to serve it on its own port and address, e.g. a public IP, without exposing the WebGUI.'),
			operations.saveRestApiListener && state.listeners.length < state.max ? add('secondary') : undefined));
		return;
	}
	listing(ctx, state, operations);
}
