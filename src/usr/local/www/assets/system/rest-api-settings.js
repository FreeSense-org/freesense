/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > REST API > Settings, with the pinned page's tiles, panels (General, Access, Request Log), fields, order, labels, help and
// the Request log page action. Long pinned help sits in a popover; one line stays visible.
import {message} from '../shared/language.js';
import {icon} from '../shared/icons.js';
import {serviceToggle, settingsForm} from '../shared/settings-form.js';
import {actionLink, banner, el, fieldHelp, hint, pageActions, statTile} from '../shared/ui.js';

const operation = 'saveRestApiSettings';
const sections = [
	{title: 'General', icon: 'settings', fields: ['enable', 'guiapi']},
	{title: 'Access', fields: ['allowednetworks', 'allowhttp']},
	{title: 'Request Log', fields: ['log_level', 'log_days', 'log_mb']},
];
const logLabels = {off: 'Off', failures: 'Failed requests', changes: 'Changes and failures', all: 'Every request'};

const bytes = size => size >= 1048576 ? (size / 1048576).toFixed(1) + ' MiB' : size >= 1024 ? (size / 1024).toFixed(1) + ' KiB' : size + ' B';

// "At a glance": what the saved settings mean right now.
function tiles(state) {
	const {listeners, users, keys, logBytes} = state.summary;
	const box = el('div');
	box.className = 'fs-kpis';
	box.dataset.restApiTiles = '';
	const tile = (label, value, detail, glyph, tone = 'neutral') => {
		const item = statTile(label, value, {icon: icon(glyph), tone});
		const line = el('span', detail);
		line.className = 'd-block text-break';
		item.lastElementChild.append(line);
		return item;
	};
	const url = (state.allowhttp ? 'http(s)' : 'https') + '://' + location.host + '/api/v1/';
	box.append(
		tile(message('REST API'), message(state.enable ? 'Enabled' : 'Disabled'),
			state.guiapi ? url : message('Not served on the WebGUI port'), 'api', state.enable ? 'pass' : 'neutral'),
		tile(message('Listeners'), listeners.total ? message('{running} of {total}', {running: listeners.running, total: listeners.total}) : message('None'),
			listeners.total ? message('running') : message('Only the WebGUI port'), 'listeners'),
		tile(message('Users with access'), String(users.length), users.length ? users.slice(0, 4).join(', ') + (users.length > 4 ? ' …' : '')
			: message('Grant it in User Manager'), 'users'),
		tile(message('Active keys'), String(keys.active), message('{total} in total', {total: keys.total}), 'key'),
		tile(message('Request log'), message(logLabels[state.log_level] ?? state.log_level),
			message('{size} of {megabytes} MB, kept {days} days', {size: bytes(logBytes), megabytes: state.log_mb, days: state.log_days}), 'logs'));
	return box;
}

// The pinned "Clean up" group: both limits on one row, each with its caption.
function cleanUp(form, state) {
	const days = form.querySelector('[data-computed="log_days"]');
	const megabytes = form.querySelector('[data-computed="log_mb"]');
	const first = days.closest('[data-field]'), second = megabytes.closest('[data-field]');
	const group = el('div');
	group.dataset.field = '';
	group.className = 'mb-5';
	group.setAttribute('role', 'group');
	const name = el('label', message('Clean up'));
	name.className = 'form-label';
	name.htmlFor = days.id;
	const columns = el('div');
	columns.className = 'd-flex flex-wrap gap-5';
	for (const [row, control, caption] of [[first, days, 'Days to keep entries'], [second, megabytes, 'Maximum size in MB']]) {
		const column = el('div');
		const label = row.querySelector('label');
		const text = hint(message(caption));
		text.id = control.id + '-caption';
		control.setAttribute('aria-describedby', text.id + ' ' + control.getAttribute('aria-describedby'));
		column.append(label, control, text);
		columns.append(column);
	}
	group.append(name, columns);
	first.before(group);
	for (const row of [first, second]) {
		for (const error of row.querySelectorAll('[data-error-for]')) group.after(error);
		row.remove();
	}
	fieldHelp(group, message('Older entries are removed every night; when the log reaches the size limit, the oldest entries are removed at once. ' +
		'Current size: {size}.', {size: bytes(state.summary.logBytes)}), message('Clean up'));
}

// The pinned checkbox text beside the box and the pinned help of each field.
function annotate(form, state) {
	const control = name => form.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');
	const row = name => control(name).closest('[data-field]');
	for (const [name, caption] of [['enable', 'Enable the REST API at /api/v1/'], ['guiapi', 'Serve the API on the WebGUI port too'],
		['allowhttp', 'Accept API requests over plain HTTP']]) {
		const text = hint(message(caption));
		text.id = 'rest-api-' + name + '-caption';
		control(name).setAttribute('aria-describedby', text.id);
		row(name).append(text);
	}
	fieldHelp(row('enable'), message('A key acts as its local user. The user needs the "System > REST API access" privilege, and each endpoint is ' +
		'allowed only when the user may open the matching GUI page. Grant access per user or per group in System > User Manager.'), message('Enable'));
	fieldHelp(row('guiapi'), message('Turn this off to serve the API only on its Listeners. The API Explorer\'s "Try it" uses the WebGUI port.'),
		message('WebGUI port'));
	control('allowednetworks').placeholder = '192.168.1.0/24 2001:db8::/48';
	fieldHelp(row('allowednetworks'), message('Addresses or networks allowed to use the API, separated by spaces. Empty allows any address that can ' +
		'reach the WebGUI or a listener. A listener can have its own list. The firewall rules still apply.'), message('Allowed networks'));
	fieldHelp(row('allowhttp'), message('API keys are sent with every request. Leave this off unless clients on a trusted network cannot use HTTPS. ' +
		'The API then also answers on port {port} of the LAN address, to API keys only; the WebUI and password sign-in stay on HTTPS. ' +
		'Listeners always use HTTPS.', {port: state.httpPort}), message('Allow HTTP'));
	// Shown while the box is ticked, whether or not it is saved yet.
	const warning = banner(message('The API will be reachable unencrypted on the LAN on port {port}: keys and data can be read.', {port: state.httpPort}),
		undefined, 'warn');
	warning.dataset.httpWarning = '';
	const sync = () => { warning.hidden = !control('allowhttp').checked; };
	control('allowhttp').addEventListener('change', sync);
	sync();
	row('allowhttp').after(warning);
	const plain = state.summary.http;
	if (plain && plain.state !== 'running') {
		// A conflict on the port (for example another web server) is named; nothing else is changed.
		const note = hint(plain.error || message('The plain HTTP port is not running yet. See Status > REST API.'));
		note.dataset.httpState = '';
		warning.after(note);
	}
	fieldHelp(row('log_level'), message('Each entry has the time, client address, method, path, status, duration, key ID, user and listener; never a ' +
		'request body, a query value or a key secret. See it in Status > REST API. Failed authentications on a listener are also written to the ' +
		'authentication log for login protection.'), message('Log'));
	cleanUp(form, state);
}

export async function render(ctx) {
	const {target, api, signal, permissions} = ctx;
	const [state, registry] = await Promise.all([api.request('/api/v1/system/rest-api/settings', {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	if (permissions.restApiStatus) pageActions(signal, actionLink(message('Request log'), '/status/rest-api', 'logs'));
	target.append(tiles(state));
	const descriptor = registry.operations[operation];
	if (!descriptor) {
		target.append(banner(message('Your account does not allow changing the REST API settings.')));
		return;
	}
	const settings = settingsForm(target, {operation, descriptor, values: state, title: message('Settings'), submit: 'Save', api, signal, sections,
		alwaysSubmit: ['enable', 'guiapi', 'allowhttp'], saved: receipt => ctx.reload(receipt.message)});
	serviceToggle(signal, {...settings, name: 'REST API', enabled: state.enable});
	annotate(target.querySelector('form'), state);
	const note = el('p');
	note.className = 'form-text';
	const link = (text, href) => {
		const anchor = el('a', text);
		anchor.href = href;
		anchor.dataset.page = '';
		return anchor;
	};
	note.append(message('The') + ' ', link(message('Guide'), '/system/rest-api/guide'), ' ' + message('explains keys, scopes and errors; the') + ' ',
		link(message('API Explorer'), '/system/rest-api/explorer'), ' ' + message('lists every endpoint.'));
	target.append(note);
}
