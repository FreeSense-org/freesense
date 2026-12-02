/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// The catalog and manual GET use the current session. Selecting an endpoint only shows its reference.
import {message} from '../shared/language.js';
import {actionLink, badge, banner, button, card, choices, control, el, emptyState, pageActions} from '../shared/ui.js';
import {facts} from '../shared/page-parts.js';
import {icon} from '../shared/icons.js';

const secretName = /pass|secret|token|hash|private|psk|key/i;
const keepName = /^(?:id|keyId|keys|revision)$/;

export function redact(value, name = '') {
	if (Array.isArray(value)) return value.map(item => redact(item, name));
	if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, redact(item, key)]));
	return typeof value === 'string' && secretName.test(name) && !keepName.test(name) && value !== '' ? '********' : value;
}

function downloadCatalog(endpoints) {
	const paths = {};
	for (const item of endpoints) {
		const operations = paths[item.path] ??= {};
		// A management URL can serve several commands of the same method. Keep each registered command's metadata.
		const operation = operations[item.method.toLowerCase()] ??= {tags: [item.group], summary: item.summary,
			responses: {default: {description: 'Management API response'}}, 'x-freesense-operations': []};
		operation['x-freesense-operations'].push({id: item.id, grant: item.grant, fields: item.fields, query: item.query ?? []});
	}
	const spec = {openapi: '3.1.0', info: {title: 'FreeSense Management API', version: 'v1',
		description: 'Permission-filtered route index. The extension records available metadata for each operation. Request and response schemas are not supplied.'},
		security: [{bearerAuth: []}], components: {securitySchemes: {bearerAuth: {type: 'http', scheme: 'bearer'}}}, paths};
	const link = el('a');
	link.download = 'openapi.json';
	link.href = URL.createObjectURL(new Blob([JSON.stringify(spec, null, 2)], {type: 'application/json'}));
	link.click();
	setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

const methodBadge = method => badge(method, method === 'GET' ? 'info' : 'warn');

function filter(title, values) {
	const select = control(choices({choices: ['', ...values]}, '', {'': message(title)}));
	select.setAttribute('aria-label', message(title));
	return select;
}

function reference(item, api, signal) {
	const detail = el('section');
	detail.dataset.fsExplorerReference = '';
	const heading = el('header');
	heading.append(methodBadge(item.method), el('code', item.path));
	const body = el('div');
	body.dataset.fsExplorerReferenceBody = '';
	const info = card(message('Reference'), {icon: 'guide'});
	const rows = [[message('Group'), item.group], [message('Grant'), item.grant], [message('Operation'), item.id],
		[message('Query parameters'), (item.query ?? []).join(', ') || message('None')], [message('Response type'), 'application/json']];
	for (const field of item.fields) rows.push([field.name, field.type + (field.required ? ' · ' + message('Required') : '')]);
	info.append(facts(rows));
	const request = card(message('Request'), {icon: 'explorer'});
	const example = el('pre', item.method + ' ' + item.path);
	request.append(example);
	const response = card(message('Response'), {icon: 'logs'});
	const result = el('pre', message('No response yet.'));
	result.setAttribute('role', 'status');
	response.append(result);
	if (item.method === 'GET' && item.tryable) {
		const send = button(message('Try it'), async () => {
			send.disabled = true;
			result.textContent = message('Loading...');
			try {
				const data = await api.request(item.path, {signal});
				result.textContent = JSON.stringify(redact(data), null, 2).slice(0, 12000);
			} catch (error) {
				result.textContent = error.message;
			} finally {
				send.disabled = false;
			}
		}, '');
		send.prepend(icon('play'), ' ');
		send.setAttribute('aria-label', message('Try it') + ' ' + item.path);
		request.tools.append(send);
	} else {
		request.append(el('p', item.method === 'GET' ? message('Needs a query') : message('Not tried here')));
	}
	body.append(el('p', item.summary), info, request, response);
	detail.append(heading, body);
	return detail;
}

export async function render(ctx) {
	const {target, api, signal, permissions = {}} = ctx;
	const state = await api.request('/api/v1/system/rest-api/explorer', {signal});
	if (signal.aborted) return;
	const endpoints = state.endpoints;
	const download = button(message('Download openapi.json'), () => downloadCatalog(endpoints));
	download.prepend(icon('download'), ' ');
	pageActions(signal, download);
	const root = el('div');
	root.dataset.restApiExplorer = '';
	if (state.enabled === false) {
		root.append(banner(message('The REST API is disabled for external API keys.'),
			permissions.restApi ? actionLink(message('Settings'), '/system/rest-api/settings', 'settings') : null, 'warn'));
	}
	const session = card(message('API access'), {icon: 'key'});
	const identity = el('div');
	identity.dataset.fsExplorerSession = '';
	if (state.username) identity.append(el('strong', message('Signed in as {user}', {user: state.username})));
	identity.append(el('span', message('{count} endpoints available to this session', {count: endpoints.length})));
	if (permissions.ownApiKeys) identity.append(actionLink(message('My API Keys'), '/system/rest-api/my-keys', 'key'));
	session.append(identity);
	const workspace = el('div');
	workspace.dataset.fsExplorerWorkspace = '';
	const catalog = el('section');
	catalog.dataset.fsExplorerCatalog = '';
	const controls = el('div');
	controls.dataset.fsExplorerFilters = '';
	const search = control(el('input'));
	search.type = 'search';
	search.placeholder = message('Search endpoints');
	search.setAttribute('aria-label', search.placeholder);
	const methods = filter('All methods', [...new Set(endpoints.map(item => item.method))].sort());
	const access = filter('All endpoints', ['read', 'write']);
	access.options[1].textContent = message('Read');
	access.options[2].textContent = message('Write');
	const groups = filter('All areas', [...new Set(endpoints.map(item => item.group))].sort());
	const count = el('small');
	count.setAttribute('role', 'status');
	controls.append(search, methods, access, groups, count);
	const list = el('div');
	list.dataset.fsExplorerEndpoints = '';
	const detail = el('div');
	detail.dataset.fsExplorerSelection = '';
	let selected;
	let activeButton;

	function show(item, trigger) {
		activeButton?.removeAttribute('aria-current');
		trigger.setAttribute('aria-current', 'true');
		activeButton = trigger;
		selected = item;
		detail.replaceChildren(reference(item, api, signal));
	}

	function draw() {
		const term = search.value.trim().toLowerCase();
		const shown = endpoints.filter(item => (!methods.value || methods.value === item.method)
			&& (!groups.value || groups.value === item.group) && (!access.value || access.value === (item.method === 'GET' ? 'read' : 'write'))
			&& (!term || [item.path, item.summary, item.group, item.grant, item.id].join(' ').toLowerCase().includes(term)));
		count.textContent = message('{shown} of {total} endpoints', {shown: shown.length, total: endpoints.length});
		const buckets = new Map();
		selected = shown.includes(selected) ? selected : shown[0];
		list.replaceChildren();
		for (const item of shown) {
			if (!buckets.has(item.group)) buckets.set(item.group, []);
			buckets.get(item.group).push(item);
		}
		for (const [group, items] of buckets) {
			const section = el('details');
			section.open = true;
			const title = el('summary', group);
			title.append(el('small', String(items.length)));
			section.append(title);
			for (const item of items) {
				const trigger = el('button');
				trigger.type = 'button';
				trigger.append(methodBadge(item.method), el('code', item.path), el('small', item.summary));
				trigger.addEventListener('click', () => show(item, trigger));
				section.append(trigger);
				if (item === selected) show(item, trigger);
			}
			list.append(section);
		}
		if (!shown.length) detail.replaceChildren(emptyState(message('No matching endpoints.')));
	}
	search.addEventListener('input', draw);
	for (const field of [methods, access, groups]) field.addEventListener('change', draw);
	catalog.append(controls, list);
	workspace.append(catalog, detail);
	root.append(session, workspace);
	target.append(root);
	draw();
}
