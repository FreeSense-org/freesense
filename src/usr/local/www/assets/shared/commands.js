/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message as translated, serverMessage} from './language.js';
import {fieldError, ipv6Bytes, validFormat} from './formats.js';
import {endProgress, startProgress} from './progress.js';
import {markInvalid} from './ui.js';
import {notify} from './notify.js';

export class RequestError extends Error {
	constructor(status, error) {
		super(typeof error?.message === 'string' ? error.message : ({
			401: 'The API key was rejected or has expired.', 403: 'Your key does not grant this permission.',
			404: 'This operation is unavailable.', 409: 'The saved revision changed. Refresh before saving.'
		}[status] ?? 'The appliance could not complete the command.'));
		this.status = status;
		this.fields = error?.fields ?? {};
		this.code = error?.code ?? '';
	}
}

export class ApplianceClient {
	#key = '';
	#csrf = '';
	constructor(onUnauthorized) { this.onUnauthorized = onUnauthorized; }
	authorize(key, csrf = '') { this.#key = key; this.#csrf = csrf; }

	async download(descriptor, filename, signal) {
		const archive = /^\/api\/v1\/packages\/[a-z][a-z0-9-]{0,47}\/files\/archive$/.test(descriptor?.path);
		const ceiling = (archive ? 265 : 64) * 1024 * 1024;
		if (!validFormat(filename, 'filename') || (archive && descriptor.filename !== filename)
			|| !Number.isSafeInteger(descriptor?.maxBytes) || descriptor.maxBytes < 0 || descriptor.maxBytes > ceiling) {
			throw new Error('Invalid file selection.');
		}
		const response = await this.#fetch(descriptor.path, {query: new URLSearchParams({filename}), signal,
			accept: 'application/octet-stream'});
		const length = response.headers.get('Content-Length');
		if (!/^(0|[1-9][0-9]*)$/.test(length) || Number(length) > descriptor.maxBytes ||
			response.headers.get('Content-Type') !== 'application/octet-stream' ||
			response.headers.get('Content-Disposition') !== 'attachment; filename="' + filename + '"') {
			await response.body?.cancel();
			throw new Error('Invalid file response.');
		}
		let received = 0;
		const checked = response.body.pipeThrough(new TransformStream({
			transform(chunk, controller) {
				received += chunk.length;
				if (received > Number(length)) throw new Error('The file exceeded its declared length.');
				controller.enqueue(chunk);
			},
			flush() {
				if (received !== Number(length)) throw new Error('The file transfer was incomplete.');
			}
		}));
		const blob = await new Response(checked, {headers: {'Content-Type': 'application/octet-stream'}}).blob();
		const url = URL.createObjectURL(blob);
		const link = document.createElement('a');
		link.download = filename;
		link.href = url;
		link.click();
		setTimeout(() => URL.revokeObjectURL(url), 0);
	}

	async openApi(signal) {
		const response = await this.#fetch('/api/v1/openapi.json', {signal});
		return response.blob();
	}

	async request(path, options) {
		const response = await this.#fetch(path, options);
		const json = await response.json().catch(() => null);
		if (!json || !Object.hasOwn(json, 'data')) throw new Error('The appliance returned an invalid response.');
		return json.data;
	}

	async #fetch(path, {method = 'GET', body, command, signal, query, accept = 'application/json'} = {}) {
		const url = new URL(path, location.origin);
		if (!path.startsWith('/api/v1/') || url.origin !== location.origin || url.search || url.hash) {
			throw new Error('Invalid appliance API route.');
		}
		if (query !== undefined) {
			if (method !== 'GET' || !(query instanceof URLSearchParams)) throw new Error('Invalid appliance read filters.');
			url.search = query.toString();
		}
		const key = this.#key;
		const headers = {Accept: accept, Authorization: 'Bearer ' + key};
		if (method !== 'GET') {
			if (!command || !['PUT', 'POST', 'DELETE', 'PATCH'].includes(method)) throw new Error('Unregistered command.');
			headers['X-FreeSense-Command'] = command;
			if (this.#csrf) headers['X-CSRF-Token'] = this.#csrf;
			if (!(body instanceof FormData)) {
				headers['Content-Type'] = 'application/json';
				body = JSON.stringify(body);
			}
		}
		// Saves show the loading bar; polled reads do not, or it would flash all the time.
		if (method !== 'GET') startProgress();
		let response;
		try {
			response = await fetch(url, {method, headers, signal, credentials: 'omit', redirect: 'error', cache: 'no-store', body});
		} finally {
			if (method !== 'GET') endProgress();
		}
		if (!response.ok) {
			const json = await response.json().catch(() => null);
			const error = new RequestError(response.status, json?.error);
			if (response.status === 401 && key === this.#key) this.onUnauthorized(error.message);
			throw error;
		}
		return response;
	}
}

const registrations = new WeakMap();
const pending = new WeakSet();
const encoder = new TextEncoder();
function reject(name, message) { throw new RequestError(422, {message, fields: {[name]: message}}); }

export function protocolHasPorts(protocol) {
	return ['tcp', 'udp', 'tcp/udp', 'sctp'].includes(protocol);
}

export function disjointBroadcastLinks(links, receive, send) {
	const from = links?.[receive], to = links?.[send];
	return Boolean(from && to && (from.last < to.first || to.last < from.first));
}

function validateRules(rows, spec, field) {
	if (!Array.isArray(rows) || rows.length > spec.maxItems || encoder.encode(JSON.stringify(rows)).length > spec.maxBytes) {
		reject(field, 'The ordered rules exceed the allowed size or count.');
	}
	const ids = new Set();
	for (const [index, row] of rows.entries()) {
		const fail = (detail) => reject(field, 'Rule ' + (index + 1) + ' · ' + detail);
		if (!row || typeof row !== 'object' || Array.isArray(row)) fail('Expected a rule object.');
		const fields = spec.itemFields;
		const broadcast = row.traffic === 'broadcast-in' || row.traffic === 'broadcast-out';
		const local = broadcast || row.traffic === 'local-in' || row.traffic === 'local-out';
		if (!fields || Object.keys(row).some(k => !Object.hasOwn(fields, k))) fail('Unsupported rule field.');
		if (Object.hasOwn(row, 'gateway') && Object.hasOwn(row, 'gateway_group')) fail('Choose one gateway or one gateway group.');
		const gateway = row.gateway ?? row.gateway_group;
		const allDown = row.gateway_unavailable;
		if (gateway === undefined || gateway === '') {
			if (allDown !== undefined) fail('Select a gateway or group before choosing a fallback.');
		} else {
			if (row.action !== 'pass' || !['transit', 'floating'].includes(row.traffic ?? 'transit')
				|| ['openvpn', 'enc0', 'pppoe', 'l2tp'].includes(row.interface)) fail('Policy routing requires a pass on an assigned interface, group or floating rule.');
			if (row.traffic === 'floating' && !['in', 'out'].includes(row.direction)) fail('A floating rule uses a gateway only with the direction in or out.');
			if (allDown === undefined) fail('Choose what to do when the selected gateway or group is unavailable.');
			const group = (row.gateway === undefined ? spec.gatewayGroups : spec.gateways)?.[gateway];
			if (group && group.family !== (row.nat64 ? 'inet' : row.family ?? 'inet')) fail('The gateway or group must match the rule address family.');
		}
		for (const [name, descriptor] of Object.entries(fields)) {
			const value = row[name];
			if (!Object.hasOwn(row, name)) { if (descriptor.required) fail('Missing ' + name + '.'); continue; }
			if (descriptor.type === 'enum' && !descriptor.choices?.includes(value)) fail('Invalid ' + name + '.');
			if (descriptor.type === 'ipMatch' && broadcast) {
				const incoming = row.traffic === 'broadcast-in';
				if (name === 'source' && (incoming ? value !== 'link' : !validFormat(value, 'internalRole') || value === row.interface)) {
					fail('Receive from the selected link or choose a different internal source link for egress.');
				}
				if (name === 'destination' && value !== 'link-broadcast' && !(incoming && value === '255.255.255.255')) {
					fail('Choose the selected link broadcast. Limited broadcast is available for ingress.');
				}
			} else if (descriptor.type === 'ipMatch' && local) {
				if (name === 'source' && value !== (row.traffic === 'local-in' ? 'link' : 'interface')) {
					fail('Use the source associated with the selected local traffic direction.');
				}
				if (name === 'destination' && !validFormat(value, row.family === 'inet6' ? 'ipv6LinkMulticast' : 'ipv4LinkMulticast')) {
					fail('Enter one link-local multicast group in the selected address family.');
				}
			} else if (descriptor.type === 'ipMatch' && value !== 'any' && !/^(self|clients:(pppoe|l2tp)|network:group:[a-f0-9]{32}|(network|address):(wan|lan|opt[1-9][0-9]{0,28}))$/.test(value)) {
				const family = row.family === 'inet6' ? 'ipv6' : 'ipv4';
				if (typeof value === 'string' && value.startsWith('@')) {
					if (!validFormat(value.slice(1), 'aliasName') || !spec.aliasNames?.includes(value.slice(1))) {
						fail('Choose a saved address alias for ' + name + '.');
					}
				} else if (spec.aliasNames?.includes(value)) {
					fail('Enter @' + value + ' to use the address alias.');
				} else if (!validFormat(value, family) && !validFormat(value, family + 'Network')) {
					fail('Invalid ' + name + ' ' + (family === 'ipv6' ? 'IPv6' : 'IPv4') + ' host or network.');
				}
			}
			if (descriptor.type === 'boolean' && typeof value !== 'boolean') fail(name + ' must be a Boolean.');
			if (descriptor.type === 'packetTag' && (typeof value !== 'string' || !validFormat(value, 'aliasName') || /^fs_/i.test(value))) {
				fail('Use a valid ' + name + ' name outside the reserved FS_ namespace.');
			}
			if (descriptor.type === 'integer' && (!Number.isInteger(value) || value < descriptor.min || value > descriptor.max)) fail('Invalid ' + name + '.');
			if ((name === 'gateway_group' || name === 'gateway') && value === '') continue;
			if (descriptor.type === 'list' || descriptor.type === 'string') {
				try { validateValue(field, value, descriptor); }
				catch (error) { fail((name === 'icmp_types' ? 'ICMP types' : name) + ' · ' + error.message); }
			}
			if (descriptor.type === 'portAlias') {
				const side = name === 'source_port_alias' ? 'source_port' : 'destination_port';
				if (local || !protocolHasPorts(row.protocol) || !spec.portAliasNames?.includes(value) ||
					Object.hasOwn(row, side) || Object.hasOwn(row, side + '_end')) fail('Choose one numeric range or a saved port alias.');
			}
			if (descriptor.type === 'id') {
				if (!validFormat(value, 'identifier128') || ids.has(value)) fail('Invalid or repeated rule ID.');
				ids.add(value);
			}
		}
		const floating = row.traffic === 'floating';
		if (local && ['tag', 'tagged', 'nottagged'].some(name => Object.hasOwn(row, name))) fail('Packet tags require an ordinary or floating rule.');
		if (row.nottagged && !row.tagged) fail('Choose a Tagged name before selecting Invert.');
		if (!floating && ['interfaces', 'direction', 'quick'].some(name => Object.hasOwn(row, name))) {
			fail('Choose floating rules to use these fields or actions.');
		}
		if (local && row.action === 'match') fail('Choose floating rules to use these fields or actions.');
		if (floating) {
			if (Object.hasOwn(row, 'interface')) fail('Use the floating interfaces list.');
			const roles = Object.hasOwn(row, 'interfaces') ? row.interfaces : [];
			if (roles.some(role => !spec.ingressRoles?.includes(role))) fail('Choose an available interface or group.');
		} else if (local) {
			if (broadcast && (row.family === 'inet6' || (row.enabled && !Object.hasOwn(spec.broadcastLinks ?? {}, row.interface)))) {
				fail('Choose an internal interface with a static IPv4 broadcast network.');
			}
			if (broadcast && row.enabled && row.traffic === 'broadcast-out' && !disjointBroadcastLinks(spec.broadcastLinks, row.source, row.interface)) {
				fail('Choose two available internal links with disjoint static IPv4 networks.');
			}
			if (!validFormat(row.interface, 'internalRole') || (row.enabled && !spec.internalRoles?.includes(row.interface))) {
				fail('Select an available internal interface or disable the rule to retain a withdrawn role.');
			}
			if (row.enabled && row.traffic === 'local-in' && row.family !== 'inet6' && !spec.ipv4IngressRoles?.includes(row.interface)) {
				fail('Receiving IPv4 multicast requires an internal interface with a saved static IPv4 address.');
			}
			if (row.protocol !== 'udp' || row.destination_port === undefined ||
				(row.destination_port_end !== undefined && row.destination_port_end !== row.destination_port)) {
				fail('Local traffic requires UDP and a single destination port.');
			}
		} else {
			// A partial update by ID keeps its stored interface. The locked server resolves that owner.
			const role = Object.hasOwn(row, 'interface') ? row.interface : (row.id ? spec.savedIngressRoles?.[row.id] : 'lan');
			const invalidRole = detail => {
				const message = 'Rule ' + (index + 1) + ' · ' + detail;
				throw new RequestError(422, {message, fields: {[field]: message, [field + '.' + index + '.interface']: detail}});
			};
			if (role !== undefined) {
				if (typeof role === 'string' && role.startsWith('group:')) {
					if (!validFormat(role.slice(6), 'identifier128') || !Object.hasOwn(spec.groupNames ?? {}, role)) {
						invalidRole('Choose an available interface group.');
					}
				} else if (!validFormat(role, 'assignedRole')) invalidRole('Choose an assigned interface or an interface group.');
				if (Array.isArray(spec.editableRoles) && !spec.editableRoles.includes(role)) invalidRole('This interface is read-only.');
				if (row.enabled && (role !== 'lan' || spec.ingressRoles?.includes('lan'))) {
					if (!spec.ingressRoles?.includes(role)) invalidRole('Select an available ingress interface or disable the rule.');
					if (row.action === 'pass' && !spec.ingressPassRoles?.[row.family ?? 'inet']?.includes(role)) {
						invalidRole('This interface needs a reviewed reply gateway for a pass in the selected address family.');
					}
				}
			}
		}
		if (Object.hasOwn(row, 'icmp_types') && row.protocol !== 'icmp') fail('Choose ICMP to match ICMP types.');
		for (const side of ['source', 'destination']) {
			const start = row[side + '_port'], end = row[side + '_port_end'];
			if (end !== undefined && (start === undefined || end < start)) fail('Invalid ' + side + ' port range.');
			if (start !== undefined && !protocolHasPorts(row.protocol)) fail('Choose TCP or UDP to match ports.');
		}
	}
}

async function readFiles(all, spec, name) {
	const files = all.filter(file => file instanceof File && file.name !== '');
	if (all.some(item => !(item instanceof File))) reject(name, 'Select a file from this device.');
	if (!spec.required && files.length === 0) return files;
	const min = spec.minFiles ?? (spec.required ? 1 : 0);
	const max = spec.multiple ? spec.maxFiles : 1;
	if (files.length < min) reject(name, 'Select at least ' + min + ' file.');
	if (!Number.isInteger(max) || max < 1 || !Number.isSafeInteger(spec.maxBytes) || spec.maxBytes < 1) reject(name, 'Invalid upload limits.');
	if (files.length > max) reject(name, fileLabel(files[max]) + ' exceeds the limit of ' + max + (max === 1 ? ' file.' : ' files.'));
	const names = new Set();
	let total = 0;
	for (const file of files) {
		const fail = message => reject(name, fileLabel(file) + ' · ' + message);
		if (!file.name.isWellFormed() || /[\\/\u0000-\u001f\u007f]/.test(file.name) || file.name === '.' || file.name === '..') fail('Invalid filename.');
		if (encoder.encode(file.name).length > (spec.maxNameBytes ?? 255)) fail('The filename is too long.');
		if (spec.format === 'filename' && !validFormat(file.name, 'filename')) fail('Invalid filename.');
		if ((spec.uniqueNames ?? true) && names.has(file.name)) fail('Duplicate filename.');
		names.add(file.name);
		if (file.size > spec.maxBytes) fail('The file exceeds the size limit.');
		if (file.size === 0 && spec.allowEmpty === false) fail('The file is empty.');
		total += file.size;
		if (total > (spec.maxTotalBytes ?? spec.maxBytes)) fail('The selection exceeds the total size limit.');
		if (spec.itemFields) {
			let parsed;
			try { parsed = JSON.parse(await file.text()); } catch { fail('Invalid JSON rules file.'); }
			try { validateRules(parsed, spec, name); } catch (error) { fail(error.message); }
		}
	}
	return files;
}

function validateValue(name, value, spec) {
	switch (spec.type) {
	case 'credential':
		if (typeof value !== 'string' || /[\r\n]/.test(value)) reject(name, 'Invalid credential.');
		break;
	case 'revision':
		if (typeof value !== 'string' || !/^[a-f0-9]{64}$/.test(value)) reject(name, 'Refresh to obtain a valid revision.');
		break;
	case 'enum':
		if (!spec.choices?.includes(value)) reject(name, 'Select a listed value.');
		break;
	case 'boolean':
		if (value === true && spec.trueUnavailable) reject(name, spec.trueUnavailable);
		if (typeof value !== 'boolean') reject(name, 'Choose an enabled or disabled setting.');
		break;
	case 'integer':
		if (!Number.isSafeInteger(value) || value < spec.min || value > spec.max) reject(name, 'Enter an integer within the allowed range.');
		break;
	case 'string': {
		if (typeof value !== 'string' || !value.isWellFormed()) reject(name, 'Enter valid text.');
		const length = encoder.encode(value).length, characters = Array.from(value).length;
		if (length < (spec.minBytes ?? 0) || length > spec.maxBytes || characters < (spec.minChars ?? 0) ||
			(spec.maxChars !== undefined && characters > spec.maxChars)) reject(name, value === '' ? 'This field is required.' : 'Text does not meet the allowed byte or character length.');
		if (spec.reserved?.includes(value.toLowerCase())) reject(name, 'Choose an unreserved name.');
		if (spec.directoryRoot && (!(value === spec.directoryRoot || value.startsWith(spec.directoryRoot + '/')) ||
			!value.slice(1).split('/').every(part => validFormat(part,'filename')))) {
			reject(name, 'Choose the managed directory or a named subdirectory beneath it.');
		}
		if (spec.format && !validFormat(value, spec.format)) {
			if (value === '') reject(name, 'This field is required.');
			if (spec.format === 'emailOrEmpty') reject(name, 'Enter a valid email address, or leave it empty.');
			if (spec.format === 'printableLine') reject(name, 'Enter a single line of printable text.');
			if (spec.format === 'accountName') reject(name, 'Enter a user name of up to 32 letters, digits, dots, underscores or hyphens, not starting with a hyphen.');
			if (spec.format === 'accountLocalGroupName') reject(name, 'Enter a group name of up to 16 letters, digits, dots, underscores or hyphens, not starting with a hyphen.');
			if (spec.format === 'accountGroupName') reject(name, 'Enter a group name of up to 64 letters, digits, dots, underscores, hyphens or inner spaces.');
			if (spec.format === 'accountExpiry') reject(name, 'Enter the date as MM/DD/YYYY, or leave it empty.');
			if (spec.format === 'privilegeId') reject(name, 'Enter a valid privilege identifier.');
			reject(name, spec.format === 'filename' ? 'Enter a valid filename.' : 'Enter a value in the specified network format.');
		}
		break;
	}
	case 'record': {
		if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).some(key => !Object.hasOwn(spec.fields, key))) {
			reject(name, 'Submit a record with its registered fields.');
		}
		for (const [key, field] of Object.entries(spec.fields)) {
			if (!Object.hasOwn(value, key) && !field.required) continue;
			try { validateValue(name, value[key], field); }
			catch (error) { reject(name, (field.label ?? key) + ' · ' + error.message); }
		}
		const relation = fieldError(value, spec.checks);
		if (relation) reject(name, relation.message);
		break;
	}
	case 'list':
		if (Array.isArray(value) && value.length < spec.minItems) {
			reject(name, spec.minItems === 1 ? 'Select at least one entry.' : 'Select at least ' + spec.minItems + ' entries.');
		}
		if (Array.isArray(value) && value.length > spec.maxItems) reject(name, 'Select no more than ' + spec.maxItems + ' entries.');
		if (!Array.isArray(value) || value.length < spec.minItems || value.length > spec.maxItems ||
			!['enum', 'string', 'integer', 'boolean', 'revision', 'record'].includes(spec.items?.type)) reject(name, 'Invalid selection count or item type.');
		for (const [index, item] of value.entries()) {
			try { validateValue(name, item, spec.items); }
			catch (error) { reject(name, 'Item ' + (index + 1) + ' · ' + error.message); }
		}
		if (spec.maxCsvBytes !== undefined && encoder.encode(value.join(',')).length > spec.maxCsvBytes) {
			reject(name, 'The list including commas exceeds ' + spec.maxCsvBytes + ' bytes.');
		}
		if (spec.unique) {
			const keys = spec.items.type === 'record' ? value.map(row => JSON.stringify(row, Object.keys(spec.items.fields)))
				: ['ipv6RoutedHost','ip','dnsUpstream','dnsEndpoint'].includes(spec.items.format) ? value.map(text => {
					const address = text.split('#', 1)[0];
					return address.includes(':') ? ipv6Bytes(address).join(':') : address;
				}) : value;
			if (new Set(keys).size !== value.length) reject(name, 'Choose distinct list items.');
		}
		break;
	case 'rules':
		validateRules(value, spec, name);
		break;
	default: reject(name, 'Unrecognized field type.');
	}
}

async function collect(form, definition) {
	const {descriptor, computed = {}} = definition;
	const values = Object.create(null);
	const input = new FormData(form);
	let uploadBytes = 0;
	for (const name of input.keys()) {
		if (!Object.hasOwn(descriptor.fields, name) || Object.hasOwn(computed, name)) reject(name, 'Unexpected form field.');
	}
	for (const [name, spec] of Object.entries(descriptor.fields)) {
		if (definition.included?.[name] && !definition.included[name]()) continue;
		const all = input.getAll(name);
		if (spec.type === 'file') {
			const files = await readFiles(all, spec, name);
			uploadBytes += files.reduce((sum, file) => sum + file.size, 0);
			if (descriptor.maxUploadBytes !== undefined && uploadBytes > descriptor.maxUploadBytes) {
				reject(name, 'The files across all upload fields exceed the combined limit.');
			}
			if (files.length) values[name] = spec.multiple ? files : files[0];
			continue;
		}
		if (all.length > 1) reject(name, 'Supply one value for this field.');
		const value = Object.hasOwn(computed, name) ? computed[name]() : all[0];
		if (spec.required && (value === undefined || (spec.type === 'credential' && value === ''))) reject(name, 'This field is required.');
		if (value === undefined) continue;
		validateValue(name, value, spec);
		values[name] = value;
	}
	const relation = fieldError(values, descriptor.checks);
	if (relation) reject(relation.field, relation.message);
	if (descriptor.encoding === 'json') {
		if (descriptor.maxRequestBytes && encoder.encode(JSON.stringify(values)).length > descriptor.maxRequestBytes) {
			throw new RequestError(413, {message: 'The submitted data exceeds the request size limit.'});
		}
		return values;
	}
	if (descriptor.encoding !== 'multipart') throw new Error('Unsupported form encoding.');
	const upload = new FormData();
	for (const [name, value] of Object.entries(values)) {
		if (descriptor.fields[name].type === 'list' && value.length === 0) upload.append(name, '[]');
		else if (descriptor.fields[name].multiple || descriptor.fields[name].type === 'list') {
			for (const item of value) upload.append(name + '[]', item);
		}
		else upload.append(name, value);
	}
	return upload;
}

function fileLabel(file) {
	return '“' + file.name.replace(/[\u0000-\u001f\u007f]/g, '�').slice(0, 80) + (file.name.length > 80 ? '…' : '') + '”';
}

export function showErrors(form, error) {
	let matched = false;
	for (const output of form.querySelectorAll('[data-error-for]')) {
		const name = output.dataset.errorFor;
		const message = Object.hasOwn(error?.fields ?? {}, name) ? error.fields[name] : '';
		output.textContent = typeof message === 'string' ? serverMessage(message) : '';
		const control = form.elements.namedItem(name) ?? form.querySelector('[data-computed="' + CSS.escape(name) + '"]');
		if (control instanceof HTMLElement) {
			if (output.textContent) {
				markInvalid(control, true);
				const group = control.closest('[data-settings-section]');
				if (group) {
					group.hidden = false;
					if (group instanceof HTMLDetailsElement) group.open = true;
				}
			}
			else markInvalid(control, false);
		}
		matched ||= Boolean(output.textContent);
	}
	const summary = form.querySelector('[data-form-error]');
	if (summary) summary.textContent = error && !matched ? serverMessage(error.message) : '';
}

// Ungranted, unsupported and unregistered forms stay inert. The server also sends form-action 'none'.
document.addEventListener('submit', event => {
	event.preventDefault();
	event.stopImmediatePropagation();
	runRegisteredForm(event.target);
}, true);

// What the toast says about a refused submission. A form in a table's action column has no room for the reason, so the toast
// carries it and the line in the cell is left to assistive technology; only a Save says that nothing was saved.
function failureText(form, button, error) {
	const count = Object.keys(error?.fields ?? {}).length;
	if (form.closest('.fs-actions, td')) {
		const lines = [...form.querySelectorAll('[data-error-for], [data-form-error]')].filter(line => line.textContent);
		for (const line of lines) line.classList.add('visually-hidden');
		return lines.map(line => line.textContent).join(' ') || serverMessage(error.message);
	}
	if (count) return translated('{count} fields need attention.', {count});
	const saves = button.textContent.toLowerCase().includes(translated('Save').toLowerCase());
	return saves ? translated('Nothing was saved. See the message on the form.') : translated('The action failed. See the message on the form.');
}

// A long form or dialog can hold the first bad field far from the button that was pressed: bring it into view.
function revealError(form) {
	const target = [...form.querySelectorAll('[aria-invalid="true"], [data-error-for]:not(:empty)')].find(element => element.offsetParent !== null);
	if (!target) return;
	if (target.hasAttribute('aria-invalid')) target.focus({preventScroll: true});
	target.scrollIntoView({block: 'center'});
}

// The error toast of a form's last failed submission; a new submission retracts it, so a later success never shows beside it.
const failureToasts = new WeakMap();

// `change(values)` may alter the collected values before they are sent (a header action that flips one setting), `confirm` is a
// text or function(values) for a question before sending, `reason` puts the server's reason in the error toast.
export async function runRegisteredForm(form, {change, confirm, reason = false} = {}) {
	const definition = registrations.get(form);
	if (!definition || pending.has(form)) return;
	const button = form.querySelector('[type=submit]');
	pending.add(form);
	button.disabled = true;
	showErrors(form);
	failureToasts.get(form)?.querySelector('.fs-toast-close')?.click();
	failureToasts.delete(form);
	try {
		const values = await collect(form, definition);
		if (definition.signal?.aborted || !form.isConnected) return;
		change?.(values);
		const message = (typeof confirm === 'function' ? confirm(values) : confirm) || definition.confirmation?.(values) || definition.descriptor.confirmation;
		if (message && !window.confirm(serverMessage(message))) return;
		await definition.execute(values);
	} catch (error) {
		if (form.isConnected && !definition.signal?.aborted) {
			showErrors(form, error);
			const why = reason ? Object.values(error?.fields ?? {}).find(text => typeof text === 'string' && text) ?? error?.message : '';
			const toast = notify(why ? serverMessage(why) : failureText(form, button, error), {kind: 'error'});
			if (toast) failureToasts.set(form, toast);
			// A tick later, so a tabbed editor has opened the tab of the bad field.
			if (Object.keys(error?.fields ?? {}).length) setTimeout(() => revealError(form), 0);
		}
	} finally {
		pending.delete(form);
		button.disabled = false;
	}
}

export function registerForm(form, definition) {
	registrations.set(form, definition);
	form.noValidate = true;
	form.querySelector('[type=submit]').disabled = false;
	form.querySelectorAll('fieldset[data-unlock]').forEach(fieldset => { fieldset.disabled = false; });
}
