/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {addLink, pageAdd, actionLink, el, errorOutput, formActions, hint, labeled, asIconButton, emptyState, iconLink, panel, rowActions} from '../shared/ui.js';
import {registerForm} from '../shared/commands.js';
import {message as translated} from '../shared/language.js';

const page = '/services/dns/domain-overrides';
const endpoint = '/api/v1' + page;

function removeForm(row, revision, descriptor, api, signal, navigate) {
	const form = el('form');
	const submit = el('button', translated('Delete'));
	submit.type = 'submit';
	submit.disabled = true;
	submit.setAttribute('aria-label', translated('Delete ') + row.domain + ' via ' + row.address);
	asIconButton(submit, 'delete', 'danger');
	form.append(submit, errorOutput());
	registerForm(form, {descriptor, signal, computed: {revision: () => revision, id: () => row.id},
		confirmation: () => 'Delete the upstream ' + row.address + ' for ' + row.domain + '?',
		async execute(body) {
			await api.request(descriptor.path, {method: descriptor.method, command: 'removeDnsDomainOverride', body, signal});
			if (!signal.aborted) await navigate(page, 'Domain override deleted. Apply the saved resolver configuration to activate the change.');
		}});
	return form;
}

function listing(content, data, operations, api, signal, permissions, table, navigate) {
	if (operations.createDnsDomainOverride) pageAdd(signal, content, addLink('Add domain override', page + '/edit'));
	if (!data.rows.length) {
		content.append(emptyState(translated('No domain overrides yet.')));
		return;
	}
	const rows = data.rows.map(row => {
		const actions = rowActions();
		if (permissions.dnsDomainEditor) {
			actions.append(iconLink('edit', 'Edit ' + row.domain + ' via ' + row.address, page + '/edit/' + row.id));
		}
		if (operations.removeDnsDomainOverride) {
			actions.append(removeForm(row, data.revision, operations.removeDnsDomainOverride, api, signal, navigate));
		}
		return [row.domain, row.address, row.effectivePort, row.zoneTls ? 'DNS over TLS' : 'DNS', row.hostname, row.description, actions];
	});
	content.append(table(['Domain','Upstream address','Port','Transport','TLS hostname','Description','Actions'], rows, {sortable: [0, 1]}));
}

function editor(content, data, operations, api, signal, permissions, navigate) {
	const row = data.row;
	const operation = row ? 'editDnsDomainOverride' : 'createDnsDomainOverride';
	const descriptor = operations[operation];
	if (!descriptor) {
		if (row) {
			content.append(el('h2', row.domain), el('p', row.address + ' on port ' + row.effectivePort),
				el('p', row.zoneTls ? 'DNS over TLS' : 'DNS'));
			if (row.hostname) content.append(el('p', translated('TLS certificate hostname ') + row.hostname));
			if (row.description) content.append(el('p', row.description));
		}
		else content.append(el('p', translated('Creating a domain override requires write access.')));
		return;
	}
	const form = el('form');
	const box = panel('Domain Override', false, {icon: 'sliders',
		help: 'A domain override exempts this suffix and its subdomains from DNSSEC validation, including when the upstream uses DNS over TLS.'});
	form.append(box);
	const computed = {revision: () => data.revision};
	if (row) computed.id = () => row.id;
	const controls = {};
	for (const key of ['domain','address','port','tls','hostname','description']) {
		const field = descriptor.fields[key];
		const input = el('input');
		input.type = {integer: 'number', boolean: 'checkbox', string: 'text'}[field.type];
		input.dataset.computed = key;
		if (field.type === 'boolean') input.checked = row?.[key] === true;
		else input.value = row?.[key] ?? '';
		if (field.type === 'integer') { input.min = field.min; input.max = field.max; }
		const error = errorOutput(key);
		error.id = 'domain-override-' + key + '-error';
		input.setAttribute('aria-describedby', error.id);
		labeled(box, field.label, input);
		box.append(error);
		controls[key] = input;
		computed[key] = () => {
			if (field.type === 'boolean') return input.checked;
			if (!field.required && (input.disabled || input.value === '')) return undefined;
			return field.type === 'integer' ? input.valueAsNumber : input.value;
		};
	}
	const certificate = controls.hostname.closest('[data-field]');
	function updateTransport() {
		certificate.hidden = controls.hostname.disabled = !controls.tls.checked;
	}
	controls.tls.addEventListener('change', updateTransport, {signal});
	updateTransport();
	box.append(hint(translated('Enabling TLS switches all upstreams for the same domain to TLS. Leave the port blank to use 53 for DNS or 853 for TLS.')));
	content.append(form);
	const submit = el('button', translated('Save domain override'));
	submit.type = 'submit';
	submit.disabled = true;
	form.append(formActions(...(permissions.resolver ? [actionLink(translated('Cancel'), page, 'close')] : []), submit));
	registerForm(form, {descriptor, computed, signal, async execute(body) {
		const receipt = await api.request(descriptor.path, {method: descriptor.method, command: operation, body, signal});
		if (!signal.aborted) await navigate(permissions.resolver ? page : page + '/edit/' + receipt.id,
			'Domain override saved. Apply the saved resolver configuration to activate the change.');
	}});
}

export async function dnsDomainsPage(content, api, signal, isList, permissions, table, navigate) {
	const suffix = isList ? '' : location.pathname.slice(page.length);
	const [state, registry] = await Promise.all([api.request(endpoint + suffix, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	if (isList) listing(content, state, registry.operations, api, signal, permissions, table, navigate);
	else editor(content, state, registry.operations, api, signal, permissions, navigate);
}
