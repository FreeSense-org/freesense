/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {style, el, errorOutput, labeled, asIconButton, countLabel, emptyState, iconLink, rowActions, toolbar, toolbarFill} from '../shared/ui.js';
import {registerForm} from '../shared/commands.js';
import {listEditor} from '../shared/settings-form.js';

import {table} from '../shared/page-parts.js';

const page = '/services/dns/host-overrides';
const endpoint = '/api/v1' + page;
const fullName = row => row.host ? row.host + '.' + row.domain : row.domain;

function link(label, path) {
	const a = el('a', label); a.href = path; a.dataset.page = ''; return a;
}

function deleteForm(row, revision, descriptor, api, signal, navigate) {
	const form = el('form'), submit = el('button', 'Delete');
	submit.type = 'submit'; submit.disabled = true;
	submit.setAttribute('aria-label', 'Delete ' + fullName(row));
	asIconButton(submit, 'delete', 'danger');
	form.append(submit, errorOutput());
	registerForm(form, {descriptor, signal, computed: {revision: () => revision, id: () => row.id},
		confirmation: () => 'Delete ' + fullName(row) + ' and its additional names?',
		async execute(body) {
			await api.request(descriptor.path, {method: descriptor.method, command: 'removeDnsHostOverride', body, signal});
			if (!signal.aborted) await navigate(page, 'Host override deleted. Apply the saved resolver configuration to activate the change.');
		}});
	return form;
}

function listing(content, draft, operations, api, signal, table, navigate, permissions) {
	if (operations.createDnsHostOverride) content.append(link('Add host override', page + '/edit'));
	if (!draft.rows.length) { content.append(emptyState('No host overrides yet.')); return; }
	const bar = toolbar();
	const search = labeled(bar, 'Search host overrides', el('input'));
	search.type = 'search';
	const count = countLabel('host override');
	bar.append(toolbarFill(), count);
	content.append(bar);
	const results = el('section'); content.append(results);
	function display() {
		const term = search.value.toLowerCase().trim();
		const body = [];
		for (const row of draft.rows) {
			const aliases = row.aliases.map(fullName).join(', ');
			if (term && ![fullName(row), aliases, row.description, ...row.addresses].some(value => value.toLowerCase().includes(term))) continue;
			const host = el('div'); host.append(row.host || '(domain)');
			if (aliases) host.append(el('small', 'Additional names: ' + aliases));
			const actions = rowActions();
			if (permissions.dnsHostEditor) actions.append(iconLink('edit', 'Edit ' + fullName(row), page + '/edit/' + row.id));
			if (operations.removeDnsHostOverride) actions.append(deleteForm(row, draft.revision, operations.removeDnsHostOverride, api, signal, navigate));
			body.push([host, row.domain, row.addresses.join(', '), row.description, actions]);
		}
		results.replaceChildren(body.length ? table(['Host','Parent domain of host','IP to return for host','Description','Actions'], body, {sortable: [0, 1]})
			: emptyState('No matching host overrides.'));
		count.update(body.length);
	}
	search.addEventListener('input', display); display();
}

function editor(content, state, ops, api, signal, navigate, permissions) {
	const row = state.row, command = row ? 'editDnsHostOverride' : 'createDnsHostOverride';
	const descriptor = ops[command];
	if (!descriptor) {
		if (row) content.append(el('h2', fullName(row)), el('p', row.addresses.join(', ')), el('p', row.description),
			el('p', row.aliases.map(fullName).join(', ')));
		else content.append(el('p', 'Creating a host override requires write access.'));
		return;
	}
	const form = el('form'); content.append(form); form.append(el('h2', 'Host Override Options'));
	const fields = descriptor.fields, computed = {revision: () => state.revision};
	if (row) computed.id = () => row.id;
	for (const key of ['host','domain','addresses','description','aliases']) {
		const field = fields[key];
		if (field.type === 'list') {
			const widget = listEditor(key, field, row?.[key] ?? (key === 'addresses' ? [''] : []));
			form.append(widget.group); computed[key] = widget.read;
		} else {
			const input = labeled(form, field.label, el('input')); input.value = row?.[key] ?? '';
			input.dataset.computed = key;
			computed[key] = () => field.required || input.value ? input.value : undefined;
		}
		form.append(errorOutput(key));
	}
	const submit = el('button', 'Save'); submit.type = 'submit'; submit.disabled = true;
	form.append(submit, errorOutput());
	if (permissions.resolver) form.append(link('Cancel', page));
	registerForm(form, {descriptor, computed, signal, async execute(body) {
		const receipt = await api.request(descriptor.path, {method: descriptor.method, command, body, signal});
		if (!signal.aborted) await navigate(permissions.resolver ? page : page + '/edit/' + receipt.id,
			'Host override saved. Apply the saved resolver configuration to activate the change.');
	}});
}

async function dnsHostsPage(content, api, signal, isList, permissions, table, navigate) {
	const selected = location.pathname.slice(page.length);
	const [state, registry] = await Promise.all([api.request(endpoint + (isList ? '' : selected), {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	if (isList) listing(content, state, registry.operations, api, signal, table, navigate, permissions);
	else editor(content, state, registry.operations, api, signal, navigate, permissions);
}

export async function render(ctx) {
	const listing = ctx.subPath === '';
	if (!listing) ctx.setTitle(ctx.id === null ? 'Add host override' : 'Edit host override');
	await dnsHostsPage(ctx.target, ctx.api, ctx.signal, listing, ctx.permissions, table, ctx.navigate);
}
