/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {actionLink, asIconButton, el, emptyState, iconLink, labeled, pageActions, rowActions, toolbar, toolbarFill} from '../shared/ui.js';
import {registerForm} from '../shared/commands.js';
import {settingsForm} from '../shared/settings-form.js';

const page = '/services/dhcp/lan/mappings';
const endpoint = '/api/v1' + page;

function removeButton(row, revision, descriptor, api, signal, navigate) {
	const form = el('form');
	const submit = el('button', 'Delete');
	submit.type = 'submit'; submit.disabled = true;
	submit.setAttribute('aria-label', 'Delete ' + (row.hostname ?? row.address ?? row.mac ?? row.clientId));
	asIconButton(submit, 'delete', 'danger');
	const error = el('p'); error.dataset.formError = ''; error.setAttribute('role', 'alert');
	form.append(submit, error);
	registerForm(form, {descriptor, signal, computed:{revision:()=>revision, id:()=>row.id},
		confirmation:()=> 'Delete this static mapping?',
		async execute(body) {
			await api.request(descriptor.path, {method:descriptor.method, command:'removeDhcpMapping', body, signal});
			if (!signal.aborted) await navigate(page, 'Static mapping deleted. Apply the DNS resolver to withdraw its registered name.');
		}});
	return form;
}

export async function dhcpMappingsPage(content, api, signal, listing, permissions, table, navigate) {
	const selected = location.pathname.slice((page + '/edit').length);
	const params = new URLSearchParams(location.search);
	const query = !listing && !selected && (params.has('lease') || params.has('reservation')) ? params : undefined;
	const [draft, registry] = await Promise.all([api.request(listing ? endpoint : endpoint + '/edit' + selected, {signal,query}),
		api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const ops = registry.operations;
	const links = [];
	if (permissions.dhcp) links.push(actionLink('LAN DHCP settings', '/services/dhcp/lan', 'leases'));
	if (permissions.dhcpSettings) links.push(actionLink('DHCP Settings', '/services/dhcp/settings', 'sliders'));
	if (!listing && permissions.dhcp) links.push(actionLink('Static Mappings', page, 'table'));
	pageActions(signal, ...links);
	if (!listing) {
		const row = draft.mapping;
		const operation = row ? 'editDhcpMapping' : 'createDhcpMapping';
		if (ops[operation]) {
			content.append(el('p', 'Enter a MAC address or client identifier. Kea matches the MAC address when both are set. Leave the IP address empty for dynamic allocation.'));
			content.append(el('p', 'DNS registration uses the mapping domain, then the LAN domain, then the System domain. Only a fixed address with a hostname can register.'));
			settingsForm(content, {operation, descriptor:ops[operation], values:{...draft.seed,...row, revision:draft.revision},
				title:'Static Mapping', submit:'Save mapping', api, signal,
				saved:receipt=>navigate(permissions.dhcp ? page : page + '/edit/' + receipt.id,
					'Static mapping saved. Apply LAN DHCP to serve it and the DNS resolver to publish its registered name.')});
			const id = content.querySelector('input[name=id]');
			if (id) { id.type = 'hidden'; id.closest('[data-field]').hidden = true; }
		} else if (row) {
			content.append(table(['IP address','Hostname','MAC address','Client identifier','Description'],
				[[row.address ?? 'Dynamic',row.hostname ?? '',row.mac ?? '',row.clientId ?? '',row.description ?? '']]));
		}
		return;
	}
	const add = ops.createDhcpMapping ? actionLink('Add static mapping', page + '/edit', 'add') : null;
	if (!draft.mappings.length) { content.append(emptyState('No static mappings on this interface yet.', undefined, add ?? undefined)); return; }
	const bar = toolbar();
	const search = el('input'); search.type = 'search'; labeled(bar, 'Search IP, hostname, MAC or client identifier', search);
	if (add) bar.append(toolbarFill(), add);
	content.append(bar);
	const actions = permissions.dhcpMappingEditor || ops.removeDhcpMapping;
	const rows = draft.mappings.map(row => {
		const cells = [row.address ?? 'Dynamic',row.hostname ?? '',row.mac ?? '',row.clientId ?? '',row.description ?? ''];
		if (actions) {
			const box = rowActions();
			if (permissions.dhcpMappingEditor) box.append(iconLink(ops.editDhcpMapping ? 'edit' : 'info', ops.editDhcpMapping ? 'Edit' : 'View', page + '/edit/' + row.id));
			if (ops.removeDhcpMapping) box.append(removeButton(row, draft.revision, ops.removeDhcpMapping, api, signal, navigate));
			cells.push(box);
		}
		return cells;
	});
	const grid = table(['IP address','Hostname','MAC address','Client identifier','Description',...(actions ? ['Actions'] : [])], rows);
	const empty = el('p', 'No matching static mappings.'); empty.hidden = true;
	content.append(grid, empty);
	search.addEventListener('input', () => {
		const term = search.value.toLowerCase();
		const visible = rows.map(row => row.slice(0,5).join(' ').toLowerCase().includes(term));
		[...grid.querySelector('tbody').rows].forEach((row,index) => { row.hidden = !visible[index]; });
		empty.hidden = visible.includes(true); grid.hidden = !empty.hidden;
	}, {signal});
}
