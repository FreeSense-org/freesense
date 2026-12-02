/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {addLink, pageAdd, actionLink, asIconButton, el, emptyState, iconLink, labeled, pageActions, rowActions, toolbar} from '../shared/ui.js';
import {registerForm} from '../shared/commands.js';
import {settingsForm} from '../shared/settings-form.js';
import {help, optionSections, roleOf} from './dhcp-server.js';
import {annotate, textArea, withListHelp} from './dhcpv6.js';
import {message as translated} from '../shared/language.js';

const mappingSections = fields => [
	{title: 'Static Mapping', icon: 'dhcp', description: 'The client identity, its address and its name.',
		fields: ['interface', 'id', 'mac', 'clientId', 'address', 'staticArpEntry', 'hostname', 'description', 'registrationDomain', 'registrationPolicy']},
	{title: 'Server Options', icon: 'dns', disclosure: true, description: 'Options that differ from the interface.',
		fields: ['wins', 'dns', 'gateway', 'domain', 'domainSearchList']},
	...optionSections(fields),
];

const mappingsPage = role => '/services/dhcp/' + role + '/mappings';

function removeButton(row, role, revision, descriptor, api, signal, navigate) {
	const form = el('form');
	const submit = el('button', translated('Delete'));
	submit.type = 'submit'; submit.disabled = true;
	submit.setAttribute('aria-label', translated('Delete ') + (row.hostname ?? row.address ?? row.mac ?? row.clientId));
	asIconButton(submit, 'delete', 'danger');
	const error = el('p'); error.dataset.formError = ''; error.setAttribute('role', 'alert');
	form.append(submit, error);
	registerForm(form, {descriptor, signal, computed:{interface:()=>role, revision:()=>revision, id:()=>row.id},
		confirmation:()=> 'Delete this static mapping?',
		async execute(body) {
			await api.request(descriptor.path, {method:descriptor.method, command:'removeDhcpMapping', body, signal});
			if (!signal.aborted) await navigate(mappingsPage(role), 'Static mapping deleted. Apply the DNS resolver to withdraw its registered name.');
		}});
	return form;
}

export async function dhcpMappingsPage(content, api, signal, listing, permissions, table, navigate) {
	const role = roleOf(location.pathname);
	const page = mappingsPage(role);
	const endpoint = '/api/v1' + page;
	const selected = location.pathname.slice((page + '/edit').length);
	const params = new URLSearchParams(location.search);
	const query = !listing && !selected && (params.has('lease') || params.has('reservation')) ? params : undefined;
	const [draft, registry] = await Promise.all([api.request(listing ? endpoint : endpoint + '/edit' + selected, {signal,query}),
		api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const ops = registry.operations;
	const links = [];
	if (permissions.dhcp) links.push(actionLink(translated('DHCP server settings'), '/services/dhcp/' + role, 'leases'));
	if (!listing && permissions.dhcp) links.push(actionLink(translated('Static Mappings'), page, 'table'));
	pageActions(signal, ...links);
	if (!listing) {
		const row = draft.mapping;
		const operation = row ? 'editDhcpMapping' : 'createDhcpMapping';
		if (ops[operation]) {
			content.append(el('p', translated('Enter a MAC address or client identifier. Kea matches the MAC address when both are set. Leave the IP address empty for dynamic allocation.')));
			content.append(el('p', translated('DNS registration uses the mapping domain, then the interface domain, then the System domain. Only a fixed address with a hostname can register.')));
			const names = Object.keys(ops[operation].fields);
			const blank = {wins: [], dns: [], ntp: [], gateway: '', domain: '', domainSearchList: '', tftp: '', ldap: '', netboot: false, filename: '',
				rootPath: '', customKeaConfig: '', staticArpEntry: false};
			settingsForm(content, {operation, descriptor: withListHelp({...ops[operation], checks: draft.checks}, help),
				values:{...blank, ...draft.seed,...row, interface:role, revision:draft.revision},
				sections: mappingSections(names), accordion: 'dhcp-mapping', alwaysSubmit: Object.keys(blank),
				fieldEditors: {byName: {customKeaConfig: textArea('JSON Configuration')}},
				title:'Static Mapping', submit:'Save mapping', api, signal,
				saved:receipt=>navigate(permissions.dhcp ? page : page + '/edit/' + receipt.id,
					'Static mapping saved. Apply the DHCP server to serve it and the DNS resolver to publish its registered name.')});
			annotate(content.querySelector('form'), help);
			for (const name of ['id', 'interface']) {
				const field = content.querySelector('form [name="' + name + '"]')?.closest('[data-field]');
				if (field) field.hidden = true;
			}
		} else if (row) {
			content.append(table(['IP address','Hostname','MAC address','Client identifier','Description'],
				[[row.address ?? 'Dynamic',row.hostname ?? '',row.mac ?? '',row.clientId ?? '',row.description ?? '']]));
		}
		return;
	}
	const add = ops.createDhcpMapping ? addLink('Add static mapping', page + '/edit') : null;
	if (!draft.mappings.length) {
		const empty = emptyState(translated('No static mappings on this interface yet.'));
		if (add) pageAdd(signal, empty, add);
		content.append(empty);
		return;
	}
	const bar = toolbar();
	const search = el('input'); search.type = 'search'; labeled(bar, translated('Search IP, hostname, MAC or client identifier'), search);
	if (add) pageAdd(signal, bar, add);
	content.append(bar);
	const actions = permissions.dhcpMappingEditor || ops.removeDhcpMapping;
	const rows = draft.mappings.map(row => {
		const cells = [row.address ?? 'Dynamic',row.hostname ?? '',row.mac ?? '',row.clientId ?? '',row.description ?? ''];
		if (actions) {
			const box = rowActions();
			if (permissions.dhcpMappingEditor) box.append(iconLink(ops.editDhcpMapping ? 'edit' : 'info', ops.editDhcpMapping ? 'Edit' : 'View', page + '/edit/' + row.id));
			if (ops.removeDhcpMapping) box.append(removeButton(row, role, draft.revision, ops.removeDhcpMapping, api, signal, navigate));
			cells.push(box);
		}
		return cells;
	});
	const grid = table(['IP address','Hostname','MAC address','Client identifier','Description',...(actions ? ['Actions'] : [])], rows);
	const empty = el('p', translated('No matching static mappings.')); empty.hidden = true;
	content.append(grid, empty);
	search.addEventListener('input', () => {
		const term = search.value.toLowerCase();
		const visible = rows.map(row => row.slice(0,5).join(' ').toLowerCase().includes(term));
		[...grid.querySelector('tbody').rows].forEach((row,index) => { row.hidden = !visible[index]; });
		empty.hidden = visible.includes(true); grid.hidden = !empty.hidden;
	}, {signal});
}
