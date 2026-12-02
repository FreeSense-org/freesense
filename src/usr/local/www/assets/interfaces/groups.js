/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {addLink, pageAdd, style, el, labeled} from '../shared/ui.js';
import {registerForm} from '../shared/commands.js';
import {settingsForm} from '../shared/settings-form.js';
import {message as translated} from '../shared/language.js';

const page = '/interfaces/groups';
const endpoint = '/api/v1' + page;

function savedMessage(receipt, message) {
	return receipt.membership === 'pending'
		? message + ' Native membership is pending. Run freesense-ifgroups status from the console, then freesense-ifgroups reconcile.'
		: message;
}

function link(title, path) {
	const a = el('a', title);
	a.href = path;
	a.dataset.page = '';
	return a;
}

function memberLabels(members, labels) {
	return members.map(role => labels[role] ?? role.toUpperCase() + ' (unavailable)').join(', ');
}

function deleteForm(row, revision, descriptor, api, signal, navigate) {
	const form = el('form');
	const button = el('button', translated('Delete'));
	button.type = 'submit'; button.disabled = true; style(button, 'button.secondary');
	button.setAttribute('aria-label', translated('Delete ') + row.name);
	const error = el('p');
	error.dataset.formError = ''; style(error, 'error'); error.setAttribute('role', 'alert');
	form.append(button, error);
	registerForm(form, {descriptor, signal, computed: {revision: () => revision, id: () => row.id},
		confirmation: () => 'Delete interface group ' + row.name + '?',
		async execute(body) {
			const receipt = await api.request(descriptor.path, {method: descriptor.method, command: 'removeInterfaceGroup', body, signal});
			if (!signal.aborted) await navigate(page, savedMessage(receipt, 'Interface group deleted.'));
		}});
	return form;
}

export async function interfaceGroupsPage(content, api, signal, listing, permissions, table, navigate) {
	const selected = location.pathname.slice((page + '/edit').length);
	const [state, registry] = await Promise.all([api.request(listing ? endpoint : endpoint + '/edit' + selected, {signal}),
		api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const ops = registry.operations;
	const roles = state.availableRoles;
	const labels = Object.fromEntries(Object.entries(roles).map(([role, device]) => {
		const name = state.roleLabels[role];
		const title = role.toUpperCase();
		return [role, name && name.toUpperCase() !== title ? name + ' (' + title + ', ' + device + ')' : title + ' (' + device + ')'];
	}));
	if (!listing) {
		const row = state.group;
		const command = row ? 'editInterfaceGroup' : 'createInterfaceGroup';
		if (ops[command]) {
			settingsForm(content, {operation: command, descriptor: ops[command], api, signal, title: 'Interface Group Configuration',
				submit: 'Save', values: {members: [], ...row, availableRoles: Object.keys(roles), roleLabels: labels, revision: state.revision},
				saved: receipt => navigate(permissions.interfaceGroups ? page : page + '/edit/' + receipt.id, savedMessage(receipt, 'Interface group saved.'))});
			const id = content.querySelector('input[name="id"]');
			if (id) { id.type = 'hidden'; id.closest('[data-field]').hidden = true; }
		} else if (row) {
			content.append(table(['Name', 'Members', 'Description'], [[row.name, memberLabels(row.members, labels), row.description]]));
		} else {
			content.append(el('p', translated('Open an existing group using its edit link.')));
		}
		if (permissions.interfaceGroups) content.append(link('Back to Interface Groups', page));
		return;
	}
	if (ops.createInterfaceGroup) pageAdd(signal, content, addLink('Add group', page + '/edit'));
	if (!state.groups.length) {
		content.append(el('p', translated('No interface groups yet.')));
		return;
	}
	const search = el('input');
	search.type = 'search';
	labeled(content, translated('Search interface groups'), search);
	const actions = permissions.interfaceGroupEditor || ops.removeInterfaceGroup;
	const searchText = [];
	const rows = state.groups.map(row => {
		const cells = [row.name, memberLabels(row.members, labels), row.description];
		searchText.push(cells.join(' ').toLowerCase());
		if (actions) {
			const box = el('div'); style(box, 'actions');
			if (permissions.interfaceGroupEditor) {
				const edit = link(ops.editInterfaceGroup ? 'Edit' : 'View', page + '/edit/' + row.id);
				edit.setAttribute('aria-label', edit.textContent + ' ' + row.name);
				box.append(edit);
			}
			if (ops.removeInterfaceGroup) box.append(deleteForm(row, state.revision, ops.removeInterfaceGroup, api, signal, navigate));
			cells.push(box);
		}
		return cells;
	});
	const grid = table(['Name', 'Members', 'Description', ...(actions ? ['Actions'] : [])], rows);
	const empty = el('p', translated('No matching interface groups.'));
	empty.hidden = true;
	content.append(grid, empty);
	search.addEventListener('input', () => {
		const needle = search.value.toLowerCase();
		const visible = searchText.map(text => text.includes(needle));
		[...grid.querySelector('tbody').rows].forEach((row, index) => { row.hidden = !visible[index]; });
		empty.hidden = visible.includes(true);
		grid.hidden = !empty.hidden;
	}, {signal});
}
