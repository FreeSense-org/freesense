/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Interfaces > Assignments. The table of assigned interfaces (WAN, LAN, OPTn) with one network port select per row, the addresses
// and what uses each interface; Save changes the ports, Add interface opens a dialog for the next OPTn on a free port, Delete
// removes an unused OPTn after confirmation. The tab strip of the old page comes from the shell (NavigationDefinition, group
// `interfaces`): NIC Settings and Interface Groups are real pages, the interface types that are not ported yet are shown disabled. Every control comes from shared/ui.js roles.
import {applyChanges} from '../shared/apply-changes.js';
import {registerForm} from '../shared/commands.js';
import {settingsForm} from '../shared/settings-form.js';
import {addButton, pageAdd, el, errorOutput, formActions, formCancel, hint, modal, style} from '../shared/ui.js';
import {table} from '../shared/page-parts.js';
import {message as translated} from '../shared/language.js';

const endpoint = '/api/v1/interfaces/assignments';
const linkLabels = {up: 'link up', down: 'no link', admin_down: 'down', missing: 'not present'};
let serial = 0;

function portLabel(port) {
	const details = [port.mac, linkLabels[port.link] ?? port.link].filter(Boolean).join(', ');
	return port.name + (details ? ' (' + details + ')' : '');
}

function usageText(row) {
	return row.usage.map(use => use.area + (use.count > 1 ? ' (' + use.count + ')' : '')).join(', ');
}

function deleteForm(row, state, descriptor, api, signal, reload) {
	const form = el('form');
	const submit = el('button', translated('Delete'));
	submit.type = 'submit';
	style(submit, 'button.secondary', 'button.small');
	submit.setAttribute('aria-label', translated('Delete ') + row.label);
	if (!row.deletable) {
		submit.disabled = true;
		submit.title = row.usage.length ? 'In use: ' + usageText(row) : 'This interface cannot be deleted.';
	}
	form.append(submit, errorOutput('role'), errorOutput());
	registerForm(form, {descriptor, signal, computed: {revision: () => state.revision, role: () => row.role},
		async execute(body) {
			await api.request(descriptor.path, {method: descriptor.method, command: 'deleteInterface', body, signal});
			if (!signal.aborted) await reload('Interface ' + row.label + ' has been deleted.');
		}});
	if (!row.deletable) submit.disabled = true;
	return form;
}

function openAdd(target, state, descriptor, api, signal, reload) {
	const editor = modal({host: target, signal});
	const dialog = editor.dialog;
	target.append(dialog);
	const fields = {...descriptor.fields, device: {type: 'enum', label: 'Network port', required: true, choices: state.availableDevices}};
	const labels = Object.fromEntries(state.ports.map(port => [port.name, portLabel(port)]));
	settingsForm(dialog, {operation: 'addOptAssignment', descriptor: {...descriptor, fields, choiceLabels: {device: labels}},
		values: {revision: state.revision, device: state.availableDevices[0]}, title: 'Add interface', submit: 'Add', api, signal,
		saved: async receipt => {
			editor.close();
			await reload('Interface ' + receipt.role.toUpperCase() + ' has been added. Edit it to set its addresses.');
		}});
	const form = dialog.querySelector('form');
	const heading = dialog.querySelector('h2');
	heading.id = 'assign-dialog-' + (++serial);
	editor.labelBy(heading);
	form.append(hint(translated('The new interface is named ') + state.nextRole.toUpperCase() + ' and starts enabled without an address.'));
	formCancel(form, () => editor.close());
	editor.open();
}

export async function render(ctx) {
	const {target, api, signal, permissions} = ctx;
	const [state, registry] = await Promise.all([api.request(endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const ops = registry.operations ?? {};
	const save = ops.saveInterfaceAssignments;
	applyChanges(target, {operations: ops, operation: 'applyInterfaces', api, signal}).catch(() => {});
	const reload = message => ctx.reload(message);

	const selects = new Map();
	const note = el('span');
	const refresh = () => {
		const chosen = new Map();
		let changed = 0;
		for (const [role, {select, original}] of selects) {
			chosen.set(select.value, (chosen.get(select.value) ?? 0) + 1);
			if (select.value !== original) changed += 1;
		}
		for (const {select} of selects.values()) {
			if (chosen.get(select.value) > 1) select.setAttribute('aria-invalid', 'true');
			else select.removeAttribute('aria-invalid');
		}
		note.textContent = changed ? 'Port changes are not saved yet.' : '';
	};

	const rows = state.assignments.map(row => {
		const name = el('div');
		const link = el('a', row.label);
		link.href = '/interfaces/settings?if=' + row.role;
		if (permissions?.wan) link.dataset.page = '';
		name.append(link);
		if (!row.enabled) name.append(' ', el('span', translated('Disabled')));
		name.append(hint(row.role));
		let port;
		if (save) {
			const select = el('select');
			select.setAttribute('aria-label', translated('Network port for ') + row.label);
			const names = new Set();
			for (const choice of state.ports) { select.add(new Option(portLabel(choice), choice.name)); names.add(choice.name); }
			if (row.device && !names.has(row.device)) select.add(new Option(row.device + ' (not present)', row.device));
			select.value = row.device ?? '';
			style(select, 'select');
			select.addEventListener('change', refresh);
			selects.set(row.role, {select, original: row.device});
			port = select;
		} else {
			port = el('div');
			port.append(row.device ? portLabel(state.ports.find(item => item.name === row.device) ?? {name: row.device, link: row.link, mac: row.mac}) : 'None');
		}
		const addresses = el('div');
		for (const text of [row.ipv4, row.ipv6]) if (text) addresses.append(el('div', text));
		if (!addresses.childElementCount) addresses.append('None');
		const actions = el('div');
		style(actions, 'actions');
		if (permissions?.wan) {
			const edit = el('a', translated('Edit'));
			edit.href = '/interfaces/settings?if=' + row.role;
			edit.dataset.page = '';
			edit.setAttribute('aria-label', translated('Edit ') + row.label);
			actions.append(edit);
		}
		if (ops.deleteInterface && row.role !== 'wan' && row.role !== 'lan') actions.append(deleteForm(row, state, ops.deleteInterface, api, signal, reload));
		return [name, port, addresses, row.usage.length ? usageText(row) : translated('Not used'), actions];
	});
	if (rows.length) target.append(table(['Interface', 'Network port', 'Addresses', 'Used by', 'Actions'], rows));
	else target.append(el('p', translated('No interfaces are assigned.')));

	if (save && selects.size) {
		const form = el('form');
		const submit = el('button', translated('Save'));
		submit.type = 'submit';
		note.setAttribute('role', 'status');
		form.append(note, errorOutput('ports'), formActions(submit));
		target.append(form);
		registerForm(form, {descriptor: save, signal,
			computed: {revision: () => state.revision, ports: () => [...selects].map(([role, {select}]) => ({role, device: select.value}))},
			async execute(body) {
				const receipt = await api.request(save.path, {method: save.method, command: 'saveInterfaceAssignments', body, signal});
				if (!signal.aborted) await reload(receipt.message ?? 'Saved.');
			}});
	}
	if (ops.addOptAssignment) {
		if (state.availableDevices.length) {
			pageAdd(signal, target, addButton(translated('Add interface'), () => openAdd(target, state, ops.addOptAssignment, api, signal, reload)));
		} else {
			target.append(hint(translated('No network ports are available to assign.')));
		}
	}
	target.append(hint(translated('Ports that are members of a LAGG are not listed. Wireless interfaces must be created on the Wireless tab before they can be assigned.')));
	target.append(hint(translated('Port changes are saved to the configuration and take effect at next start.')));
}
