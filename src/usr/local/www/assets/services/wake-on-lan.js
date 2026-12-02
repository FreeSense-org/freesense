/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > Wake-on-LAN, as on 1.2: saved devices with Wake, Edit and Delete, Wake all, Wake a MAC address and Add
// device. DHCP lease shortcuts arrive as ?add=1&interface=&mac=&descr= (add) or ?interface=&mac= (wake a MAC).
import {registerForm} from '../shared/commands.js';
import {message as t, serverMessage} from '../shared/language.js';
import {notify} from '../shared/notify.js';
import {recordList} from '../shared/record-list.js';
import {editorDialog, rowCommand, settingsForm} from '../shared/settings-form.js';
import {button, el, errorOutput, hint, iconButton, tableWrap, theme} from '../shared/ui.js';

const PAGE = '/services/wake-on-lan';

function dialog({host, signal, api, operation, descriptor, title, submit, values, hidden, saved}) {
	editorDialog({host, signal}, body => {
		settingsForm(body, {operation, descriptor, values, title, submit, api, signal, hidden, saved,
			sections: [{title: t('Device'), icon: 'power', fields: Object.keys(descriptor.fields).filter(name => !['revision', 'index'].includes(name))}]});
		body.querySelector('[name="mac"]').placeholder = 'xx:xx:xx:xx:xx:xx';
	});
}

export async function render(ctx) {
	const {target: content, api, signal} = ctx;
	const [data, registry] = await Promise.all([api.request('/api/v1' + PAGE, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const operations = registry.operations;
	const names = data.interfaces;
	const first = names.lan ? 'lan' : Object.keys(names)[0];
	const done = receipt => ctx.navigate(PAGE, serverMessage(receipt.message));
	const edit = (row, title) => dialog({host: content, signal, api, operation: 'saveWakeDevice', title, submit: t('Save'),
		descriptor: {...operations.saveWakeDevice, fields: {...operations.saveWakeDevice.fields,
			interface: {...operations.saveWakeDevice.fields.interface, help: 'The interface the computer is connected to.'}}},
		values: {revision: data.revision, interface: row.interface ?? first, mac: row.mac ?? '', descr: row.descr ?? ''},
		hidden: {index: () => row.index}, saved: done});
	const wakeOne = row => dialog({host: content, signal, api, operation: 'wakeDevice', title: t('Wake a MAC address'), submit: t('Wake'),
		descriptor: operations.wakeDevice, values: {interface: row.interface ?? first, mac: row.mac ?? ''}, hidden: {}, saved: done});

	const buttons = [];
	if (operations.wakeAllDevices && data.devices.length) {
		const form = el('form');
		const submit = button(t('Wake all'), null);
		submit.type = 'submit';
		form.append(submit);
		form.append(errorOutput());
		registerForm(form, {descriptor: operations.wakeAllDevices, signal, computed: {revision: () => data.revision},
			confirmation: () => t('Send a magic packet to all {count} devices?', {count: data.devices.length}),
			async execute(body) {
				const receipt = await api.request(operations.wakeAllDevices.path, {method: 'PUT', command: 'wakeAllDevices', body, signal});
				if (!signal.aborted) done(receipt);
			}});
		buttons.push(form);
	}
	if (operations.wakeDevice) buttons.push(button(t('Wake a MAC address'), () => wakeOne({})));
	// One row of equally high buttons.
	for (const item of buttons) for (const control of [item, ...item.querySelectorAll('button')]) control.classList.remove(theme['button.small']);

	recordList(content, {
		signal, buttons,
		create: operations.saveWakeDevice ? {label: t('Add device'), open: () => edit({}, t('Add device'))} : null,
		rows: data.devices,
		search: t('Search devices, MAC addresses'), noun: t('device'), nouns: t('devices'),
		empty: t('No devices saved yet.'), emptyDetail: t('Save the machines you wake regularly, or wake any MAC address directly.'),
		text: row => [row.descr, names[row.interface] ?? row.interface, row.mac].join(' '),
		columns: [
			{title: t('Device'), cell: row => row.descr || t('(no description)')},
			{title: t('Interface'), cell: row => names[row.interface] ?? row.interface},
			{title: t('MAC address'), cell: row => el('code', row.mac.toLowerCase())},
		],
		actions: row => {
			const name = row.descr || row.mac;
			const list = [];
			if (operations.wakeDevice) {
				list.push(rowCommand({icon: 'power', label: t('Wake {name}', {name}), command: 'wakeDevice', descriptor: operations.wakeDevice,
					values: {interface: row.interface, mac: row.mac.toLowerCase()}, api, signal, done}));
			}
			if (operations.saveWakeDevice) list.push(iconButton('edit', t('Edit device {name}', {name}), () => edit(row, t('Edit device {name}', {name}))));
			if (operations.removeWakeDevice) {
				list.push(rowCommand({icon: 'delete', label: t('Delete device {name}', {name}), command: 'removeWakeDevice',
					descriptor: operations.removeWakeDevice, values: {revision: data.revision, index: row.index}, danger: true,
					confirmation: t('Delete device {name}?', {name}), api, signal, done}));
			}
			return list;
		},
	});
	const note = hint(t('Wake-on-LAN powers on a computer by sending it a magic packet. Its network card must support it and have it enabled.'));
	note.classList.add('mt-5');
	content.append(note);

	// A shortcut from the DHCP leases opens its dialog once; the address bar is cleaned so a reload does not repeat it.
	const query = new URLSearchParams(location.search);
	if (!query.has('mac')) return;
	const shortcut = {interface: names[query.get('interface')] ? query.get('interface') : first, mac: query.get('mac'), descr: query.get('descr') ?? ''};
	history.replaceState(history.state, '', PAGE);
	if (query.get('add') === '1' && operations.saveWakeDevice) edit(shortcut, t('Add device'));
	else if (operations.wakeDevice) wakeOne(shortcut);
}

// ---- Dashboard widget "Wake-on-LAN" (1.2) -------------------------------------------------------------------------------------
export function wakeOnLanWidget(data, {api, operations}) {
	if (!data.devices.length) return el('p', t('No devices saved yet.'));
	const grid = el('table');
	const head = grid.createTHead().insertRow();
	for (const title of ['Device', 'MAC address', 'Actions']) {
		const cell = el('th', t(title));
		cell.scope = 'col';
		if (title === 'Actions') cell.className = 'fs-actions-col';
		head.append(cell);
	}
	const body = grid.createTBody();
	for (const row of data.devices) {
		const line = body.insertRow();
		const name = row.descr || row.mac;
		line.insertCell().textContent = name;
		line.insertCell().append(el('code', row.mac.toLowerCase()));
		const cell = line.insertCell();
		if (operations.wakeDevice) {
			cell.append(rowCommand({icon: 'power', label: t('Wake {name}', {name}), command: 'wakeDevice', descriptor: operations.wakeDevice,
				values: {interface: row.interface, mac: row.mac.toLowerCase()}, api, signal: new AbortController().signal,
				done: receipt => notify(serverMessage(receipt.message))}));
		}
	}
	return tableWrap(grid);
}
