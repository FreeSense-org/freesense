/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > Captive Portal > Vouchers (1.2 services_captiveportal_vouchers.php and _edit.php): the rolls with CSV
// export, and the voucher settings (keys, character set, bit sizes, messages) in a dialog.
import {message as t, serverMessage} from '../shared/language.js';
import {recordList} from '../shared/record-list.js';
import {editorDialog, rowCommand, settingsForm} from '../shared/settings-form.js';
import {banner, button, el, iconButton} from '../shared/ui.js';
import {download, loadZone} from './captive-portal-common.js';

const PAGE = '/services/captive-portal/vouchers';

const HELP = {
	publickey: 'RSA public key (up to 64 bit) in PEM format, used to check vouchers.',
	privatekey: 'RSA private key (up to 64 bit) in PEM format, used to export vouchers. Leave empty to keep the stored key.',
	charset: 'Tickets are written with these characters. It should avoid look-alikes such as 0 and O or l and 1.',
	rollbits: 'Bits for the Roll Id, 1 to 31. The sum of Roll, Ticket and Checksum bits must be one below the key size.',
	ticketbits: 'Bits for the Ticket Id, 1 to 16.', checksumbits: 'Bits reserved to detect typing errors, 1 to 31.',
	magic: 'A number kept in every voucher and checked on verification.',
	descrmsgnoaccess: 'Shown for an invalid voucher.', descrmsgexpired: 'Shown for an expired voucher.',
	number: 'Roll number (0 up to the maximum of the Roll bits) found in every voucher of the roll.',
	minutes: 'Time of access each voucher gives, in minutes.', count: 'Changing this marks all vouchers of the roll unused again.',
	descr: 'Kept for your reference only.',
};

export async function render(ctx) {
	const loaded = await loadZone(ctx, PAGE);
	if (!loaded) return;
	const {data, operations, done} = loaded;
	const {target: content, api, signal} = ctx;
	const zone = data.zone;
	const settings = data.settings;
	const withHelp = (name, descriptor) => ({...descriptor, fields: Object.fromEntries(Object.entries(descriptor.fields)
		.map(([key, field]) => [key, HELP[key] ? {...field, help: HELP[key]} : field]))});

	const openSettings = () => editorDialog({host: content, signal}, body => {
		const descriptor = withHelp('saveVoucherSettings', operations.saveVoucherSettings);
		settingsForm(body, {operation: 'saveVoucherSettings', descriptor, values: {...settings, revision: data.revision, privatekey: ''},
			title: t('Voucher settings'), submit: t('Save'), api, signal, hidden: {zone: () => zone}, saved: done,
			alwaysSubmit: ['privatekey'], textareas: ['publickey', 'privatekey'],
			sections: [
				{title: t('Keys'), icon: 'key', fields: ['enable', 'publickey', 'privatekey']},
				{title: t('Voucher format'), icon: 'settings', fields: ['charset', 'rollbits', 'ticketbits', 'checksumbits', 'magic']},
				{title: t('Messages'), icon: 'notifications', fields: ['descrmsgnoaccess', 'descrmsgexpired']},
			]});
		const generate = operations.generateVoucherKeys;
		const form = body.querySelector('form');
		if (!generate) return;
		const keys = button(t('Generate new keys'), async () => {
			keys.disabled = true;
			try {
				const pair = await api.request(generate.path, {method: generate.method, command: 'generateVoucherKeys', body: {zone, revision: data.revision}, signal});
				form.elements.namedItem('publickey').value = pair.public;
				form.elements.namedItem('privatekey').value = pair.private;
				ctx.message(serverMessage(pair.message));
			} catch (error) {
				ctx.message(serverMessage(error.message));
			} finally {
				keys.disabled = false;
			}
		});
		const row = el('div');
		row.className = 'd-flex justify-content-end p-5';
		row.append(keys);
		form.elements.namedItem('publickey').closest('[data-form-panel]').append(row);
	});

	const openRoll = (operation, title, values, hidden) => editorDialog({host: content, signal}, body => {
		const descriptor = withHelp(operation, operations[operation]);
		settingsForm(body, {operation, descriptor, values: {revision: data.revision, ...values}, title, submit: t('Save'), api, signal,
			hidden: {zone: () => zone, ...hidden}, saved: done,
			sections: [{title: t('Voucher roll'), icon: 'service', fields: ['number', 'minutes', 'count', 'descr']}]});
	});

	if (!settings.enable) content.append(banner(t('Vouchers are turned off for this zone. Turn them on under Voucher settings to create rolls.'), undefined, 'warn'));
	const buttons = [];
	if (operations.saveVoucherSettings) buttons.push(button(t('Voucher settings'), openSettings));
	if (operations.createVoucherRoll && settings.enable) {
		buttons.push(button(t('Add roll'), () => openRoll('createVoucherRoll', t('Add voucher roll'), {number: '', minutes: '', count: '', descr: ''}, {}), ''));
	}
	recordList(content, {
		signal, buttons,
		rows: data.rolls.map((roll, index) => ({...roll, index})),
		search: t('Search rolls'), noun: t('roll'), nouns: t('rolls'), empty: t('No voucher rolls yet.'),
		text: row => [String(row.number), row.descr].join(' '),
		columns: [
			{title: t('Roll #'), num: true, cell: row => '#' + row.number},
			{title: t('Minutes per ticket'), num: true, cell: row => String(row.minutes)},
			{title: t('Tickets'), num: true, cell: row => String(row.count)},
			{title: t('Comment'), cell: row => row.descr},
		],
		actions: row => {
			const name = t('roll {number}', {number: row.number});
			const list = [iconButton('download', t('Export {name} as CSV', {name}), async () => {
				try {
					download(await api.request('/api/v1' + PAGE + '/export/' + row.index, {signal, query: new URLSearchParams({zone})}));
				} catch (error) {
					ctx.message(serverMessage(error.message));
				}
			})];
			if (operations.editVoucherRoll) {
				list.push(iconButton('edit', t('Edit {name}', {name}), () => openRoll('editVoucherRoll', t('Edit {name}', {name}),
					{number: String(row.number), minutes: String(row.minutes), count: String(row.count), descr: row.descr}, {index: () => row.index})));
			}
			if (operations.removeVoucherRoll) {
				list.push(rowCommand({icon: 'delete', label: t('Delete {name}', {name}), command: 'removeVoucherRoll', descriptor: operations.removeVoucherRoll,
					values: {zone, revision: data.revision, index: row.index}, danger: true,
					confirmation: t('Delete {name}? Its vouchers stop working.', {name}), api, signal, done}));
			}
			return list;
		},
	});
}
