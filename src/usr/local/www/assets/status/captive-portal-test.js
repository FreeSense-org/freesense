/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > Captive Portal > Test Vouchers (1.2 status_captiveportal_test.php): checks codes without using them.
import {message as t, serverMessage} from '../shared/language.js';
import {settingsForm} from '../shared/settings-form.js';
import {badge, banner, el, panel} from '../shared/ui.js';
import {zoneLoad} from '../services/captive-portal-common.js';

export async function render(ctx) {
	const loaded = await zoneLoad(ctx, '/status/captive-portal/test');
	if (!loaded || !loaded.data.zone) return;
	const {data, operations} = loaded;
	const {target: content, api, signal} = ctx;
	const descriptor = operations.testVouchers;
	if (!data.enabled) content.append(banner(t('Vouchers are turned off for this zone.'), undefined, 'warn'));
	if (!descriptor) return;
	const results = el('div');
	settingsForm(content, {operation: 'testVouchers', descriptor: {...descriptor, fields: {...descriptor.fields,
		vouchers: {...descriptor.fields.vouchers, help: 'One code per line, or separated by spaces. Testing does not use them.'}}},
		values: {vouchers: ''}, title: t('Test Vouchers'), submit: t('Test'), api, signal, hidden: {zone: () => data.zone},
		textareas: ['vouchers'], sections: [{title: t('Vouchers'), icon: 'service', fields: ['vouchers']}],
		saved: async receipt => {
			const box = panel(t('Result'), false, {icon: 'check'});
			const body = el('div');
			body.className = 'p-5';
			const list = el('ul');
			list.className = 'mt-3 mb-0';
			for (const line of receipt.lines) list.append(el('li', line));
			body.append(receipt.granted ? badge(t('Valid'), 'pass') : badge(t('Invalid'), 'block'), list);
			box.append(body);
			results.replaceChildren(box);
			ctx.message(serverMessage(receipt.message));
		}});
	results.className = 'mt-7';
	content.append(results);
}
