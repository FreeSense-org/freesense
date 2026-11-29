/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > Captive Portal > Expire Vouchers (1.2 status_captiveportal_expire.php): marks codes used and ends their sessions.
import {message as t, serverMessage} from '../shared/language.js';
import {settingsForm} from '../shared/settings-form.js';
import {banner} from '../shared/ui.js';
import {zoneLoad} from '../services/captive-portal-common.js';

export async function render(ctx) {
	const loaded = await zoneLoad(ctx, '/status/captive-portal/expire');
	if (!loaded || !loaded.data.zone) return;
	const {data, operations} = loaded;
	const {target: content, api, signal} = ctx;
	const descriptor = operations.expireVouchers;
	if (!data.enabled) content.append(banner(t('Vouchers are turned off for this zone.'), undefined, 'warn'));
	if (!descriptor) return;
	content.append(banner(t('Expired vouchers cannot be used again, and sessions using them are ended.'), undefined, 'warn'));
	settingsForm(content, {operation: 'expireVouchers', descriptor: {...descriptor, confirmation: t('Expire these vouchers?'), fields: {...descriptor.fields,
		vouchers: {...descriptor.fields.vouchers, help: 'One code per line, or separated by spaces.'}}},
		values: {vouchers: ''}, title: t('Expire Vouchers'), submit: t('Expire'), danger: true, api, signal, hidden: {zone: () => data.zone},
		textareas: ['vouchers'], sections: [{title: t('Vouchers'), icon: 'service', fields: ['vouchers']}],
		saved: async receipt => ctx.message(serverMessage(receipt.message))});
}
