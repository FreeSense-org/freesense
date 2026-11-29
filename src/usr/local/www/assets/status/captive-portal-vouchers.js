/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > Captive Portal > Active Vouchers (1.2 status_captiveportal_vouchers.php).
import {message as t} from '../shared/language.js';
import {recordList} from '../shared/record-list.js';
import {actionLink, badge, banner, el} from '../shared/ui.js';
import {SERVICE, zoneLoad} from '../services/captive-portal-common.js';

const when = seconds => new Date(seconds * 1000).toLocaleString();

export async function render(ctx) {
	const loaded = await zoneLoad(ctx, '/status/captive-portal/vouchers');
	if (!loaded || !loaded.data.zone) return;
	const {data} = loaded;
	const {target: content, signal} = ctx;
	if (!data.enabled) content.append(banner(t('Vouchers are turned off for this zone.'), undefined, 'warn'));
	const left = row => Math.max(0, Math.floor((row.expires - Date.now() / 1000) / 60));
	recordList(content, {
		signal, rows: data.rows, search: t('Search vouchers'), noun: t('voucher'), nouns: t('vouchers'), empty: t('No vouchers are in use.'),
		buttons: [actionLink(t('Manage vouchers'), SERVICE + '/vouchers?zone=' + encodeURIComponent(data.zone), 'service')],
		text: row => row.voucher + ' ' + t('roll {number}', {number: row.roll}),
		columns: [
			{title: t('Voucher'), cell: row => el('code', row.voucher)},
			{title: t('Roll'), num: true, cell: row => String(row.roll)},
			{title: t('Status'), cell: row => left(row) < 15 ? badge(t('Expiring'), 'warn') : badge(t('Active'), 'pass')},
			{title: t('Activated at'), cell: row => when(row.activated)},
			{title: t('Expires in'), cell: row => t('{n} min', {n: left(row)})},
			{title: t('Expires at'), cell: row => when(row.expires)},
		],
	});
}
