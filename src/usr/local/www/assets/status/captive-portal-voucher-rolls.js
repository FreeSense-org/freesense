/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > Captive Portal > Voucher Rolls (1.2 status_captiveportal_voucher_rolls.php): tiles and the use of each roll.
import {message as t} from '../shared/language.js';
import {recordList} from '../shared/record-list.js';
import {actionLink, banner, el, statTile} from '../shared/ui.js';
import {SERVICE, zoneLoad} from '../services/captive-portal-common.js';

export async function render(ctx) {
	const loaded = await zoneLoad(ctx, '/status/captive-portal/voucher-rolls');
	if (!loaded || !loaded.data.zone) return;
	const {data} = loaded;
	const {target: content, signal} = ctx;
	if (!data.enabled) content.append(banner(t('Vouchers are turned off for this zone.'), undefined, 'warn'));
	const total = name => data.rows.reduce((sum, row) => sum + row[name], 0);
	const tiles = el('div');
	tiles.className = 'fs-kpis mb-7';
	tiles.append(statTile(t('Rolls') + ' (' + t('{n} tickets', {n: total('count')}) + ')', data.rows.length), statTile(t('Ready'), total('ready')),
		statTile(t('Active'), total('active')), statTile(t('Used'), total('used')));
	content.append(tiles);
	recordList(content, {
		signal, rows: data.rows, search: t('Search rolls'), noun: t('roll'), nouns: t('rolls'), empty: t('No voucher rolls yet.'),
		buttons: [actionLink(t('Manage vouchers'), SERVICE + '/vouchers?zone=' + encodeURIComponent(data.zone), 'service')],
		text: row => '#' + row.number + ' ' + row.descr,
		columns: [
			{title: t('Roll #'), num: true, cell: row => '#' + row.number},
			{title: t('Minutes per ticket'), num: true, cell: row => String(row.minutes)},
			{title: t('Tickets'), num: true, cell: row => String(row.count)},
			{title: t('Used'), num: true, cell: row => String(row.used)},
			{title: t('Active'), num: true, cell: row => String(row.active)},
			{title: t('Ready'), num: true, cell: row => String(row.ready)},
			{title: t('Comment'), cell: row => row.descr},
		],
	});
}
