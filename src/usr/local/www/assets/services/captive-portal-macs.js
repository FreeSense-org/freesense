/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > Captive Portal > MACs (1.2 services_captiveportal_mac.php): pass or block a hardware address.
import {message as t} from '../shared/language.js';
import {badge, el} from '../shared/ui.js';
import {bandwidth, recordTab} from './captive-portal-common.js';

export async function render(ctx) {
	return recordTab(ctx, {
		path: '/services/captive-portal/macs',
		operations: ['createCaptivePortalMac', 'editCaptivePortalMac', 'removeCaptivePortalMac'],
		addTitle: t('Add MAC address'), noun: t('MAC address'), nouns: t('MAC addresses'), empty: t('No MAC addresses are listed.'),
		section: {title: t('Pass-through MAC'), icon: 'network'},
		defaults: {action: 'pass', mac: '', descr: '', bw_up: '', bw_down: ''},
		values: row => ({action: row.action, mac: row.mac, descr: row.descr ?? '', bw_up: row.bw_up ?? '', bw_down: row.bw_down ?? ''}),
		choiceLabels: () => ({action: {pass: t('Pass'), block: t('Block')}}),
		help: {action: 'Pass lets the card through without signing in; Block refuses its sign-in.', mac: '6 hex octets separated by colons, optionally with a mask (aa:bb:cc:00:00:00/24).',
			bw_up: 'Enter a limit for this card, or leave empty for no limit.', bw_down: 'Enter a limit for this card, or leave empty for no limit.'},
		name: row => row.mac, search: row => [row.mac, row.descr ?? '', row.action].join(' '),
		columns: [
			{title: t('Action'), cell: row => badge(row.action === 'block' ? t('Block') : t('Pass'), row.action === 'block' ? 'block' : 'pass')},
			{title: t('MAC Address'), cell: row => el('code', row.mac)},
			{title: t('Description'), cell: row => row.descr ?? ''},
			{title: t('Bandwidth up/down'), cell: bandwidth},
		],
	});
}
