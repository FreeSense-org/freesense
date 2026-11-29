/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > Captive Portal > Allowed IP Addresses (1.2 services_captiveportal_ip.php).
import {message as t} from '../shared/language.js';
import {el} from '../shared/ui.js';
import {bandwidth, directions, recordTab} from './captive-portal-common.js';

export async function render(ctx) {
	return recordTab(ctx, {
		path: '/services/captive-portal/allowed-ips',
		operations: ['createCaptivePortalAllowedIp', 'editCaptivePortalAllowedIp', 'removeCaptivePortalAllowedIp'],
		addTitle: t('Add allowed IP address'), noun: t('address'), nouns: t('addresses'), empty: t('No IP addresses are allowed without signing in.'),
		section: {title: t('Allowed IP Address'), icon: 'network'},
		defaults: {ip: '', sn: '32', dir: 'both', descr: '', bw_up: '', bw_down: ''},
		values: row => ({ip: row.ip, sn: row.sn ?? '32', dir: row.dir || 'both', descr: row.descr ?? '', bw_up: row.bw_up ?? '', bw_down: row.bw_down ?? ''}),
		choiceLabels: () => ({dir: directions()}),
		help: {sn: 'Prefix length from 1 to 32.', dir: 'Use "From" to always allow this address through the portal without sign-in; "To" to always allow access to it from the portal interface.'},
		name: row => row.ip + '/' + (row.sn || '32'), search: row => [row.ip, row.descr ?? ''].join(' '),
		columns: [
			{title: t('IP Address'), cell: row => el('code', row.ip + '/' + (row.sn || '32'))},
			{title: t('Direction'), cell: row => directions()[row.dir || 'both']},
			{title: t('Description'), cell: row => row.descr ?? ''},
			{title: t('Bandwidth up/down'), cell: bandwidth},
		],
	});
}
