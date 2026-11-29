/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > Captive Portal > Allowed Hostnames (1.2 services_captiveportal_hostname.php): the addresses of a name are
// looked up again every five minutes.
import {message as t} from '../shared/language.js';
import {bandwidth, directions, recordTab} from './captive-portal-common.js';

export async function render(ctx) {
	return recordTab(ctx, {
		path: '/services/captive-portal/allowed-hostnames',
		operations: ['createCaptivePortalAllowedHostname', 'editCaptivePortalAllowedHostname', 'removeCaptivePortalAllowedHostname'],
		addTitle: t('Add allowed hostname'), noun: t('hostname'), nouns: t('hostnames'), empty: t('No hostnames are allowed without signing in.'),
		section: {title: t('Allowed Hostname'), icon: 'dns'},
		defaults: {dir: 'both', hostname: '', descr: '', bw_up: '', bw_down: ''},
		values: row => ({dir: row.dir || 'both', hostname: row.hostname, descr: row.descr ?? '', bw_up: row.bw_up ?? '', bw_down: row.bw_down ?? ''}),
		choiceLabels: () => ({dir: directions()}),
		help: {dir: 'Use "From" to always allow the addresses of this name through; "To" to always allow access to them from the portal interface.'},
		name: row => row.hostname, search: row => [row.hostname, row.descr ?? ''].join(' '),
		columns: [
			{title: t('Hostname'), cell: row => row.hostname},
			{title: t('Direction'), cell: row => directions()[row.dir || 'both']},
			{title: t('Description'), cell: row => row.descr ?? ''},
			{title: t('Bandwidth up/down'), cell: bandwidth},
		],
	});
}
