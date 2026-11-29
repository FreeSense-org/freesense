/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > Captive Portal, as on 1.2: the zones with their interfaces, users and description; Add (zone name and
// description, then the zone's configuration) and Delete.
import {message as t, serverMessage} from '../shared/language.js';
import {recordList} from '../shared/record-list.js';
import {editorDialog, rowCommand, settingsForm} from '../shared/settings-form.js';
import {badge, button, el, iconLink} from '../shared/ui.js';
import {SERVICE} from './captive-portal-common.js';

export async function render(ctx) {
	const {target: content, api, signal} = ctx;
	const [data, registry] = await Promise.all([api.request('/api/v1' + SERVICE, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const operations = registry.operations ?? {};
	const configuration = zone => SERVICE + '/configuration?zone=' + encodeURIComponent(zone);
	const add = () => editorDialog({host: content, signal}, body => {
		const descriptor = operations.createCaptivePortalZone;
		const fields = {...descriptor.fields, zone: {...descriptor.fields.zone,
			help: 'Can only contain lowercase letters, digits, and underscores (_) and may not start with a digit.'}};
		settingsForm(body, {operation: 'createCaptivePortalZone', descriptor: {...descriptor, fields}, values: {revision: data.revision, zone: '', descr: ''},
			title: t('Add Captive Portal Zone'), submit: t('Save & Continue'), api, signal,
			sections: [{title: t('Zone'), icon: 'service', fields: ['zone', 'descr']}],
			saved: receipt => ctx.navigate(configuration(receipt.zone), serverMessage(receipt.message))});
	});
	recordList(content, {
		signal, rows: data.rows,
		buttons: operations.createCaptivePortalZone ? [button(t('Add zone'), add, '')] : [],
		search: t('Search zones'), noun: t('zone'), nouns: t('zones'),
		empty: t('No captive portal zones yet.'), emptyDetail: t('A zone puts a sign-in page in front of one or more interfaces.'),
		text: row => [row.zone, row.descr, row.interfaces.join(' ')].join(' '),
		columns: [
			{title: t('Zone'), cell: row => {
				const link = el('a', row.zone);
				link.href = configuration(row.zone);
				link.dataset.page = '';
				return link;
			}},
			{title: t('Interfaces'), cell: row => row.interfaces.join(', ')},
			{title: t('Number of users'), num: true, cell: row => row.users === null ? t('Unknown') : String(row.users)},
			{title: t('Description'), cell: row => row.descr},
			{title: t('Status'), cell: row => row.enabled ? badge(t('Enabled'), 'pass') : badge(t('Disabled'))},
		],
		actions: row => {
			const list = [iconLink('edit', t('Edit zone {name}', {name: row.zone}), configuration(row.zone))];
			if (operations.removeCaptivePortalZone) {
				list.push(rowCommand({icon: 'delete', label: t('Delete zone {name}', {name: row.zone}), command: 'removeCaptivePortalZone',
					descriptor: operations.removeCaptivePortalZone, values: {zone: row.zone, revision: data.revision}, danger: true,
					confirmation: t('Delete zone {name}? Its users are disconnected and its settings are removed.', {name: row.zone}), api, signal,
					done: receipt => ctx.reload(serverMessage(receipt.message))}));
			}
			return list;
		},
	});
}
