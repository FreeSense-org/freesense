/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > Dynamic DNS > Check IP Services, as on 1.2: the saved services with the factory default listed last (it can
// only be switched on and off), one editor, and the expected answer format.
import {message as t, serverMessage} from '../shared/language.js';
import {recordList} from '../shared/record-list.js';
import {editorDialog, rowCommand, settingsForm} from '../shared/settings-form.js';
import {badge, button, el, iconButton, panel} from '../shared/ui.js';
import {withHelp} from './dynamic-dns.js';

const PAGE = '/services/dynamic-dns/check-ip';
const HELP = {
	name: 'The name may only consist of the characters "a-z, A-Z, 0-9 and _".',
	passwordfld: 'Leave blank to keep the saved password.',
	curl_proxy: 'Use the proxy configured under System > Advanced, Miscellaneous.',
	descr: 'A description for administrative reference (not parsed).',
};

function editor({host, signal, api, operations, data, service, saved}) {
	const values = service ? {...service} : {enable: true, verifysslpeer: true};
	for (const key of ['index', 'hasPassword', 'disabled']) delete values[key];
	Object.assign(values, {passwordfld: '', passwordfld_confirm: '', revision: data.revision});
	editorDialog({host, signal}, body => {
		const descriptor = withHelp(operations.saveCheckIpService, HELP);
		settingsForm(body, {operation: 'saveCheckIpService', descriptor, values, api, signal,
			title: t(service ? 'Edit Check IP service' : 'Add Check IP service'), submit: t('Save'),
			hidden: {id: () => service?.index},
			sections: [{title: t('Check IP Service'), icon: 'search', fields: ['enable', 'name', 'url', 'verifysslpeer',
				...(descriptor.fields.curl_proxy ? ['curl_proxy'] : []), 'descr']},
			{title: t('Authentication'), icon: 'key', fields: ['username', 'passwordfld', 'passwordfld_confirm']}],
			saved});
		if (service?.hasPassword) body.querySelector('[name="passwordfld"]').placeholder = t('Saved; leave blank to keep it');
	});
}

export async function render(ctx) {
	const {target: content, api, signal} = ctx;
	const [data, registry] = await Promise.all([api.request('/api/v1' + PAGE, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const operations = registry.operations;
	const done = receipt => ctx.navigate(PAGE + location.search, serverMessage(receipt.message));
	const open = service => editor({host: content, signal, api, operations, data, service, saved: done});
	const rows = [...data.services, {...data.factory, factory: true, verifysslpeer: false}].map(row => ({...row, disabled: !row.enable}));
	recordList(content, {
		signal, rows,
		search: t('Search check IP services'), noun: t('check IP service'), nouns: t('check IP services'),
		empty: t('No Check IP services yet.'),
		buttons: operations.saveCheckIpService ? [button(t('Add service'), () => open(null), '')] : [],
		text: row => [row.name, row.url, row.descr].join(' '),
		columns: [
			{title: t('Name'), cell: row => row.name},
			{title: t('URL'), cell: row => row.url},
			{title: t('Verify SSL/TLS Peer'), cell: row => badge(t(row.verifysslpeer ? 'Yes' : 'No'), row.verifysslpeer ? 'pass' : 'neutral')},
			{title: t('Description'), cell: row => row.descr},
		],
		actions: row => {
			const name = row.name;
			const list = [];
			const target = {revision: data.revision, ...(row.factory ? {} : {id: row.index})};
			if (!row.factory && operations.saveCheckIpService) list.push(iconButton('edit', t('Edit service {name}', {name}), () => open(row)));
			if (operations.toggleCheckIpService) {
				list.push(rowCommand({icon: row.enable ? 'pause' : 'play', command: 'toggleCheckIpService', descriptor: operations.toggleCheckIpService,
					label: t(row.enable ? 'Disable service {name}' : 'Enable service {name}', {name}), values: target, api, signal, done}));
			}
			if (!row.factory && operations.removeCheckIpService) {
				list.push(rowCommand({icon: 'delete', command: 'removeCheckIpService', descriptor: operations.removeCheckIpService,
					label: t('Delete service {name}', {name}), values: target, danger: true, confirmation: t('Delete service {name}?', {name}),
					api, signal, done}));
			}
			return list;
		},
	});
	const about = panel(t('Server response format'), true, {icon: 'info'});
	about.append(el('p', t('The server must return the client IP address as a string in this format:')), el('pre', 'Current IP Address: x.x.x.x'),
		el('p', t('The first enabled service in the list is used for Dynamic DNS clients and for RFC 2136 entries with "Use public IP".')),
		el('p', t('Sample server, nginx with Lua:')),
		el('pre', 'location = /ip {\n\tdefault_type text/html;\n\tcontent_by_lua \'\n\t\tngx.say("<html><head><title>Current IP Check</title></head><body>Current IP Address: ")\n\t\tngx.say(ngx.var.remote_addr)\n\t\tngx.say("</body></html>")\n\t\';\n}'),
		el('p', t('Sample server, PHP:')),
		// From the server: no server-side code, not even as text, ships under the public document root.
		el('pre', data.samplePhp));
	const spaced = el('div');
	spaced.className = 'mt-5';
	spaced.append(about);
	content.append(spaced);
}
