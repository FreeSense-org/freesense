/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {settingsForm} from '../shared/settings-form.js';
import {addButton, el} from '../shared/ui.js';
import {message as translated} from '../shared/language.js';

export async function dnsLookupPage(content, api, signal, table, permissions, openAliasDraft) {
	const operation = 'lookupDns';
	const {operations} = await api.request('/api/v1/forms', {signal});
	if (signal.aborted || !operations[operation]) return;
	const command = operations[operation];
	const hostname = command.fields.hostname;
	const descriptor = {...command, fields:{hostname:command.idn ? hostname : {...hostname, format:'dnsLookupHostAscii'}}};
	const target = new URLSearchParams(location.search).get('host');
	const values = target && new TextEncoder().encode(target).length <= descriptor.fields.hostname.maxBytes
		? {hostname: target} : {};
	const results = el('section');
	results.setAttribute('aria-live', 'polite');
	results.append(el('h2', translated('Results')), el('p', translated('Look up a host to see its records and name server timings.')));
	settingsForm(content, {operation, api, signal, descriptor, values, title:'Lookup', submit:'Lookup',
		saved(result) {
			results.replaceChildren(el('h2', translated('Results')));
			if (result.answers.length) {
				results.append(table(['Result', 'Record type'], result.answers.map(record => [record.data, record.type])));
				const links = el('p');
				for (const [tool, label] of [['ping', 'Ping'], ['traceroute', 'Traceroute']]) {
					if (!permissions[tool]) continue;
					const link = el('a', label);
					link.href = '/diagnostics/' + tool + '?' + new URLSearchParams({host:result.query});
					link.dataset.page = '';
					if (links.hasChildNodes()) links.append(' · ');
					links.append(link);
				}
				if (links.hasChildNodes()) results.append(links);
				if (permissions.aliasEditor) {
					const members = [...new Set(result.answers.filter(record => ['A','AAAA','CNAME'].includes(record.type))
						.map(record => record.data))];
					if (members.length) {
						const name = result.query.replace(/[^a-z0-9_]/gi, '_').slice(0, 31);
						const suggested = /^[a-z]/i.test(name) && !/^fs_/i.test(name) ? name : '';
						results.append(addButton(translated('Add or update alias'), () => openAliasDraft({name:suggested,members}), 'secondary'));
					}
				}
			} else {
				results.append(el('p', translated('No matching records were returned.')));
			}
			results.append(el('h2', translated('Timings')));
			if (result.servers.length) {
				results.append(table(['Name server', 'Query time'], result.servers.map(server => [server.server, server.query_time])));
			} else {
				results.append(el('p', translated('No name servers are configured for timing.')));
			}
		}});
	content.append(results);
}
