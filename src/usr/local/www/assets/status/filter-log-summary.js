/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {style, button, el} from '../shared/ui.js';
import {validFormat} from '../shared/formats.js';
import {message as translated, formatNumber} from '../shared/language.js';

const sections = {
	action:'Actions', interface:'Interfaces', protocol:'Protocols', source:'Source IPs',
	destination:'Destination IPs', sourcePort:'Source Ports', destinationPort:'Destination Ports',
};

export async function filterLogSummaryPage(content, api, signal, table, facts, permissions) {
	const results = el('div');
	results.setAttribute('aria-live', 'polite');
	const refresh = button(translated('Refresh summary'), () => void load());
	content.append(refresh, results);

	async function load() {
		refresh.disabled = true;
		results.setAttribute('aria-busy', 'true');
		try {
			const {totals, facets, coverage} = await api.request('/api/v1/logs/firewall/summary', {signal});
			if (signal.aborted) return;
			results.replaceChildren(facts([['Entries summarized', totals.entries], ['Blocked', totals.block],
				['Passed', totals.pass], ['Source addresses', totals.sources]]));
			results.append(el('p', translated('Newest ') + formatNumber(coverage.limit)
				+ ' complete lines across the current and retained firewall logs.'));
			results.append(el('p', formatNumber(coverage.archives)
				+ (coverage.archives === 1 ? ' rotated log inspected.' : ' rotated logs inspected.')));
			if (coverage.truncated || coverage.partial) results.append(el('p', translated('This summary covers the available portion of the newest log entries.')));
			if (!totals.entries) {
				results.append(el('p', translated('The firewall log has no entries to summarize yet.')));
				return;
			}
			for (const [key, title] of Object.entries(sections)) {
				const {items, other, distinct} = facets[key];
				const label = item => {
					const text = item.label + (item.service ? ' · ' + item.service : '');
					if (!permissions.dnsLookup || !['source','destination'].includes(key) || !validFormat(item.label, 'ip')) return text;
					const link = el('a', text);
					link.href = '/diagnostics/dns-lookup?' + new URLSearchParams({host:item.label});
					link.dataset.page = '';
					return link;
				};
				const row = item => {
					const share = item.count / totals.entries;
					const meter = el('meter');
					meter.max = 1;
					meter.value = share;
					meter.setAttribute('aria-label', item.label + ' share');
					const cell = el('span');
					cell.append(meter, ' ' + (100 * share).toFixed(1) + '%');
					return [label(item), item.count, cell];
				};
				const panel = el('section');
				const ranks = other ? [...items, {label:'Other', count:other}] : items;
				panel.append(el('h2', title), el('p', distinct + ' distinct'), table([title, 'Entries', 'Share'], ranks.map(row)));
				results.append(panel);
			}
		} catch (error) {
			if (!signal.aborted) {
				const message = el('p', error.message);
				message.setAttribute('role', 'alert');
				results.replaceChildren(message);
			}
		} finally {
			refresh.disabled = false;
			results.removeAttribute('aria-busy');
		}
	}

	await load();
}
