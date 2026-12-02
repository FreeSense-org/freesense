/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {badge, emptyState} from '../shared/ui.js';
import {diagnosticPage, node} from '../shared/diagnostic-filters.js';

import {validFormat} from '../shared/formats.js';
import {message as translated} from '../shared/language.js';

const reasons = {rows: 'display limit', records: 'line limit', bytes: 'scan byte limit', time: 'time limit', response: 'response size limit'};

function endpoint(value, lookupAllowed) {
	if (!lookupAllowed) return value;
	const ipv6 = /^\[([^\]]+)\]:[0-9]+$/.exec(value);
	const ipv4 = /^([0-9.]+):[0-9]+$/.exec(value);
	const host = ipv6?.[1] ?? ipv4?.[1] ?? value;
	if (!validFormat(host, 'ip')) return value;
	const link = node('a', value);
	link.href = '/diagnostics/dns-lookup?' + new URLSearchParams({host});
	link.dataset.page = '';
	return link;
}

function cells(row, devices, lookupAllowed, placement) {
	const action = node('div');
	action.append(badge(row.action === 'pass' ? 'Pass' : 'Block', row.action === 'pass' ? 'pass' : 'block'));
	action.append(node('div', row.reason, 'quiet'));
	if (placement === 'action' && row.description) action.append(node('div', row.description, 'quiet'));
	const link = node('div', devices.get(row.interface) ?? row.interface);
	link.append(node('div', row.direction === 'in' ? 'Inbound' : 'Outbound', 'quiet'));
	const rule = node('div', row.rule === null ? '—' : String(row.rule));
	if (row.tracker && row.tracker !== '0') rule.append(node('div', 'Log tracker ' + row.tracker, 'quiet'));
	return [action, row.time, link, rule, ...(placement === 'column' ? [row.description ?? ''] : []), endpoint(row.source, lookupAllowed), endpoint(row.destination, lookupAllowed),
		row.protocol.toUpperCase() + (row.family === 'inet6' ? ' · IPv6' : ' · IPv4')];
}

export async function filterLogPage(content, api, signal, table, facts, permissions, live, expandFilters) {
	const page = '/status/logs/firewall';
	let switchView;
	if (permissions.firewallLogs && permissions.liveFirewallLogs) {
		switchView = node('a', live ? 'View firewall log' : 'View live firewall log');
		switchView.href = (live ? page : page + '/live') + location.search;
		switchView.dataset.page = '';
		content.append(switchView);
	}
	const options = {expandAdvanced: expandFilters, requestFields: {
		presentation:'display'}, key: live ? 'liveFirewallLogs' : 'firewallLogs', page: live ? page + '/live' : page,
		followInterval: live ? 25500 : 0, legend: 'Filter log entries', loading: 'Reading firewall log…',
		labels: {action: 'Action', interface: 'Interface', protocol: 'Protocol', filter: 'Search text', limit: 'Limit'},
		advanced: {source: 'Source address or network', destination: 'Destination address or network', sourcePort: 'Source port',
			destinationPort: 'Destination port', direction: 'Direction', tracker: 'Rule tracker ID', tcpFlags: 'TCP flags', time: 'Time contains'}};
	await diagnosticPage(content, api, signal, options, (data, devices, summary, results, progress, query) => {
		if (switchView) switchView.search = query.toString();
		const collector = data.collector;
		const state = {running: 'Running', stopped: 'Stopped', unavailable: 'Unavailable'};
		summary.replaceChildren(facts([['Capture', state[collector.state] ?? 'Unavailable'], ['Shown', data.shown],
			['Oldest inspected', data.oldest ?? '—'], ['Newest inspected', data.newest ?? '—']]));
		results.replaceChildren();
		if (data.rows.length) {
			if (data.display.raw) {
				const lines = node('pre', data.rows.map(row => row.raw ?? '[Raw line unavailable for this event]').join('\n'));
				lines.setAttribute('aria-label',translated('Raw firewall log'));
				results.append(lines);
			} else {
				const placement = data.display.descriptions;
				const headers = ['Action','Time','Interface','Rule',...(placement === 'column' ? ['Current rule description'] : []),'Source','Destination','Protocol'];
				results.append(table(headers,data.rows.map(row => cells(row,devices,permissions.dnsLookup,placement))));
			}
		} else if (data.scanned === 0 && !data.partial && !data.truncated) {
			results.append(emptyState(translated('No firewall events have been recorded in the current log.')));
		} else if (data.malformed && data.malformed === data.scanned) {
			results.append(emptyState(translated('No readable firewall decisions in the inspected entries.')));
		} else if (!data.scanned && data.partial) {
			results.append(node('p', 'Waiting for a complete firewall log entry.'));
		} else results.append(emptyState(translated('No matching firewall events in the inspected log entries.')));
		const notes = [];
		if (data.display.entries > data.display.limit) notes.push(
			'Configured display count: ' + data.display.entries + '. Each request can show up to ' + data.display.limit + ' recent events.');
		if (collector.state === 'stopped') notes.push('Capture is stopped. Showing previously recorded events.');
		if (collector.state === 'unavailable') notes.push('Current capture status is unavailable.');
		if (collector.rate_limited) notes.push(collector.rate_limited + ' capture events rate-limited.');
		if (collector.malformed) notes.push(collector.malformed + ' capture records rejected.');
		if (data.truncated) notes.push('Partial results · ' + data.reasons.map(r => reasons[r] ?? r).join(', ') + '.');
		if (data.malformed) notes.push(data.malformed + ' malformed log entries skipped.');
		if (data.partial) notes.push('An incomplete final line was skipped.');
		progress.textContent = notes.join(' ');
	});
}
