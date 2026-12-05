/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {badge, emptyState, helpNote, rowActions} from '../shared/ui.js';
import {rowCommand} from '../shared/settings-form.js';
import {notify} from '../shared/notify.js';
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

// The address of a log endpoint: "192.0.2.7:443" and "[2001:db8::7]:443" without the port, anything else as it is; and its port.
function hostOf(value) {
	return /^\[([^\]]+)\]:[0-9]+$/.exec(value)?.[1] ?? /^([0-9.]+):[0-9]+$/.exec(value)?.[1] ?? value;
}
function portOf(value) {
	return Number(/^(?:\[[^\]]+\]|[0-9.]+):([0-9]+)$/.exec(value)?.[1]) || undefined;
}

// EasyRule (1.2): block the source or pass this traffic. Both save a draft, which Apply Changes puts into effect.
function easyRuleActions(row, easy) {
	const done = () => notify(translated('Saved. Apply the changes on Firewall > Rules to put them into effect.'));
	const box = rowActions();
	const protocol = ['tcp', 'udp'].includes(row.protocol) ? row.protocol : ['icmp', 'ipv6-icmp', 'icmp6'].includes(row.protocol) ? 'icmp' : 'any';
	const port = protocol === 'tcp' || protocol === 'udp' ? portOf(row.destination) : undefined;
	box.append(rowCommand({icon: 'block', label: translated('Add {host} to the block list (EasyRule)', {host: hostOf(row.source)}), command: 'easyRuleBlock',
		descriptor: easy.block, values: {interface: row.interface, host: hostOf(row.source)}, confirmation: easy.block.confirmation, api: easy.api, signal: easy.signal, done}));
	box.append(rowCommand({icon: 'pass', label: translated('Pass this traffic (EasyRule)'), command: 'easyRulePass', descriptor: easy.pass,
		values: {interface: row.interface, protocol, source: hostOf(row.source), destination: hostOf(row.destination), ...(port === undefined ? {} : {destination_port: port})},
		confirmation: easy.pass.confirmation, api: easy.api, signal: easy.signal, done}));
	return box;
}

// What the 1.2 popover of a log line showed: why it was logged and which rule decided.
function ruleDetails(row, devices) {
	const lines = [[translated('Action'), row.action === 'pass' ? translated('Pass') : translated('Block')], [translated('Reason'), row.reason],
		[translated('Rule'), row.rule === null ? '—' : String(row.rule)], [translated('Log tracker'), row.tracker && row.tracker !== '0' ? row.tracker : '—'],
		[translated('Current rule description'), row.description || '—'], [translated('Interface'), (devices.get(row.interface) ?? row.interface) + ', '
			+ (row.direction === 'in' ? translated('Inbound') : translated('Outbound'))], [translated('Source'), row.source], [translated('Destination'), row.destination]];
	return lines.map(([label, value]) => label + ': ' + value).join(' · ');
}

function cells(row, devices, lookupAllowed, placement, easy) {
	const action = node('div');
	action.append(badge(row.action === 'pass' ? 'Pass' : 'Block', row.action === 'pass' ? 'pass' : 'block'));
	action.append(node('div', row.reason, 'quiet'));
	if (placement === 'action' && row.description) action.append(node('div', row.description, 'quiet'));
	const link = node('div', devices.get(row.interface) ?? row.interface);
	link.append(node('div', row.direction === 'in' ? 'Inbound' : 'Outbound', 'quiet'));
	const rule = node('div', row.rule === null ? '—' : String(row.rule));
	if (row.tracker && row.tracker !== '0') rule.append(node('div', 'Log tracker ' + row.tracker, 'quiet'));
	rule.append(helpNote(ruleDetails(row, devices), translated('Rule details')));
	if (easy) action.append(easyRuleActions(row, easy));
	return [action, row.time, link, rule, ...(placement === 'column' ? [row.description ?? ''] : []), endpoint(row.source, lookupAllowed), endpoint(row.destination, lookupAllowed),
		row.protocol.toUpperCase() + (row.family === 'inet6' ? ' · IPv6' : ' · IPv4')];
}

export async function filterLogPage(content, api, signal, table, facts, permissions, live, expandFilters) {
	const page = '/status/logs/firewall';
	// The EasyRule commands come with the registered forms, for an operator who may use them.
	let easy = null;
	if (permissions.easyRule) {
		const operations = (await api.request('/api/v1/forms', {signal}))?.operations;
		if (operations?.easyRuleBlock && operations?.easyRulePass) easy = {block: operations.easyRuleBlock, pass: operations.easyRulePass, api, signal};
	}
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
				results.append(table(headers,data.rows.map(row => cells(row,devices,permissions.dnsLookup,placement,easy))));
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
