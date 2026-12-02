/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {emptyState} from '../shared/ui.js';
import {diagnosticPage, node, sortableHeaders} from '../shared/diagnostic-filters.js';
import {ipv6Bytes} from '../shared/formats.js';
import {message as translated} from '../shared/language.js';

const columns = [['destination','Destination'],['gateway','Gateway'],['device','Interface'],['flags','Flags'],
	['nextHop','Next hop'],['metric','Metric'],['weight','Weight'],['mtu','MTU']];
const numeric = new Intl.Collator(undefined,{numeric:true});
const legends = [['U','up'],['G','via a gateway'],['H','host route'],['S','static'],['B','blackhole'],['R','reject'],['1','protocol specific']];

function addressKey(value) {
	if (value === 'default') return [];
	const [host,prefix] = value.split('/');
	const address = host.split('%')[0];
	const bytes = address.includes(':') ? ipv6Bytes(address) : address.includes('.') ? address.split('.').map(Number) : null;
	return bytes ? [...bytes,Number(prefix ?? bytes.length*8)] : null;
}

function compare(column, a, b) {
	if (a === b) return 0;
	if (a === null || b === null) return a === null ? 1 : -1;
	if (typeof a === 'number') return a - b;
	if (column === 'destination' || column === 'gateway') {
		const first = addressKey(a), second = addressKey(b);
		if (first && second) {
			if (first.length !== second.length) return first.length - second.length;
			for (const [index, byte] of first.entries()) if (byte !== second[index]) return byte - second[index];
		} else if (first || second) return first ? -1 : 1;
	}
	return numeric.compare(a,b);
}

function cell(row, key, devices) {
	const value = row[key];
	const title = key === 'device' ? devices.get(value) : row[key+'Name'];
	if (title && title !== value) {
		const view = node('div');
		view.append(node('span',title));
		if (key !== 'device') view.append(node('small',value,'route-address'));
		return view;
	}
	return value ?? '\u2014';
}

export async function routeTablePage(content, api, signal, table, facts) {
	const options = {key:'routes', page:'/diagnostics/routes', legend:'Filter routes', loading:'Reading the kernel routing table\u2026',
		labels:{family:'Address family', interface:'Interface', network:'Destination in network', filter:'Search routes', limit:'Row limit', resolve:'Resolve names'},
		choiceLabels:{family:{ipv4:'IPv4',ipv6:'IPv6'}}, suggestions:{interface:true}, rowLimits:{count:'limit',all:'allRows'}};
	const sort = {key: null, direction: 1};
	await diagnosticPage(content, api, signal, options, (result, devices, summary, results, progress) => {
		summary.replaceChildren(facts([['Routes in FIB ' + result.fib, result.total],
			['Default gateway', result.defaults.join(', ') || 'None'], ['Interfaces', result.devices.length], ['Matching routes', result.matched]]));
		const suggestions=content.querySelector('#routes-interface-choices');
		suggestions.replaceChildren(new Option('All interfaces','all'));
		for (const device of [...new Set([...devices.keys(),...result.devices])]) {
			suggestions.append(new Option(devices.get(device) ?? device,device));
		}
		results.replaceChildren();
		if (!result.rows.length) {
			results.append(emptyState(translated('No matching routes.')));
		} else {
			const block=table(columns.map(([,label])=>label),[]);
			const body=block.querySelector('tbody');
			function updateRows() {
				const visible = sort.key ? result.rows.toSorted((a,b)=>compare(sort.key,a[sort.key],b[sort.key])*sort.direction) : result.rows;
				const fragment = document.createDocumentFragment();
				for (const row of visible) {
					const line = node('tr');
					for (const [key] of columns) line.insertCell().append(cell(row,key,devices));
					fragment.append(line);
				}
				body.replaceChildren(fragment);
			}
			sortableHeaders(block, columns, sort, updateRows);
			updateRows();
			const legend=node('ul',undefined,'route-flags');
			legend.setAttribute('aria-label',translated('Route flags'));
			for (const [flag,label] of legends) {
				const item=node('li');
				item.append(node('code',flag), ' '+label);
				legend.append(item);
			}
			results.append(block,legend);
		}
		const notes = [];
		if (result.truncated) notes.push('Showing '+result.rows.length+' of '+result.matched+' matching routes.');
		if (result.resolutionLimited) notes.push('Some addresses were left numeric to keep this request responsive.');
		progress.textContent = notes.join(' ');
	});
}
