/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > Interfaces (1.2 status_interfaces.php): one card per enabled interface with its link, addresses, gateway, DHCP and PPP
// state, packet and byte counters (pass and block), errors, collisions, adapter counters and LAGG ports, and the lease and link
// actions: DHCPv4 Release, Renew and Relinquish, DHCPv6 Release and Renew, PPP Connect and Disconnect.
import {registerForm} from '../shared/commands.js';
import {card, el, statTile, style} from '../shared/ui.js';
import {facts, table} from '../shared/page-parts.js';
import {formatDateTime, formatNumber, message} from '../shared/language.js';
import {icon} from '../shared/icons.js';
import {bytes} from './storage.js';

const REFRESH = 10000;
const count = value => value === null || value === undefined ? '–' : formatNumber(value);
const size = value => value === null || value === undefined ? '–' : bytes(value);

/** The dotted subnet mask of an IPv4 prefix length. */
export function mask(prefix) {
	const bits = Math.max(0, Math.min(32, Number(prefix)));
	const value = bits === 0 ? 0 : (0xFFFFFFFF << (32 - bits)) >>> 0;
	return [24, 16, 8, 0].map(shift => (value >>> shift) & 255).join('.');
}

/** A duration in seconds as `2d 03:04:05`. */
export function duration(seconds) {
	if (!Number.isFinite(seconds) || seconds < 0) return '–';
	const days = Math.floor(seconds / 86400), rest = seconds % 86400;
	const clock = [Math.floor(rest / 3600), Math.floor(rest % 3600 / 60), rest % 60].map(part => String(part).padStart(2, '0')).join(':');
	return days > 0 ? days + 'd ' + clock : clock;
}

const linkTone = state => state === 'up' ? 'pass' : state === 'down' ? 'block' : 'neutral';

// One action of one interface: a text button in its own form, confirmed when the descriptor asks, then the page reads again.
function action(ctx, registry, operation, label, role, done) {
	const descriptor = registry.operations?.[operation];
	if (!descriptor) return null;
	const form = el('form'), submit = el('button', message(label));
	submit.type = 'submit';
	submit.disabled = true;
	style(submit, 'button.secondary');
	const error = el('p');
	error.dataset.formError = '';
	error.setAttribute('role', 'alert');
	form.append(submit, error);
	registerForm(form, {descriptor, signal: ctx.signal, computed: {role: () => role},
		async execute(body) {
			const receipt = await ctx.api.request(descriptor.path, {method: descriptor.method, command: operation, body, signal: ctx.signal});
			// A new lease or link takes a moment to appear in the kernel.
			await new Promise(resolve => setTimeout(resolve, 2500));
			if (!ctx.signal.aborted) await ctx.reload(receipt.message ? message(receipt.message) : message(done));
		}});
	return form;
}

function actions(ctx, registry, entry) {
	const role = entry.name, row = [];
	if (entry.addressing.ipv4 === 'dhcp') {
		row.push(entry.dhcp_running === true ? action(ctx, registry, 'releaseDhcp4Lease', 'Release', role, 'Released.') : action(ctx, registry, 'renewDhcp4Lease', 'Renew', role, 'Renewed.'),
			action(ctx, registry, 'relinquishDhcp4Lease', 'Relinquish lease', role, 'Relinquished.'));
	}
	if (entry.addressing.ipv6 === 'dhcp6') {
		row.push(action(ctx, registry, 'releaseDhcp6Client', 'Release IPv6', role, 'Released.'), action(ctx, registry, 'renewDhcp6Client', 'Renew IPv6', role, 'Renewed.'));
	}
	if (entry.ppp) {
		row.push(entry.ppp.state === 'up' ? action(ctx, registry, 'disconnectPppInterface', 'Disconnect', role, 'Disconnected.')
			: action(ctx, registry, 'connectPppInterface', 'Connect', role, 'Connected.'));
	}
	const present = row.filter(Boolean);
	if (!present.length) return null;
	const box = el('div');
	style(box, 'actions');
	box.append(...present);
	return box;
}

function addressRows(entry) {
	const rows = [];
	if (entry.mac) rows.push([message('MAC address'), entry.vendor ? entry.mac + ' (' + entry.vendor + ')' : entry.mac]);
	if (entry.mtu) rows.push([message('MTU'), String(entry.mtu)]);
	for (const [index, address] of entry.ipv4.entries()) {
		rows.push([message(index === 0 ? 'IPv4 address' : 'IPv4 alias'), address.address + '/' + address.prefix]);
		if (index === 0) rows.push([message('Subnet mask IPv4'), mask(address.prefix)]);
	}
	if (entry.gateway.ipv4) rows.push([message('Gateway IPv4'), entry.gateway.ipv4]);
	const local = entry.ipv6.filter(address => address.scope === 'link'), global = entry.ipv6.filter(address => address.scope !== 'link');
	for (const address of local) rows.push([message('IPv6 link-local'), address.address + '/' + address.prefix]);
	for (const address of global) rows.push([message('IPv6 address'), address.address + '/' + address.prefix]);
	if (entry.gateway.ipv6) rows.push([message('Gateway IPv6'), entry.gateway.ipv6]);
	const dns = [...(entry.dhcp6?.dns ?? []), ...(entry.ppp?.dns ?? [])];
	if (dns.length) rows.push([message('ISP DNS servers'), dns.join(', ')]);
	if (entry.dhcp6?.prefixes?.length) rows.push([message('Delegated prefix'), entry.dhcp6.prefixes.join(', ')]);
	if (entry.dhcp6?.router) rows.push([message('IPv6 router'), entry.dhcp6.router]);
	return rows;
}

function stateRows(entry) {
	const rows = [[message('Status'), message(entry.link.status || entry.link.state)]];
	if (entry.addressing.ipv4 === 'dhcp') rows.push([message('DHCP'), message(entry.dhcp_running === null ? 'Unknown' : entry.dhcp_running ? 'Running' : 'Stopped')]);
	if (entry.ppp) {
		rows.push([message('PPP link'), message(entry.ppp.state === 'up' ? 'Up' : 'Down')]);
		if (entry.ppp.uptime !== null) rows.push([message('Uptime'), duration(entry.ppp.uptime)]);
		if (entry.ppp.total !== null) rows.push([message('Cumulative uptime'), duration(entry.ppp.total)]);
	}
	if (entry.link.media) rows.push([message('Media'), entry.link.media]);
	if (entry.wireless) rows.push([message('SSID'), entry.wireless.ssid || '–'], [message('Channel'), entry.wireless.channel === null ? '–' : String(entry.wireless.channel)]);
	if (entry.vlan) rows.push([message('VLAN'), entry.vlan.tag + ' (' + entry.vlan.parent + ')']);
	return rows;
}

function counterTable(entry) {
	const pair = (pass, block) => block === null ? count(pass) : count(pass) + ' / ' + count(block);
	const c = entry.counters, pf = entry.pf;
	const rows = [
		[message('Packets in (pass / block)'), pair(pf.in_packets_pass ?? c.in_packets, pf.in_packets_block)],
		[message('Packets out (pass / block)'), pair(pf.out_packets_pass ?? c.out_packets, pf.out_packets_block)],
		[message('Bytes in (pass / block)'), pf.in_bytes_pass === null ? size(c.in_bytes) : size(pf.in_bytes_pass) + ' / ' + size(pf.in_bytes_block)],
		[message('Bytes out (pass / block)'), pf.out_bytes_pass === null ? size(c.out_bytes) : size(pf.out_bytes_pass) + ' / ' + size(pf.out_bytes_block)],
		[message('Errors in / out'), count(c.in_errors) + ' / ' + count(c.out_errors)],
		[message('Drops in / out'), count(c.in_drops) + ' / ' + count(c.out_drops)],
		[message('Collisions'), count(c.collisions)],
	];
	for (const [name, value] of Object.entries(entry.adapter_counters ?? {})) {
		if (Number.isFinite(Number(value))) rows.push([name.replaceAll('_', ' '), count(Number(value))]);
	}
	return facts(rows);
}

function laggPorts(entry) {
	if (!entry.lagg) return null;
	const box = el('div');
	box.append(facts([[message('LAGG protocol'), entry.lagg.proto.toUpperCase()], ...(entry.lagg.hash ? [[message('Hash layers'), entry.lagg.hash]] : [])]));
	box.append(table([message('Port'), message('State')], entry.lagg.ports.map(port => [port.name, port.flags.length ? port.flags.join(', ').toLowerCase() : message('Inactive')])));
	return box;
}

function interfaceCard(ctx, registry, entry) {
	const panel = card(entry.description || entry.name.toUpperCase() + ' (' + entry.device + ')',
		{icon: icon('interfaces'), status: linkTone(entry.link.state)});
	panel.dataset.interface = entry.name;
	const body = el('div');
	body.append(facts([...stateRows(entry), ...addressRows(entry)]), el('h3', message('Traffic')), counterTable(entry));
	const lagg = laggPorts(entry);
	if (lagg) body.append(el('h3', message('LAGG ports')), lagg);
	const buttons = actions(ctx, registry, entry);
	if (buttons) body.append(buttons);
	panel.append(body);
	return panel;
}

export async function render(ctx) {
	const {api, signal, target} = ctx;
	const [data, registry] = await Promise.all([api.request('/api/v1' + ctx.def.path, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const up = data.interfaces.filter(entry => entry.link.state === 'up').length;
	const tiles = el('div');
	tiles.className = 'fs-kpis';
	tiles.append(statTile(message('Interfaces'), String(data.interfaces.length), {icon: icon('interfaces')}),
		statTile(message('Link up'), String(up), {tone: 'pass', icon: icon('check')}),
		statTile(message('Link down'), String(data.interfaces.length - up), {tone: data.interfaces.length > up ? 'warn' : 'neutral', icon: icon('warning')}));
	target.append(tiles);
	if (!data.interfaces.length) target.append(el('p', message('No interface is enabled.')));
	for (const entry of data.interfaces) target.append(interfaceCard(ctx, registry, entry));
	const stamp = el('p', message('Read at {time}', {time: formatDateTime(data.time)}));
	stamp.className = 'form-text';
	target.append(stamp);
	// The counters move on their own: read again every few seconds while the page is open and no action is running.
	const timer = setInterval(() => { if (!document.hidden) ctx.reload(''); }, REFRESH);
	signal.addEventListener('abort', () => clearInterval(timer), {once: true});
}
