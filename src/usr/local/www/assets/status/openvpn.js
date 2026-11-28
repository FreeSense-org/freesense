/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Status > OpenVPN: the connected clients of each multipoint server (with its routing table), the peer-to-peer servers and the
// clients with their link state, refreshed every 5 seconds from the HTTP snapshot (pinned status_openvpn.php). A connected client
// can be disconnected and an instance restarted. Live updates over the WebSocket wait for the shared live status table (requests.md).
import {registerForm} from '../shared/commands.js';
import {message} from '../shared/language.js';
import {asIconButton, badge, card, el, emptyState, errorOutput, tableWrap} from '../shared/ui.js';
import {table} from '../shared/page-parts.js';

const endpoint = '/api/v1/status/openvpn';
const refreshMs = 5000;

function bytes(value) {
	const number = Number(value ?? 0);
	if (!Number.isFinite(number)) return '-';
	const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
	let index = 0;
	let size = number;
	while (size >= 1024 && index < units.length - 1) { size /= 1024; index += 1; }
	return (index === 0 ? size : size.toFixed(1)) + ' ' + units[index];
}

function since(unix) {
	const seconds = Number(unix);
	return Number.isFinite(seconds) && seconds > 0 ? new Date(seconds * 1000).toLocaleString() : '-';
}

function actionForm(operation, descriptor, fields, label, icon, api, signal, done) {
	const form = el('form');
	const submit = el('button', label);
	submit.type = 'submit';
	submit.setAttribute('aria-label', label);
	asIconButton(submit, icon, operation === 'killOpenVpnClient' ? 'danger' : 'secondary');
	form.append(submit, errorOutput());
	registerForm(form, {descriptor, signal, computed: Object.fromEntries(Object.entries(fields).map(([key, value]) => [key, () => value])),
		async execute(body) {
			const receipt = await api.request(descriptor.path, {method: descriptor.method, command: operation, body, signal});
			if (!signal.aborted) await done(receipt.message);
		}});
	return form;
}

function linkBadge(link) {
	if (!link) return badge(message('Not running'), 'block');
	return badge(message(link.status ?? 'Down'), link.state === 'CONNECTED' ? 'pass' : 'warn');
}

function draw(target, data, operations, api, signal, done) {
	const blocks = [];
	const kill = operations.killOpenVpnClient;
	const restart = operations.restartOpenVpnInstance;
	const restartButton = instance => restart ? actionForm('restartOpenVpnInstance', restart, {
		instance}, message('Restart {name}', {name: instance}), 'refresh', api, signal, done) : '';
	for (const server of data.servers) {
		const box = card(server.name, {icon: 'users', status: server.running ? 'pass' : 'block'});
		box.tools.append(server.running ? badge(message('{count} connected', {count: server.clients.length}), 'pass') : badge(message('Not running'), 'block'));
		const rows = server.clients.map(client => [client.common_name + (client.user_name && client.user_name !== 'UNDEF' ? ' (' + client.user_name + ')' : ''),
			client.remote_host, [client.virtual_addr, client.virtual_addr6].filter(Boolean).join(', '), since(client.connect_time_unix),
			bytes(client.bytes_sent) + ' / ' + bytes(client.bytes_recv), client.cipher || '-',
			kill ? actionForm('killOpenVpnClient', kill, {instance: server.instance, remote: client.remote_host, client_id: client.client_id ?? ''},
				message('Disconnect {name}', {name: client.common_name}), 'disconnect', api, signal, done) : '']);
		box.append(tableWrap(table([message('Common Name'), message('Real Address'), message('Virtual Address'), message('Connected Since'),
			message('Bytes Sent / Received'), message('Cipher'), message('Actions')], rows, {empty: message('No clients are connected.')})));
		if (server.routes.length) {
			const details = el('details');
			details.append(el('summary', message('Routing table')));
			details.append(tableWrap(table([message('Common Name'), message('Real Address'), message('Target Network'), message('Last Used')],
				server.routes.map(route => [route.common_name, route.remote_host, route.virtual_addr, route.last_time]))));
			box.append(details);
		}
		box.append(restartButton(server.instance));
		blocks.push(box);
	}
	const peers = [...data.peers.map(peer => ({...peer, kind: message('Peer to peer server')})), ...data.clients.map(client => ({...client, kind: message('Client')}))];
	if (peers.length) {
		const box = card(message('Peer to Peer Server and Client Instance Statistics'), {icon: 'tunnel'});
		box.append(tableWrap(table([message('Name'), message('Status'), message('Connected Since'), message('Local Address'), message('Virtual Address'),
			message('Remote Host'), message('Bytes Sent / Received'), message('Actions')], peers.map(peer => [peer.name, linkBadge(peer.link),
			since(peer.link?.connect_time_unix), peer.link?.local_host ? peer.link.local_host + ':' + peer.link.local_port : '-',
			[peer.link?.virtual_addr, peer.link?.virtual_addr6].filter(Boolean).join(', ') || '-',
			peer.link?.remote_host ? peer.link.remote_host + ':' + peer.link.remote_port : '-',
			bytes(peer.link?.bytes_sent) + ' / ' + bytes(peer.link?.bytes_recv), restartButton(peer.instance)]))));
		blocks.push(box);
	}
	if (!blocks.length) blocks.push(emptyState(message('No OpenVPN instance is configured.'), message('Add a server or client under VPN > OpenVPN.')));
	target.replaceChildren(...blocks);
}

export async function render(ctx) {
	const {target, api, signal} = ctx;
	const [data, registry] = await Promise.all([api.request(endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const operations = registry.operations;
	const holder = el('div');
	holder.setAttribute('aria-live', 'polite');
	target.append(holder);
	let busy = false;
	const done = async text => { await ctx.reload(text); };
	draw(holder, data, operations, api, signal, done);
	const timer = setInterval(async () => {
		// Keep the table steady while an action form waits for its confirmation.
		if (busy || document.hidden || holder.querySelector('form [aria-busy="true"]') || document.querySelector('dialog[open]')) return;
		busy = true;
		try {
			const next = await api.request(endpoint, {signal});
			if (!signal.aborted) draw(holder, next, operations, api, signal, done);
		} catch { /* the next refresh tries again */ } finally { busy = false; }
	}, refreshMs);
	signal.addEventListener('abort', () => clearInterval(timer), {once: true});
}
