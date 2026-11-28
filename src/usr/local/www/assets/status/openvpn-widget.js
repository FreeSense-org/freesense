/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Dashboard widget "OpenVPN" (1.2 widgets/openvpn.widget.php): per multipoint server its connected clients (name, real and virtual
// address), then the peer-to-peer servers and clients with their link state. Data is the Status > OpenVPN snapshot.
import {el, badge} from '../shared/ui.js';
import {message} from '../shared/language.js';
import {table} from '../shared/page-parts.js';

export function openVpnWidget(data, size) {
	const box = el('div');
	const compact = size === 'sm';
	for (const server of data.servers ?? []) {
		box.append(el('h3', server.name));
		if (!server.running) { box.append(badge(message('Not running'), 'block')); continue; }
		box.append(table(compact ? [message('Name'), message('Virtual Address')] : [message('Name / Time'), message('Real / Virtual IP')],
			server.clients.map(client => compact ? [client.common_name, client.virtual_addr]
				: [client.common_name + ' · ' + (client.connect_time ?? ''), client.remote_host + ' / ' + [client.virtual_addr, client.virtual_addr6].filter(Boolean).join(', ')]),
			{empty: message('No clients are connected.')}));
	}
	const peers = [...(data.peers ?? []), ...(data.clients ?? [])];
	if (peers.length) {
		box.append(el('h3', message('Peer to Peer and Client Instances')));
		box.append(table([message('Name'), message('Status'), message('Remote Host')], peers.map(peer => [peer.name,
			badge(message(peer.link?.status ?? 'Not running'), peer.link?.state === 'CONNECTED' ? 'pass' : 'warn'),
			peer.link?.remote_host ? peer.link.remote_host : '-'])));
	}
	if (!box.childElementCount) box.append(el('p', message('No OpenVPN instance is configured.')));
	const link = el('a', message('Status > OpenVPN'));
	link.href = '/status/openvpn';
	link.dataset.page = '';
	box.append(link);
	return box;
}
