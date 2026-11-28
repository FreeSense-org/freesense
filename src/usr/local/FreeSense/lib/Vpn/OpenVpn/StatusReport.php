<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

use DOMDocument;

/**
 * Status > OpenVPN and the dashboard widget: the enabled multipoint servers with their connected clients and routing table,
 * the peer-to-peer servers and the clients with their link state (the pinned openvpn_get_active_servers() and
 * openvpn_get_active_clients()). An instance that does not answer is shown as not running.
 */
final readonly class StatusReport {
	public function __construct(private ManagementSocket $socket = new ManagementSocket()) {}

	/** @return array{servers:list<array<string,mixed>>,peers:list<array<string,mixed>>,clients:list<array<string,mixed>>} */
	public function read(DOMDocument $document): array {
		$section = new OpenVpnSection($document);
		$writer = new ConfigWriter();
		$servers = $peers = $clients = [];
		foreach ($section->entries('server') as $entry) {
			if ($entry->disabled() || $entry->vpnid() < 1) {
				continue;
			}
			$port = $entry->value('local_port') !== '' ? $entry->value('local_port') : '1194';
			$base = ['vpnid' => $entry->vpnid(), 'instance' => $entry->instance(), 'mode' => $entry->value('mode'), 'port' => $port,
				'name' => ($entry->value('description') !== '' ? $entry->value('description') : 'Server') . ' ' . $entry->value('protocol') . ':' . $port];
			[, $prefix] = $writer->tunnel($entry->value('tunnel_network'), new InstanceContext($entry->instance()));
			$p2p = $entry->value('mode') === 'p2p_shared_key' || ($entry->devMode() === 'tap' && $entry->value('tunnel_network') === '' && $entry->value('mode') === 'p2p_tls')
				|| $prefix >= 30;
			if ($p2p) {
				$peers[] = $base + ['link' => $this->socket->peerStatus($entry->instance())];
			} else {
				$status = $this->socket->serverStatus($entry->instance());
				$servers[] = $base + ['running' => $status !== null, 'clients' => $status['clients'] ?? [], 'routes' => $status['routes'] ?? []];
			}
		}
		foreach ($section->entries('client') as $entry) {
			if ($entry->disabled() || $entry->vpnid() < 1) {
				continue;
			}
			$port = $entry->value('local_port') !== '' ? ':' . $entry->value('local_port') : '';
			$clients[] = ['vpnid' => $entry->vpnid(), 'instance' => $entry->instance(), 'port' => $entry->value('local_port'),
				'name' => ($entry->value('description') !== '' ? $entry->value('description') : 'Client') . ' ' . $entry->value('protocol') . $port,
				'link' => $this->socket->peerStatus($entry->instance())];
		}
		return ['servers' => $servers, 'peers' => $peers, 'clients' => $clients];
	}
}
