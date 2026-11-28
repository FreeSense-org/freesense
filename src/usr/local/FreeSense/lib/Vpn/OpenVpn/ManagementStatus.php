<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

/**
 * Parse the answers of the OpenVPN management interface the pinned status page read: `status 2` of a multipoint server
 * (CLIENT_LIST and ROUTING_TABLE lines) and `state 1` plus the byte counters of `status 2` of a peer or client.
 * Pure; the socket I/O is ManagementSocket's.
 */
final readonly class ManagementStatus {
	private const array STATES = [
		'CONNECTED' => 'Connected', 'CONNECTING' => 'Connecting', 'TCP_CONNECT' => 'Connecting to TCP Server',
		'ASSIGN_IP' => 'Configuring Interface/Waiting', 'WAIT' => 'Waiting for response from peer', 'AUTH' => 'Authenticating',
		'AUTH_PENDING' => 'Authentication pending', 'GET_CONFIG' => 'Pulling configuration from server', 'ADD_ROUTES' => 'Adding routes to system',
		'RESOLVE' => 'Resolving peer hostname via DNS',
	];

	/** @return array{clients:list<array<string,string>>,routes:list<array<string,string>>} */
	public static function server(string $answer): array {
		$clients = [];
		$routes = [];
		foreach (preg_split('/\r?\n/', $answer) ?: [] as $line) {
			if (str_starts_with($line, 'END') || str_starts_with($line, 'ERROR')) {
				break;
			}
			$fields = explode(',', $line);
			if ($fields[0] === 'CLIENT_LIST' && count($fields) >= 9) {
				$clients[] = ['common_name' => $fields[1], 'remote_host' => $fields[2], 'virtual_addr' => $fields[3], 'virtual_addr6' => $fields[4] ?? '',
					'bytes_recv' => $fields[5] ?? '0', 'bytes_sent' => $fields[6] ?? '0', 'connect_time' => $fields[7] ?? '', 'connect_time_unix' => $fields[8] ?? '',
					'user_name' => $fields[9] ?? '', 'client_id' => $fields[10] ?? '', 'peer_id' => $fields[11] ?? '', 'cipher' => $fields[12] ?? ''];
			} elseif ($fields[0] === 'ROUTING_TABLE' && count($fields) >= 5) {
				$routes[] = ['virtual_addr' => $fields[1], 'common_name' => $fields[2], 'remote_host' => $fields[3], 'last_time' => $fields[4]];
			}
		}
		return ['clients' => $clients, 'routes' => $routes];
	}

	/** @return array<string,string> state, status text, addresses and connect time of a peer or client */
	public static function peer(string $state, string $counters = ''): array {
		$peer = ['state' => '', 'status' => 'Down'];
		foreach (preg_split('/\r?\n/', $state) ?: [] as $line) {
			if (substr_count($line, ',') >= 7) {
				$list = array_map('trim', explode(',', trim($line)));
				$peer = ['connect_time_unix' => $list[0], 'state' => $list[1], 'state_detail' => $list[2], 'virtual_addr' => $list[3],
					'remote_host' => $list[4], 'remote_port' => $list[5], 'local_host' => $list[6], 'local_port' => $list[7], 'virtual_addr6' => $list[8] ?? ''];
				$detail = $peer['state_detail'];
				$status = self::STATES[$peer['state']] ?? null;
				if ($peer['state'] === 'RECONNECTING') {
					[$status, $detail] = match ($detail) {
						'server_poll' => ['Waiting for peer connection', ''], 'tls-error' => ['TLS Error, reconnecting', ''], default => ['Reconnecting', $detail],
					};
				}
				$status ??= self::words($peer['state']);
				$peer['status'] = $status . ($detail !== '' ? ' (' . self::words($detail) . ')' : '');
			}
			if (str_starts_with($line, 'END') || str_starts_with($line, 'ERROR')) {
				break;
			}
		}
		foreach (preg_split('/\r?\n/', $counters) ?: [] as $line) {
			if (str_starts_with($line, 'TCP/UDP read bytes,')) {
				$peer['bytes_recv'] = explode(',', $line)[1];
			} elseif (str_starts_with($line, 'TCP/UDP write bytes,')) {
				$peer['bytes_sent'] = explode(',', $line)[1];
			}
		}
		return $peer;
	}

	private static function words(string $value): string {
		return ucwords(strtolower(str_replace(['_', '-'], ' ', $value)));
	}
}
