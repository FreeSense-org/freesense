<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

/**
 * The High availability panel of Status > DHCP Leases, from the Kea `status-get` reply, with the pinned dhcp_ha_status_icon()
 * rules: the local node is always online; the remote node is offline when out of touch or its communication is interrupted, and
 * degraded when its last heartbeat is older than the heartbeat delay plus two seconds. Pure.
 */
final class HaStatus {
	public const int MAX_NODES = 4;

	/**
	 * @param array<string,mixed> $reply the `status-get` reply
	 * @param int $heartbeatMilliseconds the configured heartbeat delay
	 * @param array<string,string> $names node type (`local`, `remote`) => configured server name, used when Kea does not report one
	 * @return list<array{type:string,name:?string,role:?string,state:?string,age:?int,status:string}>
	 */
	public static function nodes(array $reply, int $heartbeatMilliseconds, array $names = []): array {
		$groups = $reply['arguments']['high-availability'] ?? null;
		$nodes = [];
		foreach (is_array($groups) && array_is_list($groups) ? $groups : [] as $group) {
			foreach (is_array($group['ha-servers'] ?? null) ? $group['ha-servers'] : [] as $type => $server) {
				if (!in_array($type, ['local', 'remote'], true) || !is_array($server) || count($nodes) >= self::MAX_NODES) continue;
				$age = is_int($server['age'] ?? null) && $server['age'] >= 0 ? $server['age'] : null;
				$status = 'online';
				if ($type === 'remote') {
					if (($server['in-touch'] ?? false) !== true || ($server['communication-interrupted'] ?? false) === true) {
						$status = 'offline';
					} elseif ($age !== null && $age >= $heartbeatMilliseconds / 1000 + 2) {
						$status = 'degraded';
					}
				}
				$state = $server['state'] ?? $server['last-state'] ?? null;
				$name = $server['server-name'] ?? $names[$type] ?? null;
				$role = $server['role'] ?? null;
				$nodes[] = ['type' => $type, 'name' => is_string($name) && $name !== '' ? $name : null, 'role' => is_string($role) ? $role : null,
					'state' => is_string($state) ? $state : null, 'age' => $age, 'status' => $status];
			}
		}
		return $nodes;
	}
}
