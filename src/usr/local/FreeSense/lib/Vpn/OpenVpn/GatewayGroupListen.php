<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

use DOMDocument;
use FreeSense\Network\Gateways\GatewayGroups;
use InvalidArgumentException;

/**
 * A gateway group as the listen interface of an OpenVPN server or client (the pinned "GW Group <name>" choice and
 * get_failover_interface()): the instance binds to the local address of the group's current member, the best healthy tier as
 * the gateway monitor reports it (System > Routing > Gateway Groups), or the first member when no health is known yet. The
 * stored `interface` is the group name, as in 1.2. When the member changes, the instance is reconfigured (OpenVpnService).
 */
final readonly class GatewayGroupListen {
	/** @return array<string,string> group name => label, for the editors */
	public static function choices(DOMDocument $doc): array {
		$choices = [];
		try {
			foreach (GatewayGroups::entries($doc) as $group) {
				$choices[$group->name] = 'GW Group ' . $group->name;
			}
		} catch (InvalidArgumentException) {
		}
		return $choices;
	}

	public static function isGroup(DOMDocument $doc, string $name): bool {
		return $name !== '' && isset(self::choices($doc)[$name]);
	}

	/**
	 * @param array<string,array{binding:string,health:string}> $observed GatewayMonitor::groupInputs()
	 * @return ?array{role:string,address:string} the current member's interface and local address
	 */
	public static function resolve(DOMDocument $doc, string $name, array $observed = []): ?array {
		try {
			[, $entries, $reviewed] = GatewayGroups::reviewedCatalog($doc);
		} catch (InvalidArgumentException) {
			return null;
		}
		foreach ($entries as $id => $group) {
			if ($group->name !== $name) {
				continue;
			}
			$members = $reviewed[$id] ?? [];
			$selected = $group->select($members, $observed)['members'];
			if ($selected === []) {
				// No health yet (boot) or all down: the first member of the best tier, as get_failover_interface() fell back.
				$ordered = $group->members;
				usort($ordered, static fn(array $a, array $b): int => $a['tier'] <=> $b['tier']);
				$selected = array_map(static fn(array $member): string => $member['gateway'], $ordered);
			}
			foreach ($selected as $gateway) {
				$member = $members[$gateway] ?? null;
				if (is_string($member['link']['role'] ?? null) && is_string($member['local_address'] ?? null) && $member['local_address'] !== '') {
					return ['role' => $member['link']['role'], 'address' => $member['local_address']];
				}
			}
		}
		return null;
	}
}
