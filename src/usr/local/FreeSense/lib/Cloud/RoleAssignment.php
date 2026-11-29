<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Cloud;

/**
 * Which card gets which interface role, as pinned: an explicit `freesense.interfaces` mapping wins; of the others the one
 * with the default route is WAN, the next LAN, then OPTn. When no card names a gateway, the first that gets its address
 * from the network (DHCP or SLAAC) is WAN, else the first: a DHCP lease brings the gateway, and management must not open
 * there. Without network metadata every card of the machine takes part and the first uses DHCP.
 */
final class RoleAssignment {
	/**
	 * @param list<CloudInterface> $described from the datasource
	 * @param list<array{name:string,mac:string}> $detected the cards of this machine, in order
	 * @param array<string,string> $explicit device, name or MAC => role
	 * @return array<string,CloudInterface> role => interface with its device
	 */
	public static function assign(array $described, array $detected, array $explicit = []): array {
		if ($detected === []) {
			throw new InvalidMetadata('This machine has no usable network interface.');
		}
		$cards = self::cards($described, $detected);
		$roles = [];
		foreach ($explicit as $match => $role) {
			$match = strtolower((string)$match);
			if (preg_match('/\A(?:wan|lan|opt[1-9][0-9]{0,2})\z/', $role) !== 1) {
				throw new InvalidMetadata('The FreeSense interface mapping names an invalid role.');
			}
			$found = array_values(array_filter($cards, static fn(CloudInterface $card): bool
				=> in_array($match, [strtolower((string)$card->device), strtolower((string)$card->name), (string)$card->mac], true)));
			if (count($found) !== 1) {
				throw new InvalidMetadata('The FreeSense interface mapping does not name exactly one interface.');
			}
			if (isset($roles[$role]) || in_array($found[0], $roles, true)) {
				throw new InvalidMetadata('The FreeSense interface mapping assigns something twice.');
			}
			$roles[$role] = $found[0];
		}
		$rest = array_values(array_filter($cards, static fn(CloudInterface $card): bool => !in_array($card, $roles, true)));
		if (!isset($roles['wan']) && $rest !== []) {
			$default = array_values(array_filter($rest, static fn(CloudInterface $card): bool => $card->defaultRoute));
			if (count($default) > 1) {
				throw new InvalidMetadata('Several interfaces carry the default route.');
			}
			$roles['wan'] = $default[0] ?? array_find($rest, static fn(CloudInterface $card): bool => $card->dhcp4 || $card->dhcp6 || $card->slaac)
				?? $rest[0];
			$rest = array_values(array_filter($rest, static fn(CloudInterface $card): bool => $card !== $roles['wan']));
		}
		foreach ($rest as $card) {
			$role = 'lan';
			for ($index = 1; isset($roles[$role]); ++$index) {
				$role = 'opt' . $index;
			}
			$roles[$role] = $card;
		}
		return count($roles) === 1 ? ['wan' => array_first($roles)->asOnlyCard()] : $roles;
	}

	/**
	 * @param list<CloudInterface> $described
	 * @param list<array{name:string,mac:string}> $detected
	 * @return list<CloudInterface>
	 */
	private static function cards(array $described, array $detected): array {
		$byName = $byMac = [];
		foreach ($detected as $card) {
			$byName[$card['name']] = $card['name'];
			$byMac[strtolower($card['mac'])] = $card['name'];
		}
		if ($described === []) {
			return array_map(static fn(int $order, array $card): CloudInterface => new CloudInterface($card['name'], strtolower($card['mac']),
				dhcp4: $order === 0, device: $card['name']), array_keys($detected), array_values($detected));
		}
		$result = $used = [];
		foreach ($described as $interface) {
			$matches = array_values(array_unique(array_filter([
				$interface->name === null ? null : ($byName[$interface->name] ?? null),
				$interface->mac === null ? null : ($byMac[$interface->mac] ?? null),
			])));
			if (count($matches) !== 1) {
				throw new InvalidMetadata($matches === [] ? 'An interface of the metadata is not present.'
					: 'An interface name and MAC address belong to different cards.');
			}
			if (isset($used[$matches[0]])) {
				throw new InvalidMetadata('Two interfaces of the metadata are the same card.');
			}
			$used[$matches[0]] = true;
			$result[] = $interface->on($matches[0]);
		}
		return $result;
	}
}
