<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use DOMDocument;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Network\IpLiteral;
use InvalidArgumentException;

/**
 * The interfaces the DHCPv6 Server page offers, as pinned dhcp6_server_offered(): an enabled internal interface with a static
 * routed IPv6 address or one that tracks another interface (`track6`), or one that already has DHCPv6 enabled.
 */
final class Dhcp6Interfaces {
	/** @return array<string,array{role:string,device:string,label:string,mode:string,address:?string,length:?int,tracks:?string}> role => facts */
	public static function offered(DOMDocument $doc): array {
		$result = [];
		foreach (InterfaceBinding::selectableBindings($doc) as $role => $binding) {
			if (!InterfaceBinding::validInternalRole($role)) {
				continue;
			}
			$mode = self::mode($binding->field('ipaddrv6'), $binding->field('subnetv6'));
			if ($mode === null) {
				continue;
			}
			$result[$role] = ['role' => $role, 'device' => $binding->device, 'label' => $binding->field('descr') ?: strtoupper($role),
				'mode' => $mode, 'address' => $mode === 'static' ? inet_ntop(inet_pton((string)$binding->field('ipaddrv6'))) : null,
				'length' => $mode === 'static' ? (int)$binding->field('subnetv6') : null,
				'tracks' => $mode === 'track6' ? $binding->field('track6-interface') : null];
		}
		return $result;
	}

	private static function mode(?string $address, ?string $length): ?string {
		if ($address === 'track6') {
			return 'track6';
		}
		$host = $address === null ? null : IpLiteral::parse($address);
		if ($host?->version() !== 6 || $host->prefix !== null || !$host->isRoutedIpv6()
			|| !preg_match('/\A(?:4[89]|5[0-9]|6[0-4])\z/', (string)$length)) {
			return null;
		}
		return 'static';
	}

	/** The live prefix of an offered interface, confirmed in one snapshot. Null when a tracked prefix has not arrived yet. */
	public static function live(DOMDocument $doc, InterfaceSnapshot $snapshot, string $role): ?Dhcp6Prefix {
		$facts = self::offered($doc)[$role] ?? throw new InvalidArgumentException('The DHCPv6 server is not offered on this interface.');
		$device = $snapshot->devices[$facts['device']] ?? [];
		if (!in_array('UP', $device['flags'] ?? [], true)) {
			return null;
		}
		if ($facts['mode'] === 'static') {
			foreach ($device['inet6'] ?? [] as $entry) {
				$ip = IpLiteral::parse($entry['address'] ?? '');
				if ($ip !== null && $ip->selector() === $facts['address'] && ($entry['flags'] ?? []) === []) {
					return new Dhcp6Prefix($role, $facts['device'], $facts['address'], $facts['length'], false);
				}
			}
			return null;
		}
		// The DHCPv6 client owner publishes the tracked prefix; otherwise read the live /64 it assigned to the interface.
		if (class_exists(\FreeSense\Network\TrackedPrefix::class) && method_exists(\FreeSense\Network\TrackedPrefix::class, 'current')) {
			$tracked = \FreeSense\Network\TrackedPrefix::current($role);
			if (is_string($tracked) && ($ip = IpLiteral::parse($tracked)) !== null && $ip->version() === 6) {
				[$host] = explode('/', $tracked);
				return new Dhcp6Prefix($role, $facts['device'], $host, 64, true);
			}
		}
		foreach ($device['inet6'] ?? [] as $entry) {
			$ip = IpLiteral::parse($entry['address'] ?? '');
			if ($ip?->isRoutedIpv6() && ($entry['prefix'] ?? null) === 64 && ($entry['flags'] ?? []) === []) {
				return new Dhcp6Prefix($role, $facts['device'], $ip->selector(), 64, true);
			}
		}
		return null;
	}
}
