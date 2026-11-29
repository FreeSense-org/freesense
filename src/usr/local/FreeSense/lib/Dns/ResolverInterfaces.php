<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use DOMDocument;
use DOMXPath;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\VirtualIp\VirtualIps;
use InvalidArgumentException;

/**
 * The entries of the pinned "Network Interfaces" and "Outgoing Network Interfaces" lists (get_possible_listen_ips()): `all`,
 * an interface role, its IPv6 link-local address `_lloc<role>`, a virtual IP `_vip<id>` and `lo0`. Resolves the entries to the
 * live addresses Unbound may bind. An entry whose interface is gone, disabled or down contributes nothing, as in 1.2.
 */
final class ResolverInterfaces {
	public const string ALL = 'all';
	public const string LOCALHOST = 'lo0';
	private const string LINK_LOCAL = '_lloc';
	private const string VIP = '_vip';
	private const array UNUSABLE = ['duplicated', 'tentative', 'detached', 'deprecated', 'temporary'];

	public static function valid(string $entry): bool {
		return $entry === self::ALL || $entry === self::LOCALHOST || InterfaceBinding::validRole($entry)
			|| (str_starts_with($entry, self::LINK_LOCAL) && InterfaceBinding::validRole(substr($entry, strlen(self::LINK_LOCAL))))
			|| preg_match('/\A_vip[A-Za-z0-9]{1,32}\z/', $entry) === 1;
	}

	/** A saved comma separated list; each entry once. @return list<string> */
	public static function parse(string $text): array {
		$entries = explode(',', $text);
		if (count($entries) > 256 || count(array_unique($entries)) !== count($entries) || !array_all($entries, self::valid(...))) {
			throw new InvalidArgumentException('Choose each DNS Resolver network interface once.');
		}
		return $entries;
	}

	/** @return array<string,string> entry => label, in the pinned order */
	public static function choices(DOMDocument $doc): array {
		$choices = [self::ALL => 'All'];
		$names = [];
		foreach (InterfaceBinding::selectableBindings($doc) as $role => $binding) {
			$names[$role] = ($binding->field('descr') ?: strtoupper($role));
			$choices[$role] = $names[$role];
		}
		foreach ($names as $role => $name) {
			$choices[self::LINK_LOCAL . $role] = "$name IPv6 Link-Local";
		}
		foreach (VirtualIps::choices($doc) as $id => $vip) {
			$choices[self::VIP . $id] = $vip['address'] . (($vip['description'] ?? '') === '' ? '' : ' (' . $vip['description'] . ')');
		}
		return $choices + [self::LOCALHOST => 'Localhost'];
	}

	/**
	 * The addresses of one selected entry, apart from the loopback addresses the resolver always serves. `all` names every
	 * interface (used for the access policy).
	 * @return list<array{role:?string,address:string}>
	 */
	public static function addresses(DOMDocument $doc, string $entry, InterfaceSnapshot $snapshot, bool $ipv6): array {
		if ($entry === self::LOCALHOST) {
			return [];
		}
		if (str_starts_with($entry, self::VIP)) {
			$vip = VirtualIps::choices($doc)[substr($entry, strlen(self::VIP))] ?? null;
			if ($vip === null || (!$ipv6 && str_contains($vip['address'], ':'))) {
				return [];
			}
			$family = str_contains($vip['address'], ':') ? 'inet6' : 'inet';
			return self::live($snapshot, array_keys($snapshot->devices), $family, $vip['address'])
				? [['role' => null, 'address' => $vip['address']]] : [];
		}
		$linkLocal = str_starts_with($entry, self::LINK_LOCAL);
		$role = $linkLocal ? substr($entry, strlen(self::LINK_LOCAL)) : $entry;
		$binding = InterfaceBinding::selectableBindings($doc)[$role] ?? null;
		if ($binding === null) {
			return [];
		}
		$device = $snapshot->devices[$binding->device] ?? [];
		if (!in_array('UP', $device['flags'] ?? [], true)) {
			return [];
		}
		if ($linkLocal) {
			foreach ($ipv6 ? $device['inet6'] ?? [] : [] as $row) {
				$address = explode('%', $row['address'], 2)[0];
				if (($row['scope'] ?? null) === 'link' && array_intersect($row['flags'] ?? [], self::UNUSABLE) === [] && inet_pton($address) !== false) {
					return [['role' => null, 'address' => $address . '%' . $binding->device]];
				}
			}
			return [];
		}
		$result = [];
		foreach ($ipv6 ? ['ipaddr' => 'inet', 'ipaddrv6' => 'inet6'] : ['ipaddr' => 'inet'] as $field => $family) {
			$saved = $binding->field($field) ?? '';
			if ($saved === '' || $saved === 'none') {
				continue;
			}
			$literal = filter_var($saved, FILTER_VALIDATE_IP) !== false ? inet_ntop(inet_pton($saved)) : null;
			if ($literal !== null) {
				if (self::live($snapshot, [$binding->device], $family, $literal)) {
					$result[] = ['role' => $role, 'address' => $literal];
				}
				continue;
			}
			// A dynamic address mode: the first usable address the interface has now, without its virtual IPs.
			$virtual = array_column(VirtualIps::choices($doc, $role), 'address');
			foreach ($device[$family] ?? [] as $row) {
				$ip = IpLiteral::parse($row['address'] ?? '');
				if ($ip !== null && ($family === 'inet' || $ip->isRoutedIpv6()) && !in_array($row['address'], $virtual, true)
					&& array_intersect($row['flags'] ?? [], self::UNUSABLE) === []) {
					$result[] = ['role' => $role, 'address' => $ip->selector()];
					break;
				}
			}
		}
		return $result;
	}

	/** @param list<string> $devices */
	private static function live(InterfaceSnapshot $snapshot, array $devices, string $family, string $address): bool {
		$wanted = inet_pton($address);
		foreach ($devices as $name) {
			foreach ($snapshot->devices[$name][$family] ?? [] as $row) {
				if (inet_pton(explode('%', $row['address'], 2)[0]) === $wanted && array_intersect($row['flags'] ?? [], self::UNUSABLE) === []) {
					return true;
				}
			}
		}
		return false;
	}
}
