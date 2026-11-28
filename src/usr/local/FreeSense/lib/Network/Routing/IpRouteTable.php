<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Routing;

use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\SystemInfo;

/* Read the native FIB table as netstat-shaped rows; preserve duplicate destinations for multipath detection. */
final readonly class IpRouteTable {
	private const NAMES = ['U'=>'up','G'=>'gateway','H'=>'host','R'=>'reject','D'=>'dynamic','M'=>'modified','d'=>'done','X'=>'xresolve',
		'S'=>'static','B'=>'blackhole','1'=>'proto1','2'=>'proto2','3'=>'proto3','b'=>'broadcast','L'=>'local'];

	public function __construct(private int $family, private NetworkFacts $facts = new SystemInfo()) {}

	/* netstat prints the zone of link-local addresses, which the native reader strips. */
	private function scoped(string $address, string $device): string {
		if ($this->family !== 6 || $device === '') return $address;
		$packed = inet_pton($address);
		if ($packed === false || strlen($packed) !== 16) return $address;
		$linkLocal = (ord($packed[0]) === 0xfe && (ord($packed[1]) & 0xc0) === 0x80)
			|| (ord($packed[0]) === 0xff && in_array(ord($packed[1]) & 0x0f, [1, 2], true));
		return $linkLocal ? $address . '%' . $device : $address;
	}

	public function entries(?int $fib = null, bool $wide = false): array {
		$rows = [];
		foreach ($this->facts->routes($this->family === 4 ? 'inet' : 'inet6', $fib) as $route) {
			$letters = implode('', $route['flags'] ?? []);
			$names = array_map(static fn(string $letter): string => self::NAMES[$letter] ?? $letter, $route['flags'] ?? []);
			$device = (string)($route['interface'] ?? '');
			$prefix = (int)($route['prefix'] ?? 0);
			$address = (string)($route['destination'] ?? '');
			$host = in_array('H', $route['flags'] ?? [], true) || $prefix === ($this->family === 4 ? 32 : 128);
			$gateway = (string)($route['gateway'] ?? '');
			$destination = $prefix === 0 && in_array($address, ['0.0.0.0', '::'], true) ? 'default'
				: $this->scoped($address, $device) . ($host ? '' : '/' . $prefix);
			$rows[] = ['destination' => $destination, 'gateway' => $this->scoped($gateway, $device), 'flags' => $letters, 'flags_pretty' => $names,
				'weight' => $route['weight'] ?? null, 'metric' => $route['metric'] ?? null, 'nhop-kidx' => $route['nhop_kidx'] ?? null,
				'nhop' => $route['nhop'] ?? null, 'mtu' => $route['mtu'] ?? null, 'interface-name' => $device];
		}
		return $rows;
	}
}
