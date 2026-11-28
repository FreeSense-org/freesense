<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use Closure;
use FreeSense\Config\PrivateFile;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\System\CommandOutput;

/**
 * Replaces the pinned kea2fib6: a route for every active delegated prefix (IA_PD lease) towards the requesting router, reached
 * at the source address and interface Kea recorded with the lease. Routes this owner added are kept in a private record so a
 * released or expired prefix loses its route and no other route is touched.
 */
final readonly class PrefixDelegationRoutes {
	/** @param Closure(list<string>):int|null $route runs /sbin/route with the given arguments and returns its exit status */
	public function __construct(private string $record, private ?Closure $route = null) {}

	/**
	 * @param list<array<string,mixed>> $leases Kea lease6-get-all rows
	 * @param list<string> $devices interfaces the server serves; a route leaves only through one of them
	 * @return array<string,string> prefix => next hop (address%interface)
	 */
	public static function wanted(array $leases, array $devices, int $now): array {
		$routes = [];
		foreach ($leases as $lease) {
			if (!is_array($lease) || ($lease['type'] ?? null) !== 'IA_PD' || ($lease['state'] ?? null) !== 0) {
				continue;
			}
			$start = $lease['cltt'] ?? null;
			$lifetime = $lease['valid-lft'] ?? null;
			if (!is_int($start) || !is_int($lifetime) || ($lifetime !== 4294967295 && $start + $lifetime <= $now)) {
				continue;
			}
			$prefix = IpLiteral::parse(($lease['ip-address'] ?? '') . '/' . ($lease['prefix-len'] ?? ''));
			$vars = $lease['user-context']['ISC']['binding-variables'] ?? [];
			$hop = is_string($vars['remote-addr'] ?? null) ? IpLiteral::parse($vars['remote-addr']) : null;
			$device = $vars['iface-name'] ?? null;
			if ($prefix?->version() !== 6 || !$prefix->isNetwork() || !$prefix->isRoutedIpv6() || $prefix->prefix < 8 || $prefix->prefix > 128
				|| $hop?->version() !== 6 || $hop->prefix !== null || !$hop->isIpv6Gateway()
				|| !is_string($device) || !InterfaceBinding::validDevice($device) || !in_array($device, $devices, true)) {
				continue;
			}
			$routes[$prefix->selector()] = $hop->selector() . '%' . $device;
		}
		ksort($routes, SORT_STRING);
		return $routes;
	}

	/** @return array<string,string> */
	public function owned(): array {
		if (!is_file($this->record)) {
			return [];
		}
		$data = json_decode((string)file_get_contents($this->record, length: 1048576), true, 4);
		if (!is_array($data)) {
			return [];
		}
		return array_filter($data, static fn($hop, $prefix): bool => is_string($prefix) && is_string($hop)
			&& IpLiteral::parse($prefix)?->isNetwork() === true && preg_match('/\A[0-9a-f:]+%[a-z][a-z0-9_]*\z/', $hop) === 1, ARRAY_FILTER_USE_BOTH);
	}

	/** Install new and changed routes, remove routes of prefixes that are no longer delegated. @return array{added:int,removed:int} */
	public function sync(array $wanted): array {
		$owned = $this->owned();
		$added = $removed = 0;
		$kept = [];
		foreach ($wanted as $prefix => $hop) {
			if (($owned[$prefix] ?? null) === $hop) {
				$kept[$prefix] = $hop;
				continue;
			}
			$verb = isset($owned[$prefix]) ? 'change' : 'add';
			if ($this->run(['-n', '-6', $verb, '-net', $prefix, $hop]) !== 0 && $this->run(['-n', '-6', 'change', '-net', $prefix, $hop]) !== 0) {
				continue;
			}
			$kept[$prefix] = $hop;
			++$added;
		}
		foreach (array_diff_key($owned, $wanted) as $prefix => $hop) {
			// A route that is already gone needs no removal; either way the prefix is no longer owned.
			$this->run(['-n', '-6', 'delete', '-net', $prefix]);
			++$removed;
		}
		PrivateFile::replace($this->record, json_encode((object)$kept, JSON_THROW_ON_ERROR));
		return ['added' => $added, 'removed' => $removed];
	}

	private function run(array $arguments): int {
		if ($this->route !== null) {
			return ($this->route)($arguments);
		}
		return CommandOutput::read(['/sbin/route', ...$arguments], 4096)->exitCode;
	}

	public function flush(): array {
		return $this->sync([]);
	}
}
