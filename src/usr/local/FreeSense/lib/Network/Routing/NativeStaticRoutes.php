<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Routing;

use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use Closure;
use DomainException;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\SystemFacts;
use FreeSense\System\Native\SystemInfo;
use RuntimeException;

/** Only FIB 0 and explicit non-default unicast entries. The private receipt qualifies the native protocol flags. */
final readonly class NativeStaticRoutes {
	public function __construct(private Closure $command = CommandOutput::read(...), private SnapshotCollector $interfaces = new SnapshotCollector(),
		private Closure $pause = usleep(...),
		private NetworkFacts $facts = new SystemInfo(), private SystemFacts $system = new SystemInfo()) {}

	public function requireGateways(array $routes, ?array $devices = null): void {
		if (!$routes) return;
		if (array_any($routes, static fn(array $route): bool => $route['device'] === 'tun_wg0')) {
			if (!class_exists(\FreeSense\Packages\WireGuard\WireGuardDevice::class)) throw new DomainException('Install the owner of the assigned tunnel before activating its routes.');
			\FreeSense\Packages\WireGuard\WireGuardDevice::requireRoutingOwner();
		}
		$devices ??= $this->interfaces->collect()->devices;
		$seen = [];
		foreach ($routes as $route) {
			if (isset($route['destination'])) {
				$dest = IpLiteral::parse($route['destination']);
				foreach ($devices as $link) {
					foreach ($link[$dest->version() === 4 ? 'inet' : 'inet6'] as $local) {
						$prefix = $local['prefix'];
						if (is_int($prefix) && $dest->prefix >= $prefix && $dest->overlaps(IpLiteral::parse($local['address'].'/'.$prefix))) {
							throw new DomainException('The destination is connected on an existing live interface.');
						}
					}
				}
			}
			$key = implode('|', [$route['device'],$route['primary'],$route['prefix'],$route['gateway']]);
			if (isset($seen[$key])) continue;
			$seen[$key] = true;
			$name = $route['device'];
			$family = str_contains($route['gateway'], ':') ? 6 : 4;
			InterfaceBinding::requireLinkFlags($devices, $name);
			$device = $devices[$name];
			// A dynamic DHCPv6/SLAAC link (RoutingLinks::dynamicIpv6) has no approved static primary: the client owns its addresses.
			$dynamic = ($route['dynamic'] ?? false) === true;
			if (($device['status'] ?? 'active') !== 'active' || (!$dynamic && !array_any($device[$family === 4 ? 'inet' : 'inet6'], static fn(array $ip): bool =>
				$ip['address'] === $route['primary'] && $ip['prefix'] === $route['prefix'] && ($ip['flags'] ?? []) === []))) {
				throw new DomainException('The gateway interface requires its approved active primary address.');
			}
			foreach ($devices as $deviceName=>$link) {
				if (str_starts_with($route['gateway'],'fe80:') && $deviceName !== $name) continue;
				if (array_any($link[$family === 4 ? 'inet' : 'inet6'], static fn(array $ip): bool => $ip['address'] === $route['gateway'])) {
					throw new DomainException('A route next hop must not belong to the firewall.');
				}
			}
			$table = new IpDefaultRoute($this->command, $family, $this->facts);
			if (($route['nonlocal'] ?? false) === true) {
				$table->addHostRoute(self::gateway($route), $name, 0);
			}
			$table->requireOnLink(self::gateway($route), $name, 0);
		}
	}

	private static function gateway(array $route): string {
		return str_starts_with($route['gateway'], 'fe80:') ? $route['gateway'] . '%' . $route['device'] : $route['gateway'];
	}

	/** Return every native row of each requested exact prefix, including foreign, multipath and connected entries. */
	public function entries(array $destinations, bool $exclusivePrefixes = false): array {
		$sites = $exclusivePrefixes ? array_map(IpLiteral::parse(...), $destinations) : [];
		$selected = array_fill_keys($destinations, []);
		$families = [];
		foreach ($destinations as $dest) $families[str_contains($dest, ':') ? 6 : 4] = true;
		foreach (array_keys($families) as $family) {
			foreach ((new IpRouteTable($family, $this->facts))->entries(0) as $row) {
				if (!is_array($row) || !is_string($row['destination'] ?? null)) throw new RuntimeException('Unexpected FIB entry.');
				$text = $row['destination'];
				if ($text === 'default' || str_contains($text, '%')) continue;
				$literal = IpLiteral::parse($text);
				// FreeBSD prints connected and static host routes without the /32 or /128 suffix.
				if ($literal === null) throw new RuntimeException('Cannot identify a destination in the routing table.');
				$destination = inet_ntop(inet_pton(explode('/', $text, 2)[0])) . '/' . ($literal->prefix ?? ($family === 4 ? 32 : 128));
				if (array_key_exists($destination, $selected)) $selected[$destination][] = $row;
				elseif ($sites && array_any($sites, static fn(IpLiteral $site): bool =>
					($literal->prefix ?? ($family === 4 ? 32 : 128)) > $site->prefix && $literal->overlaps($site))) {
					throw new DomainException('A more-specific native route already serves part of the approved site. Its owner was preserved.');
				}
			}
		}
		return $selected;
	}

	/** A positive next-hop index is an additional same-boot identity guard on a confirmed owned route. */
	public static function fingerprint(array $route, array $rows): ?int {
		if (count($rows) !== 1) return null;
		$row = $rows[0];

		$width = str_contains($route['destination'], ':') ? 128 : 32;
		$flags = ['up','gateway','static','proto1','proto2'];
		if (str_ends_with($route['destination'], '/' . $width)) $flags[] = 'host';
		$actual = $row['flags_pretty'] ?? [];
		if (!is_array($actual) || count($actual) !== count($flags) || array_diff($flags,$actual)
			|| ($row['gateway'] ?? null) !== self::gateway($route) || ($row['interface-name'] ?? null) !== $route['device']
			|| ($row['weight'] ?? null) !== 1 || ($row['metric'] ?? null) !== 1
			|| !is_int($row['nhop-kidx'] ?? null) || $row['nhop-kidx'] < 1) return null;
		return $row['nhop-kidx'];
	}

	/** FreeBSD can acknowledge a RIB change before the selected forwarding lookup algorithm switches. */
	public function syncDelay(): int {
		$delay = $this->system->sysctlOrNull('net.route.algo.fib_max_sync_delay_ms');
		if (!is_int($delay) || $delay < 0 || $delay > 60000) {
			throw new RuntimeException('Cannot bound the kernel FIB synchronization time to one minute.');
		}
		return ($delay + 1) * 1000000;
	}

	public function awaitLookup(int $deadline): void {
		$remaining = $deadline - hrtime(true);
		if ($remaining > 0) ($this->pause)((int)ceil($remaining / 1000));
	}

	public function change(?array $before, ?array $after): bool {
		$route = $after ?? $before;
		$family = str_contains($route['gateway'], ':') ? 6 : 4;
		[$address, $prefix] = explode('/', $route['destination'], 2);
		$host = (int)$prefix === ($family === 4 ? 32 : 128);
		$args = ['/sbin/route','-n',$before === null ? 'add' : ($after === null ? 'delete' : 'change'),
			$family === 4 ? '-inet' : '-inet6',$host ? '-host' : '-net',$host ? $address : $route['destination'],
			self::gateway($route),'-ifp',$route['device']];
		if ($after !== null) array_push($args, '-static', '-proto1', '-proto2');
		array_push($args, '-fib', '0');
		return ($this->command)($args,4096)->exitCode === 0;
	}
}

