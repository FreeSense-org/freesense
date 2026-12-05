<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Routing;

use Closure;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\SystemInfo;
use RuntimeException;

/* Inspect the FreeBSD routing table and add a directly connected default gateway. */
final readonly class IpDefaultRoute {
	public function __construct(private Closure $command, private int $family = 4, private NetworkFacts $facts = new SystemInfo()) {
		if (!in_array($family, [4, 6], true)) {
			throw new \InvalidArgumentException('Unsupported route address family.');
		}
	}

	private function table(?int $fib): array {
		return $this->facts->routes($this->family === 4 ? 'inet' : 'inet6', $fib);
	}

	/** True when the address lies inside destination/prefix. */
	public static function covers(string $destination, int $prefix, string $address): bool {
		$network = inet_pton($destination);
		$host = inet_pton($address);
		if ($network === false || $host === false || strlen($network) !== strlen($host) || $prefix < 0 || $prefix > strlen($host) * 8) {
			return false;
		}
		$whole = intdiv($prefix, 8);
		if (substr($network, 0, $whole) !== substr($host, 0, $whole)) {
			return false;
		}
		return $prefix % 8 === 0 || ((ord($network[$whole]) ^ ord($host[$whole])) >> (8 - $prefix % 8)) === 0;
	}

	public function addOnLink(string $gateway, string $device): void {
		$this->requireOnLink($gateway, $device);
		($this->command)(['/sbin/route', '-n', 'add', $this->family === 4 ? '-inet' : '-inet6', 'default', $gateway, '-ifp', $device]);
	}

	/**
	 * A gateway outside the interface subnet (1.2 "Use non-local gateway", /32 and /31 hosting WANs): add the direct host route
	 * that makes it reachable on the device, unless the kernel already reaches it there. The caller then routes through it.
	 */
	public function addHostRoute(string $gateway, string $device, ?int $fib = null): void {
		try {
			$this->requireOnLink($gateway, $device, $fib);
			return;
		} catch (RuntimeException) {
			// Not reachable yet: add the route below.
		}
		$host = explode('%', $gateway, 2)[0];
		$arguments = ['/sbin/route', '-n', 'add', $this->family === 4 ? '-inet' : '-inet6', '-host', $host, '-iface', $device];
		if ($fib !== null) {
			array_push($arguments, '-fib', (string)$fib);
		}
		if (($this->command)($arguments)->exitCode !== 0) {
			throw new RuntimeException('The route to the non-local gateway could not be added.');
		}
		$this->requireOnLink($gateway, $device, $fib);
	}

	/**
	 * Point the default route at a directly connected gateway (a link-local one carries its %zone): `route add` when there is
	 * no default route, `route change` otherwise. Returns whether FreeBSD accepted the command; the caller reads the table back.
	 */
	public function replace(string $gateway, string $device, bool $exists): bool {
		$this->requireOnLink($gateway, $device);
		return ($this->command)(['/sbin/route', '-n', $exists ? 'change' : 'add', $this->family === 4 ? '-inet' : '-inet6', 'default', $gateway, '-ifp', $device])->exitCode === 0;
	}

	/** The kernel's most specific route to the gateway must be a direct one on the device. */
	public function requireOnLink(string $gateway, string $device, ?int $fib = null): void {
		[$host, $zone] = array_pad(explode('%', $gateway, 2), 2, null);
		$best = -1;
		$chosen = [];
		try {
			$routes = $this->table($fib);
		} catch (RuntimeException) {
			$routes = [];
		}
		foreach ($routes as $row) {
			$prefix = $row['prefix'] ?? null;
			if (!is_string($row['destination'] ?? null) || !is_int($prefix) || !is_array($row['flags'] ?? null) || !in_array('U', $row['flags'], true)
				|| ($zone !== null && ($row['interface'] ?? null) !== $zone) || !self::covers($row['destination'], $prefix, $host)) {
				continue;
			}
			if ($prefix > $best) {
				$best = $prefix;
				$chosen = [];
			}
			if ($prefix === $best) {
				$chosen[] = $row;
			}
		}
		if ($chosen === [] || array_any($chosen, static fn(array $row): bool => ($row['interface'] ?? null) !== $device || array_intersect(['G', 'R', 'B'], $row['flags']) !== [])) {
			throw new RuntimeException('The selected gateway is not directly reachable through the selected interface.');
		}
	}

	public function current(?int $fib = null): ?array {
		$default = null;
		foreach ($this->table($fib) as $row) {
			if (!is_string($row['destination'] ?? null) || !is_int($row['prefix'] ?? null)) {
				throw new RuntimeException('Unexpected routing table entry.');
			}
			if ($row['prefix'] !== 0) {
				continue;
			}
			if ($default !== null || !is_string($row['gateway'] ?? null)
				|| !filter_var($row['gateway'], FILTER_VALIDATE_IP, $this->family === 4 ? FILTER_FLAG_IPV4 : FILTER_FLAG_IPV6)
				|| !is_string($row['interface'] ?? null) || !is_array($row['flags'] ?? null)
				|| array_diff(['U', 'G'], $row['flags']) !== [] || array_intersect(['R', 'B'], $row['flags']) !== []) {
				throw new RuntimeException('The active default route cannot be managed safely.');
			}
			$default = ['gateway' => $this->family === 6 ? inet_ntop(inet_pton($row['gateway'])) : $row['gateway'], 'device' => $row['interface']];
		}
		return $default;
	}
}
