<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Gateways;

use FreeSense\Network\IpLiteral;
use FreeSense\Network\Routing\IpDefaultRoute;
use FreeSense\Network\Routing\RouteGateway;
use Closure;
use FreeSense\System\CommandOutput;
use RuntimeException;

/** A host route that sends a custom monitor address through its own gateway, so the probe measures the right link. */
final readonly class GatewayMonitorRoute {
	public function __construct(private Closure $command = CommandOutput::read(...)) {}

	/** True when the monitor lies inside the interface's own subnet and needs no route. */
	public static function onLink(array $link, string $monitor): bool {
		if (str_starts_with($monitor, 'fe80:')) return true;
		$family = IpLiteral::parse($monitor)?->version();
		return $family === IpLiteral::parse($link['primary'])?->version() && IpDefaultRoute::covers($link['primary'], $link['prefix'], $monitor);
	}

	private static function family(string $monitor): string {
		return str_contains($monitor, ':') ? '-inet6' : '-inet';
	}

	public function add(string $monitor, string $gateway, string $device): void {
		if (!RouteGateway::validAddress($monitor) || !preg_match('/\A[a-z][a-z0-9_]{0,15}\z/i', $device)) {
			throw new RuntimeException('Invalid gateway monitor route.');
		}
		$this->remove($monitor);
		$result = ($this->command)(['/sbin/route', '-n', 'add', self::family($monitor), '-host', $monitor, $gateway, '-ifp', $device]);
		if ($result->exitCode !== 0) throw new RuntimeException('Cannot add the gateway monitor route.');
	}

	/** Remove the route; an already missing route is fine. */
	public function remove(string $monitor): void {
		if (!RouteGateway::validAddress($monitor)) return;
		($this->command)(['/sbin/route', '-n', 'delete', self::family($monitor), '-host', $monitor]);
	}
}
