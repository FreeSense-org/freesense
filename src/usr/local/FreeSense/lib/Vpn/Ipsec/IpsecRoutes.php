<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

use Closure;
use FreeSense\Config\PrivateFile;
use FreeSense\System\CommandOutput;

/**
 * Host routes to remote IPsec peers (pinned ipsec_setup_routes()): for each enabled site-to-site phase 1 with a resolved peer
 * address, without "Gateway duplicates", a host route through the endpoint's next hop (the interface gateway, or the live
 * member gateway of a gateway group) so IKE and ESP leave on the configured interface, unless the peer is on that interface's
 * own network. Routes this owner added and no longer plans are removed (1.2 removed them when a phase 1 changed or was deleted).
 * The plan is pure; apply() runs route(8) with argv only and records its routes in the service state directory.
 */
final readonly class IpsecRoutes {
	/** @param ?Closure(list<string>):int $run argv runner returning the exit code */
	public function __construct(private string $stateDirectory, private ?Closure $run = null) {}

	/** @return array<string,string> peer address => next hop */
	public static function plan(IpsecSection $ipsec, GatewayScan $scan, NativeIpsecHost $host): array {
		$routes = [];
		foreach ($ipsec->phase1() as $p1) {
			if (IpsecSection::flag($p1, 'disabled') || IpsecSection::flag($p1, 'mobile') || IpsecSection::flag($p1, 'gw_duplicates')) {
				continue;
			}
			$peer = $scan->remoteGateways[IpsecSection::str($p1, 'remote-gateway')] ?? '';
			if (filter_var($peer, FILTER_VALIDATE_IP) === false || in_array($peer, ['0.0.0.0', '::'], true)) {
				continue;
			}
			$family = str_contains($peer, ':') ? 'inet6' : 'inet';
			$protocol = IpsecSection::str($p1, 'protocol') ?: 'inet';
			if ($protocol !== 'both' && $protocol !== $family) {
				continue;
			}
			$interface = IpsecSection::str($p1, 'interface') ?: 'wan';
			$hop = $host->endpoints->nextHop($interface, $family);
			$endpoint = $host->endpoints->resolve($interface);
			if ($hop === '' || $endpoint === null) {
				continue;
			}
			$network = $host->subnet($endpoint['role'], $family);
			if ($network !== '' && Selectors::contains($network, $peer)) {
				continue;
			}
			$routes[$peer] = $hop;
		}
		return $routes;
	}

	/** @param array<string,string> $plan @return list<string> what changed */
	public function apply(array $plan): array {
		$file = $this->stateDirectory . '/routes.json';
		$previous = is_file($file) ? json_decode((string)file_get_contents($file), true) : [];
		$previous = is_array($previous) ? $previous : [];
		$done = [];
		foreach ($previous as $peer => $hop) {
			if (!isset($plan[$peer]) && is_string($peer) && filter_var($peer, FILTER_VALIDATE_IP) !== false) {
				$this->route(['delete', ...self::family($peer), '-host', $peer]);
				$done[] = "removed route to $peer";
			}
		}
		foreach ($plan as $peer => $hop) {
			if (($previous[$peer] ?? null) === $hop) {
				continue;
			}
			$target = [...self::family($peer), '-host', $peer, $hop];
			if ($this->route(['change', ...$target]) !== 0) {
				$this->route(['add', ...$target]);
			}
			$done[] = "route to $peer via $hop";
		}
		PrivateFile::replace($file, json_encode($plan, JSON_THROW_ON_ERROR));
		return $done;
	}

	/** @return list<string> */
	private static function family(string $address): array {
		return [str_contains($address, ':') ? '-inet6' : '-inet'];
	}

	/** @param list<string> $arguments */
	private function route(array $arguments): int {
		$argv = ['/sbin/route', '-n', ...$arguments];
		return $this->run !== null ? ($this->run)($argv) : CommandOutput::read($argv, 65536)->exitCode;
	}
}
