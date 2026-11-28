<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Routing\IpDefaultRoute;
use FreeSense\Network\VirtualIp\VirtualIpReceipt;
use Closure;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\SystemFacts;
use FreeSense\System\Native\SystemInfo;
use RuntimeException;

/* Add missing static addresses and an unclaimed default, without deleting an existing route or address. */
final readonly class Ipv6Runtime {
	private IpDefaultRoute $routes;

	public function __construct(private SnapshotCollector $interfaces = new SnapshotCollector(),
		private Closure $command = CommandOutput::read(...), private SystemFacts $system = new SystemInfo(), NetworkFacts $network = new SystemInfo()) {
		$this->routes = new IpDefaultRoute($command, 6, $network);
	}

	public function prepare(StaticIpv6 $settings): void {
		$this->requireSingleTable();
		$default = $this->route($settings);
		$snapshot = $this->interfaces->collect();
		$links = [$settings->lanDevice => $settings->lan, $settings->wanDevice => $settings->wan];
		$present = [];
		foreach ($links as $name => $address) {
			$present[$name] = self::addressState($snapshot, $name, $address, true);
		}
		foreach ($links as $name => $address) {
			if (!in_array('UP', $snapshot->devices[$name]['flags'], true)) {
				$this->run(['/sbin/ifconfig', $name, 'up']);
			}
			$this->run(['/sbin/ifconfig', $name, 'inet6', '-ifdisabled', 'auto_linklocal']);
			if ($present[$name] === 'missing') {
				$this->run(['/sbin/ifconfig', $name, 'inet6', $address, 'prefixlen', '64', 'alias']);
			}
		}
		// The kernel performs duplicate-address detection asynchronously on both local links.
		for ($attempt = 0; $attempt < 40; $attempt++) {
			if ($this->linksReady($settings)) {
				break;
			}
			usleep(100000);
		}
		if (!$this->linksReady($settings)) {
			throw new RuntimeException('Static IPv6 addresses did not complete duplicate-address detection.');
		}
		if ($default === null && $this->route($settings) === null) {
			$this->routes->addOnLink($settings->scopedGateway(), $settings->wanDevice);
		}
		$this->verify($settings);
	}

	public function verify(StaticIpv6 $settings): void {
		$this->requireSingleTable();
		if (!$this->linksReady($settings) || $this->route($settings) === null) {
			throw new RuntimeException('The configured static IPv6 links and default route must be active.');
		}
		$this->routes->requireOnLink($settings->scopedGateway(), $settings->wanDevice);
	}

	private function requireSingleTable(): void {
		if ($this->system->sysctlOrNull('net.fibs') !== 1) {
			throw new RuntimeException('Static IPv6 routing supports a single routing table.');
		}
	}

	private function route(StaticIpv6 $settings): ?array {
		$route = $this->routes->current();
		// With a selected default gateway any present default route is owned by DefaultGatewayRoute.
		if ($route !== null && !$settings->defaultSelected && $route !== ['gateway' => $settings->gateway, 'device' => $settings->wanDevice]) {
			throw new RuntimeException('A different IPv6 default route is already present.');
		}
		return $route;
	}

	private function linksReady(StaticIpv6 $settings): bool {
		$snapshot = $this->interfaces->collect();
		return self::addressState($snapshot, $settings->lanDevice, $settings->lan) === 'ready'
			&& self::addressState($snapshot, $settings->wanDevice, $settings->wan) === 'ready';
	}

	/** Reuse the address owner's carrier, prefix and duplicate-address checks before binding a service. */
	public static function requireReadyAddress(InterfaceSnapshot $snapshot, string $name, string $desired): void {
		if (self::addressState($snapshot, $name, $desired) !== 'ready') {
			throw new RuntimeException('The configured static IPv6 address is not ready.');
		}
	}

	private static function addressState(InterfaceSnapshot $snapshot, string $name, string $desired, bool $preparing = false): string {
		$device = $snapshot->devices[$name] ?? [];
		$flags = $device['flags'] ?? [];
		$up = in_array('UP', $flags, true);
		$nd6 = $snapshot->nd6Options[$name] ?? [];
		if ($device === [] || in_array('LOOPBACK', $flags, true) || (!$up && (!$preparing || $device['inet'] !== []))
			|| ($up && ($device['status'] ?? 'active') !== 'active') || in_array('ACCEPT_RTADV', $nd6, true)
			|| (!$preparing && in_array('IFDISABLED', $nd6, true))) {
			throw new RuntimeException('Both static IPv6 interfaces must be up with carrier and without router advertisement ownership.');
		}
		$result = 'missing';
		foreach ($device['inet6'] as $entry) {
			if (in_array('duplicated', $entry['flags'], true)) {
				throw new RuntimeException('Duplicate IPv6 address detected on the selected interface.');
			}
			if ($entry['scope'] === 'link') {
				continue;
			}
			if ($entry['address'] !== $desired && $entry['prefix'] === 128) {
				$owned ??= VirtualIpReceipt::installed()->owned($snapshot->devices);
				if (VirtualIpReceipt::recognizes($owned, $name, $entry)) continue;
			}
			if ($result !== 'missing' || inet_ntop(inet_pton($entry['address'])) !== $desired || $entry['prefix'] !== 64
				|| array_diff($entry['flags'], ['tentative']) !== []) {
				throw new RuntimeException('An existing IPv6 address or address owner conflicts with the selected assignment.');
			}
			$result = in_array('tentative', $entry['flags'], true) ? 'tentative' : 'ready';
		}
		return $result;
	}

	private function run(array $args): void {
		if (($this->command)($args)->exitCode !== 0) {
			throw new RuntimeException('The operating system refused static IPv6 configuration.');
		}
	}
}
