<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use FreeSense\Network\Diagnostics\SnapshotCollector;
use Closure;
use RuntimeException;

/* Apply a selected IPv4 endpoint with the stock FreeBSD address and DHCP tools. */
final readonly class Ipv4AddressRuntime {
	public function __construct(private string $role, private SnapshotCollector $collector, private Closure $command) {}

	public function dhcpRunning(string $device): bool {
		return ($this->command)(['/usr/sbin/service', 'dhclient', 'onestatus', $device])->exitCode === 0;
	}

	/** @param list<string> $client extra dhclient arguments (Dhcp4ClientConfig) */
	public function apply(string $device, string $address, ?string $prefix, array $observed, ?Closure $stage, ?bool $dhcp = null, array $client = []): string {
		$dhcp ??= $this->dhcpRunning($device);
		if ($address === 'dhcp' && $dhcp) {
			return $this->dhcpObservation($observed);
		}
		if ($address !== 'dhcp' && !$dhcp && in_array(['address' => $address, 'prefix' => (int)$prefix], $observed, true)) {
			return "$this->role IPv4 address applied.";
		}
		if ($observed !== [] || $dhcp) {
			throw new RuntimeException("$this->role already has a different IPv4 configuration.");
		}
		if ($address === 'dhcp') {
			if ($stage !== null) {
				$stage("Requesting $this->role DHCP lease.");
			}
			// Base dhclient stores a per-interface PID here. /var/run may be a fresh tmpfs.
			$this->execute(['/usr/bin/install', '-d', '-o', 'root', '-g', 'wheel', '-m', '0755', '/var/run/dhclient']);
			$this->execute(['/sbin/ifconfig', $device, 'up']);
			$this->execute(['/sbin/dhclient', '-b', ...$client, $device]);
			return $this->dhcpObservation($this->collector->collect()->devices[$device]['inet'] ?? []);
		}
		if ($stage !== null) {
			$stage("Applying $this->role address.");
		}
		$this->execute(['/sbin/ifconfig', $device, 'inet', "$address/$prefix", 'up']);
		$current = $this->collector->collect()->devices[$device]['inet'] ?? [];
		if (!in_array(['address' => $address, 'prefix' => (int)$prefix], $current, true)) {
			throw new RuntimeException("$this->role IPv4 configuration could not be confirmed.");
		}
		return "$this->role IPv4 address applied.";
	}

	private function execute(array $argv): void {
		if (($this->command)($argv)->exitCode !== 0) {
			throw new RuntimeException("FreeBSD could not apply the saved $this->role IPv4 configuration.");
		}
	}

	private function dhcpObservation(array $addresses): string {
		return $addresses === [] ? "$this->role DHCP client started; waiting for an IPv4 address."
			: "$this->role DHCP client running; IPv4 address observed.";
	}
}
