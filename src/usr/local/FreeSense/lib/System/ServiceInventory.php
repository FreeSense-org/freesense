<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use Closure;
use FreeSense\Http\Packages\PackageServiceStatus;
use InvalidArgumentException;
use JsonException;
use RuntimeException;

/** Observe shipped service owners and expose only their normalized status. */
final readonly class ServiceInventory {
	private const array SERVICES = [
		'dhcp4' => ['DHCPv4', 'Kea DHCP service', '/usr/local/sbin/freesense-dhcp4'],
		'kea6' => ['DHCPv6 Server', 'Kea DHCPv6 service', '/usr/local/sbin/freesense-kea6'],
		'dhcrelay' => ['DHCP Relay', 'DHCP and DHCPv6 relay (dhcrelay)', '/usr/local/sbin/freesense-dhcp-relay'],
		'resolver' => ['DNS Resolver', 'Unbound DNS resolver', '/usr/local/sbin/freesense-resolver'],
		'filterlog' => ['Firewall Logs', 'Firewall log collector', '/usr/local/sbin/freesense-filterlog'],
	];

	private ?Closure $read;

	public function __construct(?Closure $read = null) {
		$this->read = $read ?? (PHP_OS === 'FreeBSD' ? CommandOutput::read(...) : null);
	}

	public function snapshot(array $packages = []): array {
		$rows = [];
		foreach (self::SERVICES as $id => [$name, $description, $program]) {
			$state = 'unavailable';
			if ($this->read !== null) {
				try {
					$result = ($this->read)(['/usr/bin/timeout', '-s', 'KILL', '2', $program, 'status'], 4096);
					$state = self::state($id, $result);
				} catch (RuntimeException|JsonException) {
					// An unavailable owner should not obscure the other service rows.
				}
			}
			$rows[] = ['id' => $id, 'name' => $name, 'description' => $description, 'state' => $state];
		}
		foreach ($packages as $package) {
			if ($package->serviceLabel === null) {
				continue;
			}
			$state = 'unavailable';
			try {
				$provider = $package->provider();
				if ($provider instanceof PackageServiceStatus) {
					$observed = $provider->serviceState();
					if (in_array($observed, ['running', 'stopped', 'disabled', 'degraded'], true)) {
						$state = $observed;
					}
				}
			} catch (RuntimeException|JsonException|InvalidArgumentException) {
				// Package state is optional and must not obscure System services.
			}
			$rows[] = ['id' => 'package-' . $package->id, 'name' => $package->menuTitle ?? $package->title,
				'description' => $package->serviceLabel, 'state' => $state];
		}
		return $rows;
	}

	private static function state(string $id, CommandOutput $result): string {
		$output = trim($result->stdout);
		return match ($id) {
			'dhcp4' => match ([$result->exitCode, $output]) {
				[0, 'DHCPv4 running with verified LAN binding.'] => 'running',
				[1, 'DHCPv4 stopped.'] => 'stopped',
				default => 'unavailable',
			},
			'kea6' => match ([$result->exitCode, $output]) {
				[0, 'DHCPv6 server running with verified subnets.'] => 'running',
				[1, 'DHCPv6 server stopped.'] => 'stopped',
				default => 'unavailable',
			},
			'dhcrelay' => str_contains($output, 'relay running.') ? 'running' : (str_contains($output, 'relay stopped.') ? 'stopped' : 'unavailable'),
			'resolver' => match ([$result->exitCode, $output]) {
				[0, 'Resolver running.'] => 'running',
				[0, 'Resolver stopped.'] => 'stopped',
				default => 'unavailable',
			},
			'filterlog' => match ([$result->exitCode, json_decode($output, true, flags: JSON_THROW_ON_ERROR)['state'] ?? null]) {
				[0, 'running'] => 'running',
				[1, 'stopped'] => 'stopped',
				default => 'unavailable',
			},
		};
	}
}
