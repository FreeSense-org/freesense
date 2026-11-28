<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Console;

/* Reduce FreeBSD rc events to safe console messages. Never render raw service output. */
final class BootProgress {
	private int $milestone = 0;
	private string $message = 'Starting the system';
	private bool $configurationReady = false;
	private bool $warning = false;
	private array $history = ['Starting the system'];

	public function observe(string $line): bool {
		$line = trim($line);
		if ($line === 'FreeSense configuration ready.') {
			$this->configurationReady = true;
			return $this->advance(3, 'FreeSense configuration loaded');
		}
		if ($line === 'Restoring confirmed firewall policy.') {
			return $this->advance(3, 'Checking saved firewall policy');
		}
		if (preg_match('/\AConfirmed firewall generation [a-f0-9]{64}\. (IPv[46]) forwarding enabled\.\z/', $line, $matches)) {
			return $this->advance(3, "Firewall policy verified, {$matches[1]} routing enabled");
		}
		$failure = match (true) {
			str_starts_with($line, 'Routing operation failed:') => 'Firewall routing needs attention',
			str_starts_with($line, 'IPv6 routing startup failed:') => 'IPv6 routing needs attention',
			str_starts_with($line, 'DHCPv4 startup failed:') => 'LAN DHCPv4 service needs attention',
			str_starts_with($line, 'Resolver startup failed:') => 'DNS resolver needs attention',
			str_starts_with($line, 'Firewall log startup failed:') => 'Firewall logging needs attention',
			default => null,
		};
		if ($failure !== null) {
			$this->warning = true;
			return $this->advance(3, $failure);
		}
		if (preg_match('/^(?:.*: WARNING:|WARNING:|ERROR:|FreeSense configuration failed\.)/', $line)) {
			$this->warning = true;
			return $this->advance($this->milestone, 'A startup service reported a problem');
		}
		if (str_starts_with($line, 'Mounting local filesystems')) {
			return $this->advance(1, 'Mounting local filesystems');
		}
		if (str_starts_with($line, 'Starting Network:')) {
			return $this->advance(2, 'Bringing up network interfaces');
		}
		$service = match ($line) {
			'Applying WAN address.' => 'Applying WAN address',
			'Requesting WAN DHCP lease.' => 'Requesting a WAN DHCP lease',
			'WAN DHCP client started. Still waiting for an IPv4 address and default route.' => 'Awaiting WAN address and gateway',
			'WAN DHCP IPv4 address and default route observed.', 'WAN IPv4 address and default route applied.' => 'WAN address and gateway verified',
			'DHCPv4 running with verified LAN binding.' => 'LAN DHCPv4 service verified',
			'Resolver running with verified configuration.' => 'DNS resolver verified',
			'Firewall log collector ready.' => 'Firewall logging ready',
			default => null,
		};
		if ($service !== null) {
			return $this->advance(3, $service);
		}
		if ($line === 'Applying LAN address.') {
			return $this->advance(3, 'Applying LAN address');
		}
		if (str_starts_with($line, 'LAN DHCP client started')) {
			return $this->advance(3, 'DHCP client started, awaiting an address');
		}
		if (str_starts_with($line, 'LAN DHCP client running')) {
			return $this->advance(3, 'DHCP client running, IPv4 address present');
		}
		if ($line === 'LAN IPv4 address applied.') {
			return $this->advance(3, 'LAN IPv4 address applied');
		}
		if ($line === 'Requesting LAN DHCP lease.' || preg_match('/^(?:Starting dhclient\b|DHCPDISCOVER\b|DHCPREQUEST\b)/i', $line)) {
			return $this->advance(2, 'Requesting a DHCP lease');
		}
		if ($line === 'LAN DHCP lease received.' || preg_match('/^(?:bound to |DHCPACK (?:of |from ))/i', $line)) {
			return $this->advance(2, 'DHCP lease received');
		}
		if (str_starts_with($line, 'Enabling pf')) {
			return $this->advance(2, 'Loading packet filter rules');
		}
		return false;
	}

	public function finish(int $status): void {
		if ($status !== 0 || !$this->configurationReady) {
			$this->warning = true;
			$this->advance($this->milestone, 'Startup incomplete');
			return;
		}
		$this->advance(4, $this->warning ? 'Startup completed with a warning' : 'System startup complete');
	}

	private function advance(int $step, string $message): bool {
		if ($message === $this->message) {
			return false;
		}
		$this->milestone = max($step, $this->milestone);
		$this->message = $message;
		if (count($this->history) < 80) {
			$this->history[] = $message;
		}
		return true;
	}

	public function summary(): string {
		return implode("\n", $this->history) . "\n";
	}

	public function frame(int $columns, int $rows): string {
		$columns = min(240, max(20, $columns));
		$rows = min(100, max(10, $rows));
		$logo = ['FFFFFFF  SSSSS', 'FF      SS    ', 'FFFFF    SSSS ', 'FF           S', 'FF      SSSSS '];
		$body = [...$logo, '', 'FreeSense', '', '[' . str_repeat('=', $this->milestone * 5)
			. str_repeat('.', (4 - $this->milestone) * 5) . ']', $this->message];
		if ($this->warning) {
			$body[] = 'Boot Options > Verbose for details';
		}
		$top = max(1, intdiv($rows - count($body), 2) + 1);
		$screen = "\033[H\033[2J";
		foreach ($body as $index => $line) {
			$line = substr($line, 0, $columns - 1);
			$left = 1 + max(0, intdiv($columns - strlen($line), 2));
			// Plain ASCII survives 7-bit serial links. S uses the FreeSense accent.
			if ($index < count($logo)) {
				$line = "\033[1m" . substr($line, 0, 7) . "\033[31m" . substr($line, 7) . "\033[0m";
			}
			$screen .= sprintf("\033[%d;%dH%s", $top + $index, $left, $line);
		}
		return $screen . sprintf("\033[%d;1H", min($rows, $top + count($body) + 1));
	}
}
