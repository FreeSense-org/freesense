<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Console;

/* Reduce FreeBSD rc events to safe console messages. Never render raw service output. */
final class BootProgress {
	private int $milestone = 0;
	private string $message = 'Starting the system';
	/* The last ordinary stage, to place a warning that no known source printed. */
	private string $stage = 'Starting the system';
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
			return $this->advance(3, $failure, false);
		}
		if (preg_match('/^(?:.*: (?:WARNING|ERROR):|WARNING:|ERROR:|FreeSense configuration failed\.)/', $line)) {
			$this->warning = true;
			return $this->advance($this->milestone, $this->source($line), false);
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

	/* Name the reporter of a warning from fixed labels. Only service and kernel setting names are copied from the line. */
	private function source(string $line): string {
		if (preg_match('/WARNING: \$([a-z0-9_]{1,40})_enable is not set properly/', $line, $matches)) {
			return "Service {$matches[1]}: enable setting is missing";
		}
		if (preg_match('/WARNING: (?:failed precmd routine for|failed to start) ([a-z0-9_-]{1,40})\b/', $line, $matches)
			|| preg_match("/ERROR: Cannot 'start' ([a-z0-9_-]{1,40})\./", $line, $matches)) {
			return "Service {$matches[1]} did not start";
		}
		if (preg_match('/WARNING: Kernel tunable ([A-Za-z0-9._%-]{1,60}): /', $line, $matches)) {
			return "Kernel tunable {$matches[1]} was not applied";
		}
		if (preg_match('/WARNING: FreeSense (virtual device|LAN|WAN|tunnel|optional interface) startup failed\./', $line, $matches)) {
			return ucfirst($matches[1]) . ' startup needs attention';
		}
		foreach ([
			'FreeSense configuration failed.' => 'Configuration could not be loaded',
			'WARNING: could not store hostuuid' => 'Host identifier could not be saved',
			'WARNING: Accounts: ' => 'User accounts need attention',
			'WARNING: SSH two-factor: ' => 'SSH two-factor sign-in needs attention',
			'WARNING: Custom package repositories: ' => 'Custom package repositories need attention',
			'WARNING: Custom tunables: ' => 'Custom kernel tunables were skipped',
			'WARNING: The Networking switches ' => 'Networking switches need attention',
			'WARNING: Performance: ' => 'Performance settings need attention',
			'WARNING: The Performance settings ' => 'Performance settings need attention',
			'WARNING: cannot mount ' => 'A boot environment dataset was not mounted',
			'WARNING: FreeSense owns PF ' => 'Firewall routing needs attention',
			'WARNING: Static IPv6 routing requires ' => 'IPv6 routing needs attention',
			'competing dhcpcd or rtsold service' => 'DHCPv6 client needs attention',
			'competing rtadvd or radvd service' => 'Router advertisements need attention',
		] as $text => $label) {
			if (str_contains($line, $text)) {
				return $label;
			}
		}
		return "Unrecognised warning after: {$this->stage}";
	}

	/* Warnings and failures are not stages. */
	private function advance(int $step, string $message, bool $isStage = true): bool {
		if ($isStage) {
			$this->stage = $message;
		}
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
