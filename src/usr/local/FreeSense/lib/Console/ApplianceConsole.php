<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Console;

use Closure;
use DOMDocument;
use DOMXPath;
use DomainException;
use FreeSense\Network\Interfaces\SingleInterface;
use InvalidArgumentException;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Interfaces\LanAssignment;

/* Physical console commands operate on the configuration through its locking store. */
final class ApplianceConsole {
	private bool $confirmPoweroff = false;
	/** @var ?array{0: string, 1: string, 2: ?string} device, address and gateway of an unconfirmed single-interface assignment */
	private ?array $pendingSingle = null;

	public function __construct(
		private readonly ConfigurationStore $store,
		private readonly SnapshotCollector $interfaces,
		private readonly string $firmware,
		private readonly Closure $poweroff,
		private readonly ?Closure $provisioningStatus = null,
		/** Confirms the default firewall policy after an assignment. Returns a console sentence. */
		private readonly ?Closure $baseline = null,
	) {}

	public function handle(string $line): string {
		$line = trim($line);
		if ($this->confirmPoweroff) {
			$this->confirmPoweroff = false;
			if ($line === 'POWER OFF') {
				($this->poweroff)();
				return 'Shutdown requested.';
			}
			return 'Shutdown cancelled.';
		}
		if ($this->pendingSingle !== null) {
			$pending = $this->pendingSingle;
			$this->pendingSingle = null;
			return $line === 'SINGLE' ? $this->assignSingle(...$pending) : 'Single-interface assignment cancelled.';
		}
		if ($line === 'status') {
			return $this->status();
		}
		if (preg_match('/^single\s+(\S+)(?:\s+(\S+))?(?:\s+(\S+))?$/D', $line, $match)) {
			return $this->reviewSingle($match[1], $match[2] ?? 'dhcp', $match[3] ?? null);
		}
		if (preg_match('/^lan\s+(\S+)$/D', $line, $match)) {
			return $this->assignLan($match[1]);
		}
		if ($line === 'poweroff') {
			$this->confirmPoweroff = true;
			return 'Type POWER OFF to shut down this appliance. Any other input cancels.';
		}
		return 'Commands: status | lan <device> | single <device> [dhcp|address/prefix [gateway]] | poweroff';
	}

	/** The 1.2 assignment without a LAN: show what goes, then require the confirmation. */
	private function reviewSingle(string $device, string $address, ?string $gateway): string {
		if (LanAssignment::present($device, $this->interfaces) === null) {
			return 'Refused: select a present interface from status.';
		}
		$doc = ConfigurationDocument::parse($this->store->read());
		$removed = SingleInterface::removes($doc);
		try {
			SingleInterface::apply($doc, $device, $address, $gateway);
		} catch (InvalidArgumentException | DomainException $error) {
			return 'Refused: ' . $error->getMessage();
		}
		$this->pendingSingle = [$device, $address, $gateway];
		return implode("\n", ["Single-interface appliance on $device ($address" . ($gateway === null ? '' : ", gateway $gateway") . ').',
			$removed === [] ? 'Nothing is removed.' : 'Removed: ' . implode(', ', $removed) . '.',
			'The WebUI and Secure Shell are passed from private networks only; add WAN rules for anything else.',
			'Type SINGLE to save. Any other input cancels.']);
	}

	private function assignSingle(string $device, string $address, ?string $gateway): string {
		$this->store->editDocument(static fn(DOMDocument $doc) => SingleInterface::apply($doc, $device, $address, $gateway));
		return "Saved the single-interface assignment of $device. It takes effect at the next start (option 5).";
	}

	private function status(): string {
		$xml = $this->store->read();
		$document = ConfigurationDocument::parse($xml);
		$xpath = new DOMXPath($document);
		$lines = ['Firmware ' . $this->firmware, 'PHP ' . PHP_VERSION, 'Configuration SHA-256 ' . hash('sha256', $xml)];
		$provisioning = $this->provisioningStatus === null ? null : ($this->provisioningStatus)();
		if ($provisioning !== null) {
			$lines[] = $provisioning;
		}
		$lines[] = 'Present interfaces ' . implode(' ', array_keys($this->interfaces->collect()->devices));
		foreach ($xpath->query('/freesense/interfaces/*') as $interface) {
			$device = json_encode($xpath->evaluate('string(if)', $interface), JSON_THROW_ON_ERROR);
			$lines[] = 'Assignment ' . $interface->nodeName . ' ' . $device;
		}
		return implode("\n", $lines);
	}

	private function assignLan(string $device): string {
		$assignment = LanAssignment::present($device, $this->interfaces);
		if ($assignment === null) {
			return 'Refused: select a present interface from status.';
		}
		$this->store->update($assignment->apply(...));
		$policy = '';
		if ($this->baseline !== null) {
			try {
				$policy = ' ' . ($this->baseline)();
			} catch (\Throwable) {
				$policy = ' The default firewall policy could not be confirmed. Review Administration tools (12).';
			}
		}
		return "Saved LAN assignment: $device (configuration only)." . $policy;
	}
}
