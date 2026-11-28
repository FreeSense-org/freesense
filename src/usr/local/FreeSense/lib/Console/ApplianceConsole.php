<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Console;

use Closure;
use DOMXPath;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Interfaces\LanAssignment;

/* Physical console commands operate on the configuration through its locking store. */
final class ApplianceConsole {
	private bool $confirmPoweroff = false;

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
		if ($line === 'status') {
			return $this->status();
		}
		if (preg_match('/^lan\s+(\S+)$/D', $line, $match)) {
			return $this->assignLan($match[1]);
		}
		if ($line === 'poweroff') {
			$this->confirmPoweroff = true;
			return 'Type POWER OFF to shut down this appliance. Any other input cancels.';
		}
		return 'Commands: status | lan <device> | poweroff';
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
