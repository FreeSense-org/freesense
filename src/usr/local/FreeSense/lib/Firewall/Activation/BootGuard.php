<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Activation;

use Closure;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\Import\ImportedConfiguration;
use FreeSense\Network\Interfaces\ShiftedDeviceNames;
use FreeSense\Notifications\Notice;
use FreeSense\Notifications\NoticeInbox;
use FreeSense\Notifications\Severity;
use Throwable;

/**
 * Boot never leaves PF off or empty. In order: keep the loaded confirmed generation, restore the last confirmed one, rebuild
 * the rules from the saved configuration (1.2 filter reload; for example after interfaces were reassigned), and only then the
 * fail-closed fallback (FallbackFirewall). A rebuild and the fallback raise a notice. After an import only the saved rules or
 * the fallback may load: the earlier policy belongs to the replaced configuration and may allow more.
 */
final readonly class BootGuard {
	/**
	 * @param ?Closure(Notice): void $notify
	 * @param ?Closure(): ?array $devices the network devices present now (ShiftedDeviceNames::present)
	 */
	public function __construct(private ConfigurationStore $store, private PolicyActivation $firewall, private FallbackFirewall $fallback,
		private ?Closure $notify = null, private ?Closure $devices = null) {}

	public static function forStore(ConfigurationStore $store): self {
		return new self($store, PolicyActivation::forStore($store), new FallbackFirewall($store->directory));
	}

	/** @return array{state: 'active'|'restored'|'rebuilt'|'fallback'|'failed', message: string} */
	public function ensure(): array {
		$failures = [];
		// Interface names that may now belong to other cards: no saved or confirmed rule can be trusted to face the right network.
		$present = ($this->devices ?? ShiftedDeviceNames::present(...))();
		try {
			$shifted = $present !== null && ShiftedDeviceNames::affects($this->store->document(), $present);
		} catch (Throwable) {
			$shifted = false;
		}
		if ($shifted) {
			try {
				$this->fallback->activate($this->store, closed: true);
			} catch (Throwable $error) {
				$message = 'A network card is missing and the fail-closed firewall could not be loaded: ' . $error->getMessage();
				$this->notice(Severity::Critical, 'Firewall not loaded', $message);
				return ['state' => 'failed', 'message' => $message];
			}
			$this->notice(Severity::Critical, 'Network card missing: everything blocked', ShiftedDeviceNames::MESSAGE);
			return ['state' => 'fallback', 'message' => ShiftedDeviceNames::MESSAGE];
		}
		// After an import the previously confirmed policy belongs to the replaced configuration: build from the saved one first.
		if (ImportedConfiguration::rebuildRequested($this->store->directory)) {
			try {
				$status = $this->firewall->status();
				$configured = $status['configured_sha256'] ?? throw new \RuntimeException('The imported configuration does not compile.');
				$this->firewall->apply($configured);
				ImportedConfiguration::rebuilt($this->store->directory);
				return ['state' => 'rebuilt', 'message' => 'Built the firewall rules from the imported configuration.'];
			} catch (Throwable $error) {
				$failures[] = $error->getMessage();
				return $this->importFailed($failures);
			}
		}
		try {
			$status = $this->firewall->status();
			if ($status['active_sha256'] !== null && $status['pending_sha256'] === null) {
				return ['state' => 'active', 'message' => 'The confirmed firewall policy is loaded.'];
			}
			if ($status['last_confirmed_sha256'] !== null || $status['pending_sha256'] !== null) {
				try {
					$this->firewall->recover();
					return ['state' => 'restored', 'message' => 'Restored the last confirmed firewall policy.'];
				} catch (Throwable $error) {
					$failures[] = $error->getMessage();
				}
			}
			$status = $this->firewall->status();
			if ($status['configured_sha256'] !== null) {
				try {
					$this->firewall->apply($status['configured_sha256']);
					if ($this->firewall->status()['active_sha256'] === null) {
						throw new \RuntimeException('The rebuilt rules are not loaded.');
					}
					$message = 'The last confirmed firewall policy no longer fits this system (interfaces changed or missing); '
						. 'the rules were rebuilt from the saved configuration.';
					$this->notice(Severity::Warning, 'Firewall rules rebuilt at boot', $message);
					return ['state' => 'rebuilt', 'message' => $message];
				} catch (Throwable $error) {
					$failures[] = $error->getMessage();
				}
			} else {
				$failures[] = 'The saved configuration does not compile.';
			}
		} catch (Throwable $error) {
			$failures[] = $error->getMessage();
		}
		try {
			$this->fallback->activate($this->store);
		} catch (Throwable $error) {
			$message = 'The firewall could not be loaded and the fail-closed fallback failed: ' . $error->getMessage();
			$this->notice(Severity::Critical, 'Firewall not loaded', $message);
			return ['state' => 'failed', 'message' => $message];
		}
		$message = 'Neither the last confirmed nor the saved firewall policy could be loaded. Everything is blocked except '
			. 'management from the LAN until a policy is applied. ' . implode(' ', array_unique($failures));
		$this->notice(Severity::Critical, 'Firewall fail-closed fallback active', substr($message, 0, 4000));
		return ['state' => 'fallback', 'message' => $message];
	}

	/**
	 * Fail closed. The firewall's own traffic still leaves, so that names in the imported aliases can resolve and the
	 * administrator can apply the rules; the rebuild stays requested for the next start.
	 * @param list<string> $failures
	 */
	private function importFailed(array $failures): array {
		try {
			// An interrupted load of these very rules is finished first.
			$this->firewall->recover();
			$status = $this->firewall->status();
			if ($status['active_sha256'] !== null && $status['active_sha256'] === $status['configured_sha256']) {
				ImportedConfiguration::rebuilt($this->store->directory);
				return ['state' => 'rebuilt', 'message' => 'Built the firewall rules from the imported configuration.'];
			}
		} catch (Throwable $error) {
			$failures[] = $error->getMessage();
		}
		try {
			$this->fallback->activate($this->store, ownTraffic: true);
		} catch (Throwable $error) {
			$message = 'The imported rules and the fail-closed fallback failed: ' . $error->getMessage();
			$this->notice(Severity::Critical, 'Firewall not loaded', $message);
			return ['state' => 'failed', 'message' => $message];
		}
		$message = substr('The imported rules could not be loaded. Everything is blocked except management from the LAN and the '
			. 'firewall\'s own traffic until a policy is applied. ' . implode(' ', array_unique($failures)), 0, 4000);
		$this->notice(Severity::Critical, 'Imported firewall rules not loaded', $message);
		return ['state' => 'fallback', 'message' => $message];
	}

	private function notice(Severity $severity, string $subject, string $body): void {
		try {
			($this->notify ?? static function (Notice $notice): void {
				NoticeInbox::standard()->add($notice);
			})(Notice::create($severity, $subject, $body, time(), 'firewall'));
		} catch (Throwable) {
			// The syslog line below still records it.
		}
		syslog($severity === Severity::Warning ? LOG_WARNING : LOG_CRIT, "FreeSense firewall: $subject. $body");
	}
}
