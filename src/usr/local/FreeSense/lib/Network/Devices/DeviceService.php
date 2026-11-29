<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Devices;

use Closure;
use DOMDocument;
use FreeSense\Config\PrivateFile;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\CommandOutput;
use FreeSense\System\PrivateServiceState;
use RuntimeException;

/**
 * Brings the kernel's virtual devices to the saved configuration: at boot before the interface addresses, and after a
 * change. A device is built when everything it needs exists, rebuilt when its settings or a device below it changed, and
 * destroyed when its entry is gone. Only devices this service created (its receipt) or the configuration names are touched.
 */
final readonly class DeviceService {
	/** @var Closure(list<string>): CommandOutput */
	private Closure $command;

	/** @param ?Closure(list<string>): CommandOutput $command */
	public function __construct(private SnapshotCollector $collector = new SnapshotCollector(), ?Closure $command = null,
		private PrivateServiceState $state = new PrivateServiceState('/var/run/freesense-devices')) {
		$this->command = $command ?? CommandOutput::read(...);
	}

	/**
	 * @param bool $createOnly the second boot pass: build what is missing, never destroy a device that already carries addresses
	 * @param bool $retry false for events: a build that failed with these settings is not tried again by itself
	 * @return array{changed: list<string>, removed: list<string>, pending: array<string,string>, failed: list<string>}
	 *   `failed` names the entries of `pending` that were refused, as opposed to waiting for something
	 */
	public function apply(DOMDocument $doc, bool $createOnly = false, bool $retry = true): array {
		return $this->state->exclusive(fn(): array => $this->reconcile($doc, $createOnly, $retry));
	}

	private function reconcile(DOMDocument $doc, bool $createOnly, bool $retry): array {
		$file = $this->state->directory . '/devices.json';
		$bytes = PrivateFile::read($file, 1048576);
		$receipt = $bytes === null ? [] : json_decode($bytes, true, 16, JSON_THROW_ON_ERROR);
		$save = static function () use (&$receipt, $file): void {
			PrivateFile::replace($file, json_encode((object)$receipt, JSON_THROW_ON_ERROR));
		};
		$observed = $this->collector->collect()->devices;
		$units = DeviceCatalog::units($doc, $observed);
		$changed = $removed = $pending = $failed = $done = [];
		// Later entries were built on earlier ones, so remove in reverse order.
		foreach (array_reverse(array_keys($receipt)) as $name) {
			if (isset($units[$name])) {
				continue;
			}
			$name = (string)$name;
			if (isset($observed[$name])) {
				try {
					$this->destroy($name);
				} catch (RuntimeException $failure) {
					// Kept in the receipt and tried again; one stuck device does not hold back the others.
					$pending[$name] = $failure->getMessage();
					$failed[] = $name;
					continue;
				}
				$removed[] = $name;
			}
			unset($receipt[$name]);
			$save();
		}
		do {
			$progress = false;
			$observed = $this->collector->collect()->devices;
			// Tunnels read their local address, which a device built in an earlier pass may only now carry.
			$units = DeviceCatalog::units($doc, $observed);
			foreach ($units as $name => $unit) {
				$name = (string)$name;
				if (isset($done[$name]) || $unit->commands === null
					|| array_any($unit->needs, static fn(string $need): bool => !isset($observed[$need]) || (isset($units[$need]) && !($done[$need] ?? false)))) {
					continue;
				}
				$progress = true;
				$exists = isset($observed[$name]);
				$entry = is_array($receipt[$name] ?? null) ? $receipt[$name] : [];
				$digest = $unit->digest();
				// A member that was rebuilt only has to join again; any other rebuilt device below takes this one with it.
				$below = array_intersect(array_diff($unit->needs, array_keys($unit->members)), $changed) !== [];
				$current = ($entry['digest'] ?? null) === $digest && !$below;
				$refusedBefore = ($entry['failed'] ?? null) === $digest && !$retry;
				if ($exists && ($current || $createOnly || $refusedBefore)) {
					try {
						if ($current) {
							$receipt[$name] = $this->inPlace($unit, $entry, $observed, $changed);
							$save();
						}
					} catch (RuntimeException $failure) {
						$pending[$name] = $failure->getMessage();
						$failed[] = $name;
					}
					if ($refusedBefore) {
						$pending[$name] = (string)($entry['error'] ?? 'The last build was refused.');
						$failed[] = $name;
					}
					$done[$name] = true;
					continue;
				}
				if (!$exists && $refusedBefore) {
					$pending[$name] = (string)($entry['error'] ?? 'The last build was refused.');
					$failed[] = $name;
					$done[$name] = false;
					continue;
				}
				// What to put back when the new settings are refused: only a device this service built completely.
				$previous = $exists && isset($entry['commands']) ? $entry : null;
				try {
					if ($exists) {
						$this->destroy($name);
					}
				} catch (RuntimeException $failure) {
					$pending[$name] = $failure->getMessage();
					$failed[] = $name;
					$done[$name] = false;
					continue;
				}
				try {
					// Recorded first, so an interrupted build is rebuilt or removed later.
					$receipt[$name] = ['digest' => ''];
					$save();
					$this->build($unit->commands, $unit->extra);
					$receipt[$name] = ['digest' => $digest, 'commands' => $unit->commands, 'extra' => $unit->extra,
						'members' => array_values(array_filter(array_keys($unit->members), static fn(string $member): bool => isset($observed[$member])))];
					$save();
					$changed[] = $name;
					$done[$name] = true;
				} catch (RuntimeException $failure) {
					// A half built device must not look usable.
					($this->command)(DeviceUnit::ifconfig($name, 'destroy'));
					$pending[$name] = $failure->getMessage();
					$failed[] = $name;
					$done[$name] = false;
					$receipt[$name] = ['digest' => '', 'failed' => $digest, 'error' => $failure->getMessage()];
					if ($previous !== null) {
						// An assigned device (a LAN on a LAGG or VLAN) must not disappear because a change was refused.
						try {
							$this->build($previous['commands'], $previous['extra'] ?? []);
							$receipt[$name] = ['failed' => $digest, 'error' => $failure->getMessage() . ' The previous settings were restored.'] + $previous;
							$pending[$name] = $receipt[$name]['error'];
							$changed[] = $name;
							$done[$name] = true;
						} catch (RuntimeException) {
							($this->command)(DeviceUnit::ifconfig($name, 'destroy'));
							$pending[$name] .= ' The previous settings could not be restored either.';
						}
					}
					$save();
				}
			}
		} while ($progress);
		foreach ($units as $name => $unit) {
			$name = (string)$name;
			if (!isset($done[$name])) {
				$missing = array_filter($unit->needs, static fn(string $need): bool => !isset($observed[$need]));
				$pending[$name] = $unit->pending !== '' ? $unit->pending : 'Waiting for ' . implode(', ', $missing ?: $unit->needs) . '.';
			}
		}
		return ['changed' => $changed, 'removed' => $removed, 'pending' => $pending, 'failed' => array_values(array_unique($failed))];
	}

	/** @param list<list<string>> $commands @param list<list<string>> $extra */
	private function build(array $commands, array $extra): void {
		foreach ($commands as $argv) {
			if (($this->command)($argv)->exitCode !== 0) {
				throw new RuntimeException('FreeBSD refused: ' . implode(' ', array_slice($argv, 1)));
			}
		}
		foreach ($extra as $argv) {
			($this->command)($argv);
		}
	}

	/** Join members that appeared (or were rebuilt) and set up or down, leaving the device and its addresses in place. */
	private function inPlace(DeviceUnit $unit, array $entry, array $observed, array $changed): array {
		// A member that went away has left the device; it joins again when it is back.
		$joined = array_values(array_filter($entry['members'] ?? [],
			static fn(string $member): bool => isset($observed[$member]) && !in_array($member, $changed, true)));
		foreach ($unit->members as $member => $steps) {
			$member = (string)$member;
			if (!isset($observed[$member]) || in_array($member, $joined, true)) {
				continue;
			}
			$this->build($steps['commands'], $steps['extra']);
			$joined[] = $member;
		}
		if ($unit->up !== null && in_array('UP', $observed[$unit->name]['flags'] ?? [], true) !== $unit->up) {
			$this->build([DeviceUnit::ifconfig($unit->name, $unit->up ? 'up' : 'down')], []);
		}
		unset($entry['failed'], $entry['error']);
		return ['members' => $joined] + $entry;
	}

	private function destroy(string $name): void {
		if (($this->command)(DeviceUnit::ifconfig($name, 'destroy'))->exitCode !== 0) {
			throw new RuntimeException("FreeBSD could not remove the device $name.");
		}
	}
}
