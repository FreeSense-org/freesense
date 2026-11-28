<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Nic;

use Closure;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\CommandOutput;
use RuntimeException;
use Throwable;

/**
 * Puts the effective offload flags, the MTU and the live driver tunables on one adapter and reads each back.
 * A failed step restores the adapter's previous state and throws. Every process is a fixed executable with an
 * argument vector. Boot tunables go to the FreeSense-owned loader drop-in (NicBootFile).
 */
final class NicApplier {
	/** Order matters: turning TSO off also turns LRO off in iflib, and checksum off turns TSO off. */
	private const array DISABLE_ORDER = ['lro', 'tso4', 'tso6', 'vlanhwtso', 'vlanhwcsum', 'vlanhwfilter', 'vlanhwtag',
		'txcsum', 'rxcsum', 'txcsum6', 'rxcsum6', 'wol_magic', 'ipsec'];
	private const array ENABLE_ORDER = ['txcsum', 'rxcsum', 'txcsum6', 'rxcsum6', 'vlanhwtag', 'vlanhwcsum', 'vlanhwfilter',
		'tso4', 'tso6', 'vlanhwtso', 'lro', 'wol_magic', 'ipsec'];

	/** @var Closure(array): ?CommandOutput */
	private readonly Closure $run;

	public function __construct(private readonly NicInventory $inventory, ?Closure $run = null, private readonly NicBootFile $boot = new NicBootFile()) {
		$this->run = $run ?? NicInventory::probe(...);
	}

	public function boot(): NicBootFile {
		return $this->boot;
	}

	/**
	 * The managed flags that should be on. A flag the adapter does not report is never part of the plan.
	 * @return list<string>
	 */
	public static function desiredFlags(NicAdapter $adapter, EffectiveSettings $effective): array {
		$reported = $adapter->link->reportedFlags();
		$groups = [
			'checksum' => ['txcsum', 'rxcsum', 'txcsum6', 'rxcsum6'],
			'tso' => ['tso4', 'tso6', 'vlanhwtso'],
			'lro' => ['lro'],
			'vlan' => ['vlanhwtag', 'vlanhwcsum', 'vlanhwfilter'],
			'wol' => ['wol_magic'],
			'ipsec' => ['ipsec'],
		];
		$want = [];
		foreach ($groups as $setting => $flags) {
			if (($effective->offloads[$setting] ?? 'off') === 'on') {
				array_push($want, ...$flags);
			}
		}
		/* the kernel refuses TSO and LRO without checksum offload (disabling one disables them), so the plan never asks for them */
		if (($effective->offloads['checksum'] ?? 'off') !== 'on') {
			$want = array_diff($want, ['tso4', 'tso6', 'vlanhwtso', 'lro']);
		}
		return array_values(array_intersect($want, $reported));
	}

	public function snapshot(NicAdapter $adapter): NicNativeState {
		$managed = array_values(array_intersect(self::ENABLE_ORDER, $adapter->link->reportedFlags()));
		$live = [];
		foreach (TuningControl::cases() as $control) {
			if ($control->apply() === 'live' && $adapter->tuning()->has($control)) {
				$live[$control->value] = $adapter->tuning()->controls[$control->value];
			}
		}
		return new NicNativeState($adapter->device(), $managed,
			array_values(array_intersect($managed, $adapter->link->enabledFlags())), $adapter->link->mtu, $live);
	}

	/** Applies MTU, flags and live tunables; on failure the previous state is restored and a RuntimeException thrown. */
	public function apply(NicAdapter $adapter, EffectiveSettings $effective, AdapterSettings $saved): void {
		$before = $this->snapshot($adapter);
		try {
			/* the MTU first: a re-initialisation can reset the offload flags */
			if ($saved->mtu !== null) {
				$this->setMtu($before->device, $before->mtu, $saved->mtu);
			}
			$this->setFlags($before->device, $before->managed, self::desiredFlags($adapter, $effective));
			$this->setLive($adapter, $saved->tuning);
		} catch (Throwable $error) {
			$detail = $error->getMessage();
			try {
				$this->restore($before);
			} catch (Throwable $again) {
				throw new RuntimeException($detail . ' The previous adapter state could not be restored: ' . $again->getMessage(), 0, $error);
			}
			throw new RuntimeException($detail, 0, $error);
		}
	}

	/** Puts the adapter back as the snapshot recorded it. */
	public function restore(NicNativeState $state): void {
		$current = $this->inventory->adapter($state->device) ?? throw new RuntimeException("Adapter {$state->device} is not available.");
		if ($state->mtu !== null) {
			$this->setMtu($state->device, $current->link->mtu, $state->mtu);
		}
		$this->setFlags($state->device, $state->managed, $state->enabled);
		$readings = $this->inventory->adapter($state->device)?->tuning()->controls ?? [];
		foreach ($state->live as $setting => $value) {
			if (($readings[$setting] ?? $value) !== $value) {
				$this->sysctl($state->device, TuningControl::from($setting), $value);
			}
		}
	}

	/** Writes the boot drop-in; returns the previous contents for restore(). */
	public function writeBoot(array $lines): ?string {
		$previous = $this->boot->read();
		$this->boot->write(NicBootFile::render($lines));
		return $previous;
	}

	public function restoreBoot(?string $previous): void {
		$this->boot->restore($previous);
	}

	private function setMtu(string $device, ?int $current, int $mtu): void {
		if ($current === $mtu) {
			return;
		}
		$this->execute(['/sbin/ifconfig', self::device($device), 'mtu', (string)$mtu], "Could not set the MTU of {$device}.");
		if ($this->inventory->adapter($device)?->link->mtu !== $mtu) {
			throw new RuntimeException("The MTU of {$device} did not change to {$mtu}.");
		}
	}

	/**
	 * @param list<string> $managed
	 * @param list<string> $target
	 */
	private function setFlags(string $device, array $managed, array $target): void {
		if ($managed === []) {
			return;
		}
		$enabled = fn(): array => $this->inventory->adapter($device)?->link->enabledFlags()
			?? throw new RuntimeException("Adapter {$device} is not available.");
		$current = $enabled();
		foreach (self::DISABLE_ORDER as $flag) {
			if (in_array($flag, $managed, true) && in_array($flag, $current, true) && !in_array($flag, $target, true)) {
				$this->execute(['/sbin/ifconfig', self::device($device), '-' . $flag], "Could not disable {$flag} on {$device}.");
			}
		}
		/* disabling TSO clears LRO as a side effect, so read again before enabling */
		$current = $enabled();
		foreach (self::ENABLE_ORDER as $flag) {
			if (in_array($flag, $managed, true) && !in_array($flag, $current, true) && in_array($flag, $target, true)) {
				$this->execute(['/sbin/ifconfig', self::device($device), $flag], "Could not enable {$flag} on {$device}.");
			}
		}
		$final = $enabled();
		foreach ($managed as $flag) {
			if (in_array($flag, $target, true) !== in_array($flag, $final, true)) {
				throw new RuntimeException("The adapter {$device} did not accept {$flag} " . (in_array($flag, $target, true) ? 'on' : 'off') . '.');
			}
		}
	}

	/** @param array<string,string> $tuning saved tuning */
	private function setLive(NicAdapter $adapter, array $tuning): void {
		$device = $adapter->device();
		foreach (TuningControl::cases() as $control) {
			$value = $tuning[$control->value] ?? null;
			if ($control->apply() !== 'live' || $value === null || !$adapter->tuning()->has($control)
				|| $adapter->tuning()->controls[$control->value] === $value) {
				continue;
			}
			$this->sysctl($device, $control, $value);
		}
	}

	private function sysctl(string $device, TuningControl $control, string $value): void {
		$split = NicTuningDetector::split($device) ?? throw new RuntimeException("{$device} has no driver tuning.");
		if (!preg_match('/^[0-9]{1,5}$/D', $value)) {
			throw new RuntimeException('A tuning value must be a number.');
		}
		$oid = "dev.{$split['driver']}.{$split['unit']}.{$control->mib()}";
		$this->execute(['/sbin/sysctl', "{$oid}={$value}"], "Could not set {$oid}.");
		if (($this->inventory->adapter($device)?->tuning()->controls[$control->value] ?? null) !== $value) {
			throw new RuntimeException("{$oid} did not change to {$value}.");
		}
	}

	private function execute(array $argv, string $failure): void {
		$result = ($this->run)($argv);
		if ($result === null || $result->exitCode !== 0) {
			throw new RuntimeException($failure);
		}
	}

	private static function device(string $device): string {
		if (!SnapshotCollector::validDevice($device)) {
			throw new RuntimeException('Invalid adapter name.');
		}
		return $device;
	}
}
