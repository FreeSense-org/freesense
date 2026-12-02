<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Performance;

use FreeSense\System\Native\SystemFacts;

/**
 * Pure: the boot-time (loader) values the Performance settings ask for, the text of the FreeSense-owned drop-in
 * `/boot/loader.conf.d/freesense-performance.conf`, and the comparison with what the kernel was booted with. The base
 * `/boot/loader.conf` is never edited.
 */
final class PerformanceLoader {
	public const string FILE = '/boot/loader.conf.d/freesense-performance.conf';
	/** Reboot reasons by loader key prefix. */
	private const array REASONS = ['net.isr.' => 'network', 'kern.ipc.nmbclusters' => 'network', 'hint.hwpstate' => 'speed_shift', 'machdep.hwpstate' => 'speed_shift',
		'cpu_microcode' => 'microcode', 'vm.pmap.pti' => 'pti'];

	/** @return array<string,string> loader key => value, in file order */
	public static function values(PerformanceSettings $settings, HardwareFacts $facts): array {
		$values = [];
		if ($settings->netisrSingle) {
			$values['net.isr.maxthreads'] = '1';
		} elseif ($facts->rss) {
			$values['net.isr.maxthreads'] = '-1';
			$values['net.isr.bindthreads'] = '1';
		}
		if ($settings->nmbclusters !== null) {
			$values['kern.ipc.nmbclusters'] = (string)$settings->nmbclusters;
		}
		if (!$settings->hwpstate && $facts->hwpstateSupported()) {
			if ($facts->vendor !== 'amd') {
				$values['hint.hwpstate_intel.0.disabled'] = '1';
			}
			if ($facts->vendor !== 'intel') {
				$values['machdep.hwpstate_amd_cppc_enable'] = '0';
			}
		}
		if ($settings->hwpstateControlLevel !== '' && $facts->supportsControlLevel()) {
			$values['machdep.hwpstate_pkg_ctrl'] = $settings->hwpstateControlLevel;
		}
		if ($settings->flag('pti_disabled')) {
			$values['vm.pmap.pti'] = '0';
		}
		if ($settings->microcodeEarly && $facts->microcodeFile !== null) {
			$values['cpu_microcode_load'] = 'YES';
			$values['cpu_microcode_name'] = $facts->microcodeFile;
		}
		return $values;
	}

	/** @param array<string,string> $values */
	public static function render(array $values): string {
		if ($values === []) {
			return '';
		}
		$lines = [];
		foreach ($values as $key => $value) {
			$lines[] = $key . '="' . $value . '"';
		}
		return "# Managed by FreeSense (System > Advanced > Performance). Changes are overwritten.\n" . implode("\n", $lines) . "\n";
	}

	/**
	 * The reboot reasons for loader values that differ between two sets.
	 * @param array<string,string> $before
	 * @param array<string,string> $after
	 * @return list<string>
	 */
	public static function changed(array $before, array $after): array {
		$reasons = [];
		foreach (array_keys($before + $after) as $key) {
			if (($before[$key] ?? null) !== ($after[$key] ?? null)) {
				$reasons[] = self::reason($key);
			}
		}
		return array_values(array_unique($reasons));
	}

	/**
	 * The reboot reasons for wanted values the running system was not booted with. A value only this page sets counts as
	 * pending when it is still set but no longer wanted; microcode keys may come from the base loader, so only wanted
	 * values are compared.
	 * @param array<string,string> $wanted
	 * @return list<string>
	 */
	public static function pending(array $wanted, SystemFacts $facts): array {
		$reasons = [];
		foreach (self::managedKeys() as $key) {
			$booted = $facts->kenvOrNull($key);
			$expected = $wanted[$key] ?? null;
			// The shipped base loader already defaults maxthreads to -1.
			if ($expected === null && $key === 'net.isr.maxthreads' && $booted === '-1') {
				continue;
			}
			if ($expected !== null ? $booted !== $expected : ($booted !== null && !str_starts_with($key, 'cpu_microcode'))) {
				$reasons[] = self::reason($key);
			}
		}
		return array_values(array_unique($reasons));
	}

	/** @return list<string> */
	public static function managedKeys(): array {
		return ['net.isr.maxthreads', 'net.isr.bindthreads', 'kern.ipc.nmbclusters', 'hint.hwpstate_intel.0.disabled', 'machdep.hwpstate_amd_cppc_enable',
			'machdep.hwpstate_pkg_ctrl', 'vm.pmap.pti', 'cpu_microcode_load', 'cpu_microcode_name'];
	}

	private static function reason(string $key): string {
		foreach (self::REASONS as $prefix => $reason) {
			if (str_starts_with($key, $prefix)) {
				return $reason;
			}
		}
		return 'other';
	}
}
