<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Performance;

use Closure;
use FreeSense\System\Native\SystemFacts;

/** Reads the hardware facts through SystemFacts (sysctl, kenv) and a file check; it never runs a text reader. */
final readonly class HardwareDetector {
	/** Modules the page can load or recommend; nothing else is ever probed or loaded. */
	public const array MODULES = ['aesni', 'ossl', 'ipsecmb', 'cryptodev', 'qat', 'qat_c2xxx', 'ccp', 'ccr', 'coretemp', 'amdtemp'];
	private const array FIRMWARE = ['intel' => '/boot/firmware/intel-ucode.bin', 'amd' => '/boot/firmware/amd-ucode.bin'];

	private Closure $exists;

	/** @param Closure(string):bool|null $exists whether a file is there; the real file system when omitted */
	public function __construct(private SystemFacts $facts, ?Closure $exists = null) {
		$this->exists = $exists ?? static fn(string $path): bool => is_file($path);
	}

	public function detect(): HardwareFacts {
		$model = $this->text('hw.model');
		$vendor = $this->vendor($model);
		$arch = $this->text('hw.machine');
		$guest = $this->text('kern.vm_guest');
		$virtual = $guest !== '' && $guest !== 'none';
		$driver = $this->text('dev.cpufreq.0.freq_driver');
		$hwpstate = null;
		if ($driver === 'hwpstate_intel0') {
			$hwpstate = 'intel';
		} elseif ($driver === 'hwpstate0' && $this->facts->sysctlOrNull('dev.hwpstate.0.epp') !== null) {
			$hwpstate = 'amd';
		}
		$disabled = $this->facts->kenvOrNull('hint.hwpstate_intel.0.disabled') === '1' || $this->facts->kenvOrNull('machdep.hwpstate_amd_cppc_enable') === '0';
		$modules = [];
		foreach (self::MODULES as $module) {
			$modules[$module] = ($this->exists)("/boot/kernel/$module.ko") || ($this->exists)("/boot/modules/$module.ko");
		}
		$firmware = $vendor === null ? null : self::FIRMWARE[$vendor];
		$microcode = $arch === 'amd64' && !$virtual && $firmware !== null && ($this->exists)($firmware) ? $firmware : null;
		$pkg = $this->facts->sysctlOrNull('machdep.hwpstate_pkg_ctrl');
		$mds = $this->text('hw.mds_disable_state');
		$pti = $this->facts->sysctlOrNull('vm.pmap.pti');
		return new HardwareFacts($arch, $model, $vendor, $virtual, max(1, $this->number('hw.ncpu') ?? 1), $hwpstate, $disabled,
			is_int($pkg) || is_string($pkg) ? (string)$pkg : null, $this->epp($hwpstate), $modules, $microcode,
			is_int($pti) || is_string($pti) ? (string)$pti : null, $mds === '' ? null : $mds,
			$this->facts->sysctlOrNull('kern.features.rss') !== null, $this->number('net.isr.numthreads'), $this->number('kern.ipc.nmbclusters'));
	}

	private function vendor(string $model): ?string {
		if (stripos($model, 'Intel') !== false) {
			return 'intel';
		}
		return stripos($model, 'AMD') !== false || stripos($model, 'Hygon') !== false ? 'amd' : null;
	}

	/** The running power preference on a 0..100 scale (AMD reports 0..255). */
	private function epp(?string $hwpstate): ?int {
		$value = match ($hwpstate) {
			'intel' => $this->number('dev.hwpstate_intel.0.epp'), 'amd' => $this->number('dev.hwpstate.0.epp'), default => null,
		};
		return $value === null ? null : ($hwpstate === 'amd' ? PerformanceSettings::eppFromAmd($value) : max(0, min(100, $value)));
	}

	private function text(string $name): string {
		$value = $this->facts->sysctlOrNull($name);
		return is_string($value) || is_int($value) ? trim((string)$value) : '';
	}

	private function number(string $name): ?int {
		$value = $this->facts->sysctlOrNull($name);
		return is_int($value) ? $value : (is_string($value) && preg_match('/\A-?[0-9]{1,12}\z/D', trim($value)) === 1 ? (int)trim($value) : null);
	}
}
