<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Performance;

use Closure;
use FreeSense\Network\Nic\NicBootFile;
use FreeSense\System\GuardedCommand;
use FreeSense\System\Native\SystemFacts;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\Sysctl\ApplyOutcome;
use FreeSense\System\Sysctl\SysctlApplier;
use FreeSense\System\Sysctl\SysctlKernel;
use RuntimeException;
use Throwable;

/**
 * Brings the machine in line with the Performance settings. Boot values go to FreeSense-owned drop-ins (the loader file and
 * the powerd rc.conf.d file), run-time values go through the guarded sysctl door and the module allow list, and every
 * change is confirmed. A failed step puts the drop-ins back and the save is refused. `boot()` repeats the run-time part at
 * every start (freesense-sysctl start) without touching powerd, which rc starts from its own drop-in.
 */
final readonly class PerformanceApplier {
	public const string POWERD_FILE = '/etc/rc.conf.d/powerd';
	private const string SERVICE = '/usr/sbin/service';

	private Closure $command;

	/** @param Closure(list<string>):\FreeSense\System\CommandOutput|null $command runs `service powerd`; the real command when omitted */
	public function __construct(private NicBootFile $loaderFile, private NicBootFile $powerdFile, private SysctlApplier $sysctl,
		private KernelModules $modules, private SystemFacts $facts, ?Closure $command = null) {
		$this->command = $command ?? (new GuardedCommand())(...);
	}

	public static function standard(): self {
		$kernel = new SysctlKernel();
		return new self(new NicBootFile(PerformanceLoader::FILE), new NicBootFile(self::POWERD_FILE), new SysctlApplier($kernel), new KernelModules(), new SystemInfo());
	}

	/** The text of the powerd rc.conf.d drop-in, empty when PowerD is off. */
	public static function powerdText(PerformanceSettings $settings): string {
		return $settings->flag('powerd_enable') ? "# Managed by FreeSense (System > Advanced > Performance). Changes are overwritten.\npowerd_enable=\"YES\"\n"
			. 'powerd_flags="-a ' . $settings->powerdAc . ' -b ' . $settings->powerdBattery . ' -n ' . $settings->powerdNormal . "\"\n" : '';
	}

	/**
	 * Save-time apply.
	 * @return array{applied:list<string>,rebootRequired:list<string>}
	 * @throws RuntimeException when a step was not confirmed (the drop-ins are put back first)
	 */
	public function apply(PerformanceSettings $settings, ?PerformanceSettings $previous, HardwareFacts $hardware): array {
		$loader = $this->loaderFile->read();
		$powerd = $this->powerdFile->read();
		$values = PerformanceLoader::values($settings, $hardware);
		$applied = [];
		try {
			$this->loaderFile->write(PerformanceLoader::render($values));
			$this->powerdFile->write(self::powerdText($settings));
			array_push($applied, ...$this->runtime($settings, $hardware));
			if ($previous === null || self::powerdText($previous) !== self::powerdText($settings)) {
				$applied[] = $this->restartPowerd($settings);
			}
		} catch (Throwable $failure) {
			$this->loaderFile->restore($loader);
			$this->powerdFile->restore($powerd);
			throw $failure instanceof RuntimeException ? $failure : new RuntimeException('The performance settings could not be applied.');
		}
		$reasons = $previous === null ? [] : PerformanceLoader::changed(PerformanceLoader::values($previous, $hardware), $values);
		$reasons = array_merge($reasons, PerformanceLoader::pending($values, $this->facts), $previous === null ? [] : $this->unloads($previous, $settings, $hardware));
		return ['applied' => array_values(array_filter($applied)), 'rebootRequired' => array_values(array_unique($reasons))];
	}

	/**
	 * Boot: the drop-ins match the configuration, then modules and run-time values are set. A failing step is reported, never fatal.
	 * @return array{applied:list<string>,failures:list<string>}
	 */
	public function boot(PerformanceSettings $settings, HardwareFacts $hardware): array {
		$failures = [];
		try {
			$this->loaderFile->write(PerformanceLoader::render(PerformanceLoader::values($settings, $hardware)));
			$this->powerdFile->write(self::powerdText($settings));
		} catch (RuntimeException $failure) {
			$failures[] = $failure->getMessage();
		}
		$applied = [];
		foreach (CryptoPlan::modules($settings, $hardware) as $module) {
			try {
				$this->modules->load($module) && $applied[] = 'Loaded ' . $module;
			} catch (RuntimeException $failure) {
				$failures[] = $failure->getMessage();
			}
		}
		[$required, $optional] = $this->sysctlValues($settings, $hardware);
		foreach ($this->sysctl->apply($required, $optional) as $outcome) {
			if ($outcome->failed()) {
				$failures[] = $outcome->name . ': ' . $outcome->message;
			} elseif ($outcome->status === ApplyOutcome::APPLIED) {
				$applied[] = 'Set ' . $outcome->name;
			}
		}
		return ['applied' => $applied, 'failures' => $failures];
	}

	/** @return list<string> */
	private function runtime(PerformanceSettings $settings, HardwareFacts $hardware): array {
		$applied = [];
		foreach (CryptoPlan::modules($settings, $hardware) as $module) {
			if ($this->modules->load($module)) {
				$applied[] = 'Loaded the module ' . $module;
			}
		}
		[$required, $optional] = $this->sysctlValues($settings, $hardware);
		foreach ($this->sysctl->apply($required, $optional) as $outcome) {
			if ($outcome->failed()) {
				throw new RuntimeException('The kernel did not keep ' . $outcome->name . '.');
			}
			if ($outcome->status === ApplyOutcome::APPLIED) {
				$applied[] = 'Set ' . $outcome->name;
			}
		}
		return $applied;
	}

	/** @return array{0:array<string,string>,1:array<string,string>} required and optional sysctl values */
	private function sysctlValues(PerformanceSettings $settings, HardwareFacts $hardware): array {
		$required = [];
		$optional = [];
		if ($settings->mdsDisable !== '' && $hardware->hasMds()) {
			$required['hw.mds_disable'] = $settings->mdsDisable;
		}
		if ($settings->hwpstateEpp !== null && $hardware->hwpstate !== null) {
			$node = $hardware->hwpstate === 'intel' ? 'dev.hwpstate_intel' : 'dev.hwpstate';
			$value = $hardware->hwpstate === 'intel' ? $settings->hwpstateEpp : PerformanceSettings::eppToAmd($settings->hwpstateEpp);
			for ($cpu = 0; $cpu < $hardware->cpuCount; $cpu++) {
				$optional["$node.$cpu.epp"] = (string)$value;
			}
		}
		return [$required, $optional];
	}

	private function restartPowerd(PerformanceSettings $settings): string {
		$on = $settings->flag('powerd_enable');
		try {
			$result = ($this->command)([self::SERVICE, 'powerd', $on ? 'onerestart' : 'onestop']);
		} catch (RuntimeException) {
			throw new RuntimeException('PowerD cannot be started here.');
		}
		if ($on && $result->exitCode !== 0) {
			throw new RuntimeException('PowerD did not start.');
		}
		return $on ? 'PowerD restarted' : 'PowerD stopped';
	}

	/**
	 * Modules the previous settings loaded and the new ones no longer want; the kernel cannot unload them while running.
	 * @return list<string>
	 */
	private function unloads(PerformanceSettings $previous, PerformanceSettings $settings, HardwareFacts $hardware): array {
		$reasons = [];
		foreach (array_diff(CryptoPlan::modules($previous, $hardware), CryptoPlan::modules($settings, $hardware)) as $module) {
			if ($this->modules->loaded($module) === true) {
				$reasons[] = in_array($module, ['coretemp', 'amdtemp'], true) ? 'thermal' : 'crypto';
			}
		}
		return $reasons;
	}
}
