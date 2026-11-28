<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Native\SystemFacts;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\Performance\CryptoPlan;
use FreeSense\System\Performance\HardwareDetector;
use FreeSense\System\Performance\PerformanceLoader;
use FreeSense\System\Performance\PerformanceSettings;
use FreeSense\System\ProgramAvailability;

/**
 * Read operation of System > Advanced > Performance: the saved values, what this hardware offers, the running values for the
 * help lines, and the settings that still wait for a reboot (wanted loader values compared with what the kernel booted with).
 */
final readonly class PerformancePage implements PageReader {
	public function __construct(private ?SystemFacts $facts = null, private ?HardwareDetector $detector = null, private ?ProgramAvailability $programs = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$facts = $this->facts ?? new SystemInfo();
		$hardware = ($this->detector ?? new HardwareDetector($facts))->detect();
		$settings = PerformanceSettings::fromDocument($document);
		$thermal = ['', ...($hardware->thermalRecommendation() === null ? [] : ['auto']), ...array_filter(['coretemp', 'amdtemp'], $hardware->hasModule(...))];
		return new ManagementResponse(200, ['data' => $settings->toForm() + [
			'revision' => $settings->revision(),
			'hardware' => $hardware->toArray(),
			'offered' => ['crypto_hardware' => CryptoPlan::choices($hardware), 'thermal_hardware' => $thermal,
				'crypto_qat' => $hardware->hasModule('qat') && $hardware->hasModule('qat_c2xxx'), 'crypto_ccp' => $hardware->hasModule('ccp'), 'crypto_ccr' => $hardware->hasModule('ccr'),
				'hwpstate' => $hardware->hwpstateSupported(), 'hwpstate_control_level' => $hardware->hwpstate === 'intel' || ($hardware->hwpstateDisabled && $hardware->vendor === 'intel'),
				'hwpstate_epp' => $hardware->hwpstate !== null, 'pti_disabled' => $hardware->hasPti(), 'mds_disable' => $hardware->hasMds(),
				'microcode_early' => $hardware->microcodeFile !== null, 'netisr_threads' => true],
			'pendingReboot' => PerformanceLoader::pending(PerformanceLoader::values($settings, $hardware), $facts),
			// Early microcode on physical amd64 hardware needs the vendor firmware package (System\ProgramAvailability).
			'missingPrograms' => $hardware->arch === 'amd64' && !$hardware->virtual && $hardware->microcodeFile === null && in_array($hardware->vendor, ['intel', 'amd'], true)
				? ($this->programs ?? new ProgramAvailability())->missing(['microcode-' . $hardware->vendor]) : [],
		]]);
	}
}
