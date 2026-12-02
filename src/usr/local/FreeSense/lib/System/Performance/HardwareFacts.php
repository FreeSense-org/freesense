<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Performance;

/**
 * What this machine can do, read once from the kernel. Every Performance choice is checked against it: a setting for
 * hardware that is not there is refused and the page does not offer it.
 */
final readonly class HardwareFacts {
	/**
	 * @param array<string,bool> $modules kernel modules found on disk (name => present)
	 * @param ?string $hwpstate 'intel' (Speed Shift) or 'amd' (CPPC) when the driver is active, else null
	 * @param ?int $epp running power preference scaled to 0..100
	 * @param ?string $microcodeFile the vendor firmware file that early loading would use, null when it cannot be used
	 */
	public function __construct(
		public string $arch,
		public string $model,
		public ?string $vendor,
		public bool $virtual,
		public int $cpuCount,
		public ?string $hwpstate,
		public bool $hwpstateDisabled,
		public ?string $pkgCtrl,
		public ?int $epp,
		public array $modules,
		public ?string $microcodeFile,
		public ?string $pti,
		public ?string $mdsState,
		public bool $rss,
		public ?int $netisrThreads,
		public ?int $nmbclusters,
	) {}

	public function hasModule(string $name): bool {
		return ($this->modules[$name] ?? false) === true;
	}

	/** Speed Shift or CPPC is in use, or was switched off through the loader (so the choice can be undone). */
	public function hwpstateSupported(): bool {
		return $this->hwpstate !== null || $this->hwpstateDisabled;
	}

	public function supportsControlLevel(): bool {
		return $this->hwpstate === 'intel' || ($this->hwpstateDisabled && $this->vendor === 'intel');
	}

	public function hasPti(): bool {
		return $this->pti !== null;
	}

	public function hasMds(): bool {
		return $this->mdsState !== null;
	}

	/** The thermal sensor module this CPU needs, when the module exists. */
	public function thermalRecommendation(): ?string {
		$module = match ($this->vendor) {
			'intel' => 'coretemp', 'amd' => 'amdtemp', default => null,
		};
		return $module !== null && $this->hasModule($module) ? $module : null;
	}

	/** @return array<string,mixed> */
	public function toArray(): array {
		return ['arch' => $this->arch, 'model' => $this->model, 'vendor' => $this->vendor, 'virtual' => $this->virtual, 'cpuCount' => $this->cpuCount,
			'hwpstate' => $this->hwpstate, 'hwpstateDisabled' => $this->hwpstateDisabled, 'hwpstateSupported' => $this->hwpstateSupported(),
			'pkgCtrl' => $this->pkgCtrl, 'epp' => $this->epp, 'modules' => $this->modules, 'microcode' => $this->microcodeFile !== null,
			'pti' => $this->pti, 'mds' => $this->mdsState, 'rss' => $this->rss, 'netisrThreads' => $this->netisrThreads,
			'nmbclusters' => $this->nmbclusters, 'thermalRecommendation' => $this->thermalRecommendation()];
	}
}
