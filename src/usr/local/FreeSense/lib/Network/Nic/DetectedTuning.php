<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Nic;

use InvalidArgumentException;

/** What detection found on one adapter, validated from the plain detection array. */
final readonly class DetectedTuning {
	/**
	 * @param array<string,string> $controls setting => current value
	 * @param array<int,int> $queueCpus
	 */
	public function __construct(
		public string $driver,
		public bool $found,
		public bool $iflib,
		public array $controls,
		public int $rxqs,
		public int $txqs,
		public array $pci,
		public array $counters,
		public array $queueCpus,
		public ?int $msix = null,
	) {
		foreach ($controls as $name => $value) {
			if (TuningControl::tryFrom((string)$name) === null || !is_string($value)) {
				throw new InvalidArgumentException('Detected controls must map known settings to string values.');
			}
		}
	}

	public static function fromArray(array $detect): self {
		$count = static fn(mixed $v): int => is_int($v) && $v >= 0 ? $v : 0;
		return new self(
			is_string($detect['driver'] ?? null) ? $detect['driver'] : '',
			(bool)($detect['found'] ?? false),
			(bool)($detect['iflib'] ?? false),
			array_map('strval', is_array($detect['controls'] ?? null) ? $detect['controls'] : []),
			$count($detect['rxqs'] ?? 0),
			$count($detect['txqs'] ?? 0),
			is_array($detect['pci'] ?? null) ? $detect['pci'] : [],
			is_array($detect['counters'] ?? null) ? $detect['counters'] : [],
			is_array($detect['queue_cpus'] ?? null) ? $detect['queue_cpus'] : [],
			is_int($detect['msix'] ?? null) ? $detect['msix'] : null,
		);
	}

	public function has(TuningControl $control): bool {
		return array_key_exists($control->value, $this->controls);
	}
}
