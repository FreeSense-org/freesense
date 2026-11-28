<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Nic;

/** Checks one tuning value against what the adapter has. An empty value keeps the driver default. */
final readonly class TuningValidator {
	public function __construct(private int $cpuCount) {}

	public function validate(TuningControl $control, string $value, DetectedTuning $detected): ?NicFieldError {
		$field = 'tuning.' . $control->value;
		if ($value === '') {
			return null;
		}
		if (!$detected->has($control)) {
			return new NicFieldError($field, 'tuning_unavailable', 'This adapter does not have this setting.');
		}
		switch ($control->kind()) {
			case 'choice':
				return array_key_exists($value, $control->choices($detected->driver)) ? null
					: new NicFieldError($field, 'tuning_choice', 'Choose one of the listed values.');
			case 'count':
				$max = max(1, $this->cpuCount);
				return ctype_digit($value) && strlen($value) <= 9 && (int)$value >= 1 && (int)$value <= $max ? null
					: new NicFieldError($field, 'tuning_count', "Enter a number of queues from 1 to $max (the number of CPUs).");
			default:
				$n = ctype_digit($value) && strlen($value) <= 9 ? (int)$value : 0;
				return $n >= 64 && $n <= 16384 && ($n & ($n - 1)) === 0 ? null
					: new NicFieldError($field, 'tuning_descriptors', 'Enter a power of two from 64 to 16384.');
		}
	}
}
