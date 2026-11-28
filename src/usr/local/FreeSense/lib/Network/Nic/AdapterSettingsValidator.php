<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Nic;

/** Turns raw adapter input (settings, mtu, tuning) into a normalized record or field errors. */
final readonly class AdapterSettingsValidator {
	public function __construct(private TuningValidator $tuning) {}

	public function validate(array $input, AdapterCapabilities $caps, DetectedTuning $detected): AdapterSettingsResult {
		$errors = [];
		foreach (array_diff(array_keys($input), ['settings', 'mtu', 'tuning']) as $key) {
			$errors[] = new NicFieldError((string)$key, 'unknown_field', 'This field is not recognised.');
		}
		$offloads = $this->offloads($input['settings'] ?? [], $caps, $errors);
		$mtu = $this->mtu($input['mtu'] ?? '', $caps, $errors);
		$tuning = $this->tuning($input['tuning'] ?? [], $detected, $errors);
		return $errors === [] ? new AdapterSettingsResult(new AdapterSettings($offloads, $mtu, $tuning), [])
			: new AdapterSettingsResult(null, $errors);
	}

	/** @param list<NicFieldError> $errors */
	private function offloads(mixed $given, AdapterCapabilities $caps, array &$errors): array {
		if (!is_array($given)) {
			$errors[] = new NicFieldError('settings', 'type', 'Settings must be a list of offload values.');
			return [];
		}
		$known = array_column(OffloadSetting::cases(), 'value');
		foreach (array_diff(array_keys($given), $known) as $key) {
			$errors[] = new NicFieldError('settings.' . $key, 'unknown_setting', 'Unknown offload setting.');
		}
		$result = [];
		foreach (OffloadSetting::cases() as $setting) {
			$field = 'settings.' . $setting->value;
			$value = $given[$setting->value] ?? 'inherit';
			if (!is_string($value) || !in_array($value, ['inherit', 'on', 'off'], true)) {
				$errors[] = new NicFieldError($field, 'offload_value', 'Choose the profile default, On or Off.');
				$value = 'inherit';
			} elseif ($value !== 'inherit' && !$caps->supports($setting)) {
				$errors[] = new NicFieldError($field, 'offload_unsupported', $setting->label() . ' is not supported by this adapter.');
			}
			$result[$setting->value] = $value;
		}
		return $result;
	}

	/** @param list<NicFieldError> $errors */
	private function mtu(mixed $value, AdapterCapabilities $caps, array &$errors): ?int {
		if (!is_string($value) && !is_int($value)) {
			$errors[] = new NicFieldError('mtu', 'type', 'The MTU must be a number or empty.');
			return null;
		}
		$text = trim((string)$value);
		if ($text === '') {
			return null;
		}
		if (!ctype_digit($text) || strlen($text) > 9 || (int)$text < 576 || (int)$text > 16384) {
			$errors[] = new NicFieldError('mtu', 'mtu_range', 'The MTU must be between 576 and 16384.');
			return null;
		}
		if ((int)$text > 1500 && !$caps->jumbo()) {
			$errors[] = new NicFieldError('mtu', 'mtu_jumbo', 'This adapter does not report jumbo MTU capability.');
			return null;
		}
		return (int)$text;
	}

	/** @param list<NicFieldError> $errors */
	private function tuning(mixed $given, DetectedTuning $detected, array &$errors): array {
		if (!is_array($given)) {
			$errors[] = new NicFieldError('tuning', 'type', 'Tuning must be a list of values.');
			return [];
		}
		$result = [];
		foreach ($given as $name => $value) {
			$field = 'tuning.' . $name;
			$control = TuningControl::tryFrom((string)$name);
			if ($control === null) {
				$errors[] = new NicFieldError($field, 'unknown_tuning', 'Unknown tuning setting.');
			} elseif (!is_string($value) && !is_int($value)) {
				$errors[] = new NicFieldError($field, 'type', 'The value must be a string or number.');
			} elseif (($error = $this->tuning->validate($control, trim((string)$value), $detected)) !== null) {
				$errors[] = $error;
			} elseif (trim((string)$value) !== '') {
				$result[$control->value] = trim((string)$value);
			}
		}
		return $result;
	}
}
