<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Nic;

/** The saved settings of one adapter: offload overrides, an optional MTU and the tuning values. */
final readonly class AdapterSettings {
	/**
	 * @param array<string,string> $offloads every OffloadSetting => inherit|on|off
	 * @param array<string,string> $tuning only non-empty values
	 */
	public function __construct(public array $offloads, public ?int $mtu, public array $tuning) {}

	public static function defaults(): self {
		return new self(array_fill_keys(array_column(OffloadSetting::cases(), 'value'), 'inherit'), null, []);
	}

	/** Reads a stored record leniently: bad offload values become inherit, bad tuning values are dropped. */
	public static function fromStored(array $saved): self {
		$offloads = [];
		foreach (OffloadSetting::cases() as $setting) {
			$v = $saved[$setting->value] ?? 'inherit';
			$offloads[$setting->value] = in_array($v, ['inherit', 'on', 'off'], true) ? $v : 'inherit';
		}
		$mtu = $saved['mtu'] ?? null;
		$stored = is_array($saved['tuning'] ?? null) ? $saved['tuning'] : [];
		$tuning = [];
		foreach (TuningControl::cases() as $control) {
			$v = $stored[$control->value] ?? null;
			if ((is_string($v) || is_int($v)) && preg_match('/^[0-9]{1,5}$/D', (string)$v)) {
				$tuning[$control->value] = (string)$v;
			}
		}
		return new self($offloads, is_numeric($mtu) ? (int)$mtu : null, $tuning);
	}

	/** The record as stored: offload values, mtu when set, tuning when any. */
	public function fields(): array {
		return $this->offloads + ($this->mtu === null ? [] : ['mtu' => $this->mtu])
			+ ($this->tuning === [] ? [] : ['tuning' => $this->tuning]);
	}

	/** Whether moving from $old to this record changes a boot tuning value (loader.conf, reboot). */
	public function rebootNeededFrom(self $old): bool {
		foreach (TuningControl::cases() as $control) {
			if ($control->needsReboot() && ($old->tuning[$control->value] ?? '') !== ($this->tuning[$control->value] ?? '')) {
				return true;
			}
		}
		return false;
	}
}
