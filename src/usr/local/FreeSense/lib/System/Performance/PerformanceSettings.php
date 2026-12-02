<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Performance;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Config\XmlFields;
use FreeSense\Validation\InvalidField;

/**
 * The System > Advanced > Performance settings with the 1.2 element names under `system`: boolean switches are empty
 * elements (present means on), `hwpstate` is "enabled" or "disabled", and early microcode is the inverted flag
 * `microcode_early_disable`. A stored value that is not valid today reads as the default and is left in the file untouched;
 * saving writes only the elements whose value changed.
 */
final readonly class PerformanceSettings {
	public const array FLAGS = ['powerd_enable', 'crypto_qat', 'crypto_ccp', 'crypto_ccr', 'pti_disabled'];
	public const array POWERD_MODES = ['hadp' => 'Hiadaptive', 'adp' => 'Adaptive', 'min' => 'Minimum', 'max' => 'Maximum'];
	public const array CONTROL_LEVELS = ['' => 'Keep the current setting', '0' => 'Core Level Control (Recommended)', '1' => 'Package Level Control'];
	public const array THERMAL = ['' => 'None/ACPI', 'auto' => 'Automatic (detected from the processor)', 'coretemp' => 'Intel Core* CPU on-die thermal sensor (coretemp)',
		'amdtemp' => 'AMD K8, K10, K11 and Zen on-die thermal sensor (amdtemp)'];
	public const array MDS = ['' => 'Default', '0' => 'Mitigation disabled', '1' => 'VERW instruction (microcode) mitigation enabled',
		'2' => 'Software sequence mitigation enabled (not recommended)', '3' => 'Automatic VERW or Software selection'];
	public const int NMBCLUSTERS_MIN = 32768;
	public const int NMBCLUSTERS_MAX = 16777216;

	/** @param array<string,bool> $flags every name in FLAGS */
	public function __construct(
		public bool $netisrSingle,
		public ?int $nmbclusters,
		public bool $hwpstate,
		public string $hwpstateControlLevel,
		public ?int $hwpstateEpp,
		public array $flags,
		public string $powerdAc,
		public string $powerdBattery,
		public string $powerdNormal,
		public string $cryptoHardware,
		public string $thermalHardware,
		public bool $microcodeEarly,
		public string $mdsDisable,
	) {
		if (array_keys($flags) !== self::FLAGS || array_any($flags, static fn(mixed $on): bool => !is_bool($on))) {
			throw new InvalidField('revision', 'Provide every switch as a Boolean.');
		}
		if ($nmbclusters !== null && ($nmbclusters < self::NMBCLUSTERS_MIN || $nmbclusters > self::NMBCLUSTERS_MAX)) {
			throw new InvalidField('nmbclusters', 'Network buffers must be a number from ' . self::NMBCLUSTERS_MIN . ' to ' . self::NMBCLUSTERS_MAX . '.');
		}
		if ($hwpstateEpp !== null && ($hwpstateEpp < 0 || $hwpstateEpp > 100)) {
			throw new InvalidField('hwpstate_epp', 'The power preference must be a number from 0 to 100.');
		}
		foreach (['powerd_ac_mode' => $powerdAc, 'powerd_battery_mode' => $powerdBattery, 'powerd_normal_mode' => $powerdNormal] as $field => $mode) {
			if (!isset(self::POWERD_MODES[$mode])) {
				throw new InvalidField($field, 'Choose one of the listed PowerD modes.');
			}
		}
		foreach ([['hwpstate_control_level', $hwpstateControlLevel, self::CONTROL_LEVELS], ['thermal_hardware', $thermalHardware, self::THERMAL],
			['mds_disable', $mdsDisable, self::MDS]] as [$field, $value, $allowed]) {
			if (!isset($allowed[$value])) {
				throw new InvalidField($field, 'Choose one of the listed values.');
			}
		}
		if (!in_array($cryptoHardware, CryptoPlan::VALUES, true)) {
			throw new InvalidField('crypto_hardware', 'Choose one of the listed cryptographic hardware options.');
		}
	}

	public function flag(string $name): bool {
		return $this->flags[$name];
	}

	public static function eppFromAmd(int $value): int {
		return max(0, min(100, (int)round($value * 100 / 255)));
	}

	public static function eppToAmd(int $percent): int {
		return (int)round($percent * 255 / 100);
	}

	public static function fromDocument(DOMDocument $doc): self {
		$system = self::system($doc, false);
		$text = static fn(string $name): string => $system === null || ($node = XmlFields::child($system, $name)) === null ? '' : trim(XmlFields::text($node));
		$flags = [];
		foreach (self::FLAGS as $name) {
			$flags[$name] = $system !== null && XmlFields::child($system, $name) !== null;
		}
		$digits = static fn(string $value, int $min, int $max): ?int => preg_match('/\A[0-9]{1,9}\z/D', $value) === 1 && (int)$value >= $min && (int)$value <= $max ? (int)$value : null;
		$mode = static fn(string $value): string => isset(self::POWERD_MODES[$value]) ? $value : 'hadp';
		$choice = static fn(string $value, array $allowed): string => isset($allowed[$value]) ? $value : '';
		return new self($text('netisr_threads') === 'single', $digits($text('nmbclusters'), self::NMBCLUSTERS_MIN, self::NMBCLUSTERS_MAX),
			$text('hwpstate') !== 'disabled', $choice($text('hwpstate_control_level'), self::CONTROL_LEVELS), $digits($text('hwpstate_epp'), 0, 100), $flags,
			$mode($text('powerd_ac_mode')), $mode($text('powerd_battery_mode')), $mode($text('powerd_normal_mode')),
			in_array($text('crypto_hardware'), CryptoPlan::VALUES, true) ? $text('crypto_hardware') : '', $choice($text('thermal_hardware'), self::THERMAL),
			$system === null || XmlFields::child($system, 'microcode_early_disable') === null, $choice($text('mds_disable'), self::MDS));
	}

	/** @param array<string,mixed> $values the form values */
	public static function fromSubmission(array $values): self {
		$flags = [];
		foreach (self::FLAGS as $name) {
			$flags[$name] = ($values[$name] ?? false) === true;
		}
		$number = static function (mixed $value, string $field, string $message): ?int {
			$value = trim((string)$value);
			if ($value === '') {
				return null;
			}
			if (preg_match('/\A[0-9]{1,9}\z/D', $value) !== 1) {
				throw new InvalidField($field, $message);
			}
			return (int)$value;
		};
		return new self(($values['netisr_threads'] ?? 'auto') === 'single',
			$number($values['nmbclusters'] ?? '', 'nmbclusters', 'Network buffers must be a number from ' . self::NMBCLUSTERS_MIN . ' to ' . self::NMBCLUSTERS_MAX . '.'),
			($values['hwpstate'] ?? true) === true, (string)($values['hwpstate_control_level'] ?? ''),
			$number($values['hwpstate_epp'] ?? '', 'hwpstate_epp', 'The power preference must be a number from 0 to 100.'), $flags,
			(string)($values['powerd_ac_mode'] ?? 'hadp'), (string)($values['powerd_battery_mode'] ?? 'hadp'), (string)($values['powerd_normal_mode'] ?? 'hadp'),
			(string)($values['crypto_hardware'] ?? ''), (string)($values['thermal_hardware'] ?? ''), ($values['microcode_early'] ?? true) === true,
			(string)($values['mds_disable'] ?? ''));
	}

	/** Preserve unchanged, inactive CPU settings from an imported configuration. Validate new choices against this machine. */
	public function validate(HardwareFacts $facts, ?self $current = null): void {
		if (!$this->hwpstate && !$facts->hwpstateSupported() && $current?->hwpstate !== false) {
			throw new InvalidField('hwpstate', 'This processor has no Speed Shift or CPPC to switch off.');
		}
		if ($this->hwpstateControlLevel !== '' && !$facts->supportsControlLevel() && $current?->hwpstateControlLevel !== $this->hwpstateControlLevel) {
			throw new InvalidField('hwpstate_control_level', 'Package or core control is only available with Intel Speed Shift.');
		}
		if ($this->hwpstateEpp !== null && $facts->hwpstate === null && $current?->hwpstateEpp !== $this->hwpstateEpp) {
			throw new InvalidField('hwpstate_epp', 'The power preference needs Speed Shift or CPPC, which is not active on this processor.');
		}
		if (!in_array($this->cryptoHardware, CryptoPlan::choices($facts), true)) {
			throw new InvalidField('crypto_hardware', 'This kernel does not have the modules for this cryptographic hardware choice.');
		}
		foreach (CryptoPlan::OFFLOAD as $flag => $needed) {
			if ($this->flag($flag) && !array_all($needed, $facts->hasModule(...))) {
				throw new InvalidField($flag, 'This kernel does not have the driver for this hardware.');
			}
		}
		$thermal = $this->thermalHardware === 'auto' ? $facts->thermalRecommendation() : ($this->thermalHardware === '' ? 'none' : $this->thermalHardware);
		if ($thermal === null || ($thermal !== 'none' && !$facts->hasModule($thermal))) {
			throw new InvalidField('thermal_hardware', 'This kernel has no sensor module for this choice.');
		}
		if ($this->flag('pti_disabled') && !$facts->hasPti()) {
			throw new InvalidField('pti_disabled', 'This kernel does not use page table isolation.');
		}
		if ($this->mdsDisable !== '' && !$facts->hasMds()) {
			throw new InvalidField('mds_disable', 'This processor has no MDS mitigation setting.');
		}
	}

	/** @return array<string,mixed> the form values */
	public function toForm(): array {
		return $this->flags + ['netisr_threads' => $this->netisrSingle ? 'single' : 'auto', 'nmbclusters' => (string)$this->nmbclusters,
			'hwpstate' => $this->hwpstate, 'hwpstate_control_level' => $this->hwpstateControlLevel, 'hwpstate_epp' => (string)$this->hwpstateEpp,
			'powerd_ac_mode' => $this->powerdAc, 'powerd_battery_mode' => $this->powerdBattery, 'powerd_normal_mode' => $this->powerdNormal,
			'crypto_hardware' => $this->cryptoHardware, 'thermal_hardware' => $this->thermalHardware, 'microcode_early' => $this->microcodeEarly,
			'mds_disable' => $this->mdsDisable];
	}

	public function revision(): string {
		return hash('sha256', "freesense-advanced-performance-v1\n" . json_encode($this->toForm(), JSON_THROW_ON_ERROR));
	}

	/** Write the changes only; an unchanged setting leaves its element, and everything else in the file, untouched. */
	public function applyTo(DOMDocument $doc): void {
		$was = self::fromDocument($doc)->toForm();
		$now = $this->toForm();
		$text = ['netisr_threads' => $this->netisrSingle ? 'single' : null, 'nmbclusters' => $this->nmbclusters === null ? null : (string)$this->nmbclusters,
			'hwpstate' => $this->hwpstate ? 'enabled' : 'disabled', 'hwpstate_control_level' => $this->hwpstateControlLevel === '' ? null : $this->hwpstateControlLevel,
			'hwpstate_epp' => $this->hwpstateEpp === null ? null : (string)$this->hwpstateEpp, 'powerd_ac_mode' => $this->powerdAc,
			'powerd_battery_mode' => $this->powerdBattery, 'powerd_normal_mode' => $this->powerdNormal, 'crypto_hardware' => $this->cryptoHardware ?: null,
			'thermal_hardware' => $this->thermalHardware ?: null, 'mds_disable' => $this->mdsDisable ?: null];
		foreach ($text as $name => $value) {
			if ($was[$name] !== $now[$name]) {
				$this->put($doc, $name, $value);
			}
		}
		foreach ([...self::FLAGS, 'microcode_early'] as $name) {
			if ($was[$name] !== $now[$name]) {
				$on = $name === 'microcode_early' ? !$now[$name] : $now[$name];
				$this->flagElement($doc, $name === 'microcode_early' ? 'microcode_early_disable' : $name, $on);
			}
		}
	}

	private function put(DOMDocument $doc, string $name, ?string $value): void {
		$node = XmlFields::child(self::system($doc, false), $name);
		if ($value === null) {
			$node?->parentNode?->removeChild($node);
			return;
		}
		$node ??= self::system($doc, true)->appendChild($doc->createElement($name));
		$node->textContent = $value;
	}

	private function flagElement(DOMDocument $doc, string $name, bool $on): void {
		$node = XmlFields::child(self::system($doc, false), $name);
		if ($on && $node === null) {
			self::system($doc, true)->appendChild($doc->createElement($name));
		} elseif (!$on) {
			$node?->parentNode?->removeChild($node);
		}
	}

	private static function system(DOMDocument $doc, bool $create): ?DOMElement {
		$found = (new DOMXPath($doc))->query('/freesense/system');
		if ($found->length > 1) {
			throw new \InvalidArgumentException('Ambiguous system configuration.');
		}
		$node = $found->item(0);
		if ($node === null && $create) {
			$node = $doc->documentElement->appendChild($doc->createElement('system'));
		}
		return $node;
	}
}
