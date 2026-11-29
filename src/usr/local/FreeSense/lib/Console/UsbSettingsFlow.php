<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Console;

use Closure;
use FreeSense\Auth\Accounts\AccountsNotApplied;
use FreeSense\Config\UsbKey;
use FreeSense\Config\UsbSettings;
use InvalidArgumentException;
use RuntimeException;

/* The questions for moving settings to or from a USB key. The screen or the plain terminal supplies the asking. */
final class UsbSettingsFlow {
	public const string CONFIRM = 'CONTINUE';
	private const int PAGE = 6;

	/**
	 * @param Closure(string): ?string $ask text answer, null when cancelled
	 * @param Closure(string): ?string $askHidden secret answer, null when cancelled
	 * @param Closure(string, array<string, string>): ?string $choose key of the chosen option, null when cancelled
	 */
	public function __construct(private readonly UsbKey $key, private readonly UsbSettings $settings, private readonly Closure $ask, private readonly Closure $askHidden,
		private readonly Closure $choose) {}

	public static function label(array $volume): string {
		$size = $volume['bytes'] >= 1 << 30 ? round($volume['bytes'] / (1 << 30), 1) . ' GiB' : round($volume['bytes'] / (1 << 20)) . ' MiB';
		return sprintf('%s  %s  %s', $volume['disk'], $volume['model'] === '' ? 'USB key' : $volume['model'],
			$volume['state'] === 'ready' ? (UsbKey::SUPPORTED[$volume['filesystem']] ?? '') . ', ' . $size : $size);
	}

	public function run(): string {
		$volume = $this->volume();
		if (is_string($volume)) {
			return $volume;
		}
		$action = ($this->choose)('USB key ' . self::label($volume), ['export' => 'Export these settings to the key', 'import' => 'Import settings from the key']);
		try {
			return match ($action) {
				'export' => $this->export($volume),
				'import' => $this->import($volume),
				default => 'Cancelled.',
			};
		} catch (InvalidArgumentException | RuntimeException $error) {
			// Messages from these classes are written for the operator and never carry the passphrase or file contents.
			return 'The USB key operation failed: ' . $error->getMessage();
		}
	}

	/**
	 * A converted file with settings 2.0 cannot apply is used only after the operator has seen every one of them and typed
	 * the confirmation. The list is shown a few items at a time so none scrolls off the console.
	 *
	 * @param array<string, mixed> $report
	 */
	public function acceptUnsupported(array $report): bool {
		$required = array_values(array_map('strval', $report['required'] ?? []));
		if ($required !== []) {
			$this->show('These cannot be left out, the appliance would allow more than before. Change them in 1.2 first', $required);
			return false;
		}
		$warnings = array_values(array_map('strval', $report['warnings'] ?? []));
		if ($warnings !== [] && !$this->show('After the import', $warnings)) {
			return false;
		}
		$items = array_values(array_map('strval', $report['unsupported'] ?? []));
		if ($items === []) {
			return true;
		}
		if (!$this->show('FreeSense 2.0 cannot apply ' . count($items) . ' setting(s) of this file', $items)) {
			return false;
		}
		return ($this->ask)("Without these settings the appliance behaves differently than before.\nThe original file is kept.\n"
			. 'Type ' . self::CONFIRM . ' to use the file without them, anything else to change nothing.') === self::CONFIRM;
	}

	/** A few items at a time so none scrolls off the console. False when the operator cancelled. */
	private function show(string $title, array $items): bool {
		$pages = array_chunk($items, self::PAGE);
		foreach ($pages as $number => $page) {
			if (($this->ask)($title . ' (page ' . ($number + 1) . ' of ' . count($pages) . "):\n\n- " . implode("\n- ", $page)
				. "\n\nPress Enter to continue, or cancel.") === null) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Reads a saved configuration from a key without applying it, for an installation that starts from saved settings.
	 *
	 * @return array{xml: ?string, message: string, original?: ?string} the configuration (not yet applied) or why there is none
	 */
	public function load(): array {
		$volume = $this->volume();
		if (is_string($volume)) {
			return ['xml' => null, 'message' => $volume];
		}
		try {
			$loaded = $this->read($volume);
		} catch (InvalidArgumentException | RuntimeException $error) {
			return ['xml' => null, 'message' => 'The USB key operation failed: ' . $error->getMessage()];
		}
		if (is_string($loaded)) {
			return ['xml' => null, 'message' => $loaded];
		}
		if (!$this->acceptUnsupported($loaded['report'])) {
			return ['xml' => null, 'message' => 'Nothing was changed.'];
		}
		return ['xml' => $loaded['xml'], 'original' => $loaded['original'] ?? null, 'message' => 'Settings found: '
			. implode(', ', array_map('strval', $loaded['report']['imported'])) . self::unsupportedSummary($loaded['report'])
			. "\nSource: " . $loaded['report']['source']];
	}

	private static function unsupportedSummary(array $report): string {
		$count = count($report['unsupported'] ?? []);
		return $count === 0 ? '' : "\nLeft out: $count setting(s), as confirmed.";
	}

	/** @return array<string, mixed>|string the usable key, or a message for the operator */
	private function volume(): array|string {
		$volumes = $this->key->scan();
		if ($volumes === []) {
			return 'No USB key found. Insert one and choose this again.';
		}
		$ready = array_values(array_filter($volumes, static fn(array $v): bool => $v['state'] === 'ready'));
		if ($ready === []) {
			return 'USB key ' . $volumes[0]['disk'] . ': ' . $volumes[0]['reason'];
		}
		if (count($ready) === 1) {
			return $ready[0];
		}
		$options = [];
		foreach ($ready as $candidate) {
			$options[$candidate['disk']] = self::label($candidate);
		}
		$picked = ($this->choose)('More than one USB key is inserted. Which one?', $options);
		return $picked === null ? 'Cancelled.' : $ready[array_search($picked, array_column($ready, 'disk'), true)];
	}

	private function export(array $volume): string {
		$passphrase =
			($this->askHidden)(
			"Choose a passphrase to protect the file (at least 8 characters).\nThe file holds password hashes and keys. The passphrase cannot be recovered.");
		if ($passphrase === null) {
			return 'Cancelled.';
		}
		if (($this->askHidden)('Type the passphrase again.') !== $passphrase) {
			return 'The passphrases differ. Nothing was written.';
		}
		$path = $this->settings->export($volume, $passphrase);
		return "The settings were saved to the USB key as $path.\nThe key was unmounted: you can remove it now.";
	}

	/** @return array{xml: string, report: array<string, mixed>}|string the loaded configuration, or a message when nothing was chosen */
	private function read(array $volume): array|string {
		$files = $this->settings->files($volume);
		if ($files === []) {
			return "No settings files found on the key. FreeSense looks for .fsc and .xml files in the FreeSense folder and at the top level.";
		}
		$options = [];
		foreach ($files as $file) {
			$options[$file['path']] = sprintf('%-34.34s %s %s%s', $file['name'], $file['encrypted'] ? 'encrypted' : 'plain    ',
				substr($file['created'], 0, 10), $file['host'] === '' ? '' : '  ' . $file['host']);
		}
		$path = ($this->choose)('Which settings file?', $options);
		if ($path === null) {
			return 'Cancelled.';
		}
		$encrypted = $files[array_search($path, array_column($files, 'path'), true)]['encrypted'];
		$passphrase = null;
		if ($encrypted) {
			$passphrase = ($this->askHidden)('Passphrase of the settings file.');
			if ($passphrase === null) {
				return 'Cancelled.';
			}
		}
		return $this->settings->load($volume, $path, $passphrase);
	}

	private function import(array $volume): string {
		$loaded = $this->read($volume);
		if (is_string($loaded)) {
			return $loaded;
		}
		$report = $loaded['report'];
		$summary = 'Source: ' . $report['source'] . "\nSettings found: " . implode(', ', array_map('strval', $report['imported']));
		if (!$this->acceptUnsupported($report)) {
			return 'Nothing was changed.';
		}
		$summary .= self::unsupportedSummary($report);
		$answer = ($this->ask)($summary . "\n\nThis replaces all settings of this appliance. The current settings stay in the backup list.\nType IMPORT to continue.");
		if ($answer !== 'IMPORT') {
			return 'Nothing was changed.';
		}
		try {
			$warnings = $this->settings->apply($loaded);
		} catch (AccountsNotApplied $failure) {
			return $failure->getMessage();
		}
		return "The settings were imported. Users and passwords changed now; the other settings apply at the next startup.\nThe previous settings are in the backup list (Restore configuration)."
			. implode('', array_map(static fn(string $warning): string => "\nWARNING: " . $warning, $warnings));
	}
}
