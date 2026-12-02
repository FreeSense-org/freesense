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
use FreeSense\Tui\TextWidth;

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
		private readonly Closure $choose, private readonly ConsoleText $text = new ConsoleText()) {}

	public static function label(array $volume, ConsoleText $text = new ConsoleText()): string {
		$size = $volume['bytes'] >= 1 << 30 ? round($volume['bytes'] / (1 << 30), 1) . ' GiB' : round($volume['bytes'] / (1 << 20)) . ' MiB';
		return sprintf('%s  %s  %s', $volume['disk'], $volume['model'] === '' ? $text->t('USB key') : $volume['model'],
			$volume['state'] === 'ready' ? (UsbKey::SUPPORTED[$volume['filesystem']] ?? '') . ', ' . $size : $size);
	}

	public function run(): string {
		$volume = $this->volume();
		if (is_string($volume)) {
			return $volume;
		}
		$action = ($this->choose)($this->text->t('USB key') . ' ' . self::label($volume, $this->text),
			['export' => $this->text->t('Export these settings to the key'), 'import' => $this->text->t('Import settings from the key')]);
		try {
			return match ($action) {
				'export' => $this->export($volume),
				'import' => $this->import($volume),
				default => $this->text->t('Cancelled.'),
			};
		} catch (InvalidArgumentException | RuntimeException $error) {
			// Messages from these classes are written for the operator and never carry the passphrase or file contents.
			return $this->text->t('The USB key operation failed: {reason}', ['reason' => $this->text->message($error->getMessage())]);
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
			$this->show($this->text->t('These cannot be left out, the appliance would allow more than before. Change them in 1.2 first'), $required);
			return false;
		}
		$warnings = array_values(array_map('strval', $report['warnings'] ?? []));
		if ($warnings !== [] && !$this->show($this->text->t('After the import'), $warnings)) {
			return false;
		}
		$items = array_values(array_map('strval', $report['unsupported'] ?? []));
		if ($items === []) {
			return true;
		}
		if (!$this->show($this->text->plural('FreeSense 2.0 cannot apply {count} settings of this file', count($items), [], 'FreeSense 2.0 cannot apply {count} setting of this file'), $items)) {
			return false;
		}
		return ($this->ask)($this->text->t('Without these settings the appliance behaves differently than before.') . "\n" . $this->text->t('The original file is kept.') . "\n"
			. $this->text->t('Type {word} to use the file without them, anything else to change nothing.', ['word' => self::CONFIRM])) === self::CONFIRM;
	}

	/** A few items at a time so none scrolls off the console. False when the operator cancelled. */
	private function show(string $title, array $items): bool {
		$pages = array_chunk(array_map($this->text->message(...), $items), self::PAGE);
		foreach ($pages as $number => $page) {
			if (($this->ask)($title . ' (' . $this->text->t('page {page} of {pages}', ['page' => $number + 1, 'pages' => count($pages)]) . "):\n\n- " . implode("\n- ", $page)
				. "\n\n" . $this->text->t('Press Enter to continue, or cancel.')) === null) {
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
			return ['xml' => null, 'message' => $this->text->t('The USB key operation failed: {reason}', ['reason' => $this->text->message($error->getMessage())])];
		}
		if (is_string($loaded)) {
			return ['xml' => null, 'message' => $loaded];
		}
		if (!$this->acceptUnsupported($loaded['report'])) {
			return ['xml' => null, 'message' => $this->text->t('Nothing was changed.')];
		}
		return ['xml' => $loaded['xml'], 'original' => $loaded['original'] ?? null, 'message' => $this->text->t('Settings found: {list}', ['list' => implode(', ', array_map('strval', $loaded['report']['imported']))])
			. $this->unsupportedSummary($loaded['report'])
			. "\n" . $this->text->t('Source: {source}', ['source' => $loaded['report']['source']])];
	}

	private function unsupportedSummary(array $report): string {
		$count = count($report['unsupported'] ?? []);
		return $count === 0 ? '' : "\n" . $this->text->plural('Left out: {count} settings, as confirmed.', $count, [], 'Left out: {count} setting, as confirmed.');
	}

	/** @return array<string, mixed>|string the usable key, or a message for the operator */
	private function volume(): array|string {
		$volumes = $this->key->scan();
		if ($volumes === []) {
			return $this->text->t('No USB key found. Insert one and choose this again.');
		}
		$ready = array_values(array_filter($volumes, static fn(array $v): bool => $v['state'] === 'ready'));
		if ($ready === []) {
			return $this->text->t('USB key') . ' ' . $volumes[0]['disk'] . ': ' . $this->text->message($volumes[0]['reason']);
		}
		if (count($ready) === 1) {
			return $ready[0];
		}
		$options = [];
		foreach ($ready as $candidate) {
			$options[$candidate['disk']] = self::label($candidate, $this->text);
		}
		$picked = ($this->choose)($this->text->t('More than one USB key is inserted. Which one?'), $options);
		return $picked === null ? $this->text->t('Cancelled.') : $ready[array_search($picked, array_column($ready, 'disk'), true)];
	}

	private function export(array $volume): string {
			$passphrase = ($this->askHidden)($this->text->t('Choose a passphrase to protect the file (at least 8 characters).') . "\n"
				. $this->text->t('The file holds password hashes and keys. The passphrase cannot be recovered.'));
		if ($passphrase === null) {
			return $this->text->t('Cancelled.');
		}
		if (($this->askHidden)($this->text->t('Type the passphrase again.')) !== $passphrase) {
			return $this->text->t('The passphrases differ. Nothing was written.');
		}
		$path = $this->settings->export($volume, $passphrase);
		return $this->text->t('The settings were saved to the USB key as {path}.', ['path' => $path]) . "\n" . $this->text->t('The key was unmounted: you can remove it now.');
	}

	/** @return array{xml: string, report: array<string, mixed>}|string the loaded configuration, or a message when nothing was chosen */
	private function read(array $volume): array|string {
		$files = $this->settings->files($volume);
		if ($files === []) {
			return $this->text->t('No settings files found on the key. FreeSense looks for .fsc and .xml files in the FreeSense folder and at the top level.');
		}
		$options = [];
		$encrypted = $this->text->t('encrypted');
		$plain = $this->text->t('plain');
		$kind = max(TextWidth::width($encrypted), TextWidth::width($plain));
		foreach ($files as $file) {
			$options[$file['path']] = TextWidth::pad(TextWidth::clip($file['name'], 34), 34) . ' ' . TextWidth::pad($file['encrypted'] ? $encrypted : $plain, $kind) . ' '
				. substr($file['created'], 0, 10) . ($file['host'] === '' ? '' : '  ' . $file['host']);
		}
		$path = ($this->choose)($this->text->t('Which settings file?'), $options);
		if ($path === null) {
			return $this->text->t('Cancelled.');
		}
		$encrypted = $files[array_search($path, array_column($files, 'path'), true)]['encrypted'];
		$passphrase = null;
		if ($encrypted) {
			$passphrase = ($this->askHidden)($this->text->t('Passphrase of the settings file.'));
			if ($passphrase === null) {
				return $this->text->t('Cancelled.');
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
		$summary = $this->text->t('Source: {source}', ['source' => $report['source']]) . "\n"
			. $this->text->t('Settings found: {list}', ['list' => implode(', ', array_map('strval', $report['imported']))]);
		if (!$this->acceptUnsupported($report)) {
			return $this->text->t('Nothing was changed.');
		}
		$summary .= $this->unsupportedSummary($report);
		$answer = ($this->ask)($summary . "\n\n" . $this->text->t('This replaces all settings of this appliance. The current settings stay in the backup list.') . "\n"
			. $this->text->t('Type {word} to continue.', ['word' => 'IMPORT']));
		if ($answer !== 'IMPORT') {
			return $this->text->t('Nothing was changed.');
		}
		try {
			$warnings = $this->settings->apply($loaded);
		} catch (AccountsNotApplied $failure) {
			return $this->text->message($failure->getMessage());
		}
		return $this->text->t('The settings were imported. Users and passwords changed now. The appliance applies NIC settings immediately and finishes configuration at the next startup.') . "\n"
			. $this->text->t('The previous settings are in the backup list (Restore configuration).')
			. implode('', array_map(fn(string $warning): string => "\n" . $this->text->t('WARNING: {text}', ['text' => $this->text->message($warning)]), $warnings));
	}
}
