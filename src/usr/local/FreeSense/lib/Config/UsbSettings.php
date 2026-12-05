<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Config;

use FreeSense\Auth\Accounts\ConfigurationReplacement;
use FreeSense\Config\Backup\BackupFile;
use FreeSense\Config\Import\ImportedConfiguration;

use Closure;
use InvalidArgumentException;
use Throwable;

/* Export the configuration to a USB key, and import one back, through the same validation and history as every other restore. */
final class UsbSettings {
	/** @param Closure(): int $now Unix time, injected so file names are testable */
	public function __construct(private readonly UsbKey $key, private readonly ?ConfigurationStore $store, private readonly string $host, private readonly Closure $now,
		private readonly ?ConfigurationReplacement $replacement = null) {}

	/**
	 * Writes the current configuration, encrypted, to the key.
	 *
	 * @param array{device: string, filesystem: string} $volume an entry from UsbKey::scan() whose state is ready
	 * @return string the path written, inside the FreeSense folder of the key
	 */
	public function export(array $volume, string $passphrase): string {
		$store = $this->store ?? throw new InvalidArgumentException('There is no configuration to export here.');
		$time = ($this->now)();
		$host = preg_replace('/[^A-Za-z0-9-]/', '', explode('.', $this->host)[0]) ?: 'freesense';
		$name = sprintf('freesense-%s-%s.fsc', substr($host, 0, 40), gmdate('Ymd-His', $time));
		$bundle = SettingsBundle::seal($store->read(), $passphrase, $this->host, gmdate('c', $time), ConfigurationDocument::FORMAT);
		$directory = $this->key->mount($volume['device'], $volume['filesystem'], true);
		try {
			return $this->key->write($directory, $name, $bundle);
		} finally {
			$this->key->unmount($directory);
		}
	}

	/**
	 * Settings files on the key with what can be seen without a passphrase.
	 *
	 * @param array{device: string, filesystem: string} $volume
	 * @return list<array{path: string, name: string, size: int, modified: int, encrypted: bool, host: string, created: string}>
	 */
	public function files(array $volume): array {
		$directory = $this->key->mount($volume['device'], $volume['filesystem'], false);
		try {
			$rows = [];
			foreach ($this->key->files($directory) as $file) {
				$head = ['encrypted' => false, 'host' => '', 'created' => gmdate('c', $file['modified'])];
				try {
					$content = $this->key->read($directory, $file['path']);
					if (SettingsBundle::isBundle($content)) {
						$info = SettingsBundle::describe($content);
						$head = ['encrypted' => true, 'host' => $info['host'], 'created' => $info['created']];
					} elseif (BackupFile::isEncrypted($content)) {
						// A 1.2 encrypted download carries no readable header: the file date stands in for it.
						$head['encrypted'] = true;
					}
				} catch (Throwable) {
					continue;
				}
				$rows[] = $file + $head;
			}
			return $rows;
		} finally {
			$this->key->unmount($directory);
		}
	}

	/**
	 * Reads one file from the key and turns it into a 2.0 configuration without saving it.
	 *
	 * @param array{device: string, filesystem: string} $volume
	 * @return array{xml: string, report: array<string, mixed>, original: ?string} the report names what was imported and what was left out
	 */
	public function load(array $volume, string $path, ?string $passphrase): array {
		$directory = $this->key->mount($volume['device'], $volume['filesystem'], false);
		try {
			$content = $this->key->read($directory, $path);
		} finally {
			$this->key->unmount($directory);
		}
		if (BackupFile::isEncrypted($content)) {
			if ($passphrase === null || $passphrase === '') {
				throw new InvalidArgumentException('This file is encrypted. Enter its passphrase.');
			}
			// A 2.0 settings file or a 1.2 encrypted download (openssl AES-256-CBC): the importer then converts it.
			$content = BackupFile::open($content, $passphrase);
		}
		return self::convert($content);
	}

	/**
	 * Saves a loaded configuration. The replaced configuration stays in the history, so the change can be reverted. For a
	 * converted 1.2 file the original and the report are kept and the firewall is rebuilt from the new rules at startup.
	 *
	 * The system accounts follow the loaded configuration in the same step.
	 *
	 * @param array{xml: string, report: array<string, mixed>, original?: ?string} $loaded
	 * @return list<string> warnings
	 */
	public function apply(array $loaded): array {
		$store = $this->store ?? throw new InvalidArgumentException('There is no configuration to replace here.');
		return ($this->replacement ?? ConfigurationReplacement::standard($store))->replace(
			static fn(): string => $loaded['xml'],
			static function () use ($store, $loaded): void {
				if (($loaded['original'] ?? null) !== null) {
					ImportedConfiguration::keep($store->directory, $loaded['original'], $loaded['report']);
					ImportedConfiguration::requestRebuild($store->directory);
				}
			});
	}

	/**
	 * A native 2.0 configuration is used as it is; a Development 1.2 configuration goes through the importer. The caller must ask
	 * the operator before using a result whose report lists unsupported settings. `original` is the converted 1.2 file.
	 *
	 * @return array{xml: string, report: array<string, mixed>}
	 */
	public static function convert(string $xml): array {
		try {
			ConfigurationDocument::parse($xml);
			return ['xml' => $xml, 'report' => ['source' => 'FreeSense 2.0', 'imported' => ['all sections'], 'replaced' => [], 'unsupported' => [], 'notes' => []], 'original' => null];
		} catch (InvalidArgumentException) {
			// Not a native 2.0 configuration: a Development 1.2 file is converted by the importer, which refuses anything else.
		}
		$lineage = ConfigLineage::detect($xml);
		if (!$lineage['usable']) {
			throw new InvalidArgumentException($lineage['note']);
		}
		$imported = ConfigurationImporter12::analyse($xml);
		ConfigurationImporter12::requireManagement($imported['xml']);
		return ['xml' => $imported['xml'], 'original' => $xml, 'report' => ['source' =>
			trim($lineage['product'] . ($lineage['product'] === ConfigLineage::FREESENSE ? ' 1.2 ' : ' ') . $imported['report']['version'])]
			+ $imported['report']];
	}
}
