<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Nic;

use FreeSense\Config\PrivateFile;
use RuntimeException;

/**
 * The FreeSense-owned loader drop-in for boot tunables (queues, descriptors, ALTQ). The whole file is
 * regenerated on every change and replaced atomically; /boot/loader.conf itself is never touched.
 */
final readonly class NicBootFile {
	public const string DEFAULT_PATH = '/boot/loader.conf.d/freesense-nic.conf';
	private const int LIMIT = 65536;

	public function __construct(private string $path = self::DEFAULT_PATH) {
		if (!str_starts_with($path, '/') || basename($path) === '') {
			throw new RuntimeException('An absolute boot tunable file path is required.');
		}
	}

	/**
	 * @param array<string,array<string,string>> $tuning device => saved tuning (setting => value)
	 * @return list<string> loader.conf lines, empty when nothing is configured
	 */
	public static function lines(array $tuning, bool $hnAltq): array {
		$lines = [];
		ksort($tuning, SORT_NATURAL);
		foreach ($tuning as $device => $values) {
			$split = NicTuningDetector::split((string)$device);
			if ($split === null) {
				continue;
			}
			$base = "dev.{$split['driver']}.{$split['unit']}.iflib";
			foreach (['queues' => ['override_nrxqs', 'override_ntxqs'], 'rxds' => ['override_nrxds'], 'txds' => ['override_ntxds']] as $setting => $nodes) {
				$value = $values[$setting] ?? '';
				if (preg_match('/^[0-9]{1,5}$/D', (string)$value)) {
					foreach ($nodes as $node) {
						$lines[] = "{$base}.{$node}=\"{$value}\"";
					}
				}
			}
		}
		if ($hnAltq) {
			array_push($lines, 'hw.hn.vf_transparent="0"', 'hw.hn.use_if_start="1"', 'hw.vtnet.altq_disable="0"');
		}
		return $lines;
	}

	public static function render(array $lines): string {
		return $lines === [] ? '' : "# Managed by FreeSense (Interfaces > NIC Settings). Changes are overwritten.\n" . implode("\n", $lines) . "\n";
	}

	public function path(): string {
		return $this->path;
	}

	/** The current contents, or null when there is no file. */
	public function read(): ?string {
		clearstatcache(true, $this->path);
		if (!is_file($this->path)) {
			return null;
		}
		$bytes = file_get_contents($this->path, length: self::LIMIT + 1);
		if ($bytes === false || strlen($bytes) > self::LIMIT) {
			throw new RuntimeException('Cannot read the boot tunable file.');
		}
		return $bytes;
	}

	/** Atomically replaces the file, or removes it when $contents is empty. No-op when unchanged. */
	public function write(string $contents): void {
		if ($this->read() === ($contents === '' ? null : $contents)) {
			return;
		}
		if ($contents === '') {
			if (!unlink($this->path)) {
				throw new RuntimeException('Cannot remove the boot tunable file.');
			}
			return;
		}
		if (!is_dir(dirname($this->path)) && !mkdir(dirname($this->path), 0755, true) && !is_dir(dirname($this->path))) {
			throw new RuntimeException('Cannot create the boot tunable directory.');
		}
		PrivateFile::replace($this->path, $contents);
	}

	/** Puts back what read() returned before a change. */
	public function restore(?string $previous): void {
		$this->write($previous ?? '');
	}
}
