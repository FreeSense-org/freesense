<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use InvalidArgumentException;

/* Validate a single multipart field against the operation's byte, filename and batch limits. */
final readonly class UploadField {
	public bool $multiple;
	public int $maxFiles;
	public int $maxBytes;
	public int $totalBytes;
	private int $minFiles;
	public int $nameBytes;

	public function __construct(private array $descriptor) {
		foreach (['required', 'multiple', 'uniqueNames', 'allowEmpty'] as $flag) {
			if (array_key_exists($flag, $descriptor) && !is_bool($descriptor[$flag])) {
				throw new InvalidArgumentException("Expected a Boolean for $flag.");
			}
		}
		if (array_key_exists('format', $descriptor) && $descriptor['format'] !== 'filename') {
			throw new InvalidArgumentException('Unknown upload filename format.');
		}
		$this->multiple = $descriptor['multiple'] ?? false;
		$this->maxFiles = $descriptor['maxFiles'] ?? 1;
		$this->minFiles = $descriptor['minFiles'] ?? (($descriptor['required'] ?? false) ? 1 : 0);
		$this->maxBytes = $descriptor['maxBytes'];
		$this->totalBytes = $descriptor['maxTotalBytes'] ?? $this->maxBytes;
		$this->nameBytes = $descriptor['maxNameBytes'] ?? 255;
		if ($this->maxFiles < 1 || $this->maxFiles > 128 || $this->minFiles < 0 || $this->minFiles > $this->maxFiles
			|| (($descriptor['required'] ?? false) && $this->minFiles === 0)
			|| (!$this->multiple && $this->maxFiles !== 1) || $this->maxBytes < 1 || $this->totalBytes < 1
			|| $this->totalBytes > (PHP_INT_MAX >> 10) || $this->maxBytes > $this->totalBytes
			|| $this->nameBytes < 1 || $this->nameBytes > 255) {
			throw new InvalidArgumentException('Invalid upload descriptor limits.');
		}
	}

	/** PHP returns one array per upload attribute for field[]. Preserve indices and refuse ambiguous shapes. */
	public function receive(array $native): UploadedFile|array {
		if (!$this->multiple) {
			return $this->one($native);
		}
		$names = $native['name'] ?? null;
		if (!is_array($names) || !array_is_list($names) || count($names) < $this->minFiles || count($names) > $this->maxFiles) {
			throw new InvalidArgumentException("Choose between $this->minFiles and $this->maxFiles files.");
		}
		foreach (['full_path', 'tmp_name', 'size', 'error'] as $key) {
			if (!is_array($native[$key] ?? null) || array_keys($native[$key]) !== array_keys($names)) {
				throw new InvalidArgumentException('The upload list contains an incomplete file.');
			}
		}
		$total = 0;
		$seen = [];
		$files = [];
		foreach ($names as $i => $name) {
			try {
				$file = $this->one(['name' => $name, 'full_path' => $native['full_path'][$i], 'error' => $native['error'][$i],
					'size' => $native['size'][$i], 'tmp_name' => $native['tmp_name'][$i]]);
				if (($this->descriptor['uniqueNames'] ?? true) && isset($seen[$file->filename])) {
					throw new InvalidArgumentException('The filename is repeated.');
				}
				if ($file->size > $this->totalBytes - $total) {
					throw new InvalidArgumentException('The selected files exceed the combined size limit.');
				}
			} catch (InvalidArgumentException $failure) {
				throw new InvalidArgumentException('File ' . ($i + 1) . '. ' . $failure->getMessage());
			}
			$total += $file->size;
			$seen[$file->filename] = true;
			$files[] = $file;
		}
		return $files;
	}

	private function one(array $native): UploadedFile {
		$name = $native['name'] ?? null;
		if (!is_string($name) || $name === '' || strlen($name) > $this->nameBytes || !preg_match('//u', $name)
			|| preg_match('~[\\\\/\x00-\x1F\x7F]~', $name) || $name === '.' || $name === '..'
			|| (isset($native['full_path']) && $native['full_path'] !== $name)) {
			throw new InvalidArgumentException("Choose a filename of at most $this->nameBytes UTF-8 bytes without a directory path.");
		}
		$file = UploadedFile::fromPhp($native, $this->maxBytes, ($this->descriptor['format'] ?? null) === 'filename');
		if ($file->size === 0 && !($this->descriptor['allowEmpty'] ?? true)) {
			throw new InvalidArgumentException('Choose a nonempty file.');
		}
		return $file;
	}
}
