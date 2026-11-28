<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Crash;

use DomainException;
use FreeSense\Validation\InvalidField;

/**
 * The local crash data of the appliance: the PHP error log and the files savecore leaves in the crash directory.
 * Only these two places are touched. A file is shown only when it is a regular file (never a link) with a plain
 * name directly inside the crash directory, so no input can name another path. Reading is bounded, deleting removes
 * the file itself (the PHP error log is emptied), and nothing is sent anywhere.
 */
final readonly class CrashReader {
	public const string CRASH_DIRECTORY = '/var/crash';
	public const string PHP_LOG = '/tmp/PHP_errors.log';
	public const string PHP_ID = '00000000000000000000000000000001';
	/** The largest file the page hands out (the pinned page's limit); larger dumps stay on the appliance. */
	public const int MAX_READ_BYTES = 450000;
	public const int MAX_FILES = 200;
	/** savecore bookkeeping, never crash data. */
	private const array BOOKKEEPING = ['minfree', 'bounds'];
	private const string NAME = '/\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z/D';

	public function __construct(private string $directory = self::CRASH_DIRECTORY, private string $phpLog = self::PHP_LOG) {}

	/** @return list<array{id:string,type:string,name:string,size:int,mtime:int,readable:bool}> */
	public function files(): array {
		$files = [];
		$php = $this->regular($this->phpLog);
		if ($php !== null && $php['size'] > 0) {
			$files[] = $this->row(self::PHP_ID, 'php', basename($this->phpLog), $php);
		}
		$names = $this->names();
		sort($names, SORT_STRING);
		foreach ($names as $name) {
			$info = $this->regular($this->directory . '/' . $name);
			if ($info !== null) {
				$files[] = $this->row(self::idOf($name), 'crash', $name, $info);
			}
		}
		return $files;
	}

	/** A value that changes whenever the listed files change; delete-all must name the listing it was shown. */
	public function revision(): string {
		return hash('sha256', json_encode($this->files(), JSON_THROW_ON_ERROR));
	}

	/**
	 * The bytes of one file for a download, or null when the id is unknown or the file is gone.
	 * @return array{name:string,size:int,mtime:int,content:string}|null
	 * @throws DomainException when the file is larger than the limit
	 */
	public function read(string $id): ?array {
		$target = $this->resolve($id);
		if ($target === null) {
			return null;
		}
		[$path, $name] = $target;
		$info = $this->regular($path);
		if ($info === null) {
			return null;
		}
		if ($info['size'] > self::MAX_READ_BYTES) {
			throw new DomainException('This file is too large to download here. Copy it from the appliance console instead.');
		}
		$handle = @fopen($path, 'rb');
		if ($handle === false) {
			return null;
		}
		try {
			$stat = fstat($handle);
			if ($stat === false || ($info['inode'] !== 0 && ($stat['ino'] !== $info['inode'] || $stat['dev'] !== $info['device']))) {
				return null;
			}
			$content = stream_get_contents($handle, self::MAX_READ_BYTES + 1);
		} finally {
			fclose($handle);
		}
		if ($content === false || strlen($content) > self::MAX_READ_BYTES) {
			throw new DomainException('This file is too large to download here. Copy it from the appliance console instead.');
		}
		return ['name' => $name, 'size' => strlen($content), 'mtime' => $info['mtime'], 'content' => $content];
	}

	/** Delete one file by id; the PHP error log is emptied. */
	public function deleteOne(string $id): void {
		$target = $this->resolve($id);
		if ($target === null) {
			throw new InvalidField('id', 'That file no longer exists. Refresh the list.');
		}
		$this->remove(...$target);
	}

	/** Delete everything listed, if the listing is still the one the caller saw. @return int the number of files removed or emptied */
	public function deleteAll(string $revision): int {
		if (!hash_equals($this->revision(), $revision)) {
			throw new DomainException('The crash data changed. Refresh before deleting.');
		}
		$count = 0;
		foreach ($this->files() as $file) {
			$target = $this->resolve($file['id']);
			if ($target !== null) {
				$this->remove(...$target);
				$count++;
			}
		}
		return $count;
	}

	public static function idOf(string $name): string {
		return substr(hash('sha256', $name), 0, 32);
	}

	private function remove(string $path, string $name): void {
		if ($this->regular($path) === null) {
			return;
		}
		if ($path === $this->phpLog) {
			// Emptied in place, like the pinned page, so the logger keeps its file.
			$handle = @fopen($path, 'cb');
			if ($handle !== false) {
				ftruncate($handle, 0);
				fclose($handle);
			}
			return;
		}
		@unlink($path);
	}

	/** @return array{string,string}|null path and display name of an id, or null */
	private function resolve(string $id): ?array {
		if ($id === self::PHP_ID) {
			return $this->regular($this->phpLog) === null ? null : [$this->phpLog, basename($this->phpLog)];
		}
		if (preg_match('/\A[a-f0-9]{32}\z/D', $id) !== 1) {
			return null;
		}
		foreach ($this->names() as $name) {
			if (self::idOf($name) === $id) {
				return $this->regular($this->directory . '/' . $name) === null ? null : [$this->directory . '/' . $name, $name];
			}
		}
		return null;
	}

	/** @return list<string> plain file names of the crash directory */
	private function names(): array {
		if (is_link($this->directory) || !is_dir($this->directory)) {
			return [];
		}
		$handle = @opendir($this->directory);
		if ($handle === false) {
			return [];
		}
		$names = [];
		while (($entry = readdir($handle)) !== false && count($names) < self::MAX_FILES) {
			if (preg_match(self::NAME, $entry) === 1 && !in_array($entry, self::BOOKKEEPING, true)) {
				$names[] = $entry;
			}
		}
		closedir($handle);
		return $names;
	}

	/** @return array{size:int,mtime:int,inode:int,device:int}|null null for a missing file, a link or anything but a regular file */
	private function regular(string $path): ?array {
		clearstatcache(true, $path);
		$stat = @lstat($path);
		if ($stat === false || ($stat['mode'] & 0170000) !== 0100000) {
			return null;
		}
		return ['size' => $stat['size'], 'mtime' => $stat['mtime'], 'inode' => $stat['ino'], 'device' => $stat['dev']];
	}

	/** @param array{size:int,mtime:int,inode:int,device:int} $info */
	private function row(string $id, string $type, string $name, array $info): array {
		return ['id' => $id, 'type' => $type, 'name' => $name, 'size' => $info['size'], 'mtime' => $info['mtime'],
			'readable' => $info['size'] <= self::MAX_READ_BYTES];
	}
}
