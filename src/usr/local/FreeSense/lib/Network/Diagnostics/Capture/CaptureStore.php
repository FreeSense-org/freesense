<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Diagnostics\Capture;

use Closure;
use FreeSense\System\AtomicTextFile;
use FreeSense\System\PrivateServiceState;
use JsonException;
use RuntimeException;

/**
 * The private directory (root, 0700) of the one stored packet capture: the request for the worker, its status, the capture
 * file, the tail of a running capture, the stop request and the worker lock. A capture holds other people's traffic, so
 * nothing here is readable by another account and Clear removes all of it.
 */
final readonly class CaptureStore {
	public const string DIRECTORY = '/var/db/freesense-capture';
	public const string CAPTURE = 'capture.pcap';
	public const string TAIL = 'tail.pcap';

	public function __construct(public string $directory = self::DIRECTORY, private AtomicTextFile $files = new AtomicTextFile(),
		private bool $requirePrivate = true) {}

	public function prepare(): void {
		if (!is_dir($this->directory) && !@mkdir($this->directory, 0700, true) && !is_dir($this->directory)) {
			throw new RuntimeException('Could not create the packet capture directory.');
		}
		if ($this->requirePrivate) PrivateServiceState::requireDirectory($this->directory);
	}

	public function path(string $name): string {
		return $this->directory . '/' . $name;
	}

	/** Whether a worker holds the lock, which it does for exactly as long as it captures. */
	public function running(): bool {
		if (!is_dir($this->directory)) return false;
		$lock = @fopen($this->path('worker.lock'), 'c');
		if ($lock === false) return false;
		$free = flock($lock, LOCK_SH | LOCK_NB);
		if ($free) flock($lock, LOCK_UN);
		fclose($lock);
		return !$free;
	}

	/** Run while holding the worker lock, or return null when another worker holds it. */
	public function asWorker(Closure $operation): mixed {
		$this->prepare();
		$lock = fopen($this->path('worker.lock'), 'c');
		if ($lock === false) throw new RuntimeException('Could not open the packet capture lock.');
		try {
			if (!flock($lock, LOCK_EX | LOCK_NB)) return null;
			return $operation();
		} finally {
			fclose($lock);
		}
	}

	/** Serialize start and clear. */
	public function exclusive(Closure $operation): mixed {
		$this->prepare();
		$lock = fopen($this->path('control.lock'), 'c');
		if ($lock === false || !flock($lock, LOCK_EX)) throw new RuntimeException('Could not lock the packet capture.');
		try {
			return $operation();
		} finally {
			fclose($lock);
		}
	}

	public function read(string $name): ?array {
		$text = $this->files->read($this->path($name), 65536);
		if ($text === null) return null;
		try {
			$value = json_decode($text, true, 8, JSON_THROW_ON_ERROR);
		} catch (JsonException) {
			return null;
		}
		return is_array($value) ? $value : null;
	}

	public function write(string $name, array $value): void {
		$this->files->write($this->path($name), json_encode($value, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE) . "\n", 0600);
	}

	public function writeBytes(string $name, string $bytes): void {
		$this->files->write($this->path($name), $bytes, 0600);
	}

	public function requestStop(): void {
		$this->writeBytes('stop', "stop\n");
	}

	public function stopRequested(): bool {
		clearstatcache(true, $this->path('stop'));
		return is_file($this->path('stop'));
	}

	public function remove(string ...$names): void {
		foreach ($names as $name) {
			clearstatcache(true, $this->path($name));
			if (is_file($this->path($name))) unlink($this->path($name));
		}
	}
}
