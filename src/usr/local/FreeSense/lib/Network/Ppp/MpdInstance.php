<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Ppp;

use Closure;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\ProcessFacts;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\ProcessLookup;
use InvalidArgumentException;
use RuntimeException;

/**
 * One mpd5 process: its private root-owned configuration directory and its locked PID file. mpd5 forks itself (`-b`), so
 * ownership is the locked PID file plus the exact executable and argument vector, the same rule as SupervisedDaemon.
 * Shared by the PPP client links, the PPPoE servers and the L2TP server.
 */
final readonly class MpdInstance {
	public const string BINARY = '/usr/local/sbin/mpd5';

	/**
	 * @param string $directory private directory holding mpd.conf (and mpd.secret for servers)
	 * @param string $ident syslog identity (`ppp`, `poes`, `l2tps`, as pinned, so the log views and remote syslog filters match)
	 */
	public function __construct(public string $directory, public string $pidfile, public string $label, public string $ident,
		private ProcessFacts $facts = new SystemInfo(), private Closure $command = CommandOutput::read(...)) {
		foreach ([$directory, $pidfile] as $path) {
			if (!preg_match('~\A/var/(?:etc|run)/[a-z0-9_.-]{1,64}(?:/[a-z0-9_.-]{1,64})?\z~', $path)) {
				throw new InvalidArgumentException('Invalid mpd5 instance path.');
			}
		}
		if (!preg_match('/\A[a-z0-9_]{1,32}\z/', $label) || !in_array($ident, ['ppp', 'poes', 'l2tps'], true)) {
			throw new InvalidArgumentException('Invalid mpd5 instance label.');
		}
	}

	/** @return list<string> */
	public function arguments(): array {
		return [self::BINARY, '-b', '-d', $this->directory, '-f', 'mpd.conf', '-p', $this->pidfile, '-s', $this->ident, $this->label];
	}

	public function pid(): ?int {
		$process = (new ProcessLookup($this->facts))->locked($this->pidfile, ['comm' => 'mpd5']);
		if ($process === null) {
			return null;
		}
		if (($process['args'] ?? null) !== $this->arguments()) {
			throw new RuntimeException('A different mpd5 process holds the PPP PID file.');
		}
		return $process['pid'];
	}

	/** Replace the files atomically (root, 0600), then start or restart mpd5 when they changed or it is not running. */
	public function apply(array $files): bool {
		$this->prepareDirectory();
		$changed = false;
		foreach ($files as $name => $text) {
			if (!preg_match('/\Ampd\.(?:conf|secret)\z/', $name) || !is_string($text)) {
				throw new InvalidArgumentException('Unexpected mpd5 file.');
			}
			$changed = $this->write($this->directory . '/' . $name, $text) || $changed;
		}
		$running = $this->pid() !== null;
		if ($running && !$changed) {
			return false;
		}
		$this->stop();
		$this->start();
		return true;
	}

	public function start(): void {
		if (!is_executable(self::BINARY)) {
			throw new RuntimeException('mpd5 is not installed.');
		}
		if (($this->command)($this->arguments(), 4096)->exitCode !== 0) {
			throw new RuntimeException('mpd5 refused the PPP configuration.');
		}
		for ($i = 0; $i < 60; $i++) {
			usleep(50000);
			try {
				if ($this->pid() !== null) {
					return;
				}
			} catch (RuntimeException) {
				// The PID file is written before the forked child has its final argument vector.
			}
		}
		throw new RuntimeException('mpd5 did not start.');
	}

	public function stop(): void {
		if ($this->pid() === null) {
			return;
		}
		($this->command)(['/bin/pkill', '-TERM', '-L', '-F', $this->pidfile, '-x', 'mpd5'], 128);
		// mpd5 closes its links (sending PADT/LCP terminate) before it exits.
		for ($i = 0; $i < 160; $i++) {
			usleep(50000);
			try {
				if ($this->pid() === null) {
					return;
				}
			} catch (RuntimeException) {
				// Exiting.
			}
		}
		throw new RuntimeException('mpd5 did not stop.');
	}

	/** Stop and remove the private files (the pinned "rmdir_recursive" when a server is switched off). */
	public function remove(): void {
		$this->stop();
		foreach (['mpd.conf', 'mpd.secret'] as $name) {
			if (is_file($this->directory . '/' . $name)) {
				unlink($this->directory . '/' . $name);
			}
		}
	}

	private function prepareDirectory(): void {
		$parent = dirname($this->directory);
		foreach ([$parent, $this->directory] as $path) {
			// /var/etc itself may not exist yet on a fresh boot (memory-backed /var).
			if (!is_dir($path) && !mkdir($path, 0700, true) && !is_dir($path)) {
				throw new RuntimeException('Cannot create the mpd5 configuration directory.');
			}
		}
		clearstatcache(true, $this->directory);
		$stat = lstat($this->directory);
		if ($stat === false || ($stat['mode'] & 0170000) !== 0040000 || (PHP_OS === 'FreeBSD' && $stat['uid'] !== 0)) {
			throw new RuntimeException('Unexpected mpd5 configuration directory.');
		}
		chmod($this->directory, 0700);
	}

	private function write(string $path, string $text): bool {
		clearstatcache(true, $path);
		if (is_link($path)) {
			throw new RuntimeException('Unexpected mpd5 configuration link.');
		}
		if (is_file($path) && hash_file('sha256', $path) === hash('sha256', $text)) {
			return false;
		}
		$temp = tempnam($this->directory, '.mpd.');
		if ($temp === false) {
			throw new RuntimeException('Cannot stage the mpd5 configuration.');
		}
		try {
			if (!chmod($temp, 0600) || file_put_contents($temp, $text) !== strlen($text) || !rename($temp, $path)) {
				throw new RuntimeException('Cannot install the mpd5 configuration.');
			}
		} finally {
			if (is_file($temp)) {
				unlink($temp);
			}
		}
		return true;
	}
}
