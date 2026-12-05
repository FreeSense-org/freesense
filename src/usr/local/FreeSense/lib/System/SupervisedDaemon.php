<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use Closure;
use FreeSense\System\Native\ProcessFacts;
use FreeSense\System\Native\SystemInfo;
use RuntimeException;

/** Manage a foreground FreeBSD service through daemon(8)'s locked child PID file. */
final readonly class SupervisedDaemon {
	private string $pidfile;
	private ProcessLookup $lookup;

	public function __construct(PrivateServiceState $state, private string $binary, private array $arguments,
		private ?string $user = null, private ?string $processTitle = null, private ?string $selfDropUser = null, ProcessFacts $facts = new SystemInfo(),
		private array $alternateArguments = []) {
		$this->pidfile = $state->directory . '/child.pid';
		$this->lookup = new ProcessLookup($facts);
	}

	public function pid(bool $configuredOnly = false): ?int {
		clearstatcache(true, $this->pidfile);
		if (!file_exists($this->pidfile)) {
			return null;
		}
		$stat = lstat($this->pidfile);
		if (!$stat || ($stat['mode'] & 0170022) !== 0100000 || $stat['uid'] !== 0 || $stat['nlink'] !== 1) {
			throw new RuntimeException('The managed process needs a private regular PID record.');
		}
		$criteria = ['comm' => basename($this->binary)] + ($this->user === null ? [] : ['real_user' => $this->user]);
		$process = $this->lookup->holder($this->pidfile, 'A different process holds the service PID record.', $criteria);
		if ($process === null) {
			return null;
		}
		$pid = $process['pid'];
		if ($process['path'] !== $this->binary) {
			throw new RuntimeException('The process executable differs from the managed service.');
		}
		if ($this->selfDropUser !== null && $this->hasOwnedParent($pid)) {
			return $pid;
		}
		$actual = $process['args'];
		// An owner may name other argument vectors of the same service (a debug launch) so it can still stop that process.
		$alternates = array_map(fn(array $arguments): array => [$this->binary, ...$arguments], $this->alternateArguments);
		if ($actual === [$this->binary, ...$this->arguments] || ($this->processTitle !== null && $actual === [$this->processTitle])) {
			return $pid;
		}
		if (in_array($actual, $alternates, true)) {
			return $configuredOnly ? null : $pid;
		}
		throw new RuntimeException('The process executable or arguments differ from the managed service.');
	}

	/** Some daemons drop privileges and replace their complete argument vector after launching. */
	private function hasOwnedParent(int $pid): bool {
		$supervisor = $this->lookup->locked($this->pidfile . '.supervisor', ['real_user' => 'root', 'comm' => 'daemon']);
		if ($supervisor === null) {
			return false;
		}
		$child = $this->lookup->locked($this->pidfile, ['ppid' => $supervisor['pid'], 'user' => $this->selfDropUser, 'comm' => basename($this->binary)]);
		return $child !== null && $child['pid'] === $pid;
	}

	/** Call under the service lock. The owner verifies its native listeners before accepting startup. */
	public function start(Closure $ready, mixed $listenSocket = null, mixed $output = null, ?array $environment = null): void {
		if ($this->pid() !== null) {
			throw new RuntimeException('The managed service is already running.');
		}
		if (realpath($this->binary) !== $this->binary || !is_executable($this->binary)) {
			throw new RuntimeException('The native service executable is unavailable.');
		}
		$argv = ['/usr/sbin/daemon', '-p', $this->pidfile];
		if ($this->selfDropUser !== null) {
			array_push($argv, '-P', $this->pidfile . '.supervisor');
		}
		if ($this->user !== null) {
			array_push($argv, '-u', $this->user);
		}
		if ($listenSocket === null && $output === null) {
			$argv[] = '-f';
		} elseif ($output !== null) {
			// Pass binary stdout directly, bypassing daemon(8)'s line-oriented output pipe.
			array_push($argv, '-m', '0');
		}
		array_push($argv, $this->binary, ...$this->arguments);
		$argv = self::isolatedArguments($argv);
		if ($listenSocket === null && $output === null) {
			$code = CommandOutput::read($argv, 512, $environment)->exitCode;
		} else {
			$process = proc_open($argv, [0 => $listenSocket ?? ['file', '/dev/null', 'r'],
				1 => $output ?? ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']],
				$pipes, '/', $environment ?? ['PATH' => '/bin:/usr/bin:/usr/local/bin', 'LC_ALL' => 'C']);
			$code = $process === false ? 1 : proc_close($process);
		}
		if ($code === 0) {
			for ($i = 0; $i < 40; ++$i) {
				usleep(50000);
				try {
					$pid = $this->pid();
					if ($pid !== null && $ready($pid)) {
						return;
					}
				} catch (RuntimeException) {
					// The supervisor's child is observable before it has executed the service.
				}
			}
		}
		throw new RuntimeException('The native service did not become ready.');
	}

	/** Keep only the caller's explicitly mapped stdin/stdout/stderr across a native service launch. */
	public static function isolatedArguments(array $argv): array {
		if (!array_is_list($argv) || !is_string($argv[0] ?? null) || !str_starts_with($argv[0], '/')) {
			throw new \InvalidArgumentException('An absolute native service executable is required.');
		}
		foreach ($argv as $value) {
			if (!is_string($value) || str_contains($value, "\0")) {
				throw new \InvalidArgumentException('Invalid native service argument.');
			}
		}
		return ['/usr/local/libexec/freesense-daemon-exec', ...$argv];
	}

	public function stop(int $waitSeconds = 2): void {
		if ($waitSeconds < 1 || $waitSeconds > 30) throw new \InvalidArgumentException('Invalid service termination wait.');
		if ($this->pid() === null) {
			return;
		}
		$identity = $this->user === null ? [] : ['-U', $this->user];
		CommandOutput::read(['/bin/pkill', '-TERM', '-L', '-F', $this->pidfile, ...$identity, '-x', basename($this->binary)], 128);
		for ($i = 0; $i < 20 * $waitSeconds; ++$i) {
			usleep(50000);
			try {
				if ($this->pid() === null) {
					return;
				}
			} catch (RuntimeException) {
				// An exiting process is still listed but its image cannot be read; keep waiting for it to vanish.
			}
		}
		throw new RuntimeException('The managed process did not stop.');
	}
}
