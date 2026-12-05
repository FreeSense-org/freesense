<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\FilterLog;

use DomainException;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\ProcessFacts;
use FreeSense\System\Native\SystemFacts;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\PrivateServiceState;
use FreeSense\System\SupervisedDaemon;
use RuntimeException;
use Throwable;

/** Own the local PFLOG tap and its two unprivileged consumers independently from rule activation. */
final readonly class FilterLogService {
	private const string LOG = '/var/log/filter.log';
	private PrivateServiceState $state;
	private SupervisedDaemon $decoder;
	private SupervisedDaemon $capture;

	public function __construct(private ProcessFacts $facts = new SystemInfo(), bool $ignoreIpOptions = false, string $directory = FilterLogHeartbeat::DIRECTORY) {
		$this->state = new PrivateServiceState($directory);
		$script = '/usr/local/libexec/freesense-filterlog-decode';
		$normal = [$script];
		$quiet = [$script, '--ignore-ip-options'];
		$this->decoder = new SupervisedDaemon(new PrivateServiceState($this->state->directory . '/decoder'),
			realpath(PHP_BINARY) ?: PHP_BINARY, $ignoreIpOptions ? $quiet : $normal, '_pflogd', facts: $facts,
			alternateArguments: [$ignoreIpOptions ? $normal : $quiet]);
		$this->capture = new SupervisedDaemon(new PrivateServiceState($this->state->directory . '/capture'),
			'/usr/sbin/tcpdump', ['-n', '-p', '-U', '--immediate-mode', '-s', '384', '-i', 'pflog0', '-Z', '_pflogd', '-w', '-'], facts: $facts);
	}

	/** Read-only UI call. Heartbeat and counters belong to this launch. */
	public static function observed(): array {
		return FilterLogHeartbeat::read();
	}

	/** A VNET can use its host's logging tap module but cannot load it. */
	public static function requireTap(SystemFacts $facts = new SystemInfo()): void {
		if (CommandOutput::read(['/sbin/kldstat', '-q', '-m', 'pflog'], 1024)->exitCode === 0) {
			return;
		}
		if ($facts->sysctlOrNull('security.jail.jailed') !== 0
			|| CommandOutput::read(['/sbin/kldload', '-n', 'pflog'], 1024)->exitCode !== 0) {
			throw new DomainException('The FreeBSD pflog kernel module is required for a logged rule.');
		}
	}

	public function start(): void {
		$this->state->exclusive(function (): void {
			if ($this->running(configuredOnly: true)) {
				return;
			}
			$this->halt();
			$heartbeat = self::openPrivate($this->state->directory . '/heartbeat');
			try {
				FilterLogHeartbeat::write($heartbeat, false, FilterLogHeartbeat::ZERO);
				self::requireTap();
				// FreeBSD 16 exposes pflog0 directly to BPF. Its capture header confirms readiness.
				$this->prepareStorage();
				$channel = self::channel($this->state);
				try {
					$this->decoder->start(static fn(): bool => true, $channel[0], $heartbeat);
					$pid = $this->decoder->pid();
					$this->capture->start(fn(): bool => $pid !== null
						&& FilterLogHeartbeat::read($this->state->directory, $pid)['state'] === 'running', null, $channel[1]);
				} finally {
					fclose($channel[0]);
					fclose($channel[1]);
				}
			} catch (Throwable $failure) {
				$this->halt();
				throw $failure;
			} finally {
				fclose($heartbeat);
			}
		});
	}

	/** Only the chosen stdin/stdout survive exec. A capture exit reaches an idle decoder as EOF. */
	public static function channel(PrivateServiceState $state): array {
		$path = $state->directory . '/capture.fifo';
		clearstatcache(true, $path);
		$stale = @lstat($path);
		if ($stale !== false && (($stale['mode'] & 0177777) !== 0010600 || $stale['uid'] !== 0
			|| $stale['nlink'] !== 1 || !unlink($path))) {
			throw new RuntimeException('Unexpected capture channel in the private service directory.');
		}
		if (CommandOutput::read(['/usr/bin/mkfifo', '-m', '600', $path], 512)->exitCode !== 0) {
			throw new RuntimeException('Could not create the private capture channel.');
		}
		try {
			// A temporary reader/writer allows opening both one-way endpoints without blocking.
			$opening = fopen($path, 'r+be');
			if ($opening === false) {
				throw new RuntimeException('Could not open the capture channel.');
			}
			$reader = fopen($path, 'rbe');
			$writer = fopen($path, 'wbe');
			if ($reader === false || $writer === false) {
				throw new RuntimeException('Could not open the capture channel endpoints.');
			}
			return [$reader, $writer];
		} finally {
			if (isset($opening) && is_resource($opening)) {
				fclose($opening);
			}
			unlink($path);
		}
	}

	public function stop(): void {
		$this->state->exclusive(function (): void {
			$this->halt();
			$file = $this->state->directory . '/heartbeat';
			if (is_file($file) && !unlink($file)) {
				throw new RuntimeException('Could not retire the collector heartbeat.');
			}
		});
	}

	private function halt(): void {
		try {
			$this->capture->stop();
		} finally {
			$this->decoder->stop();
		}
	}

	public function running(bool $configuredOnly = false): bool {
		$pid = $this->decoder->pid($configuredOnly);
		return $pid !== null && $this->capture->pid() !== null
			&& FilterLogHeartbeat::read($this->state->directory, $pid)['state'] === 'running';
	}

	private function prepareStorage(): void {
		fclose(self::openPrivate(self::LOG));
		if (CommandOutput::read(['/usr/sbin/service', 'syslogd', 'reload'], 2048)->exitCode !== 0) {
			throw new RuntimeException('The local system logger could not reopen its configuration.');
		}
		for ($i = 0; $i < 20; ++$i) {
			foreach ($this->facts->holders(self::LOG) as $holder) {
				if ($holder['comm'] === 'syslogd' && $holder['pid'] >= 1) {
					return;
				}
			}
			usleep(50000);
		}
		throw new RuntimeException('The local system logger has not opened the firewall log.');
	}

	private static function openPrivate(string $path): mixed {
		$parent = dirname($path);
		if (realpath($parent) !== $parent || fileowner($parent) !== 0 || (fileperms($parent) & 0022) !== 0) {
			throw new RuntimeException('Unsafe collector storage directory.');
		}
		clearstatcache(true, $path);
		$stat = @lstat($path);
		if ($stat !== false && !FilterLogHeartbeat::privateFile($stat)) {
			throw new RuntimeException('Collector storage requires a private root-owned regular file.');
		}
		$mask = umask(0077);
		try {
			$file = @fopen($path, $stat === false ? 'x+be' : 'r+be');
		} finally {
			umask($mask);
		}
		if ($file === false) {
			throw new RuntimeException('Could not open private collector storage.');
		}
		clearstatcache(true, $path);
		$current = @lstat($path);
		$open = fstat($file);
		if (!$open || !$current || !FilterLogHeartbeat::privateFile($open)
			|| $current['ino'] !== $open['ino'] || $current['dev'] !== $open['dev']) {
			fclose($file);
			throw new RuntimeException('Collector storage changed during opening.');
		}
		return $file;
	}
}
