<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ssh;

use Closure;
use FreeSense\System\ApplyStep;
use FreeSense\System\AtomicTextFile;
use FreeSense\System\CommandOutput;
use FreeSense\System\StepFailure;
use Throwable;

/**
 * Apply the secure shell settings without cutting the operator off. The new configuration is checked by `sshd -t` before
 * anything changes; a new port must be free; after the running daemon re-reads the file, the new port must answer with an
 * SSH banner. Any failure puts the previous files back and has the daemon read them again. Established sessions are never
 * touched. Commands are fixed executables with argument vectors; no diagnostic text reaches the caller.
 */
final readonly class SshdService {
	private const string SSHD = '/usr/sbin/sshd';
	private const string SERVICE = '/usr/sbin/service';

	/**
	 * @param Closure(list<string>): CommandOutput $command
	 * @param Closure(int): bool $answers whether a daemon on this port answers with an SSH banner
	 * @param Closure(int): bool $portFree whether no other process listens on this port
	 */
	public function __construct(private Closure $command, private Closure $answers, private Closure $portFree,
		private string $root = '', private AtomicTextFile $files = new AtomicTextFile()) {}

	public function apply(SshdSettings $next, SshdSettings $previous): ApplyStep {
		$config = $this->root . SshdConfig::FILE;
		$rc = $this->root . SshdConfig::RC_FILE;
		$text = SshdConfig::render($next);
		if ($next->enabled) {
			$candidate = $config . '.new';
			$this->files->write($candidate, $text);
			try {
				$accepted = $this->run([self::SSHD, '-t', '-f', $candidate])->exitCode === 0;
			} finally {
				@unlink($candidate);
			}
			if (!$accepted) throw new StepFailure('sshd refused the new secure shell configuration. Nothing was changed.');
			if ($next->port !== $previous->port && !($this->portFree)($next->port)) {
				throw new StepFailure('Another service already listens on the secure shell port. Nothing was changed.');
			}
		}
		$oldConfig = $this->files->read($config);
		$oldRc = $this->files->read($rc);
		$this->files->write($config, $text);
		$this->files->write($rc, SshdConfig::rc());
		try {
			$this->change($next);
		} catch (Throwable) {
			$this->restore($config, $oldConfig, $rc, $oldRc, $previous);
			throw new StepFailure('The secure shell service did not answer on the new settings. The previous settings were restored.');
		}
		return new ApplyStep('sshd', true, $next->enabled ? 'Secure shell answers on port ' . $next->port . '.' : 'Secure shell is stopped.');
	}

	private function change(SshdSettings $next): void {
		$running = $this->run([self::SERVICE, 'sshd', 'onestatus'])->exitCode === 0;
		if (!$next->enabled) {
			if ($running && $this->run([self::SERVICE, 'sshd', 'onestop'])->exitCode !== 0) throw new StepFailure('stop');
			if ($this->run([self::SERVICE, 'sshd', 'disable'])->exitCode !== 0) throw new StepFailure('disable');
			return;
		}
		if ($this->run([self::SERVICE, 'sshd', 'enable'])->exitCode !== 0) throw new StepFailure('enable');
		$verb = $running ? 'reload' : 'start';
		if ($this->run([self::SERVICE, 'sshd', $verb])->exitCode !== 0 || !($this->answers)($next->port)) throw new StepFailure($verb);
	}

	private function restore(string $config, ?string $oldConfig, string $rc, ?string $oldRc, SshdSettings $previous): void {
		foreach ([[$config, $oldConfig], [$rc, $oldRc]] as [$path, $old]) {
			try {
				$old === null ? @unlink($path) : $this->files->write($path, $old);
			} catch (Throwable) {
			}
		}
		try {
			$this->change($previous);
		} catch (Throwable) {
		}
	}

	private function run(array $argv): CommandOutput {
		return ($this->command)($argv);
	}
}
