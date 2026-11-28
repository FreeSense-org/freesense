<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ssh;

use Closure;
use FreeSense\System\ApplyStep;
use FreeSense\System\AtomicTextFile;
use FreeSense\System\CommandOutput;
use FreeSense\System\ProgramAvailability;
use FreeSense\System\StepFailure;
use Throwable;

/**
 * Write the sshguard configuration, pass list and /etc/rc.conf.d/sshguard, and run the guard when sshguard is installed.
 * The guard reads /var/log/auth.log and blocks through sshg-fw-pf into the externally owned `<sshguard>` table that the
 * firewall policy references (Firewall\Automatic\LoginProtection; the engine leaves that table alone, FsFilterRuntime::EXTERNAL_TABLES).
 * sshg-fw-pf needs the table, so a start before the policy with login protection is active fails; that is reported, not fatal.
 * Values are numbers and validated addresses, so the shell-read file cannot carry anything else.
 */
final readonly class SshGuardService {
	public const string CONFIG = '/usr/local/etc/sshguard.conf';
	public const string PASS_LIST = '/usr/local/etc/sshguard.whitelist';
	public const string RC_FILE = '/etc/rc.conf.d/sshguard';
	public const string LOG = '/var/log/auth.log';

	/**
	 * @param Closure(list<string>): CommandOutput $command
	 * @param ?Closure(): bool $installed whether sshguard and sshg-fw-pf are installed (default: ProgramAvailability)
	 */
	public function __construct(private Closure $command, private string $root = '', private AtomicTextFile $files = new AtomicTextFile(),
		private ?Closure $installed = null) {}

	public static function render(SshGuardSettings $settings): string {
		return "# Managed by FreeSense (System > Advanced > Admin Access). Changes made here are overwritten.\n"
			. "BACKEND=\"/usr/local/libexec/sshg-fw-pf\"\n"
			. 'THRESHOLD=' . $settings->threshold . "\n"
			. 'BLOCK_TIME=' . $settings->blockTime . "\n"
			. 'DETECTION_TIME=' . $settings->detectionTime . "\n"
			. 'WHITELIST_FILE=' . self::PASS_LIST . "\n"
			. 'FILES="' . self::LOG . "\"\n";
	}

	/**
	 * What Admin Access says about login protection: not installed, installed but not running (the firewall policy with login
	 * protection is not active yet), or enforced. The page shows a line for the first two instead of looking active.
	 * @param ?Closure(): bool $running
	 * @return array{state:string,message:string,missingPrograms:list<array<string,string>>}
	 */
	public static function enforcement(ProgramAvailability $programs = new ProgramAvailability(), ?Closure $running = null): array {
		$missing = $programs->missing(['sshguard', 'sshguard-pf']);
		if ($missing !== []) return ['state' => 'not-installed', 'message' => $missing[0]['message'], 'missingPrograms' => $missing];
		$running ??= static function (): bool {
			try {
				return CommandOutput::read(['/usr/sbin/service', 'sshguard', 'onestatus'], 4096)->exitCode === 0;
			} catch (Throwable) {
				return false;
			}
		};
		if ($running()) return ['state' => 'enforced', 'message' => 'Login protection is active.', 'missingPrograms' => []];
		return ['state' => 'not-running', 'missingPrograms' => [],
			'message' => 'Saved; login protection is not running. It starts when the firewall policy with login protection is active (approve and apply the firewall policy).'];
	}

	public static function passList(SshGuardSettings $settings): string {
		return $settings->passList === [] ? '' : implode("\n", $settings->passList) . "\n";
	}

	/**
	 * Boot (rc.d/freesense_sshguard, before the port's rc.d/sshguard): write the configuration, pass list and, when sshguard is
	 * installed, /etc/rc.conf.d/sshguard, and create the watched log, so a fresh or imported configuration is protected without
	 * a save on Admin Access (1.2 started sshguard at every boot). Returns whether sshguard is installed.
	 */
	public function renderFiles(SshGuardSettings $settings): bool {
		$this->files->write($this->root . self::CONFIG, self::render($settings));
		$this->files->write($this->root . self::PASS_LIST, self::passList($settings));
		$installed = ($this->installed ?? static fn(): bool => (new ProgramAvailability())->missing(['sshguard', 'sshguard-pf']) === [])();
		if ($installed) {
			$rc = $this->root . self::RC_FILE;
			if (!is_dir(dirname($rc))) @mkdir(dirname($rc), 0755, true);
			$this->files->write($rc, "# Managed by FreeSense (System > Advanced > Admin Access).\nsshguard_enable=\"YES\"\n");
			$log = $this->root . self::LOG;
			if (!is_file($log) && @touch($log)) @chmod($log, 0600);
		}
		return $installed;
	}

	public function apply(SshGuardSettings $next): ApplyStep {
		$config = $this->root . self::CONFIG;
		$list = $this->root . self::PASS_LIST;
		$old = [$this->files->read($config), $this->files->read($list)];
		try {
			$this->files->write($config, self::render($next));
			$this->files->write($list, self::passList($next));
			$installed = ($this->installed ?? static fn(): bool => (new ProgramAvailability())->missing(['sshguard', 'sshguard-pf']) === [])();
			if ($installed) {
				$rc = $this->root . self::RC_FILE;
				if (!is_dir(dirname($rc))) @mkdir(dirname($rc), 0755, true);
				$this->files->write($rc, "# Managed by FreeSense (System > Advanced > Admin Access).\nsshguard_enable=\"YES\"\n");
			}
			$running = ($this->command)(['/usr/sbin/service', 'sshguard', 'onestatus'])->exitCode === 0;
			if ($running && ($this->command)(['/usr/sbin/service', 'sshguard', 'onerestart'])->exitCode !== 0) throw new StepFailure('restart');
			if (!$running && $installed && ($this->command)(['/usr/sbin/service', 'sshguard', 'onestart'])->exitCode !== 0) {
				return new ApplyStep('sshguard', true, 'Login protection settings written. sshguard starts once the firewall policy with login protection is active.');
			}
		} catch (Throwable) {
			foreach ([[$config, $old[0]], [$list, $old[1]]] as [$path, $text]) {
				try {
					$text === null ? @unlink($path) : $this->files->write($path, $text);
				} catch (Throwable) {
				}
			}
			throw new StepFailure('Login protection could not be applied. The previous settings were restored.');
		}
		return new ApplyStep('sshguard', true, 'Login protection settings written.');
	}
}
