<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ssh;

use Closure;
use DOMDocument;
use FreeSense\Auth\Accounts\AccountOs;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\AtomicTextFile;
use RuntimeException;
use Throwable;

/**
 * Bring the SSH second factor in line with the configuration: the secret files (root only, mode 0400), the two PAM
 * services, the `Match User` file and, when something sshd reads changed, a checked reload. With no enrolled or
 * required user nothing is created and earlier files are removed. A secret file whose secret and options did not change
 * is left alone, so the module keeps its record of used codes.
 */
final readonly class SshTwoFactorService {
	private const string SSHD = '/usr/sbin/sshd';
	private const string SERVICE = '/usr/sbin/service';
	private const string KEYGEN = '/usr/bin/ssh-keygen';
	private const string HOST_KEY = '/etc/ssh/ssh_host_ed25519_key';
	/** Present while the last apply failed. */
	public const string FAILED = '/etc/ssh/freesense_totp.failed';
	private const string LOCK = '/etc/ssh/freesense_totp.lock';

	private Closure $run;

	/**
	 * @param ?Closure $run as AccountOs: null result where the appliance programs are unavailable
	 * @param string $root prefix of the file system ('' on the appliance, a scratch directory in tests)
	 */
	public function __construct(?Closure $run = null, private string $root = '', private AtomicTextFile $files = new AtomicTextFile()) {
		$this->run = $run ?? AccountOs::probe(...);
	}

	/** The service of the appliance; on a development host it does nothing. */
	public static function standard(): ?self {
		return PHP_OS === 'FreeBSD' ? new self() : null;
	}

	public function moduleInstalled(): bool {
		return is_file($this->root . SshTwoFactorPlan::MODULE);
	}

	public function plan(DOMDocument $document): SshTwoFactorPlan {
		return SshTwoFactorPlan::fromDocument($document, $this->moduleInstalled());
	}

	/** Whether the last attempt to bring SSH in line with the configuration succeeded. */
	public function applied(): bool {
		return !is_file($this->root . self::FAILED);
	}

	/**
	 * One apply at a time. A ConfigurationStore is read inside that lock, so an older document is never written last. When
	 * sshd refuses the files, SSH fails closed for the accounts concerned (SshTwoFactorPlan::closed); every failure is
	 * logged and remembered until an apply succeeds.
	 * @throws RuntimeException
	 */
	public function apply(DOMDocument|ConfigurationStore $source): void {
		$directory = dirname($this->root . self::FAILED);
		$read = fn(): SshTwoFactorPlan => $this->plan($source instanceof ConfigurationStore ? $source->document() : $source);
		// Without the directory there are no files of an earlier apply: with nobody to protect, nothing is created.
		if (!is_dir($directory) && !($first = $read())->needed() && $first->unprotected === []) return;
		$this->directory($directory, 0755);
		$lock = fopen($this->root . self::LOCK, 'ce');
		if ($lock === false || !flock($lock, LOCK_EX)) throw new RuntimeException('Cannot lock the SSH two-factor files.');
		try {
			$this->publish($read());
			if (is_file($this->root . self::FAILED)) unlink($this->root . self::FAILED);
		} catch (Throwable $failure) {
			$this->files->write($this->root . self::FAILED, $failure->getMessage() . "\n", 0644);
			syslog(LOG_AUTH | LOG_ERR, 'FreeSense: the SSH two-factor settings were not applied: ' . $failure->getMessage());
			throw $failure;
		} finally {
			fclose($lock);
		}
	}

	private function publish(SshTwoFactorPlan $plan): void {
		$match = $plan->match();
		$matchFile = $this->root . SshTwoFactorPlan::MATCH_FILE;
		$config = $this->root . SshdConfig::FILE;
		$rc = $this->root . SshdConfig::RC_FILE;
		$previous = $this->files->read($matchFile);
		$retry = !$this->applied();
		$this->unprotected($plan, false);
		if (!$plan->needed() && $previous === null && !is_dir($this->root . SshTwoFactorPlan::SECRETS)) {
			$this->unprotected($plan, true);
			return;
		}
		$oldConfig = $this->files->read($config);
		$oldRc = $this->files->read($rc);
		try {
			// Secrets and PAM services first: sshd must never name a service that is not complete.
			$this->writeSecrets($plan);
			$this->writePam($plan);
			$text = SshdConfig::render($plan->sshd);
			if (!$retry && $previous === $match && ($match === null || $oldConfig === $text)) {
				$this->unprotected($plan, true);
				return;
			}
			$this->install($plan, $match, $oldConfig !== null);
			if ($plan->sshd->enabled && !$this->accepted() && ($match !== null || $oldConfig !== null)) {
				throw new RuntimeException('The secure shell service refused the two-factor settings.');
			}
		} catch (Throwable $failure) {
			throw new RuntimeException($failure->getMessage() . ' ' . $this->failClosed($plan, [$matchFile => $previous, $config => $oldConfig, $rc => $oldRc]), 0, $failure);
		}
		if ($plan->sshd->enabled) $this->reload($oldRc === null);
		$this->unprotected($plan, true);
	}

	/** An account these files cannot name keeps password-only SSH: that is never reported as success. */
	private function unprotected(SshTwoFactorPlan $plan, bool $report): void {
		if ($report && $plan->unprotected !== []) {
			throw new RuntimeException('SSH asks no code from these accounts, because it cannot express their names: ' . implode(', ', $plan->unprotected) . '.');
		}
	}

	private function writePam(SshTwoFactorPlan $plan): void {
		foreach ($plan->pam() as $path => $content) {
			$target = $this->root . $path;
			if ($plan->secrets === []) {
				if (is_file($target)) @unlink($target);
			} elseif ($this->files->read($target) !== $content) {
				$this->directory(dirname($target), 0755);
				$this->files->write($target, $content, 0644);
			}
		}
	}

	private function install(SshTwoFactorPlan $plan, ?string $match, bool $existing): void {
		$matchFile = $this->root . SshTwoFactorPlan::MATCH_FILE;
		$config = $this->root . SshdConfig::FILE;
		$rc = $this->root . SshdConfig::RC_FILE;
		$this->directory(dirname($config), 0755);
		$match === null ? @unlink($matchFile) : $this->files->write($matchFile, $match, 0600);
		// The FreeSense configuration is the one that includes the Match file; keep an existing one current.
		if ($match !== null || $existing) {
			$this->files->write($config, SshdConfig::render($plan->sshd));
			$this->directory(dirname($rc), 0755);
			$this->files->write($rc, SshdConfig::rc());
		}
	}

	/** `sshd -t`, once more after creating the host keys when a first start has none yet. */
	private function accepted(): bool {
		$checked = ($this->run)([self::SSHD, '-t', '-f', SshdConfig::FILE], null);
		if ($checked !== null && $checked->exitCode !== 0 && !is_file($this->root . self::HOST_KEY)) {
			($this->run)([self::KEYGEN, '-A'], null);
			$checked = ($this->run)([self::SSHD, '-t', '-f', SshdConfig::FILE], null);
		}
		return $checked === null || $checked->exitCode === 0;
	}

	/**
	 * Close SSH for the accounts concerned; when even that cannot be installed, put the files back.
	 * @param array<string,?string> $previous
	 * @return string what the operator is told about the state SSH is in
	 */
	private function failClosed(SshTwoFactorPlan $plan, array $previous): string {
		$closed = $plan->closed();
		try {
			if ($closed !== null) {
				$this->install($plan, $closed, true);
				if (!$plan->sshd->enabled || $this->accepted()) {
					if ($plan->sshd->enabled) $this->reload($previous[$this->root . SshdConfig::RC_FILE] === null);
					return ($plan->settings->sshAfterKey ? 'SSH sign-in is refused' : 'SSH password sign-in is switched off')
						. ' for the accounts with two-factor authentication until this is fixed.';
				}
			}
		} catch (Throwable) {
		}
		foreach ($previous as $path => $old) {
			if ($path === $this->root . SshTwoFactorPlan::MATCH_FILE && $old !== null && self::outdated($old, $closed)) $old = $closed;
			try {
				$old === null ? @unlink($path) : $this->files->write($path, $old);
			} catch (Throwable) {
			}
		}
		return 'The previous SSH settings stay, so SSH may not ask for a code.';
	}

	/**
	 * Whether an earlier Match file must not come back: it refuses a login or names an account that no longer has a second
	 * factor (console key T), which would then stay locked out.
	 */
	private static function outdated(string $previous, ?string $closed): bool {
		$names = static function (string $text): array {
			preg_match_all('/^Match User (\S+)$/m', $text, $found);
			return $found[1] === [] ? [] : explode(',', implode(',', $found[1]));
		};
		return $closed === null || str_contains($previous, 'DenyUsers') || array_diff($names($previous), $names($closed)) !== [];
	}

	private function reload(bool $restart): void {
		if (($this->run)([self::SERVICE, 'sshd', 'onestatus'], null)?->exitCode !== 0) return;
		// A daemon started before the rc file existed does not read the FreeSense file until it restarts.
		$done = ($this->run)([self::SERVICE, 'sshd', $restart ? 'restart' : 'reload'], null);
		if ($done !== null && $done->exitCode !== 0) {
			throw new RuntimeException('The secure shell service did not take the new two-factor settings.');
		}
	}

	/** Apply after a committed change: a failure is reported, never thrown. @return ?string the warning */
	public function tryApply(DOMDocument|ConfigurationStore $source): ?string {
		try {
			$this->apply($source);
			return null;
		} catch (Throwable $failure) {
			return 'The SSH two-factor settings could not be applied. ' . ($failure instanceof RuntimeException ? $failure->getMessage() . ' ' : '')
				. 'Check System > User Manager > Two-Factor.';
		}
	}

	private function writeSecrets(SshTwoFactorPlan $plan): void {
		$directory = $this->root . SshTwoFactorPlan::SECRETS;
		if ($plan->secrets === [] && !is_dir($directory)) return;
		$this->directory($directory, 0700);
		if (is_link($directory) || !chmod($directory, 0700)) throw new RuntimeException('Cannot protect the two-factor secret directory.');
		foreach (scandir($directory) ?: [] as $name) {
			if ($name !== '.' && $name !== '..' && !isset($plan->secrets[$name])) @unlink($directory . '/' . $name);
		}
		foreach ($plan->secrets as $name => $secret) {
			$path = $directory . '/' . $name;
			$wanted = $plan->secretFile($secret);
			$current = is_file($path) && !is_link($path) ? (string)file_get_contents($path) : null;
			if ($current !== null && self::settingsOf($current) === self::settingsOf($wanted)) continue;
			$this->files->write($path, $wanted, 0400);
		}
	}

	/** The secret and the options, without the state lines the module adds (used codes, attempt times). */
	private static function settingsOf(string $content): array {
		$lines = explode("\n", $content);
		$window = preg_grep('/\A" WINDOW_SIZE /', $lines) ?: [];
		return [$lines[0], array_values($window)];
	}

	private function directory(string $path, int $mode): void {
		if (!is_dir($path) && !mkdir($path, $mode, true) && !is_dir($path)) throw new RuntimeException('Cannot create ' . $path . '.');
	}
}
