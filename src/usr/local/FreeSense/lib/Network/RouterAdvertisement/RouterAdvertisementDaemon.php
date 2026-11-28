<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\RouterAdvertisement;

use DomainException;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\ProcessFacts;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\PrivateServiceState;
use FreeSense\System\ProcessLookup;
use FreeSense\System\SupervisedDaemon;
use FreeSense\System\RestartingObserver;
use RuntimeException;
use Throwable;

/**
 * Own the signed radvd child, its root-owned configuration and its independent readiness observer. With System > Advanced >
 * Networking "RADVD Debug" (`radvddebug`) the child runs with `-d 3`; a change of that switch restarts the child.
 */
final readonly class RouterAdvertisementDaemon {
	private const string DIRECTORY = '/var/run/freesense-ra';
	private const string BINARY = '/usr/local/sbin/radvd';
	private const string FILE = self::DIRECTORY . '/radvd.conf';
	private const string PID = self::DIRECTORY . '/radvd.pid';
	public const string DEBUG_LEVEL = '3';
	private PrivateServiceState $state;
	private SupervisedDaemon $worker;
	private RestartingObserver $guard;
	/** @var list<string> */
	private array $arguments;

	public function __construct(private ProcessFacts $facts = new SystemInfo(), bool $debug = false) {
		$this->state = new PrivateServiceState(self::DIRECTORY);
		$this->arguments = self::arguments($debug);
		$this->worker = new SupervisedDaemon($this->state, self::BINARY, $this->arguments, facts: $facts,
			alternateArguments: [self::arguments(!$debug)]);
		$this->guard = new RestartingObserver(new PrivateServiceState(self::DIRECTORY . '/observer'),
			'freesense-ra-observer', '/usr/local/sbin/freesense-ra');
	}

	/** @return list<string> the radvd argument vector, with the debug level when asked */
	public static function arguments(bool $debug): array {
		return ['-n', '-C', self::FILE, '-p', self::PID, '-m', 'syslog', '-u', 'fsra', ...($debug ? ['-d', self::DEBUG_LEVEL] : [])];
	}

	/** The running child was started with this owner's argument vector (a debug change needs a restart). */
	private function runsArguments(int $pid): bool {
		return ((new ProcessLookup($this->facts))->process($pid)['args'] ?? null) === [self::BINARY, ...$this->arguments];
	}

	private function requireSoleProcess(?int $owned): void {
		// The host can see child jails. A daemon in a separate VNET does not own this service.
		$lookup = new ProcessLookup($this->facts);
		$local = $lookup->process((int)getmypid());
		if ($local === null || !is_int($local['jid']) || $local['jid'] < 0) {
			throw new RuntimeException('Cannot identify the local router advertisement process boundary.');
		}
		foreach ($this->facts->processes() as $process) {
			if ($process['jid'] === $local['jid'] && in_array(basename($process['comm']), ['radvd', 'rtadvd'], true)
				&& ($owned === null || $process['pid'] !== $owned)) {
				throw new DomainException('Another router advertisement daemon already owns the network stack.');
			}
		}
	}

	/** radvd serves every configured interface: it has joined ff02::2 on each of them. */
	private function readyAll(int $pid, array $devices): bool {
		foreach ($devices as $device) {
			if (!$this->ready($pid, $device)) {
				return false;
			}
		}
		return $devices !== [];
	}

	private function ready(int $pid, string $device): bool {
		if (((new ProcessLookup($this->facts))->process($pid)['user'] ?? null) !== 'fsra') {
			return false;
		}
		$groups = CommandOutput::read(['/usr/sbin/ifmcstat', '-i', $device], 65536);
		return $groups->exitCode === 0 && preg_match('/^\h*group ff02::2(?:%' . preg_quote($device, '/') .
			')?(?:\h+scopeid\h+0x[0-9a-f]+)?\h+mode exclude(?:\h|$)/mi', $groups->stdout) === 1;
	}

	private static function configDigest(): ?string {
		clearstatcache(true, self::FILE);
		$stat = @lstat(self::FILE);
		if ($stat === false) {
			return null;
		}
		if (($stat['mode'] & 0177777) !== 0100600 || $stat['uid'] !== 0 || $stat['nlink'] !== 1 || $stat['size'] > 65536) {
			throw new RuntimeException('Unexpected router advertisement configuration file.');
		}
		return hash_file('sha256', self::FILE) ?: throw new RuntimeException('Cannot verify the router advertisement configuration.');
	}

	public function apply(RouterAdvertisements $settings): void {
		$this->state->exclusive(function () use ($settings): void {
			$pid = $this->worker->pid();
			$this->requireSoleProcess($pid);
			$text = $settings->render();
			$digest = self::configDigest();
			if ($pid !== null && $digest === hash('sha256', $text) && $this->runsArguments($pid) && $this->readyAll($pid, $settings->devices()) && $this->guard->pid() !== null) {
				return;
			}
			if (CommandOutput::read(['/usr/local/libexec/freesense-management-account', 'fsra'], 1024)->exitCode !== 0) {
				throw new RuntimeException('Cannot verify the router advertisement worker account.');
			}
			$temp = tempnam(self::DIRECTORY, '.candidate.');
			if ($temp === false) {
				throw new RuntimeException('Cannot stage the router advertisement configuration.');
			}
			try {
				if (file_put_contents($temp, $text) !== strlen($text) || !chmod($temp, 0600)
					|| CommandOutput::read([self::BINARY, '-c', '-C', $temp, '-u', 'fsra'], 2048)->exitCode !== 0) {
					throw new RuntimeException('The native router advertisement configuration failed validation.');
				}
				$this->guard->stop();
				$this->worker->stop();
				if (!rename($temp, self::FILE)) {
					throw new RuntimeException('Cannot install the router advertisement configuration.');
				}
				$this->clearNativePid();
				try {
					$this->guard->start();
					$this->worker->start(fn(int $pid): bool => $this->readyAll($pid, $settings->devices()));
				} catch (Throwable $failure) {
					$this->guard->stop();
					$this->worker->stop();
					throw $failure;
				}
			} finally {
				if (is_file($temp)) {
					unlink($temp);
				}
			}
		});
	}

	/** radvd writes its own PID before dropping privileges and cannot unlink from the root-only directory. */
	private function clearNativePid(): void {
		clearstatcache(true, self::PID);
		$pid = @lstat(self::PID);
		if ($pid !== false && (($pid['mode'] & 0170022) !== 0100000 || $pid['uid'] !== 0 || $pid['nlink'] !== 1 || !unlink(self::PID))) {
			throw new RuntimeException('Unexpected router advertisement PID file.');
		}
	}

	/**
	 * Make the running radvd read its configuration and interface addresses again (SIGHUP). A tracking LAN advertises
	 * "prefix ::/64", which radvd resolves from the addresses on the interface, so a new delegated prefix needs this.
	 */
	public function reload(): void {
		if (!is_dir(self::DIRECTORY)) {
			return;
		}
		$this->state->exclusive(function (): void {
			$pid = $this->worker->pid();
			if ($pid !== null) {
				$this->requireSoleProcess($pid);
				posix_kill($pid, SIGHUP);
			}
		});
	}

	public function stop(): void {
		$this->state->exclusive(function (): void {
			$this->guard->stop();
			$this->worker->stop();
		});
	}

	/** The observer can stop only the launch it examined, even after a concurrent operator restart. */
	public function withdraw(int $pid, string $digest): void {
		$this->state->exclusive(function () use ($pid, $digest): void {
			if ($this->worker->pid() === $pid && self::configDigest() === $digest) {
				$this->worker->stop();
			}
		});
	}

	public function isObserver(): bool {
		return $this->guard->pid() === getmypid();
	}

	/** An observation error, including unreadable state, must stop this observer's child. */
	public function stopForObserver(): void {
		$this->state->exclusive(function (): void {
			if ($this->isObserver()) {
				$this->worker->stop();
			}
		});
	}

	public function requireOwner(int $pid): void {
		$this->requireSoleProcess($pid);
	}

	public function instance(): ?array {
		return $this->state->exclusive(function (): ?array {
			$pid = $this->worker->pid();
			$digest = self::configDigest();
			return $pid === null || $digest === null ? null : ['pid' => $pid, 'digest' => $digest, 'guard' => $this->guard->pid() !== null];
		});
	}
}
