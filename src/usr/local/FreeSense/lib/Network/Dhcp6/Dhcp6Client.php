<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Dhcp6;

use FreeSense\Network\Interfaces\InterfaceBinding;
use Closure;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\ProcessFacts;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\PrivateServiceState;
use FreeSense\System\SupervisedDaemon;
use InvalidArgumentException;
use RuntimeException;

/**
 * Own the one manager-mode dhcpcd that runs the DHCPv6 and SLAAC clients of every interface and assigns the delegated prefix
 * to the tracking interfaces (1.2 ran dhcp6c from rtsold scripts). daemon(8) supervises the foreground process; the root-only
 * configuration lives in the private state directory. dhcpcd renames its process to "dhcpcd: [manager] [ip6]".
 * With "Do not allow PD/Address release" off, stop() releases the leases first, as dhcp6c did on exit.
 */
final readonly class Dhcp6Client {
	public const string DIRECTORY = '/var/run/freesense-dhcp6';
	public const string BINARY = '/usr/local/sbin/dhcpcd';
	public const string TITLE = 'dhcpcd: [manager] [ip6]';
	/** dhcpcd's own control socket in manager mode. */
	public const string SOCKET = '/var/run/dhcpcd/sock';
	private PrivateServiceState $state;
	private SupervisedDaemon $worker;
	private string $file;

	public function __construct(private string $binary = self::BINARY, string $directory = self::DIRECTORY, ProcessFacts $facts = new SystemInfo(),
		private Closure $command = CommandOutput::read(...), private string $socket = self::SOCKET) {
		$this->state = new PrivateServiceState($directory);
		$this->file = $directory . '/dhcpcd.conf';
		$this->worker = new SupervisedDaemon($this->state, $binary, self::arguments($this->file), processTitle: self::TITLE, facts: $facts);
	}

	/** @return list<string> the dhcpcd argument vector: foreground, manager mode, this configuration */
	public static function arguments(string $file): array {
		return ['-B', '-M', '-f', $file];
	}

	/** Start, restart after a change, or stop the client so it matches the configuration. Returns the resulting state. */
	public function apply(DhcpcdConfig $config, bool $release): string {
		return $this->state->exclusive(function () use ($config, $release): string {
			if (!$config->active()) {
				$this->stopLocked($release);
				return 'stopped';
			}
			$text = $config->render();
			$pid = $this->worker->pid();
			if ($pid !== null && $this->digest() === hash('sha256', $text)) {
				return 'running';
			}
			$this->worker->stop(5);
			$temp = $this->file . '.new';
			if (file_put_contents($temp, $text) !== strlen($text) || !chmod($temp, 0600) || !rename($temp, $this->file)) {
				throw new RuntimeException('Cannot install the DHCPv6 client configuration.');
			}
			// dhcpcd checks the file itself: -t would contact servers, so the parse check is the start and its readiness.
			$this->worker->start(fn(int $pid): bool => file_exists($this->socket));
			return 'running';
		});
	}

	public function stop(bool $release): void {
		$this->state->exclusive(fn() => $this->stopLocked($release));
	}

	private function stopLocked(bool $release): void {
		if ($this->worker->pid() === null) {
			return;
		}
		if ($release) {
			// Release every lease (RELEASE6 to the server), as dhcp6c did on exit without -n.
			($this->command)([$this->binary, '-f', $this->file, '-6', '-k'], 4096);
		}
		$this->worker->stop(10);
	}

	/** Ask the server again for the interface's address and prefix (dhcpcd rebind; the pinned page's renew). */
	public function renew(string $device): void {
		$this->control('-n', $device);
	}

	/** Release the interface's address and prefix; the client stays down on it until renew. */
	public function release(string $device): void {
		$this->control('-k', $device);
	}

	public function running(): bool {
		return $this->state->exclusive(fn(): bool => $this->worker->pid() !== null);
	}

	private function control(string $verb, string $device): void {
		if (!InterfaceBinding::validDevice($device)) {
			throw new InvalidArgumentException('Invalid interface.');
		}
		$this->state->exclusive(function () use ($verb, $device): void {
			if ($this->worker->pid() === null) {
				throw new RuntimeException('The DHCPv6 client is not running.');
			}
			if (($this->command)([$this->binary, '-f', $this->file, '-6', $verb, $device], 4096)->exitCode !== 0) {
				throw new RuntimeException('The DHCPv6 client refused the request.');
			}
		});
	}

	private function digest(): ?string {
		clearstatcache(true, $this->file);
		$stat = @lstat($this->file);
		if ($stat === false) {
			return null;
		}
		if (($stat['mode'] & 0177777) !== 0100600 || $stat['uid'] !== 0 || $stat['nlink'] !== 1) {
			throw new RuntimeException('Unexpected DHCPv6 client configuration file.');
		}
		return hash_file('sha256', $this->file) ?: null;
	}
}
