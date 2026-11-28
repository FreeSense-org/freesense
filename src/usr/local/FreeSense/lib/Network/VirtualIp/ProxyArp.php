<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\VirtualIp;

use FreeSense\Network\Interfaces\InterfaceBinding;
use Closure;
use FreeSense\System\CommandOutput;
use FreeSense\System\ProgramAvailability;
use RuntimeException;

/**
 * Proxy ARP virtual IPs: one choparp per interface answering ARP for the saved blocks with the interface MAC, as the pinned
 * interface_proxyarp_configure() does (`choparp -p /var/run/choparp_<if>.pid <if> auto <addr/bits> ...`). Each instance is
 * identified by its pid file and checked against its exact argument vector before it is signalled, so a foreign process is
 * never touched. Reconcile is idempotent: an unchanged instance keeps running, a changed one is restarted, a removed one stops.
 */
final readonly class ProxyArp {
	public const string BINARY = '/usr/local/sbin/choparp';
	public const string DIRECTORY = '/var/run';
	private const int MAX_BLOCKS = 64;

	/**
	 * @param Closure(list<string>): CommandOutput $command
	 * @param ?Closure(int): ?list<string> $arguments the argument vector of a running process, null when it is gone
	 * @param ?Closure(int): bool $signal sends TERM to a verified pid
	 */
	public function __construct(private Closure $command = CommandOutput::read(...), private string $root = '', private ?Closure $arguments = null,
		private ?Closure $signal = null, private ProgramAvailability $programs = new ProgramAvailability()) {}

	public static function pidFile(string $device): string {
		return self::DIRECTORY . '/choparp_' . $device . '.pid';
	}

	/** @param list<string> $blocks @return list<string> */
	public static function argv(string $device, array $blocks): array {
		if (!InterfaceBinding::validDevice($device) || $blocks === [] || count($blocks) > self::MAX_BLOCKS) {
			throw new \InvalidArgumentException('Invalid proxy ARP interface or address list.');
		}
		foreach ($blocks as $block) {
			if (preg_match('#\A([0-9.]{7,15})/([0-9]{1,2})\z#', $block, $m) !== 1 || filter_var($m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false || (int)$m[2] > 32) {
				throw new \InvalidArgumentException('Invalid proxy ARP address block.');
			}
		}
		return [self::BINARY, '-p', self::pidFile($device), $device, 'auto', ...$blocks];
	}

	/**
	 * Bring the running instances in line with the plan (device => blocks).
	 * @param array<string,list<string>> $plan
	 * @return array{running:list<string>,stopped:list<string>,missing:bool}
	 */
	public function reconcile(array $plan): array {
		$installed = $this->programs->missing(['choparp']) === [];
		$stopped = [];
		$running = [];
		foreach ($this->instances() as $device => [$pid, $args]) {
			$wanted = isset($plan[$device]) && $installed ? self::argv($device, $plan[$device]) : null;
			if ($args === $wanted) {
				$running[] = $device;
				continue;
			}
			$this->stop($pid, $args);
			@unlink($this->root . self::pidFile($device));
			$stopped[] = $device;
		}
		if (!$installed) return ['running' => [], 'stopped' => $stopped, 'missing' => $plan !== []];
		foreach ($plan as $device => $blocks) {
			if (in_array($device, $running, true)) continue;
			// choparp detaches itself after writing its pid file; daemon(8) keeps it off the caller's descriptors either way.
			$result = ($this->command)(['/usr/sbin/daemon', '-f', ...self::argv($device, $blocks)]);
			if ($result->exitCode !== 0) throw new RuntimeException("Proxy ARP could not be started on $device.");
			$running[] = $device;
		}
		sort($running);
		return ['running' => $running, 'stopped' => $stopped, 'missing' => false];
	}

	/** @return array<string,array{0:int,1:list<string>}> device => [pid, argv] of running choparp instances this owner started */
	private function instances(): array {
		$found = [];
		foreach (glob($this->root . self::DIRECTORY . '/choparp_*.pid') ?: [] as $file) {
			$device = substr(basename($file, '.pid'), strlen('choparp_'));
			$pid = trim((string)@file_get_contents($file));
			if (!InterfaceBinding::validDevice($device) || preg_match('/\A[1-9][0-9]{0,9}\z/', $pid) !== 1) continue;
			$args = $this->arguments === null ? self::processArguments((int)$pid) : ($this->arguments)((int)$pid);
			// Only a choparp started with this pid file belongs to us.
			if ($args === null || ($args[0] ?? '') !== self::BINARY || ($args[1] ?? '') !== '-p' || ($args[2] ?? '') !== self::pidFile($device)) continue;
			$found[$device] = [(int)$pid, $args];
		}
		ksort($found, SORT_STRING);
		return $found;
	}

	private function stop(int $pid, array $args): void {
		$signal = $this->signal ?? static fn(int $pid): bool => posix_kill($pid, SIGTERM);
		if (!$signal($pid)) throw new RuntimeException('A proxy ARP instance could not be stopped.');
	}

	/** @return ?list<string> */
	private static function processArguments(int $pid): ?array {
		$result = CommandOutput::read(['/bin/ps', '-o', 'args=', '-ww', '-p', (string)$pid], 8192);
		if ($result->exitCode !== 0) return null;
		$line = trim($result->stdout);
		return $line === '' ? null : (preg_split('/\s+/', $line) ?: null);
	}
}
