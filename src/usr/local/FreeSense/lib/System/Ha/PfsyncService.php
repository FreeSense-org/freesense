<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

use Closure;
use DOMDocument;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\CommandOutput;
use RuntimeException;

/**
 * Brings the pfsync(4) interface in line with the saved state-sync settings: load the module, create `pfsync0`, set the sync
 * interface (and the unicast peer, otherwise directed multicast) and mark it up; or take the synchronization down again.
 * Fixed executables with argument vectors only. The result is a status, never an exception: the settings are already saved.
 * The pinned `pfhostid` has no command line control in pf and stays stored (see planning/system-menu-gaps.md, package J).
 */
final readonly class PfsyncService {
	public const string IFCONFIG = '/sbin/ifconfig';
	public const string KLDLOAD = '/sbin/kldload';
	public const string DEVICE = 'pfsync0';

	/** @param Closure(list<string>,?int):CommandOutput $command */
	public function __construct(private Closure $command) {}

	public static function standard(): self {
		return new self(CommandOutput::read(...));
	}

	/** Whether the settings that decide the pfsync interface differ. */
	public static function differs(HaSyncSettings $before, HaSyncSettings $after): bool {
		return [$before->pfsyncEnabled, $before->pfsyncInterface, $before->pfsyncPeerIp] !== [$after->pfsyncEnabled, $after->pfsyncInterface, $after->pfsyncPeerIp];
	}

	/**
	 * At boot: nothing remembers pfsync0 across a restart, so the saved settings are put into effect again.
	 * @return ?array{applied:bool,message:string} null when state synchronization is off
	 */
	public function boot(DOMDocument $document): ?array {
		$settings = HaSyncSettings::read($document);
		return $settings->pfsyncEnabled ? $this->apply($settings, InterfaceBinding::diagnosticAssignments($document)[$settings->pfsyncInterface] ?? '') : null;
	}

	/**
	 * @param string $device the native interface of the chosen role ('' when it is not assigned)
	 * @return array{applied:bool,message:string}
	 */
	public function apply(HaSyncSettings $settings, string $device): array {
		try {
			return $settings->pfsyncEnabled ? $this->enable($settings, $device) : $this->disable();
		} catch (RuntimeException) {
			return ['applied' => false, 'message' => 'The state synchronization settings are saved, but the pfsync interface could not be configured here.'];
		}
	}

	/** @return array{applied:bool,message:string} */
	private function enable(HaSyncSettings $settings, string $device): array {
		if (preg_match('/\A[a-z][a-z0-9]{0,15}[0-9]{1,5}(?:\.[0-9]{1,4})?\z/', $device) !== 1) {
			return ['applied' => false, 'message' => 'The chosen interface has no device yet, so pfsync was not configured.'];
		}
		$this->run([self::KLDLOAD, '-n', 'pfsync']);
		if ($this->run([self::IFCONFIG, self::DEVICE]) !== 0 && $this->run([self::IFCONFIG, self::DEVICE, 'create']) !== 0) {
			throw new RuntimeException('pfsync0 cannot be created.');
		}
		$peer = $settings->pfsyncPeerIp === '' ? ['-syncpeer'] : ['syncpeer', $settings->pfsyncPeerIp];
		if ($this->run([self::IFCONFIG, self::DEVICE, 'syncdev', $device, ...$peer, 'up']) !== 0) {
			throw new RuntimeException('pfsync0 cannot be configured.');
		}
		return ['applied' => true, 'message' => 'State synchronization runs on ' . $device . '.'];
	}

	/** @return array{applied:bool,message:string} */
	private function disable(): array {
		if ($this->run([self::IFCONFIG, self::DEVICE]) !== 0) {
			return ['applied' => true, 'message' => 'State synchronization is off.'];
		}
		if ($this->run([self::IFCONFIG, self::DEVICE, '-syncdev', '-syncpeer', 'down']) !== 0) {
			throw new RuntimeException('pfsync0 cannot be stopped.');
		}
		return ['applied' => true, 'message' => 'State synchronization is off.'];
	}

	/** @param list<string> $argv */
	private function run(array $argv): int {
		return ($this->command)($argv, 4096)->exitCode;
	}
}
