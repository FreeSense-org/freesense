<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Admin;

use FreeSense\System\ApplyStep;
use FreeSense\System\GuardedCommand;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\StepFailure;
use FreeSense\System\Ssh\SerialConsoleService;
use FreeSense\System\Ssh\SshdService;
use FreeSense\System\Ssh\SshGuardService;

/**
 * Bring the running appliance in line with a change of the Admin Access settings. Only the parts that changed are applied:
 * the console and login protection files first, the secure shell daemon last because it is the one that can lock an
 * operator out. If a step fails, the steps already applied are put back, and the caller does not save the configuration.
 */
final readonly class AdminAccessApplier {
	public function __construct(private SshdService $sshd, private SshGuardService $guard, private SerialConsoleService $serial) {}

	public static function standard(): self {
		$command = (new GuardedCommand())(...);
		$info = new SystemInfo();
		$answers = static function (int $port): bool {
			for ($attempt = 0; $attempt < 10; $attempt++) {
				$socket = @stream_socket_client('tcp://127.0.0.1:' . $port, $code, $message, 1.0);
				if ($socket !== false) {
					stream_set_timeout($socket, 1);
					$banner = (string)fgets($socket, 64);
					fclose($socket);
					if (str_starts_with($banner, 'SSH-')) return true;
				}
				usleep(300000);
			}
			return false;
		};
		$free = static function (int $port) use ($info): bool {
			foreach (['inet', 'inet6'] as $family) {
				foreach ($info->sockets($family) as $socket) {
					if (($socket['listening'] ?? false) === true && ($socket['local']['port'] ?? null) === $port) return false;
				}
			}
			return true;
		};
		return new self(new SshdService($command, $answers, $free), new SshGuardService($command), new SerialConsoleService());
	}

	/**
	 * @param array $before the stored values before the save
	 * @param array $after the stored values after the save
	 * @return list<ApplyStep>
	 * @throws StepFailure with the operator-facing reason; nothing stays half applied
	 */
	public function apply(array $before, array $after, string $activePrimary): array {
		$steps = [];
		$oldSerial = AdminAccessConfig::serial($before, $activePrimary);
		$oldGuard = AdminAccessConfig::sshGuard($before);
		$oldSshd = AdminAccessConfig::sshd($before);
		$serial = AdminAccessConfig::serial($after, $activePrimary);
		$guard = AdminAccessConfig::sshGuard($after);
		$sshd = AdminAccessConfig::sshd($after);
		$done = [];
		try {
			if ($serial != $oldSerial) {
				$steps[] = $this->serial->apply($serial);
				$done[] = fn() => $this->serial->apply($oldSerial);
			}
			if ($guard != $oldGuard) {
				$steps[] = $this->guard->apply($guard);
				$done[] = fn() => $this->guard->apply($oldGuard);
			}
			if ($sshd != $oldSshd) {
				$steps[] = $this->sshd->apply($sshd, $oldSshd);
			}
		} catch (StepFailure $failure) {
			foreach (array_reverse($done) as $undo) {
				try {
					$undo();
				} catch (\Throwable) {
				}
			}
			throw $failure;
		}
		return $steps;
	}
}
