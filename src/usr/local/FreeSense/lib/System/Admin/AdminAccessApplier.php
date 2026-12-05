<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Admin;

use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ManagementChange;
use FreeSense\Management\WebUiLifecycle;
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
	/**
	 * @param ?\Closure():void $resolver rewrite and reload a running DNS Resolver from the saved configuration
	 * @param ?\Closure():void $listener restart the HTTPS listener once the current request has been answered
	 * @param ?\Closure(ConfigurationStore,int):string $port save a new WebUI port through the confirmed firewall permit; returns its report
	 */
	public function __construct(private SshdService $sshd, private SshGuardService $guard, private SerialConsoleService $serial,
		private ?\Closure $resolver = null, private ?\Closure $listener = null, private ?\Closure $port = null) {}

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
		$resolver = static function (): void {
			\FreeSense\Dns\ResolverReload::standard();
		};
		// daemon(8) detaches, so the restart outlives the web server that is answering this request.
		$listener = static function () use ($command): void {
			if ($command(\FreeSense\System\SupervisedDaemon::isolatedArguments(['/usr/sbin/daemon', '-f', '/bin/sh', '-c',
				'sleep 3; exec /usr/local/sbin/freesense-management-service start']))->exitCode !== 0) {
				throw new \RuntimeException('The HTTPS server restart could not be scheduled.');
			}
		};
		$port = static function (ConfigurationStore $store, int $port): string {
			$change = ManagementChange::forStore($store);
			return (new WebUiLifecycle($store, $change->review(...), $change->apply(...), $change->confirmedPermit(...)))->enable($port);
		};
		return new self(new SshdService($command, $answers, $free), new SshGuardService($command), new SerialConsoleService(),
			$resolver, $listener, $port);
	}

	/**
	 * Settings read from the saved configuration by their owners, so applied after the commit. A failure keeps the save and
	 * is reported as a step.
	 * @return list<ApplyStep>
	 */
	public function applySaved(array $before, array $after, ?ConfigurationStore $store = null): array {
		$steps = [];
		if ($store !== null && $this->port !== null && ($after['webguiport'] ?? null) !== ($before['webguiport'] ?? null)) {
			try {
				$report = ($this->port)($store, (int)$after['webguiport']);
				$steps[] = new ApplyStep('webgui-port', $report === 'The WebUI is enabled.', $report === 'The WebUI is enabled.'
					? 'The WebUI port is saved and permitted. The HTTPS server restarts on the new port in a few seconds; open the page on that port.'
					: $report);
			} catch (\Throwable) {
				$steps[] = new ApplyStep('webgui-port', false, 'The WebUI port could not be changed. Review the firewall, then retry.');
			}
		}
		foreach ([['nodnsrebindcheck', 'resolver', $this->resolver, 'The DNS Resolver uses the saved DNS rebinding setting.',
				'The DNS Resolver could not be reloaded. Apply its changes on Services > DNS Resolver.'],
			['webgui-hsts', 'https', $this->listener, 'The HTTPS server restarts in a few seconds.',
				'The HTTPS server restart could not be scheduled. The setting applies when it next starts.'],
			['ssl-certref', 'https-certificate', $this->listener, 'The HTTPS server restarts with the selected certificate in a few seconds.',
				'The HTTPS server restart could not be scheduled. The certificate applies when it next starts.'],
			['webguiport', 'https-port', $this->listener, 'The HTTPS server restarts on the new port in a few seconds.',
				'The HTTPS server restart could not be scheduled. The port applies when it next starts.']] as [$field, $step, $run, $done, $failed]) {
			if (($before[$field] ?? null) === ($after[$field] ?? null) || $run === null) continue;
			try {
				$run();
				$steps[] = new ApplyStep($step, true, $done);
			} catch (\Throwable) {
				$steps[] = new ApplyStep($step, false, $failed);
			}
		}
		return $steps;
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
