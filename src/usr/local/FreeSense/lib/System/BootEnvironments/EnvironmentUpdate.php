<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\BootEnvironments;

use Closure;
use DomainException;
use FreeSense\System\Packages\PackageCatalog;
use RuntimeException;
use Throwable;

/**
 * The package step of a boot environment update (`freesense-be update <name>`, run as the System Update job): mount the prepared
 * clone, upgrade its packages with `pkg -c <mountpoint>` (chroot, as 1.2's `pkg --chroot`, so package install scripts run inside the
 * clone; `ChrootMounts` provides devfs and the file repositories there) from the system repositories, record its version, unmount it
 * and activate it for the next boot only (`bectl activate -t`). Its first boot then has to pass the health check before it becomes permanent; if the
 * new environment never comes up, the following boot returns to the old one by itself. A failed upgrade leaves the clone inactive,
 * marked `health=failed`, for the retention rule to remove.
 */
final readonly class EnvironmentUpdate {
	public const string MOUNT_ROOT = '/var/run/freesense/be-update';

	/**
	 * @param Closure(list<string>):int $runner runs a command with its output on the job log and returns its exit status
	 * @param Closure(string):void $say writes one progress line to the job log
	 */
	public function __construct(private BootEnvironmentService $service, private BootEnvironmentProperties $properties, private PackageCatalog $catalog,
		private Closure $runner, private Closure $say, private ChrootMounts $chroot, private string $mountRoot = self::MOUNT_ROOT) {}

	/** @return int the exit status of the job: 0 when the environment is ready for its first boot */
	public function run(string $name): int {
		$be = BootEnvironmentName::fromInput('name', $name)->value;
		$meta = $this->properties->of($be);
		if (($meta['origin'] ?? '') !== AutomaticEnvironments::AUTOMATIC || ($meta['health'] ?? '') !== 'preparing') {
			throw new DomainException('This boot environment was not prepared for an update.');
		}
		$directory = $this->mountRoot . '/' . $be;
		if (!is_dir($directory) && !@mkdir($directory, 0700, true) && !is_dir($directory)) {
			throw new RuntimeException('Cannot create the mount point of the update boot environment.');
		}
		($this->say)(">>> Mounting boot environment $be at $directory");
		$this->service->mount($be, $directory);
		$version = null;
		$status = 1;
		$mounted = [];
		try {
			$mounted = $this->chroot->attach($directory);
			($this->say)(">>> Upgrading the packages of $be");
			$status = ($this->runner)($this->catalog->argv(['-c', $directory, 'upgrade', '-y', '-U'], false));
			$text = @file_get_contents($directory . '/etc/version', length: 129);
			$line = is_string($text) ? trim($text) : '';
			$version = preg_match('/\A[0-9A-Za-z][0-9A-Za-z._+~-]{0,63}\z/', $line) === 1 ? $line : null;
		} catch (RuntimeException $error) {
			($this->say)('>>> ' . $error->getMessage());
		} finally {
			$this->chroot->detach($mounted);
			($this->say)(">>> Unmounting boot environment $be");
			try {
				$this->service->unmount($be);
			} catch (RuntimeException) {
				$this->service->unmount($be, true);
			}
			@rmdir($directory);
		}
		if ($status !== 0) {
			$this->mark($be, 'health', 'failed');
			($this->say)(">>> The package upgrade failed (exit status $status). The running system is unchanged; $be stays inactive.");
			return $status;
		}
		if ($version !== null) {
			$this->properties->set($be, 'version', $version);
		}
		$this->properties->set($be, 'health', 'pending');
		$this->service->activate($be, BootEnvironmentService::ACTIVATE_ONCE);
		($this->say)(">>> $be is used for the next boot only. Restart to finish the update; the first boot must pass its health check.");
		return 0;
	}

	private function mark(string $name, string $key, string $value): void {
		try {
			$this->properties->set($name, $key, $value);
		} catch (Throwable) {
			// The job already failed; the missing mark leaves the environment as "preparing", which the page also shows.
		}
	}
}
